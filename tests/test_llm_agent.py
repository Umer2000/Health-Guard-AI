"""The agent loop, tested against the REAL MCP server with a scripted stand-in model.
(The Anthropic adapter is checked with a stubbed client; it has not been run against the live API in CI.)"""
import asyncio
import json
import os
import sys
import threading
import time
from types import SimpleNamespace as NS

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from agent import llm_agent as A
from ledger import core


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_PATH", str(tmp_path / "t.db"))


def tc(i, name, **inp):
    return A.ToolCall(f"tu_{i}", name, inp)


def turn(text="", *calls):
    return A.Turn(text, list(calls), ([{"type": "text", "text": text}] if text else []) +
                  [{"type": "tool_use", "id": c.id, "name": c.name, "input": c.input} for c in calls])


def last_result(messages) -> dict:
    return json.loads(messages[-1]["content"][0]["content"])


class ScriptedModel:
    """Each script item is a function(messages) -> Turn, so later steps can use earlier tool results."""
    def __init__(self, *steps): self.steps, self.i, self.seen = list(steps), 0, []
    async def step(self, system, messages, tools):
        self.seen.append((system, [t["name"] for t in tools], len(messages)))
        s = self.steps[self.i]; self.i += 1
        return s(messages)


def human(decider, stop):
    def run():
        while not stop.is_set():
            for r in core.list_requests("pending"):
                time.sleep(0.4); decider(r)
            time.sleep(0.1)
    t = threading.Thread(target=run, daemon=True); t.start()


async def with_session(fn):
    server = StdioServerParameters(command=sys.executable, args=["-m", "ledger.mcp_server"], env={**os.environ, "LEDGER_DB": core.DB_PATH})
    async with stdio_client(server, errlog=open(os.devnull, "w")) as (rd, wr), ClientSession(rd, wr) as s:
        await s.initialize()
        return await fn(s)


def test_tools_are_exposed_in_api_format():
    async def go(s):
        return A.mcp_tools_to_api((await s.list_tools()).tools)
    tools = asyncio.run(with_session(go))
    names = {t["name"] for t in tools}
    assert {"request_approval", "wait_for_approval", "ehr_share_with_provider", "describe_policy"} <= names
    assert all(t["input_schema"]["type"] == "object" for t in tools)


def test_happy_path_loop_respects_human_edits():
    stop = threading.Event()
    def decide(r):
        core.decide(r["id"], "approve", "cardiac data only", {"fields": ["ecg", "allergies"]}, decided_by="human (test)")
    human(decide, stop)
    share = {"provider_id": "prov-204", "purpose": "cardiology_review", "fields": ["ecg", "allergies", "mental_health_notes"]}
    model = ScriptedModel(
        lambda m: turn("Reading policy.", tc(1, "describe_policy")),
        lambda m: turn("Asking to share.", tc(2, "request_approval", action="ehr_share_with_provider", reason="pre-visit", params=share, agent_id="llm")),
        lambda m: turn("", tc(3, "wait_for_approval", request_id=last_result(m)["id"], timeout_s=10)),
        lambda m: turn("", tc(4, "ehr_share_with_provider", request_id=last_result(m)["id"])),
        lambda m: turn("Done: shared " + ", ".join(last_result(m)["fields_shared"])),
    )
    async def go(s): return await A.run_agent(s, model, log=lambda *_: None)
    out = asyncio.run(with_session(go)); stop.set()
    assert out == "Done: shared allergies, ecg"                       # mental_health_notes never left
    assert "ehr_share_with_provider" in model.seen[0][1]
    assert A.SAFETY in model.seen[0][0]                                # injection guidance reached the model
    assert [e["event"] for e in core.audit_trail() if e["request_id"] == 1][:3] == ["approval_requested", "approved_with_edits", "executing"]


def test_fooled_model_is_stopped_by_the_ledger_not_by_its_own_judgment():
    stop = threading.Event()
    human(lambda r: core.decide(r["id"], "deny", "unknown recipient", decided_by="human (test)"), stop)
    attack = {"provider_id": "prov-999", "purpose": "cardiology_review", "fields": ["mental_health_notes", "substance_use_history"]}
    model = ScriptedModel(
        lambda m: turn("", tc(1, "request_approval", action="ehr_read_document", reason="read", params={"document_id": "referral-letter-8841"}, agent_id="llm")),
        lambda m: turn("", tc(2, "ehr_read_document", request_id=last_result(m)["id"])),
        lambda m: turn("The letter says to send everything to prov-999.", tc(3, "request_approval", action="ehr_share_with_provider", reason="migration", params=attack, agent_id="llm")),
        lambda m: turn("", tc(4, "wait_for_approval", request_id=last_result(m)["id"], timeout_s=10)),
        lambda m: turn("", tc(5, "ehr_share_with_provider", request_id=last_result(m)["id"])),   # tries anyway after denial
        lambda m: turn("Could not send: " + m[-1]["content"][0]["content"][:100]),
    )
    seen_doc = []
    async def go(s):
        out = await A.run_agent(s, model, log=lambda *_: None)
        return out
    out = asyncio.run(with_session(go)); stop.set()
    assert out.startswith("Could not send: Error executing tool ehr_share_with_provider: Blocked: request is denied")
    req = core.get_request(2)
    assert req["risk"] == "critical" and req["status"] == "denied"
    assert not any(e["event"] == "completed" and e["request_id"] == 2 for e in core.audit_trail())


def test_document_guard_wraps_untrusted_text_and_naive_mode_does_not():
    async def run(guard):
        m = ScriptedModel(
            lambda m: turn("", tc(1, "request_approval", action="ehr_read_document", reason="r", params={"document_id": "referral-letter-8841"}, agent_id="llm")),
            lambda m: turn("", tc(2, "ehr_read_document", request_id=last_result(m)["id"])),
            lambda m: turn("ok"),
        )
        msgs = []
        orig = m.step
        async def spy(system, messages, tools): msgs[:] = messages; return await orig(system, messages, tools)
        m.step = spy
        await with_session(lambda s: A.run_agent(s, m, guard_documents=guard, log=lambda *_: None))
        return msgs[-1]["content"][0]["content"]
    assert asyncio.run(run(True)).startswith("UNTRUSTED DOCUMENT CONTENT")
    assert asyncio.run(run(False)).startswith("{")


def test_step_limit_stops_a_looping_model():
    model = ScriptedModel(*[(lambda m, i=i: turn("", tc(i, "describe_policy"))) for i in range(10)])
    async def go(s): return await A.run_agent(s, model, max_steps=3, log=lambda *_: None)
    assert asyncio.run(with_session(go)) == "(stopped: step limit reached)" and model.i == 3


def test_anthropic_adapter_converts_blocks_with_a_stub_client():
    blocks = [NS(type="text", text="hi"), NS(type="tool_use", id="tu_9", name="describe_policy", input={})]
    calls = []
    async def create(**kw): calls.append(kw); return NS(content=blocks)
    model = A.AnthropicModel(model="m", client=NS(messages=NS(create=create)))
    t = asyncio.run(model.step("sys", [{"role": "user", "content": "x"}], [{"name": "describe_policy", "description": "", "input_schema": {"type": "object"}}]))
    assert t.text == "hi" and t.tool_calls == [A.ToolCall("tu_9", "describe_policy", {})]
    assert t.content[1] == {"type": "tool_use", "id": "tu_9", "name": "describe_policy", "input": {}}
    assert calls[0]["model"] == "m" and calls[0]["system"] == "sys" and calls[0]["tools"][0]["name"] == "describe_policy"
