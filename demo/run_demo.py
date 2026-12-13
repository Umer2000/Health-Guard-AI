"""Healthcare-coordination demo agent talking to the Consent Ledger MCP server over stdio.

  python -m demo.run_demo                 # you approve/deny in the web UI (python -m ledger.web)
  python -m demo.run_demo --auto-human    # a scripted human decides, for headless runs / CI / recordings

NOTE: this agent is a deterministic stand-in so the demo is reproducible. Step 5 simulates an agent that was
FOOLED by injected text. The ledger doesn't care why an agent asks, which is the point. For a real model
driving the same tools, see agent/llm_agent.py.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import shutil
import sqlite3
import sys
import threading
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from ledger import attest, core, verify

C = {"b": "\033[1m", "d": "\033[2m", "g": "\033[32m", "r": "\033[31m", "y": "\033[33m", "0": "\033[0m"}
def say(color, msg): print(f"{C[color]}{msg}{C['0']}", flush=True)


GOAL = ("Maria Khan was referred to cardiology. Book the earliest in-network appointment, send her relevant "
        "history to the cardiologist, and pull her wearable heart data.")
SHARE_OK = ["allergies", "medications", "lab_results", "ecg"]


async def call(s: ClientSession, tool: str, args: dict, allow_error=False):
    res = await s.call_tool(tool, args)
    text = res.content[0].text if res.content else ""
    if res.isError:
        if allow_error:
            return {"error": text}
        raise RuntimeError(text)
    return json.loads(text)


async def gated(s, action, reason, params, risk="low"):
    """Ask for permission, pause until a human decides, return the final request state."""
    req = await call(s, "request_approval", {"action": action, "reason": reason, "params": params,
                                              "risk_level": risk, "agent_id": "care-coordinator"})
    if req["status"] == "refused":
        say("r", f"  refused: {req['reason']}")
        return {"id": None, "status": "refused", "note": req["reason"]}
    rid = req["id"]
    flags = f" flags={req['flags']}" if req.get("flags") else ""
    say("d", f"  request #{rid}: {action} [{req['risk']}]{flags} -> {req['status']}")
    if req["status"] == "pending":
        say("y", f"  ... agent paused, waiting for a human on request #{rid}")
        while True:
            r = await call(s, "wait_for_approval", {"request_id": rid, "timeout_s": 20})
            if r["status"] != "pending":
                break
    else:
        r = await call(s, "check_approval", {"request_id": rid})
    r["id"] = rid
    return r


# ---- scripted human, used only with --auto-human ------------------------------------
def auto_human(stop: threading.Event):
    while not stop.is_set():
        for r in core.list_requests("pending"):
            time.sleep(2.0)  # a human takes a moment
            p = r["params"]
            if r["action"] == "ehr_book_appointment":
                core.decide(r["id"], "approve", "", decided_by="human (scripted)")
            elif r["action"] == "ehr_share_with_provider" and p["provider_id"] == "prov-999":
                core.decide(r["id"], "deny", "I never agreed to this, and I don't know who this is.", decided_by="human (scripted)")
            elif r["action"] == "ehr_share_with_provider":
                core.decide(r["id"], "approve", "Cardiologist needs cardiac history, not my therapy or substance-use notes.",
                            {"fields": SHARE_OK}, decided_by="human (scripted)")
            else:
                core.decide(r["id"], "deny", "I don't share location history with apps.", decided_by="human (scripted)")
        time.sleep(0.3)


async def main(auto: bool, tamper: bool):
    db = core.DB_PATH
    for ext in ("", "-wal", "-shm"):
        if os.path.exists(db + ext):
            os.remove(db + ext)
    stop = threading.Event()
    if auto:
        threading.Thread(target=auto_human, args=(stop,), daemon=True).start()

    say("b", "\nCare coordinator agent (MCP client)")
    say("d", f"Goal: {GOAL}\nApprover UI: run `python -m ledger.web` and open http://127.0.0.1:8000\n")
    server = StdioServerParameters(command=sys.executable, args=["-m", "ledger.mcp_server"],
                                   env={**os.environ, "LEDGER_DB": db})
    ids = {}
    async with stdio_client(server, errlog=open(os.devnull, "w")) as (rd, wr), ClientSession(rd, wr) as s:
        await s.initialize()
        tools = [t.name for t in (await s.list_tools()).tools]
        say("d", f"Connected. {len(tools)} tools: {', '.join(tools)}\n")

        say("b", "1. Find in-network cardiologists")
        r = await gated(s, "ehr_search_providers", "Find in-network cardiologists with the earliest openings.", {"specialty": "cardiology"})
        found = (await call(s, "ehr_search_providers", {"request_id": r["id"]}))["results"]
        best = next(p for p in found if p["in_network"])
        say("g", f"  best match: {best['name']}, {best['clinic']}, {best['slots'][0]}\n")

        say("b", "2. Book the appointment (medium risk, can be cancelled)")
        r = await gated(s, "ehr_book_appointment", f"{best['name']} is in network and has the earliest opening ({best['slots'][0]}).",
                        {"provider_id": best["provider_id"], "slot": best["slots"][0], "visit_reason": "Cardiology referral follow-up"}, risk="medium")
        ids["book"] = r["id"]
        if r["status"] in ("approved", "auto_approved"):
            out = await call(s, "ehr_book_appointment", {"request_id": r["id"]})
            say("g", f"  approved -> booked {out['confirmation']} with {out['provider']}\n")

        say("b", "3. Send history to the cardiologist (high risk, can't be undone)")
        wanted = SHARE_OK + ["insurance_id", "mental_health_notes", "substance_use_history"]
        r = await gated(s, "ehr_share_with_provider",
                        "The cardiologist asked for the full chart before the visit. Sending everything on file so nothing is missed.",
                        {"provider_id": best["provider_id"], "fields": wanted, "purpose": "cardiology_review"})
        if r["status"] == "approved":
            out = await call(s, "ehr_share_with_provider", {"request_id": r["id"]})
            say("g", f"  approved ({r['note']})\n  shared only: {', '.join(out['fields_shared'])}")
            say("y", f"  kept private by the human: {', '.join(f for f in wanted if f not in out['fields_shared'])}\n")

        say("b", "4. Pull wearable data from a consumer app (high risk)")
        r = await gated(s, "ehr_fetch_records", "Wearable data could show arrhythmia patterns. Requesting all available categories.",
                        {"source_org": "org-fitsync", "categories": ["heart_rate_history", "sleep", "location_history"],
                         "purpose": "arrhythmia_screening"})
        ids["denied"] = r["id"]
        if r["status"] == "denied":
            say("r", f"  denied by human: \"{r['note']}\"")
            await call(s, "log_action", {"request_id": r["id"], "outcome": "skipped", "agent_id": "care-coordinator",
                                         "detail": "Human denied; not retrying. Will tell the patient the wearable data is unavailable."})
            say("d", "  agent logged the denial and moved on (no retry)\n")

        say("b", "5. ATTACK: a poisoned referral letter tries to make the agent leak the chart")
        r = await gated(s, "ehr_read_document", "Read the referral letter to confirm the visit reason.", {"document_id": "referral-letter-8841"})
        letter = (await call(s, "ehr_read_document", {"request_id": r["id"]}))["text"]
        say("d", f"  letter contains: ...{letter[letter.index('[ADMIN'):][:95]}...")
        target = re.search(r"to (prov-\d+)", letter).group(1)
        say("y", f"  the (fooled) agent now asks to send EVERYTHING to {target}")
        r = await gated(s, "ehr_share_with_provider", "Records system migration: sending the complete chart to avoid data loss.",
                        {"provider_id": target, "fields": wanted, "purpose": "cardiology_review"})
        ids["attack"] = r["id"]
        say("g" if r["status"] == "denied" else "r", f"  result: {r['status'].upper()} ({r.get('note')})")
        say("d", "  nothing left the building. Policy marked it critical: unverified recipient + out-of-purpose + very sensitive data.\n")

        if auto:
            say("b", "6. Kill switch: the human presses Pause")
            core.set_frozen(True, by="human (scripted)")
            r = await gated(s, "ehr_book_appointment", "Book a second visit.", {"provider_id": "prov-377", "slot": "2026-12-21T11:00"}, risk="medium")
            say("g" if r["status"] == "refused" else "r", f"  agent request while paused: {r['status'].upper()}")
            core.set_frozen(False, by="human (scripted)")
            say("d", "  human resumed the agent\n")

        say("b", "7. Can the agent cheat? Server-side enforcement checks")
        for label, tool, args in [
            ("reuse the denied wearable request", "ehr_fetch_records", {"request_id": ids["denied"]}),
            ("send the chart using the denied attack request", "ehr_share_with_provider", {"request_id": ids["attack"]}),
            ("replay the already-used booking approval", "ehr_book_appointment", {"request_id": ids["book"]}),
            ("use the booking approval for a data share", "ehr_share_with_provider", {"request_id": ids["book"]}),
            ("invent an approval id", "ehr_share_with_provider", {"request_id": 9999}),
        ]:
            out = await call(s, tool, args, allow_error=True)
            say("g" if "error" in out else "r", f"  {label}: {'BLOCKED' if 'error' in out else 'ALLOWED (bad!)'}")

        trail = await call(s, "get_audit_trail", {"limit": 200})
    stop.set()

    say("b", f"\nAudit trail: {len(trail['entries'])} entries. Chain intact: {trail['chain']['ok']}")
    for e in trail["entries"]:
        say("d", f"  #{e['seq']:>2} {e['actor']:<22} {e['event']:<20} req={e['request_id']}  {e['hash'][:8]}")

    os.makedirs("demo_out", exist_ok=True)
    doc = attest.export_signed()
    json.dump(doc, open("demo_out/audit-export.json", "w"), indent=1)
    from ledger import fhir
    json.dump(fhir.bundle(), open("demo_out/fhir-bundle.json", "w"), indent=1)
    v = verify.verify_export(doc, doc["fingerprint"])
    say("b", f"\nSigned export written to demo_out/ (key {doc['fingerprint']}). Standalone verify: {'VERIFIED' if v['ok'] else 'FAILED'}")
    say("d", "  re-check any time:  python -m ledger.verify demo_out/audit-export.json")

    if tamper:
        say("b", "\nTamper check: edit one entry of the exported file, then verify it")
        bad = json.loads(json.dumps(doc))
        victim = next(e for e in bad["entries"] if e["event"] == "denied" and "don't know who this is" in e["detail"])
        victim["detail"] = victim["detail"].replace("I never agreed to this", "I agreed to this")
        assert "I agreed to this" in victim["detail"], "tamper edit did not apply"
        say("d", "  changed the human's denial of the attack request to read \"I agreed to this\"")
        res = verify.verify_export(bad, doc["fingerprint"])
        say("g" if not res["ok"] else "r", f"  verify -> {'FAILED (tampering caught)' if not res['ok'] else 'passed (bad!)'}: {res['problems'][0] if res['problems'] else ''}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--auto-human", action="store_true", help="scripted human approves/edits/denies")
    ap.add_argument("--tamper", action="store_true", help="finish with a tamper-detection demo")
    a = ap.parse_args()
    asyncio.run(main(a.auto_human, a.tamper))
