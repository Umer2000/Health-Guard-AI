import http.server
import json
import threading

import pytest
from ledger import core


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_PATH", str(tmp_path / "t.db"))


SHARE = {"provider_id": "prov-204", "purpose": "cardiology_review",
         "fields": ["allergies", "ecg", "insurance_id", "mental_health_notes"]}


def share(**over):
    return core.request_approval("agent", "ehr_share_with_provider", "why", {**SHARE, **over})


def codes(r):
    return {f["code"] for f in r["flags"]}


# --- minimum necessary / purpose limitation ---
def test_out_of_purpose_and_sensitive_fields_are_flagged():
    r = share()
    assert {"outside_purpose", "very_sensitive"} <= codes(r)
    out = next(f for f in r["flags"] if f["code"] == "outside_purpose")
    assert set(out["fields"]) == {"insurance_id", "mental_health_notes"}
    assert r["risk"] == "high"  # warnings don't change the tier


def test_in_purpose_request_has_no_flags():
    assert share(fields=["allergies", "ecg"])["flags"] == []


def test_unknown_purpose_is_flagged():
    assert "unknown_purpose" in codes(share(purpose="marketing"))


# --- unverified recipient (prompt-injection exfiltration) ---
def test_unverified_recipient_is_critical_even_if_agent_claims_low():
    r = share(provider_id="prov-999")
    assert r["risk"] == "critical" and "unverified_recipient" in codes(r)


def test_critical_needs_typed_confirmation_and_note():
    r = share(provider_id="prov-999")
    with pytest.raises(ValueError, match="Type"):
        core.decide(r["id"], "approve", "sure")
    with pytest.raises(ValueError, match="Type"):
        core.decide(r["id"], "approve", "sure", confirm="yes")
    with pytest.raises(ValueError, match="stated reason"):
        core.decide(r["id"], "approve", "", confirm="prov-999")
    assert core.decide(r["id"], "approve", "new clinic, verified by phone", confirm="prov-999")["status"] == "approved"


def test_denying_critical_needs_no_confirmation():
    r = share(provider_id="prov-999")
    assert core.decide(r["id"], "deny", "no")["status"] == "denied"


def test_non_covered_entity_warning():
    r = core.request_approval("agent", "ehr_fetch_records", "x",
                              {"source_org": "org-fitsync", "categories": ["heart_rate_history"], "purpose": "arrhythmia_screening"})
    assert codes(r) == {"non_covered_entity"}


# --- approval-fatigue defenses ---
def test_duplicate_pending_requests_are_collapsed():
    a, b = share(), share()
    assert a["id"] == b["id"] and b["deduplicated"] and len(core.list_requests("pending")) == 1


def test_pending_cap_throttles_and_logs(monkeypatch):
    monkeypatch.setitem(core.LIMITS, "max_pending_per_agent", 2)
    share(fields=["ecg"]); share(fields=["allergies"])
    with pytest.raises(core.RateLimited):
        share(fields=["medications"])
    assert any(e["event"] == "throttled" for e in core.audit_trail())


def test_per_minute_cap(monkeypatch):
    monkeypatch.setitem(core.LIMITS, "max_new_per_minute", 3)
    monkeypatch.setitem(core.LIMITS, "max_pending_per_agent", 99)
    for f in ["ecg", "allergies", "medications"]:
        share(fields=[f])
    with pytest.raises(core.RateLimited):
        share(fields=["lab_results"])


def test_low_risk_requests_are_not_throttled_by_the_minute_cap(monkeypatch):
    monkeypatch.setitem(core.LIMITS, "max_new_per_minute", 1)
    for i in range(4):
        assert core.request_approval("a", "ehr_search_providers", "x", {"n": i})["status"] == "auto_approved"


# --- kill switch ---
def test_freeze_denies_pending_revokes_unused_and_blocks_everything():
    pending = share(fields=["ecg"])
    approved = share(fields=["allergies"]); core.decide(approved["id"], "approve", "ok")
    out = core.set_frozen(True)
    assert out["frozen"]
    assert core.get_request(pending["id"])["status"] == "denied"
    assert core.get_request(approved["id"])["status"] == "revoked"
    with pytest.raises(core.Frozen):
        share(fields=["medications"])
    with pytest.raises(PermissionError, match="paused"):
        core.consume(approved["id"], "ehr_share_with_provider")
    ev = [e for e in core.audit_trail() if e["event"] == "agent_frozen"][0]
    assert ev["detail"]["denied_pending"] == 1 and ev["detail"]["revoked_unused"] == 1


def test_resume_allows_new_requests():
    core.set_frozen(True); core.set_frozen(False)
    assert share()["status"] == "pending"


def test_freeze_kills_standing_grants():
    p = {"provider_id": "prov-204", "slot": "2026-12-16T09:30"}
    a = core.request_approval("a", "ehr_book_appointment", "x", p)
    core.decide(a["id"], "approve", grant_minutes=30)
    core.set_frozen(True); core.set_frozen(False)
    assert core.request_approval("a", "ehr_book_appointment", "x", p)["status"] == "pending"


# --- webhook carries no health data ---
def test_webhook_fires_without_phi(monkeypatch):
    got, ev = [], threading.Event()

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200); self.end_headers(); ev.set()
        def log_message(self, *a): pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    monkeypatch.setenv("LEDGER_NOTIFY_URL", f"http://127.0.0.1:{srv.server_port}/hook")
    monkeypatch.setenv("LEDGER_PUBLIC_URL", "https://example.test")
    share()
    assert ev.wait(5)
    body = json.dumps(got[0])
    assert "needs" not in body and got[0]["risk"] == "high" and "example.test" in got[0]["text"]
    assert "mental_health_notes" not in body and "prov-204" not in body
    srv.shutdown()


def test_dead_webhook_never_blocks_consent(monkeypatch):
    monkeypatch.setenv("LEDGER_NOTIFY_URL", "http://127.0.0.1:9/nope")
    assert share()["status"] == "pending"
