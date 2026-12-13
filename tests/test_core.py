import sqlite3
import pytest
from ledger import core


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_PATH", str(tmp_path / "t.db"))


def req(action="ehr_share_with_provider", params=None, claimed="low"):
    params = params or {"provider_id": "prov-204", "fields": ["medications", "ecg", "mental_health_notes"]}
    return core.request_approval("agent", action, "because", params, claimed)


def test_low_risk_auto_approves():
    r = core.request_approval("agent", "ehr_search_providers", "find", {"specialty": "cardiology"})
    assert r["status"] == "auto_approved" and r["risk"] == "low"


def test_agent_cannot_lower_risk_but_can_raise_it():
    assert req(claimed="low")["risk"] == "high"
    r = core.request_approval("a", "ehr_search_providers", "x", {}, claimed_risk="high")
    assert r["risk"] == "high" and r["status"] == "pending"


def test_unknown_action_is_high_risk():
    assert core.request_approval("a", "wire_money", "x", {})["risk"] == "high"


def test_high_risk_needs_a_note_to_approve():
    r = req()
    with pytest.raises(ValueError):
        core.decide(r["id"], "approve")
    assert core.decide(r["id"], "approve", note="ok")["status"] == "approved"


def test_human_can_narrow_but_not_expand():
    r = req()
    with pytest.raises(ValueError):
        core.decide(r["id"], "approve", "n", {"fields": ["medications", "insurance_id"]})
    d = core.decide(r["id"], "approve", "n", {"fields": ["ecg", "medications"]})
    assert d["effective_params"]["fields"] == ["medications", "ecg"]  # original order kept
    assert any(e["event"] == "approved_with_edits" for e in core.audit_trail())


def test_cannot_narrow_to_nothing():
    r = req()
    with pytest.raises(ValueError):
        core.decide(r["id"], "approve", "n", {"fields": []})


def test_approval_is_single_use_and_uses_edited_params():
    r = req()
    core.decide(r["id"], "approve", "n", {"fields": ["ecg"]})
    assert core.consume(r["id"], "ehr_share_with_provider")["fields"] == ["ecg"]
    with pytest.raises(PermissionError):
        core.consume(r["id"], "ehr_share_with_provider")


def test_denied_and_wrong_action_are_blocked_and_logged():
    r = req()
    core.decide(r["id"], "deny", "no")
    with pytest.raises(PermissionError):
        core.consume(r["id"], "ehr_share_with_provider")
    ok = req()
    core.decide(ok["id"], "approve", "n")
    with pytest.raises(PermissionError):
        core.consume(ok["id"], "ehr_fetch_records")
    assert sum(e["event"] == "blocked" for e in core.audit_trail()) == 2


def test_expired_approval_is_blocked(monkeypatch):
    monkeypatch.setattr(core, "APPROVAL_TTL_S", -5)
    r = req()
    core.decide(r["id"], "approve", "n")
    with pytest.raises(PermissionError, match="expired"):
        core.consume(r["id"], "ehr_share_with_provider")


def test_grant_auto_approves_then_revokes():
    p = {"provider_id": "prov-204", "slot": "2026-12-16T09:30"}
    a = core.request_approval("a", "ehr_book_appointment", "x", p)
    assert a["status"] == "pending"
    core.decide(a["id"], "approve", grant_minutes=30)
    b = core.request_approval("a", "ehr_book_appointment", "x", p)
    assert b["status"] == "auto_approved" and b["decided_by"].startswith("grant#")
    core.revoke(request_id=a["id"])
    assert core.request_approval("a", "ehr_book_appointment", "x", p)["status"] == "pending"


def test_no_grants_for_high_risk():
    r = req()
    core.decide(r["id"], "approve", "n", grant_minutes=60)
    assert core.active_grants() == []


def test_audit_chain_detects_tampering():
    req()
    core.decide(1, "deny", "no")
    assert core.verify_chain()["ok"]
    c = sqlite3.connect(core.DB_PATH)
    c.execute("UPDATE audit SET detail='{\"note\": \"edited\"}' WHERE event='denied'")
    c.commit(); c.close()
    v = core.verify_chain()
    assert not v["ok"] and v["broken_at"] is not None
