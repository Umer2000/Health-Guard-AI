import json
import pytest
from ledger import attest, core, fhir, verify


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("LEDGER_KEY_PATH", raising=False)


def populate():
    p = {"provider_id": "prov-204", "purpose": "cardiology_review", "fields": ["allergies", "ecg", "insurance_id"]}
    a = core.request_approval("agent", "ehr_share_with_provider", "r", p)
    core.decide(a["id"], "approve", "cardiac only", {"fields": ["allergies", "ecg"]})
    core.consume(a["id"], "ehr_share_with_provider")
    b = core.request_approval("agent", "ehr_fetch_records", "r",
                              {"source_org": "org-fitsync", "categories": ["location_history"], "purpose": "arrhythmia_screening"})
    core.decide(b["id"], "deny", "no")
    core.request_approval("agent", "ehr_search_providers", "r", {})
    return a, b


# ---- signed export + standalone verifier ----
def test_export_verifies_and_key_is_stable():
    populate()
    doc = attest.export_signed()
    res = verify.verify_export(doc, expect_fingerprint=doc["fingerprint"])
    assert res["ok"] and res["signature_valid"] and res["entries"] == doc["count"]
    assert attest.export_signed()["fingerprint"] == doc["fingerprint"]  # same key on every export


def test_verifier_hash_matches_core_hash():
    populate()
    for e in core.audit_raw():
        assert verify._hash(e["prev_hash"], e["ts"], e["actor"], e["event"], e["request_id"], e["detail"]) == e["hash"]


def test_edited_entry_is_detected():
    populate()
    doc = attest.export_signed()
    target = next(e for e in doc["entries"] if "cardiac only" in e["detail"])
    target["detail"] = target["detail"].replace("cardiac only", "sold it")
    assert "sold it" in target["detail"]  # the edit really happened
    res = verify.verify_export(doc)
    assert not res["ok"] and any("edited" in p or "hash" in p for p in res["problems"])


def test_dropped_entry_is_detected():
    populate()
    doc = attest.export_signed()
    del doc["entries"][3]
    assert not verify.verify_export(doc)["ok"]


def test_truncated_tail_is_detected():
    populate()
    doc = attest.export_signed()
    doc["entries"].pop()
    res = verify.verify_export(doc)
    assert not res["ok"] and not res["signature_valid"] or "count" in " ".join(res["problems"])


def test_rebuilt_chain_with_another_key_fails_fingerprint_pin():
    populate()
    good = attest.export_signed()
    other = tmp_key_export()
    assert not verify.verify_export(other, expect_fingerprint=good["fingerprint"])["ok"]


def tmp_key_export():
    import os, tempfile
    os.environ["LEDGER_KEY_PATH"] = os.path.join(tempfile.mkdtemp(), "other.key")
    try:
        return attest.export_signed()
    finally:
        del os.environ["LEDGER_KEY_PATH"]


def test_cli_exit_codes(tmp_path, capsys):
    populate()
    f = tmp_path / "e.json"; f.write_text(json.dumps(attest.export_signed()))
    import sys
    sys.argv = ["verify", str(f)]
    assert verify.main() == 0
    d = json.loads(f.read_text()); d["entries"][0]["actor"] = "mallory"; f.write_text(json.dumps(d))
    assert verify.main() == 1


# ---- FHIR ----
def test_fhir_resources_validate_against_r4b_models():
    pytest.importorskip("fhir.resources")
    from fhir.resources.R4B.auditevent import AuditEvent
    from fhir.resources.R4B.bundle import Bundle
    from fhir.resources.R4B.consent import Consent
    populate()
    b = fhir.bundle()
    Bundle.model_validate(b)
    kinds = [e["resource"]["resourceType"] for e in b["entry"]]
    assert kinds.count("Consent") == 3 and kinds.count("AuditEvent") == len(core.audit_trail())
    for e in b["entry"]:
        r = e["resource"]
        (Consent if r["resourceType"] == "Consent" else AuditEvent).model_validate(r)


def test_fhir_consent_reflects_human_edits_and_denials():
    a, b = populate()
    ca, cb = fhir.consent(core.get_request(a["id"])), fhir.consent(core.get_request(b["id"]))
    assert ca["provision"]["type"] == "permit" and ca["status"] == "active"
    assert {c["code"] for c in ca["provision"]["class"]} == {"allergies", "ecg"}   # the edited, not the requested, set
    assert ca["provision"]["actor"][0]["reference"]["reference"] == "Practitioner/prov-204"
    assert cb["status"] == "rejected" and cb["provision"]["type"] == "deny"
    assert cb["extension"][0]["valueString"] == "no"
