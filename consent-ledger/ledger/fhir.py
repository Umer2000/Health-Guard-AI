"""FHIR R4 export: each consent decision becomes a Consent resource, each audit entry an AuditEvent.

This is the bridge to real health systems: the same record the human sees can be handed to any FHIR server.
Shapes are checked against the fhir.resources R4B models in tests/test_fhir.py (a schema check, not a
conformance test against a particular server or profile).
"""
from __future__ import annotations

import json

from . import core, ehr

CS = "http://terminology.hl7.org/CodeSystem/"
STATUS = {"pending": "proposed", "approved": "active", "auto_approved": "active", "executed": "active",
          "denied": "rejected", "expired": "inactive", "revoked": "inactive"}
OUTCOME = {"blocked": "8", "throttled": "4", "refused_frozen": "4", "denied": "0"}  # 0 success, 4 minor failure, 8 serious


def _ref(rid: str) -> dict:
    return {"reference": f"Practitioner/{rid}"}


def consent(r: dict) -> dict:
    permit = r["status"] != "denied"
    params = (r["effective_params"] or r["params"]) if permit else r["params"]
    fields_key = core.ACTIONS.get(r["action"], {}).get("fields_key")
    start = r["decided_at"] or r["created_at"]
    prov: dict = {"type": "permit" if permit else "deny",
                  "action": [{"coding": [{"system": CS + "consentaction", "code": "access" if "fetch" in r["action"] else "disclose"}]}]}
    if permit and r.get("expires_at"):
        prov["period"] = {"start": start, "end": r["expires_at"]}
    if r.get("recipient"):
        prov["actor"] = [{"role": {"coding": [{"system": CS + "v3-ParticipationType", "code": "IRCP", "display": "information recipient"}]},
                          "reference": _ref(str(r["recipient"]))}]
    if params.get("purpose") in ("cardiology_review", "arrhythmia_screening"):
        prov["purpose"] = [{"system": CS + "v3-ActReason", "code": "TREAT", "display": "treatment"}]
    elif params.get("purpose") == "billing":
        prov["purpose"] = [{"system": CS + "v3-ActReason", "code": "HPAYMT", "display": "healthcare payment"}]
    if fields_key and params.get(fields_key):
        prov["class"] = [{"system": "urn:consent-ledger:data-field", "code": f} for f in params[fields_key]]
    res = {
        "resourceType": "Consent", "id": f"req-{r['id']}", "status": STATUS.get(r["status"], "draft"),
        "scope": {"coding": [{"system": CS + "consentscope", "code": "patient-privacy"}]},
        "category": [{"coding": [{"system": "http://loinc.org", "code": "59284-0", "display": "Consent Document"}]}],
        "patient": {"reference": f"Patient/{ehr.PATIENT['id']}", "display": ehr.PATIENT["name"]},
        "dateTime": start,
        "policyRule": {"coding": [{"system": CS + "v3-ActCode", "code": "OPTIN" if permit else "OPTOUT"}]},
        "provision": prov,
    }
    if r.get("note"):
        res["extension"] = [{"url": "urn:consent-ledger:human-reason", "valueString": r["note"]}]
    return res


def audit_event(e: dict) -> dict:
    detail = e["detail"] if isinstance(e["detail"], dict) else json.loads(e["detail"])
    human = e["actor"].startswith("human")
    ev = {
        "resourceType": "AuditEvent", "id": f"audit-{e['seq']}",
        "type": {"system": CS + "audit-event-type", "code": "rest", "display": "RESTful Operation"},
        "subtype": [{"system": "urn:consent-ledger:event", "code": e["event"]}],
        "action": "E", "recorded": e["ts"], "outcome": OUTCOME.get(e["event"], "0"),
        "outcomeDesc": e["event"] + (f": {detail['reason']}" if detail.get("reason") else ""),
        "agent": [{"who": {"display": e["actor"]}, "requestor": not human}],
        "source": {"observer": {"display": "consent-ledger"}},
    }
    if e.get("request_id"):
        ev["entity"] = [{"what": {"reference": f"Consent/req-{e['request_id']}"}}]
    return ev


def bundle() -> dict:
    entries = [{"resource": consent(r)} for r in reversed(core.list_requests(limit=1000))]
    entries += [{"resource": audit_event(e)} for e in core.audit_trail(5000)]
    return {"resourceType": "Bundle", "type": "collection", "total": len(entries), "entry": entries}
