import pytest
from fastapi.testclient import TestClient
from ledger import core, web


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("LEDGER_APPROVER_TOKEN", raising=False)
    web._fails.clear()
    return TestClient(web.app)


def pend(provider="prov-204"):
    return core.request_approval("agent", "ehr_share_with_provider", "r",
                                 {"provider_id": provider, "purpose": "cardiology_review", "fields": ["ecg", "allergies"]})


def test_demo_mode_needs_no_login(client):
    assert client.get("/api/me").json() == {"auth_required": False, "authed": True}
    assert client.get("/api/state").status_code == 200


def test_login_gate(client, monkeypatch):
    monkeypatch.setenv("LEDGER_APPROVER_TOKEN", "s3cret")
    assert client.get("/api/state").status_code == 401
    assert client.post("/api/requests/1/decide", json={"decision": "approve"}).status_code == 401
    assert client.get("/api/me").json() == {"auth_required": True, "authed": False}
    assert client.post("/api/login", json={"token": "wrong"}).status_code == 401
    assert client.post("/api/login", json={"token": "s3cret"}).status_code == 200
    assert client.get("/api/state").status_code == 200 and client.get("/api/me").json()["authed"]
    client.post("/api/logout"); client.cookies.clear()
    assert client.get("/api/state").status_code == 401


def test_bearer_token_for_scripts(client, monkeypatch):
    monkeypatch.setenv("LEDGER_APPROVER_TOKEN", "s3cret")
    assert client.get("/api/state", headers={"Authorization": "Bearer s3cret"}).status_code == 200
    assert client.get("/api/state", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_login_is_rate_limited(client, monkeypatch):
    monkeypatch.setenv("LEDGER_APPROVER_TOKEN", "s3cret")
    codes = [client.post("/api/login", json={"token": "x"}).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    assert client.post("/api/login", json={"token": "s3cret"}).status_code == 429  # even the right one waits


def test_decide_critical_over_http(client):
    r = pend("prov-999")
    bad = client.post(f"/api/requests/{r['id']}/decide", json={"decision": "approve", "note": "ok"})
    assert bad.status_code == 400 and "prov-999" in bad.json()["detail"]
    ok = client.post(f"/api/requests/{r['id']}/decide", json={"decision": "approve", "note": "verified", "confirm": "prov-999"})
    assert ok.status_code == 200 and ok.json()["status"] == "approved"


def test_freeze_resume_and_exports(client):
    r = pend()
    assert client.post("/api/freeze").json() == {"frozen": True}
    st = client.get("/api/state").json()
    assert st["frozen"] and st["pending"] == []
    assert client.post("/api/resume").json() == {"frozen": False}
    exp = client.get("/api/export")
    assert exp.status_code == 200 and "attachment" in exp.headers["content-disposition"]
    from ledger import verify
    assert verify.verify_export(exp.json())["ok"]
    assert client.get("/api/fhir").json()["resourceType"] == "Bundle"
    assert r["id"] == 1
