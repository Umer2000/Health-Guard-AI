"""Approval UI + JSON API.  Run:  python -m ledger.web [--port 8000]

Auth: set LEDGER_APPROVER_TOKEN to require a login for everything under /api (except /api/me, /api/login).
Unset = demo mode: anyone who can open the page can approve, and the UI says so.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import time

import uvicorn
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from . import attest, core, ehr, fhir

app = FastAPI(title="Consent Ledger")
STATIC = os.path.join(os.path.dirname(__file__), "static")
PUBLIC = {"/api/me", "/api/login", "/api/logout"}
_fails: list[float] = []


def _token() -> str | None:
    return os.environ.get("LEDGER_APPROVER_TOKEN") or None


def _session_value(token: str) -> str:
    return hmac.new(token.encode(), b"consent-ledger-session", hashlib.sha256).hexdigest()


def _authed(request: Request) -> bool:
    t = _token()
    if t is None:
        return True
    bearer = request.headers.get("authorization", "")
    if bearer.startswith("Bearer ") and hmac.compare_digest(bearer[7:], t):
        return True
    return hmac.compare_digest(request.cookies.get("ledger_session", ""), _session_value(t))


@app.middleware("http")
async def gate(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.url.path not in PUBLIC and not _authed(request):
        return JSONResponse({"detail": "Login required"}, status_code=401)
    return await call_next(request)


class Login(BaseModel):
    token: str


class Decision(BaseModel):
    decision: str
    note: str = ""
    edited_params: dict | None = None
    grant_minutes: int = 0
    confirm: str = ""


@app.get("/")
def index():
    return FileResponse(os.path.join(STATIC, "index.html"))


@app.get("/api/me")
def me(request: Request):
    return {"auth_required": _token() is not None, "authed": _authed(request)}


@app.post("/api/login")
def login(body: Login, response: Response):
    t = _token()
    if t is None:
        return {"ok": True}
    recent = [x for x in _fails if time.time() - x < 60]
    _fails[:] = recent
    if len(recent) >= 10:
        raise HTTPException(429, "Too many attempts. Wait a minute.")
    if not hmac.compare_digest(body.token, t):
        _fails.append(time.time())
        raise HTTPException(401, "That isn't the approver token")
    response.set_cookie("ledger_session", _session_value(t), httponly=True, samesite="strict",
                        max_age=8 * 3600, secure=os.environ.get("LEDGER_COOKIE_SECURE") == "1")
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response):
    response.delete_cookie("ledger_session")
    return {"ok": True}


@app.get("/api/meta")
def meta():
    return ehr.meta()


@app.get("/api/state")
def state():
    for r in core.list_requests("approved") + core.list_requests("auto_approved"):
        core.check_approval(r["id"])  # lazily expire stale approvals
    return {
        "pending": sorted(core.list_requests("pending"), key=lambda r: r["id"]),
        "recent": core.list_requests(limit=12),
        "grants": core.active_grants(),
        "audit": core.audit_trail(80),
        "chain": core.verify_chain(),
        "frozen": core.is_frozen(),
        "fingerprint": attest.fingerprint(),
    }


@app.post("/api/requests/{rid}/decide")
def decide(rid: int, d: Decision):
    try:
        return core.decide(rid, d.decision, d.note, d.edited_params, d.grant_minutes, confirm=d.confirm)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/api/grants/{gid}/revoke")
def revoke(gid: int):
    return core.revoke(grant_id=gid)


@app.post("/api/freeze")
def freeze():
    return core.set_frozen(True)


@app.post("/api/resume")
def resume():
    return core.set_frozen(False)


@app.get("/api/export")
def export():
    body = json.dumps(attest.export_signed(), indent=1)
    return Response(body, media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="consent-ledger-audit.json"'})


@app.get("/api/fhir")
def fhir_bundle():
    return Response(json.dumps(fhir.bundle(), indent=1), media_type="application/fhir+json",
                    headers={"Content-Disposition": 'attachment; filename="consent-ledger-fhir.json"'})


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    a = ap.parse_args()
    mode = "login required" if _token() else "DEMO MODE: no login, anyone with the link can approve"
    print(f"Consent Ledger UI on http://{a.host}:{a.port}  ({mode})  db: {core.DB_PATH}")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")
