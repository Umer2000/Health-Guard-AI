"""Consent Ledger core: policy, approval state machine, tamper-evident audit log.

Everything the MCP server and the web UI do goes through this module, so the
rules live in exactly one place. Storage is a single SQLite file (WAL mode) that
the MCP server process and the web process both open.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

DB_PATH = os.environ.get("LEDGER_DB", os.path.join(os.getcwd(), "ledger.db"))
POLICY_PATH = os.environ.get("LEDGER_POLICY", os.path.join(os.path.dirname(__file__), "policy.json"))
RISKS = ["low", "medium", "high", "critical"]


class LedgerError(Exception):
    """Base class for refusals the agent should reason about rather than crash on."""


class Frozen(LedgerError):
    pass


class RateLimited(LedgerError):
    pass


def load_policy(path: str | None = None) -> dict:
    with open(path or POLICY_PATH) as f:
        return json.load(f)


# --- Policy -----------------------------------------------------------------
# The server, not the agent, decides how risky an action is. An agent may claim a *higher* risk than
# policy says (never lower). Unknown actions are high risk. Everything below is data in policy.json.
POLICY_DATA = load_policy()
ACTIONS = POLICY_DATA["actions"]
POLICY = ACTIONS  # backwards-compatible alias
DIRECTORY = POLICY_DATA["directory"]
SENSITIVITY = POLICY_DATA["field_sensitivity"]
PURPOSES = POLICY_DATA["purposes"]
LIMITS = POLICY_DATA["limits"]
UNKNOWN_RISK = POLICY_DATA.get("unknown_action_risk", "high")
APPROVAL_TTL_S = int(os.environ.get("LEDGER_APPROVAL_TTL", LIMITS["approval_ttl_s"]))  # approved but unused -> expires

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_id TEXT NOT NULL, action TEXT NOT NULL, reason TEXT NOT NULL,
  params TEXT NOT NULL, effective_params TEXT,
  risk TEXT NOT NULL, claimed_risk TEXT,
  status TEXT NOT NULL,            -- pending|approved|auto_approved|denied|executed|expired|revoked
  created_at TEXT NOT NULL, decided_at TEXT, decided_by TEXT, note TEXT,
  grant_id INTEGER, expires_at TEXT, flags TEXT
);
CREATE TABLE IF NOT EXISTS grants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL, scope TEXT NOT NULL, expires_at TEXT NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0, source_request_id INTEGER, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
  request_id INTEGER, detail TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _later(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _connect() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    if "flags" not in {r["name"] for r in c.execute("PRAGMA table_info(requests)")}:  # DB made by an older version
        c.execute("ALTER TABLE requests ADD COLUMN flags TEXT")
    return c


@contextmanager
def tx():
    """Write transaction. BEGIN IMMEDIATE serializes writers, which keeps the audit hash chain linear."""
    c = _connect()
    c.execute("BEGIN IMMEDIATE")
    try:
        yield c
        c.execute("COMMIT")
    except BaseException:
        c.execute("ROLLBACK")
        raise
    finally:
        c.close()


def _read(sql: str, args: tuple = ()):
    c = _connect()
    try:
        return c.execute(sql, args).fetchall()
    finally:
        c.close()


# --- Audit log (hash chained) -------------------------------------------------
def _hash(prev: str, ts: str, actor: str, event: str, request_id, detail: str) -> str:
    blob = json.dumps([prev, ts, actor, event, request_id, detail], separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


def _audit(c: sqlite3.Connection, actor: str, event: str, request_id, detail: dict) -> None:
    row = c.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else "0" * 64
    ts, d = now(), json.dumps(detail, sort_keys=True)
    c.execute(
        "INSERT INTO audit(ts,actor,event,request_id,detail,prev_hash,hash) VALUES (?,?,?,?,?,?,?)",
        (ts, actor, event, request_id, d, prev, _hash(prev, ts, actor, event, request_id, d)),
    )


def log_event(actor: str, event: str, request_id=None, detail: dict | None = None) -> None:
    with tx() as c:
        _audit(c, actor, event, request_id, detail or {})


def audit_trail(limit: int = 200, request_id: int | None = None) -> list[dict]:
    if request_id is None:
        rows = _read("SELECT * FROM (SELECT * FROM audit ORDER BY seq DESC LIMIT ?) ORDER BY seq", (limit,))
    else:
        rows = _read("SELECT * FROM audit WHERE request_id=? ORDER BY seq", (request_id,))
    return [{**dict(r), "detail": json.loads(r["detail"])} for r in rows]


def audit_raw() -> list[dict]:
    """Every audit row exactly as stored (detail stays a string) so hashes can be re-verified byte for byte."""
    return [dict(r) for r in _read("SELECT * FROM audit ORDER BY seq")]


def verify_chain() -> dict:
    prev = "0" * 64
    rows = _read("SELECT * FROM audit ORDER BY seq")
    for r in rows:
        ok = r["prev_hash"] == prev and r["hash"] == _hash(prev, r["ts"], r["actor"], r["event"], r["request_id"], r["detail"])
        if not ok:
            return {"ok": False, "entries": len(rows), "broken_at": r["seq"]}
        prev = r["hash"]
    return {"ok": True, "entries": len(rows), "broken_at": None}


# --- Risk assessment ------------------------------------------------------------
def _flag(code: str, severity: str, message: str, fields: list | None = None) -> dict:
    return {"code": code, "severity": severity, "message": message, **({"fields": fields} if fields else {})}


def assess(action: str, params: dict) -> list[dict]:
    """Plain-language warnings the human sees. 'critical' flags raise the request's risk to critical."""
    a = ACTIONS.get(action)
    if a is None:
        return [_flag("unknown_action", "warning", "This action isn't in the policy, so it is treated as high risk.")]
    flags = []
    rk, fk = a.get("recipient_key"), a.get("fields_key")
    if rk:
        rid = params.get(rk)
        ent = DIRECTORY.get(rid)
        if ent is None:
            flags.append(_flag("unverified_recipient", "critical",
                               f"“{rid}” is not in the verified directory. Nothing is known about who this is."))
        elif not ent.get("covered_entity", True):
            flags.append(_flag("non_covered_entity", "warning",
                               "This is not a healthcare provider, so health-privacy law may not protect what is sent or received."))
    if fk:
        items = [str(x) for x in (params.get(fk) or [])]
        prof = PURPOSES.get(params.get("purpose"))
        if prof is None:
            flags.append(_flag("unknown_purpose", "warning",
                               "No recognized purpose was given, so there is no minimum-necessary check.", items))
        else:
            out = [f for f in items if f not in prof["allowed_fields"]]
            if out:
                flags.append(_flag("outside_purpose", "warning",
                                   f"Not normally needed for {prof['label']}: {', '.join(x.replace('_', ' ') for x in out)}.", out))
        sens = [f for f in items if SENSITIVITY.get(f) == "high"]
        if sens:
            flags.append(_flag("very_sensitive", "warning",
                               f"Very sensitive: {', '.join(x.replace('_', ' ') for x in sens)}. Once shared, it can't be taken back.", sens))
    return flags


# --- Requests -----------------------------------------------------------------
def _req(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    d["params"] = json.loads(d["params"])
    d["effective_params"] = json.loads(d["effective_params"]) if d["effective_params"] else None
    d["flags"] = json.loads(d["flags"]) if d.get("flags") else []
    a = ACTIONS.get(d["action"], {})
    d["title"] = a.get("title", d["action"])
    d["reversible"] = a.get("reversible", False)
    d["recipient"] = d["params"].get(a.get("recipient_key", ""), None)
    return d


def get_request(request_id: int) -> dict | None:
    rows = _read("SELECT * FROM requests WHERE id=?", (request_id,))
    return _req(rows[0]) if rows else None


def list_requests(status: str | None = None, limit: int = 100) -> list[dict]:
    if status:
        rows = _read("SELECT * FROM requests WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
    else:
        rows = _read("SELECT * FROM requests ORDER BY id DESC LIMIT ?", (limit,))
    return [_req(r) for r in rows]


def _frozen(c: sqlite3.Connection) -> bool:
    return c.execute("SELECT 1 FROM kv WHERE k='frozen'").fetchone() is not None


def is_frozen() -> bool:
    return bool(_read("SELECT 1 FROM kv WHERE k='frozen'"))


def _notify(r: dict) -> None:
    """Optional webhook (Slack/ntfy/anything that takes JSON). Deliberately carries NO health data."""
    url = os.environ.get("LEDGER_NOTIFY_URL")
    if not url:
        return
    link = os.environ.get("LEDGER_PUBLIC_URL", "")
    payload = {"text": f"Consent Ledger: your agent wants to {r['title'].lower()} ({r['risk']} risk). Review it{': ' + link if link else '.'}",
               "request_id": r["id"], "risk": r["risk"], "action": r["action"], "url": link}

    def send():
        try:
            req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=3).read()
        except Exception:  # noqa: BLE001  (a dead webhook must never block consent)
            pass

    threading.Thread(target=send, daemon=True).start()


def request_approval(agent_id: str, action: str, reason: str, params: dict, claimed_risk: str = "low") -> dict:
    pol = ACTIONS.get(action)
    base = pol["risk"] if pol else UNKNOWN_RISK
    claimed = claimed_risk if claimed_risk in RISKS else "low"
    flags = assess(action, params)
    risk = max([base, claimed] + (["critical"] if any(f["severity"] == "critical" for f in flags) else []), key=RISKS.index)
    ts, canon = now(), json.dumps(params, sort_keys=True)
    refusal, existing, rid, grant_id = None, None, None, None
    with tx() as c:
        if _frozen(c):
            refusal = Frozen("The human has paused this agent. Don't retry until they resume it.")
            _audit(c, agent_id, "refused_frozen", None, {"action": action})
        else:
            dup = c.execute("SELECT id FROM requests WHERE status='pending' AND agent_id=? AND action=? AND params=?",
                            (agent_id, action, canon)).fetchone()
            if dup:
                existing = dup["id"]
            else:
                pending = c.execute("SELECT COUNT(*) n FROM requests WHERE status='pending' AND agent_id=?", (agent_id,)).fetchone()["n"]
                cutoff = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat(timespec="seconds")
                recent = c.execute("SELECT COUNT(*) n FROM requests WHERE agent_id=? AND risk!='low' AND created_at>?",
                                   (agent_id, cutoff)).fetchone()["n"]
                if pending >= LIMITS["max_pending_per_agent"] or (risk != "low" and recent >= LIMITS["max_new_per_minute"]):
                    refusal = RateLimited("Too many requests at once. Wait for the human to answer the ones already pending.")
                    _audit(c, agent_id, "throttled", None, {"action": action, "pending": pending, "last_minute": recent})
                else:
                    grant = None
                    if risk == "medium" and pol and pol.get("grantable"):
                        scope = str(params.get(pol["scope_key"]))
                        grant = c.execute("SELECT * FROM grants WHERE action=? AND scope=? AND revoked=0 AND expires_at>?",
                                          (action, scope, ts)).fetchone()
                    status, by = "pending", None
                    if risk == "low":
                        status, by = "auto_approved", "policy"
                    elif grant:
                        status, by, grant_id = "auto_approved", f"grant#{grant['id']}", grant["id"]
                    cur = c.execute(
                        "INSERT INTO requests(agent_id,action,reason,params,effective_params,risk,claimed_risk,status,created_at,"
                        "decided_at,decided_by,grant_id,expires_at,flags) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (agent_id, action, reason, canon, canon if status == "auto_approved" else None, risk, claimed, status, ts,
                         ts if by else None, by, grant_id, _later(APPROVAL_TTL_S) if by else None, json.dumps(flags)))
                    rid = cur.lastrowid
                    _audit(c, agent_id, "approval_requested", rid,
                           {"action": action, "risk": risk, "reason": reason, "params": params,
                            "flags": [f["code"] for f in flags]})
                    if status == "auto_approved":
                        _audit(c, "policy", "auto_approved", rid,
                               {"why": "low risk" if risk == "low" else f"active grant #{grant_id}"})
    if refusal:
        raise refusal
    r = get_request(existing or rid)
    r["deduplicated"] = existing is not None
    if existing is None and r["status"] == "pending":
        _notify(r)
    return r


def narrow(original: dict, edited: dict) -> dict:
    """A human may only *remove* items from list parameters. They can't add data or change targets."""
    out = dict(original)
    for k, v in edited.items():
        if k not in original:
            raise ValueError(f"Unknown parameter: {k}")
        if isinstance(original[k], list):
            if not isinstance(v, list) or not set(v) <= set(original[k]):
                raise ValueError(f"'{k}' can only be narrowed, not expanded")
            if not v:
                raise ValueError(f"Nothing left in '{k}'. Deny the request instead.")
            out[k] = [x for x in original[k] if x in set(v)]  # keep original order
        elif v != original[k]:
            raise ValueError(f"'{k}' can't be changed, only deny or approve")
    return out


def decide(request_id: int, decision: str, note: str = "", edited_params: dict | None = None,
           grant_minutes: int = 0, decided_by: str = "human", confirm: str = "") -> dict:
    note = (note or "").strip()
    with tx() as c:
        r = c.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if r is None:
            raise ValueError("No such request")
        if r["status"] != "pending":
            raise ValueError(f"Request is already {r['status']}")
        params, ts = json.loads(r["params"]), now()
        if decision == "deny":
            c.execute("UPDATE requests SET status='denied',decided_at=?,decided_by=?,note=? WHERE id=?",
                      (ts, decided_by, note, request_id))
            _audit(c, decided_by, "denied", request_id, {"note": note})
        elif decision == "approve":
            if _frozen(c):
                raise ValueError("The agent is paused. Resume it before approving anything")
            if r["risk"] in ("high", "critical") and not note:
                raise ValueError("High-risk approvals need a stated reason")
            if r["risk"] == "critical":
                rk = ACTIONS.get(r["action"], {}).get("recipient_key", "")
                want = str(params.get(rk, ""))
                if confirm.strip() != want:
                    raise ValueError(f"This recipient is unverified. Type “{want}” to confirm you mean it")
            eff = narrow(params, edited_params) if edited_params else params
            gid = None
            pol = ACTIONS.get(r["action"], {})
            if grant_minutes > 0 and pol.get("grantable") and r["risk"] == "medium":
                cur = c.execute(
                    "INSERT INTO grants(action,scope,expires_at,source_request_id,created_at) VALUES (?,?,?,?,?)",
                    (r["action"], str(params.get(pol["scope_key"])), _later(grant_minutes * 60), request_id, ts))
                gid = cur.lastrowid
                _audit(c, decided_by, "grant_created", request_id,
                       {"grant_id": gid, "action": r["action"], "scope": str(params.get(pol["scope_key"])),
                        "minutes": grant_minutes})
            c.execute("UPDATE requests SET status='approved',effective_params=?,decided_at=?,decided_by=?,note=?,"
                      "grant_id=?,expires_at=? WHERE id=?",
                      (json.dumps(eff, sort_keys=True), ts, decided_by, note, gid, _later(APPROVAL_TTL_S), request_id))
            removed = {k: [x for x in params[k] if x not in eff[k]] for k in eff
                       if isinstance(eff[k], list) and eff[k] != params[k]}
            _audit(c, decided_by, "approved_with_edits" if removed else "approved", request_id,
                   {"note": note, "removed": removed})
        else:
            raise ValueError("decision must be 'approve' or 'deny'")
    return get_request(request_id)


def check_approval(request_id: int) -> dict:
    """Current state of a request. Lazily expires stale approvals."""
    with tx() as c:
        r = c.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if r and r["status"] in ("approved", "auto_approved") and r["expires_at"] <= now():
            c.execute("UPDATE requests SET status='expired' WHERE id=?", (request_id,))
            _audit(c, "policy", "expired", request_id, {})
    return get_request(request_id) or {"id": request_id, "status": "unknown"}


def consume(request_id: int, action: str, actor: str = "server") -> dict:
    """Gate for every real side effect. Returns the *human-approved* params, marks the approval used
    (single use). Anything else is refused and logged as a blocked attempt."""
    reason, eff = None, None
    with tx() as c:
        r = c.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if _frozen(c):
            reason = "the agent is paused by the human"
        elif r is None:
            reason = "no such approval"
        elif r["action"] != action:
            reason = f"approval is for {r['action']}, not {action}"
        elif r["status"] not in ("approved", "auto_approved"):
            reason = f"request is {r['status']}"
        elif r["expires_at"] <= now():
            c.execute("UPDATE requests SET status='expired' WHERE id=?", (request_id,))
            reason = "approval expired"
        if reason:
            _audit(c, actor, "blocked", request_id, {"action": action, "reason": reason})
        else:
            eff = json.loads(r["effective_params"])
            c.execute("UPDATE requests SET status='executed' WHERE id=?", (request_id,))
            _audit(c, actor, "executing", request_id, {"action": action, "params": eff})
    if reason:
        raise PermissionError(f"Blocked: {reason}")
    return eff


def set_frozen(frozen: bool, by: str = "human") -> dict:
    """Kill switch. Freezing denies everything pending, revokes unused approvals and grants, and refuses new requests."""
    with tx() as c:
        was = _frozen(c)
        if frozen and not was:
            ts = now()
            pend = c.execute("SELECT id FROM requests WHERE status='pending'").fetchall()
            c.execute("UPDATE requests SET status='denied',decided_at=?,decided_by=?,note=? WHERE status='pending'",
                      (ts, by, "Agent paused by the human"))
            unused = c.execute("SELECT id FROM requests WHERE status IN ('approved','auto_approved')").fetchall()
            c.execute("UPDATE requests SET status='revoked' WHERE status IN ('approved','auto_approved')")
            g = c.execute("UPDATE grants SET revoked=1 WHERE revoked=0").rowcount
            c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES('frozen','1')")
            _audit(c, by, "agent_frozen", None, {"denied_pending": len(pend), "revoked_unused": len(unused), "revoked_grants": g})
        elif not frozen and was:
            c.execute("DELETE FROM kv WHERE k='frozen'")
            _audit(c, by, "agent_resumed", None, {})
    return {"frozen": is_frozen()}


def revoke(grant_id: int | None = None, request_id: int | None = None, by: str = "human") -> dict:
    with tx() as c:
        n = 0
        if request_id is not None:
            r = c.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
            if r and r["status"] in ("approved", "auto_approved", "pending"):
                c.execute("UPDATE requests SET status='revoked' WHERE id=?", (request_id,))
                _audit(c, by, "approval_revoked", request_id, {})
                n += 1
            for g in c.execute("SELECT id FROM grants WHERE source_request_id=? AND revoked=0", (request_id,)).fetchall():
                c.execute("UPDATE grants SET revoked=1 WHERE id=?", (g["id"],))
                _audit(c, by, "grant_revoked", request_id, {"grant_id": g["id"]})
                n += 1
        if grant_id is not None:
            g = c.execute("SELECT * FROM grants WHERE id=? AND revoked=0", (grant_id,)).fetchone()
            if g:
                c.execute("UPDATE grants SET revoked=1 WHERE id=?", (grant_id,))
                _audit(c, by, "grant_revoked", g["source_request_id"], {"grant_id": grant_id})
                n += 1
    return {"revoked": n}


def active_grants() -> list[dict]:
    return [dict(r) for r in _read("SELECT * FROM grants WHERE revoked=0 AND expires_at>? ORDER BY id", (now(),))]
