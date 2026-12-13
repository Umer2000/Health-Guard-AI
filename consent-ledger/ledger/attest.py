"""Signed audit exports. The ledger signs the head of its hash chain with an Ed25519 key so an auditor can
check an export offline (see ledger/verify.py). Publish the key fingerprint somewhere you don't control
(README, submission page) and you've timestamped it: nobody can later claim a different key signed this."""
from __future__ import annotations

import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import core

RAW = serialization.Encoding.Raw


def _key_path() -> str:
    return os.environ.get("LEDGER_KEY_PATH") or core.DB_PATH + ".key"


def _load() -> Ed25519PrivateKey:
    path = _key_path()
    if os.path.exists(path):
        return Ed25519PrivateKey.from_private_bytes(open(path, "rb").read())
    key = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    return key


def public_key_b64() -> str:
    return base64.b64encode(_load().public_key().public_bytes(RAW, serialization.PublicFormat.Raw)).decode()


def fingerprint(pub_b64: str | None = None) -> str:
    raw = base64.b64decode(pub_b64 or public_key_b64())
    return hashlib.sha256(raw).hexdigest()[:16]


def canonical(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def export_signed() -> dict:
    rows = core.audit_raw()
    body = {"version": 1, "count": len(rows), "head": rows[-1]["hash"] if rows else "0" * 64, "signed_at": core.now()}
    pub = public_key_b64()
    return {**body, "public_key": pub, "fingerprint": fingerprint(pub),
            "signature": base64.b64encode(_load().sign(canonical(body))).decode(), "entries": rows}
