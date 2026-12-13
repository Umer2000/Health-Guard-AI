"""Standalone verifier for a signed Consent Ledger audit export.

    python -m ledger.verify export.json [--expect-fingerprint 3fa9c1...]

Needs only the standard library and `cryptography`. It does not touch the ledger database, so an auditor
can run it on a machine that has never seen the system. Exit code 0 = intact and signed, 1 = not.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys


def _hash(prev, ts, actor, event, request_id, detail) -> str:  # must match ledger.core._hash
    return hashlib.sha256(json.dumps([prev, ts, actor, event, request_id, detail], separators=(",", ":")).encode()).hexdigest()


def verify_export(doc: dict, expect_fingerprint: str | None = None) -> dict:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    problems, prev, entries = [], "0" * 64, doc.get("entries", [])
    for e in entries:
        if e["prev_hash"] != prev:
            problems.append(f"entry {e['seq']}: chain link broken"); break
        if e["hash"] != _hash(prev, e["ts"], e["actor"], e["event"], e["request_id"], e["detail"]):
            problems.append(f"entry {e['seq']}: contents don't match their hash (edited?)"); break
        prev = e["hash"]
    if doc.get("count") != len(entries):
        problems.append("entry count differs from what was signed")
    if doc.get("head") != prev and not problems:
        problems.append("head hash differs from what was signed")
    body = {k: doc[k] for k in ("version", "count", "head", "signed_at")}
    raw = base64.b64decode(doc["public_key"])
    sig_ok = True
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(
            base64.b64decode(doc["signature"]), json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    except InvalidSignature:
        sig_ok = False
        problems.append("signature does not match (export was altered or signed by another key)")
    fp = hashlib.sha256(raw).hexdigest()[:16]
    if expect_fingerprint and not fp.startswith(expect_fingerprint.lower()):
        problems.append(f"signed by key {fp}, not the expected {expect_fingerprint}")
    return {"ok": not problems, "entries": len(entries), "signature_valid": sig_ok, "fingerprint": fp, "problems": problems}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--expect-fingerprint")
    a = ap.parse_args()
    res = verify_export(json.load(open(a.file)), a.expect_fingerprint)
    print(f"{'VERIFIED' if res['ok'] else 'FAILED'}: {res['entries']} entries, signature "
          f"{'valid' if res['signature_valid'] else 'INVALID'}, key {res['fingerprint']}")
    for p in res["problems"]:
        print("  -", p)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
