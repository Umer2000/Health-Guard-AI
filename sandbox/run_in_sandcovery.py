"""Reproduce Consent Ledger in a clean, throwaway Sandcovery sandbox.

  export SANDCOVERY_API_KEY=ak_...        # from https://www.sandcovery.com/app
  python -m sandbox.run_in_sandcovery                 # tests + full demo, then destroys the sandbox
  python -m sandbox.run_in_sandcovery --preview       # also serves the approval UI at a public preview URL
  python -m sandbox.run_in_sandcovery --trial         # NO ACCOUNT NEEDED: uses a throwaway trial org (600 s cap)

Why: judges can verify the claims (tests green, enforcement blocks cheating, tamper detection fires)
on a machine that is not yours, and with --preview they can click Approve/Deny on a live agent.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REMOTE = "/root/consent-ledger"
SKIP = shutil.ignore_patterns(".venv", "__pycache__", "*.db", "*.db-*", ".git", ".pytest_cache", "*.zip", "node_modules")

PIP = "python3 -m pip install -q -r requirements.txt || python3 -m pip install -q --break-system-packages -r requirements.txt"
STEPS = [  # (label, command, timeout_s)
    ("python version", "python3 --version", 30),
    ("install dependencies", f"cd {REMOTE} && ({PIP})", 240),
    ("unit tests", f"cd {REMOTE} && python3 -m pytest -q", 120),
    ("end-to-end demo (agent over MCP stdio)",
     f"cd {REMOTE} && PYTHONUNBUFFERED=1 LEDGER_DB=/tmp/ledger.db python3 -m demo.run_demo --auto-human --tamper", 180),
    ("red-team scorecard (15 attacks)", f"cd {REMOTE} && PYTHONUNBUFFERED=1 python3 -m redteam.run_attacks", 180),
    ("standalone audit verification", f"cd {REMOTE} && python3 -m ledger.verify demo_out/audit-export.json", 30),
]


def stage(dest: Path) -> Path:
    shutil.copytree(ROOT, dest, ignore=SKIP)
    return dest


def tail(text: str, n: int = 14) -> str:
    lines = [l for l in (text or "").strip().splitlines() if l.strip()]
    return "\n".join(("    " + l) for l in lines[-n:])


def run(client, *, preview: bool, ttl: int, image: str | None, log=print) -> bool:
    spec = {"slug": "sandcovery/2x4:cheapest", "ttl_seconds": ttl}
    if preview:
        spec["ports"] = [8000]
    if image:
        spec["image"] = image
    sb = client.sandboxes.create(**spec)
    log(f"sandbox {sb.id} created (ttl {ttl}s)")
    keep = preview
    ok = True
    try:
        with tempfile.TemporaryDirectory() as tmp:
            client.sandboxes.upload_dir(sb.id, str(stage(Path(tmp) / "src")), REMOTE)
        log(f"uploaded project -> {REMOTE}")
        for label, cmd, timeout in STEPS:
            t0 = time.time()
            r = client.sandboxes.exec(sb.id, cmd, timeout_seconds=timeout)
            good = r.exit_code == 0
            ok &= good
            log(f"[{'PASS' if good else 'FAIL'}] {label}  ({time.time() - t0:.0f}s, exit {r.exit_code})")
            log(tail(r.stdout if good else (r.stderr or r.stdout), 14 if label.startswith(("end-to-end", "red-team")) else 4))
            if not good:
                break
        if ok and preview:
            # Live demo: the agent runs and PAUSES; the judge decides in the web UI.
            env = f"cd {REMOTE} && LEDGER_DB=/tmp/live.db"
            client.sandboxes.exec_detached(sb.id, f"{env} python3 -m demo.run_demo > /tmp/agent.log 2>&1")
            time.sleep(4)
            client.sandboxes.exec_detached(sb.id, f"{env} python3 -m ledger.web --host 0.0.0.0 --port 8000 > /tmp/web.log 2>&1")
            time.sleep(3)
            p = client.sandboxes.port_preview(sb.id, 8000)
            log(f"\nLIVE PREVIEW: {p.url}")
            if getattr(p, "headers", None):
                log(f"  (send these headers if the URL asks: {dict(p.headers)})")
            log(f"  expires {getattr(p, 'expires_at', '?')}; sandbox is destroyed at its TTL ({ttl}s), not before.")
    finally:
        if keep and ok:
            log(f"keeping {sb.id} alive for the preview")
        else:
            client.sandboxes.destroy(sb.id)
            log(f"sandbox {sb.id} destroyed")
    log("\nRESULT: " + ("all steps passed" if ok else "a step failed (see above)"))
    return ok


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--preview", action="store_true", help="serve the approval UI at a public preview URL")
    ap.add_argument("--trial", action="store_true", help="no account: throwaway trial org, 600 s cap")
    ap.add_argument("--ttl", type=int, default=900, help="sandbox lifetime in seconds (60..86400)")
    ap.add_argument("--image", help="OCI image, e.g. python:3.12-slim, if the default has Python < 3.10")
    a = ap.parse_args()

    from sandcovery import Sandcovery

    key = os.environ.get("SANDCOVERY_API_KEY")
    ttl = a.ttl
    if a.trial:
        with Sandcovery() as anon:
            trial = anon.accountless.start(source="consent-ledger-repro")
        key, ttl = trial.api_key, min(ttl, 600)
        print(f"trial org created. Claim it (optional): {trial.claim_url}")
        if a.preview:
            print("note: trial sandboxes last at most 600 s, so a preview is short-lived")
    if not key:
        print("Set SANDCOVERY_API_KEY (https://www.sandcovery.com/app) or pass --trial", file=sys.stderr)
        return 2
    with Sandcovery(key) as client:
        return 0 if run(client, preview=a.preview, ttl=ttl, image=a.image) else 1


if __name__ == "__main__":
    raise SystemExit(main())
