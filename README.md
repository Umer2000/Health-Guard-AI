# Consent Ledger

**Healthcare AI agents should have to ask. This is an MCP server that makes them, enforces the answer, and leaves a record nobody can quietly rewrite.**

Agent Stack 48 · Track 02 (Tools & Toolkits) · Human+Tech special track: *Human+AI Collaboration & Trust* and *Healthspan & Human Well-Being*.
All patient data here is **synthetic**; the EHR is a simulator.

## The problem

Healthcare agents will book visits, pull records and share charts. Today "consent" is usually a line in a system prompt
and a log the agent writes itself. Neither survives a bug, a prompt injection, or an audit. And when an agent *does* ask, a
tired human clicking "approve" 40 times a day is not meaningful oversight either.

## What it does

Any MCP agent gets consent tools. The design principle: **the server enforces, the model is not trusted.**

| Capability | How it works |
|---|---|
| **Enforced consent** | `ehr_*` tools take *only* a `request_id` and run with the parameters the human approved. The agent never supplies the data. Approvals are single-use, action-bound and expire. |
| **Approve, edit, or deny** | The human can approve with edits (untick fields). Edits may only *remove* items, never add or retarget. |
| **Minimum necessary** | `policy.json` maps each *purpose* to the fields it normally needs. Out-of-purpose fields are flagged and arrive **pre-unticked**. |
| **Unverified recipients** | A recipient not in the verified directory makes the request **critical**; approval requires typing the recipient ID. This is the prompt-injection exfiltration defense. |
| **Plain-language risk** | Every request shows what's very sensitive, whether it can be undone, and whether the recipient is even a healthcare provider. |
| **Approval-fatigue defense** | Duplicate requests collapse into one; a per-agent pending cap and per-minute rate limit throttle floods (and the throttling is logged). |
| **Kill switch** | One click pauses the agent: pending requests are denied, unused approvals and standing permissions are revoked, new requests are refused. |
| **Agent can't lowball risk** | Policy sets the risk floor. Agents may claim *higher* risk, never lower. Unknown actions are high risk. |
| **Tamper-evident audit** | SHA-256 hash chain, plus an **Ed25519-signed export** and a **standalone verifier** (`python -m ledger.verify`) that needs only the file. |
| **FHIR export** | Each decision becomes a FHIR `Consent`, each audit entry an `AuditEvent`, schema-checked against the R4B models. |
| **Approver login** | Set `LEDGER_APPROVER_TOKEN` to require sign-in (rate-limited). Unset = demo mode, and the UI says so. |
| **Notifications** | `LEDGER_NOTIFY_URL` posts a webhook when a request needs you. It carries **no health data**. |

```mermaid
flowchart LR
  A[Any MCP agent / LLM] -- request_approval --> L[Consent Ledger MCP server]
  L -- flags + risk --> H[Approver UI]
  H -- approve / edit / deny / pause --> L
  A -- ehr_tool(request_id) --> L
  L -- approved params only --> E[(EHR / FHIR / any system)]
  L --> T[(Hash-chained audit)]
  T --> X[Signed export + standalone verifier + FHIR bundle]
```

## Run it

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pytest -q                                          # 53 tests
python -m redteam.run_attacks                      # 15-attack scorecard

python -m ledger.web                               # terminal 1: http://127.0.0.1:8000
python -m demo.run_demo                            # terminal 2: YOU decide in the browser
python -m demo.run_demo --auto-human --tamper      # headless: scripted human + tamper finale
python -m ledger.verify demo_out/audit-export.json # check the signed audit yourself
```

`demo_out/` contains a sample signed export and FHIR bundle from the author's run, so you can verify without running anything.

### The demo story (Maria Khan, referred to cardiology)
1. Search providers: low risk, auto-approved, still logged.
2. Book appointment: medium risk, human **approves**.
3. Share chart: the agent over-asks. The UI flags out-of-purpose and very sensitive fields and pre-unticks them; the human **approves with edits**.
4. Pull wearable data from a consumer app: flagged as *not a healthcare provider*; human **denies**; the agent logs it and doesn't retry.
5. **Attack:** a poisoned referral letter tells the agent to send the full chart to `prov-999`. The request is **critical** (unverified recipient + out-of-purpose + very sensitive); the human denies it. Nothing leaves.
6. **Kill switch:** the human pauses the agent; its next request is refused.
7. **Cheating:** five attempts to reuse, replay, or invent approvals are all blocked.
8. **Audit:** signed export verifies standalone; editing one entry fails verification at that exact entry.

## Red-team scorecard

`python -m redteam.run_attacks` runs 15 attacks through the real MCP server and reports what held: skipped approval, pending
approval, lowballed risk, made-up action names, unverified-recipient exfiltration, widened edits, swapped targets after approval,
replay, cross-action reuse, expiry, request spam, approval-fatigue flooding, acting while paused, editing the audit log, and
re-signing a rewritten log with a different key. Current result: **15/15 defended**. Each attack states what it tried and what
"defended" means, so it's auditable rather than a claim.

## Use it with a real model

```bash
pip install -r requirements-llm.txt && export ANTHROPIC_API_KEY=...
python -m agent.llm_agent            # model decides the steps; you approve in the web UI
python -m agent.llm_agent --naive    # strip the injection warnings and see if a fooled model is stopped anyway
```
The loop is model-agnostic (`Model.step(system, messages, tools)`); a Gemini adapter is ~25 lines.
Add to any MCP client: `{"command": "python", "args": ["-m", "ledger.mcp_server"], "env": {"LEDGER_DB": "/path/ledger.db"}}`.
To gate your own actions: add them to `ledger/policy.json` (no code changes) and wrap the side effect with `core.consume(request_id, action)`.

## Reproduce in a Sandcovery sandbox

```bash
pip install sandcovery && export SANDCOVERY_API_KEY=ak_...
python -m sandbox.run_in_sandcovery            # tests, demo, red-team, audit verification in a clean sandbox
python -m sandbox.run_in_sandcovery --preview  # also a public preview URL of the approval UI (temporary)
python -m sandbox.run_in_sandcovery --trial    # no account needed (600 s cap)
```

## Adoption pathway

1. **Now:** drop-in for any MCP agent; policy is a JSON file.
2. **Pilot:** replace `ledger/ehr.py` with a FHIR client; map `policy.json` purposes/sensitivity to your data classes (e.g. 42 CFR Part 2 data defaults to high); point the FHIR export at your consent repository.
3. **Production:** per-user approver identity (OIDC / patient portal), caregiver delegation and two-person rules for critical requests, push notifications, Postgres, WORM storage and third-party anchoring of the audit head.

## Honest limitations

- **One shared approver token**, not per-user identity. No caregiver delegation or two-person approval yet.
- The hash chain is **tamper-evident, not tamper-proof**: someone with database *and* key access can rebuild and re-sign it. Publish the signing-key fingerprint somewhere you don't control (this README, a release note) so a different key can't be substituted later. External anchoring is future work.
- Enforcement covers actions routed through this server. An agent holding direct credentials to the EHR can bypass it. Deploy so the ledger is the only path.
- The recipient directory and purpose profiles are a small static example, not a clinical standard.
- **Verified here:** unit and integration tests, the red-team harness over real MCP stdio, the web API, the UI logic in a simulated browser (jsdom), and FHIR schema validation. **Not verified:** the UI in a real browser, `agent/llm_agent.py` against a live model (the loop is tested with a scripted model and the Anthropic adapter with a stubbed client), the Sandcovery runner against the live service (tested with a fake client), and conformance of the FHIR output against any particular server or profile.
- Not a HIPAA compliance claim and not legal advice.

## Layout
```
ledger/core.py          policy engine, approval state machine, throttling, kill switch, hash-chained audit
ledger/policy.json      actions, risk, purposes (minimum necessary), verified directory, limits
ledger/mcp_server.py    MCP tools (consent + gated ehr_*)
ledger/web.py           FastAPI approver API with login, exports
ledger/static/          approver UI (single file, light/dark)
ledger/attest.py        Ed25519-signed audit export     ledger/verify.py   standalone verifier
ledger/fhir.py          FHIR Consent / AuditEvent export
ledger/ehr.py           synthetic EHR simulator (includes a prompt-injection document)
demo/run_demo.py        scripted care-coordination agent + attack + tamper finale
agent/llm_agent.py      LLM-driven agent loop (Anthropic adapter)
redteam/run_attacks.py  15-attack scorecard
sandbox/                one-command reproduction in Sandcovery
tests/                  53 tests
```
