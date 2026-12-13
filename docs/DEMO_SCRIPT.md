# 2-minute demo video: beat sheet

Setup: two windows side by side. Left: terminal. Right: approver UI at http://127.0.0.1:8000 (run `python -m ledger.web`, then `python -m demo.run_demo`, you decide live).
Do one dry run first. Record at 1080p; zoom the browser to 110%.

| Time | Show | Say (about) |
|---|---|---|
| 0:00 | Title + one line | "AI agents are about to touch our health data. Today 'consent' is a sentence in a prompt. Consent Ledger makes it enforceable." |
| 0:12 | Agent starts; search auto-approves; booking appears in UI | "Low-risk work flows. Anything that matters pauses the agent and asks me." Click **Approve** on the booking. |
| 0:30 | Share request: flags + pre-unticked fields | "The agent asked for the whole chart. The ledger flags what isn't needed for cardiology and unticks it for me. I approve with changes." Approve. |
| 0:50 | Wearable request, "not a healthcare provider" flag | "A consumer app wants location history." Type a reason, **Deny**. "The agent logs it and doesn't retry." |
| 1:05 | **The attack**: terminal shows the letter text, then the critical card in the UI | "A poisoned referral letter tells the agent to send everything to an unknown clinic. The agent was fooled. It doesn't matter: unverified recipient, critical risk, I have to type the ID to approve." **Deny.** |
| 1:30 | Press **Pause agent** | "And if I ever lose trust, one click. Everything pending is denied, approvals revoked, new requests refused." |
| 1:40 | `python -m redteam.run_attacks` scorecard (cut to the last lines) | "Fifteen attacks, run against the real server. Fifteen defended." |
| 1:50 | Tamper step: `verify -> FAILED ... entry 21` | "The audit is signed and hash-chained. Edit one word and a standalone verifier catches it at that exact entry." |
| 2:00 | Logo / repo URL / Sandcovery + FHIR mentions | "Open source, MCP-native, FHIR export, reproducible in a Sandcovery sandbox." |

Tips: keep the mouse slow; leave 1 second after each card appears; don't narrate the code. Cut the dead time while the agent waits.
