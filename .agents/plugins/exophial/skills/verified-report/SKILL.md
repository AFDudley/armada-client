---
name: verified-report
description: >-
  Run the deterministic verified-report workflow supervisor to ground turn
  claims, run counterexample retries, and emit a signed VerificationReceipt
  required by PostInvocation and Stop (Rails active by default; /free opts out).
---

# `verified-report` — Deterministic Claim Grounding & Turn-Exit Receipt

Rails are active by default on coordinator turns (explicit `/free` is the sole
rail opt-out). `PostInvocation` and `Stop` refuse turn exit via compiled
`Exophial.Harness.decideTurnExit` unless a valid HMAC-SHA256-signed
`VerificationReceipt` backs the turn with zero refuted or undischarged claims.

## Native Antigravity Workflow (`verified_report.agy`)

Run the bundled native Antigravity `run_workflow` entrypoint as a pre-display
Claim Drafter before presenting a final turn response:

```python
run_workflow(
    ScriptPath=".agents/plugins/exophial/skills/verified-report/verified_report.agy",
    Description="Draft verified claims, check against Lean/deterministic oracles, and emit signed VerificationReceipt",
    Args={"turn_id": "<turn-id>"},
)
```

`verified_report.agy` calls `await trajectory()` and projects only structured tool
steps (`project_trajectory_steps`, dropping `PLANNER_RESPONSE` raw assistant prose),
drives a stateful hidden `agent(..., schema=CLAIM_REPORT_JSON_SCHEMA, role="Claim Drafter")`
under `active-workflows.json` isolation, runs deterministic/Lean claim checks with
`Exophial.Harness.decideRetry` counterexample retries, renders `[VERIFIED]` /
`[UNDISCHARGED]` / `[INTENT]` badges via `render_verified_report_markdown`, and emits
a signed `VerificationReceipt`.

## Standalone Supervisor CLI (`run_workflow.py`)

Run the bundled Python supervisor against the repository:

```sh
python3 .agents/plugins/exophial/skills/verified-report/run_workflow.py \
  --repo . \
  --conversation-id <conversation-id> \
  --turn-id <turn-id> \
  --report-json <claim-report.json>
```

Or drive a hidden `ClaimReportSchema`-constrained drafter command (`--drafter-cmd`):

```sh
python3 .agents/plugins/exophial/skills/verified-report/run_workflow.py \
  --repo . \
  --conversation-id <conversation-id> \
  --turn-id <turn-id> \
  --drafter-cmd "<hidden-drafter-command>"
```

To inspect the grounded `ReportProjection` (ledger digests, git HEAD, pebble bus
records, `ingest-sessions` IDs — zero raw assistant prose) and `ClaimReportSchema`:

```sh
python3 .agents/plugins/exophial/skills/verified-report/run_workflow.py \
  --repo . \
  --conversation-id <conversation-id> \
  --turn-id <turn-id> \
  --emit-projection
```

## Deterministic / Lean Claim Checkers (Zero LLM Self-Grading)

Every claim in `ClaimReportSchema` is checked deterministically or via compiled
`exophial_core_bin` IPC:

- `fileOrSymbol`: file existence, line bounds, AST/identifier symbol presence, and excerpt match.
- `gitOrBus`: git object/commit verification or `.pebbles/events.jsonl` pebble record lookup.
- `invariantOrLean`: `.exophial/invariants.ir.json` validation via `exophial_core_bin` or `Exophial.*` Lean theorem check with zero `sorry`/`admit`.
- `toolOutput`: SHA-256 digest match against `PostToolUse` `ToolDigestEvent` entries in `.exophial/harness/ledger/`.
- `sessionCitation`: `ingest-sessions` / conversation ledger citation lookup.
- `intentOrPreference`: `exemptIntent` (kernel-permitted ONLY on `intentOrPreference`; non-intent claims marked `exemptIntent` are blocked by `Exophial.Harness.claimBlocksExit`).

## Isolation & Counterexample Retry Invariants

1. **Active-workflow isolation**: `run_workflow.py` registers a live-PID + per-run
   nonce in `.exophial/harness/active-workflows.json` and exports
   `EXOPHIAL_WORKFLOW_NONCE`. Hidden drafter turns do not recurse into
   `SessionStart`/`PreInvocation`/`PostInvocation`/`Stop`, while `PreToolUse`
   safety guards stay 100% active.
2. **Counterexample retry (`retry_requires_new_hypothesis`)**: On any refuted or
   undischarged claim, counterexamples are fed back to the drafter. Retrying
   without a strictly new `hypothesis` is unconditionally denied by
   `Exophial.Harness.decideRetry`.
3. **Signed receipt**: Only when `Exophial.Harness.decideTurnExit` returns
   `allow_stop` is a signed `VerificationReceipt` written to
   `.exophial/harness/receipts/<conversation-id>.json`.
