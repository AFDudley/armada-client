---
name: intake
description: >-
  File bug reports and feature requests through exophial's typed intake verb.
  Use when reporting a defect, filing new work, or handling an intake
  escalation instead of running raw `pb create`.
---

# `exophial intake` — Typed Pebble Filing

`exophial intake` is the single intake entrypoint for both bug reports (primary)
and feature requests (secondary). Raw `pb create` is blocked because it emits an
untyped row with no spec or acceptance criteria.

## Workflow

1. **Cite a committed rule (`--cites 'PATH::QUOTE'`):**
   Quote verbatim from a tracked file at HEAD — a `docs/labbook/` note,
   design doc, spec, test, or Lean declaration. **Never write a new ADR under
   `docs/decisions/`** (`docs/decisions/` is closed; new design reasoning goes
   in `docs/labbook/` per `docs/labbook/CLAUDE.md`).
2. **Rehearse first** (without `--execute`):
   Run `exophial intake` with your answers and read the rehearsal output.
3. **Verify observational answers**:
   For bug reports, describe observed behavior only (what happened vs. what was
   expected) without speculating on root cause inside the `actual` answer.
4. **Commit the filing** (with `--execute`):
   Once the rehearsal and derived spec pass validation, run with `--execute` to
   file the pebble and attach its spec.
5. **If intake escalates**:
   Read the escalation message and fix the input (or split independent parts
   into separate filings) rather than forcing a raw bus write.

## Amending Committed Invariants (`--amend`)

Use `exophial intake --amend <INV-ID>` (repeatable) with `--amend-kind` to
declare an explicit invariant amendment at intake time:

- `extend`: monotonic refinement or strengthening under `<INV-ID>` (never weakens
  or deletes existing invariant IR records).
- `conflict`: requires `--amend-witness` carrying a verified JSON
  `ConflictWitness` (`unsat`, `divergence`, or verified `lean` `proof_ref`).
- `revise`: requires explicit `--amend-rationale`.

Rehearse first to inspect the affected downstream subtree and `proof_ref`
summary, then run `exophial intake --execute <id>` to record the typed
amendment-authority comment on the filed pebble.

## Lean Proof Requests (`--theorem-name`)

Use `exophial intake --theorem-name N` (with `--operator-words` carrying the
operator's own words for the request's `original_statement`) to file a Lean
proof request mechanically, by theorem name alone:

- Resolves `N`'s `N.Spec.x` entry and confirms `N` is open, then builds the
  proof-request spec content mechanically -- no battery questions, no LLM
  derivation, no manual review step.
- Rehearse first (without `--execute`) to inspect the generated draft, then
  run `exophial intake --execute <id>` to file the pebble and attach its spec.
- Supplying `--theorem-name` skips every battery question and `--amend`
  option above entirely.
