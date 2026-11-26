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

1. **Rehearse first** (without `--execute`):
   Run `exophial intake` with your answers and read the rehearsal output.
2. **Verify observational answers**:
   For bug reports, describe observed behavior only (what happened vs. what was
   expected) without speculating on root cause inside the `actual` answer.
3. **Commit the filing** (with `--execute`):
   Once the rehearsal and derived spec pass validation, run with `--execute` to
   file the pebble and attach its spec.
4. **If intake escalates**:
   Read the escalation message and fix the input (or split independent parts
   into separate filings) rather than forcing a raw bus write.
