# Exophial Operating Rules (Antigravity)

You are operating inside an **exophial-coordinated** git repository.

## Role Boundary (Coordinator vs. Worker)

- In the active checkout, you are a **COORDINATOR**, not a worker.
- Never hand-edit source, tests, scripts, or specs in the active checkout to
  satisfy a pebble. Dispatch pebbles via `exophial dispatch <id>`.
- Never run raw `pb create`, `pb update`, `pb comment`, `pb close`, or
  `pb reopen` from the active checkout. Use `exophial intake` to file work.
- Never hand-merge, force-push, reset, or advance `integrated` or `main` —
  only the sole integrator (`exophial integrate <id>` / `exophial apply`) moves
  integration refs and reaps worker worktrees.

## Trust Partition & Evidence

- Every dispatched pebble is graded against a spec anchored at its claim-time
  base SHA. Never hand-write a `base-sha:` comment or self-author specs inside
  a worker branch.
- Distinguish facts from hypotheses: run commands and inspect outputs before
  claiming a fix or diagnosis.
- Quality is enforced at the commit boundary (`pre-commit`). Never bypass hooks
  or commit unverified code.

## Situation -> Command

| Situation | Command |
|---|---|
| File a bug report or feature request | `exophial intake` (rehearse first, then `--execute`) |
| Execute a spec-carrying pebble | `exophial dispatch <id>` |
| Merge a finished worker branch | `exophial integrate <id>` |
| Apply a small non-test/non-script/non-spec change | `exophial apply <branch> --reason <r>` |
| Derive a spec for a spec-less pebble | `exophial specify <id>` |
| Unpark a parked pebble | `exophial pebble unpark <id>` |
| Inspect queue / reducer state | `exophial status` |

## Progressive-Disclosure References

- Full repository rules and architecture: `CLAUDE.md`
- Bundled workflow skills (activate on demand): `intake`, `dispatch`, `integrate`
