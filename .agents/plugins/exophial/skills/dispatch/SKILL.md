---
name: dispatch
description: >-
  Dispatch spec-carrying pebbles to isolated worker worktrees via
  `exophial dispatch <id>`. Use when executing filed pebbles or recovering an
  existing orphaned worker diff.
---

# `exophial dispatch` — Scoped Worker Execution

Run `exophial dispatch <id>` to execute one or more spec-carrying pebbles in
isolated `.worktrees/worker-<id>` checkouts without starting the full-queue
daemon.

## Workflow

1. **Preflight the pebble**:
   ```sh
   exophial pebble preflight <id>
   ```
   Do not dispatch past a non-zero exit (derive a spec via `exophial specify <id>`
   or file via `exophial intake` first).
2. **Dispatch**:
   ```sh
   exophial dispatch <id>
   ```
   `dispatch` claims the pebble, records the claim-time base SHA, provisions
   the worktree, runs the worker, validates the typed handoff, and integrates on
   pass.
3. **Orphan diffs**:
   If a hand-authored diff already exists for `<id>` in a worktree, leave it
   there and run `exophial dispatch <id>` — orphan-reconcile captures it safely
   to `wip/<id>`.
4. **Never hand-spawn workers** via generic task tools for pebble deliverables:
   they lack a reducer claim anchor and produce unlandable branches.
