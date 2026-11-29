# armada-client — process doctrine

This document is the operating process for the armada-client repository. It is
anchored on `AFDudley/armada-lean` and governs how the unified
`Lean -> Rust -> Lean` core, the standalone `rust-watcher`, and the browser
`apps/web` client are built, verified, and merged.

## The founding rule

> **Build the whole machine, shallow and running, before any part of it is deep.**

Every stage of this repository starts by getting an end-to-end slice
*shallow and running* first — every boundary connected, every call succeeding
— before any single part is made deep (fast, correct, hardened). Stage 0 is
that shallow end-to-end slice:

`apps/web` (browser) → `crates/web-wasm` → `crates/daemon` + standalone
`rust-watcher` → `armada-nitro` fixturenet (shield) → `HubCustodian` yield →
`SHIELD` settle → `unshield`.

No feature is considered built until this whole loop runs shallow and green;
depth (performance, hardening, optimization) is a later, separate pass. A
subsystem that is deep but not connected is not done.

## The four layers

The architecture is a stack of four layers. Each layer is a contract boundary:
the layer above consumes the typed interface of the layer below, and the
imperative shell at the top is thin so that the pure core stays pure.

### Layer 1 — Specification (anchored on `AFDudley/armada-lean`)

- The specification is written in Lean over `armada-lean`. It is the single
  source of truth for every invariant in the registry (`.exophial/invariants.ir.json`).
- Every invariant record in the registry is bound to a module (`docs/SPEC.md`,
  `docs/process.md`, `docs/tasks/*.md`) and a stage, so the specification and
  the registry cannot drift apart silently.

### Layer 2 — Pure Core (`crates/core-model`)

- `crates/core-model` is the authoritative `#![no_std] + alloc` Rust functional
  core. Illegal states are unrepresentable by construction: units are types,
  transitions are pure values, identifiers keep their wire type.
- Emission and validation:
  - A tiny **ADT/match `Lean -> Rust` emitter** turns the Lean ADT (algebraic
    data types) and `match` statements into `core-model` Rust.
  - The Rust is **Aeneas-safe** so the core compiles cleanly.
  - **Translation-validation**: the core is translated *back* to Lean via
    `Charon + Aeneas`, so **no unverified translator sits in the TCB** — the
    round-trip proves the emitted Rust and the Lean specification agree.
- This is the "Lean -> Rust -> Lean" loop: the core is emitted from Lean, then
  translation-validated by sending it back, guaranteeing no gap between the
  specification and the implementation.

### Layer 3 — Audited Rust Libraries + Imperative Shells

- **Audited Rust libraries**: `alloy` (Ethereum ABI/RPC/MPT), `rusqlite`
  (SQLite persistence, WAL + `ON DELETE CASCADE`), `axum` (HTTP), `aes-gcm`,
  `snow` (Noise), `ark-groth16`, `multi-party-schnorr`, `frost-secp256k1-evm`,
  `wasm-bindgen`, `uniffi`, and the standalone `rust-watcher` crate.
- **Imperative shells**: thin adapters that move bytes between the world and the
  core's types, and nothing else. Logic in the shell is untested logic; keep
  shells thin.
- The `rust-watcher` crate is the standalone chain-event indexer and Nitro
  watchtower dispute responder. It consumes the mobymask-v2 parent-hash
  `BlockProgress` lineage over `PrivacyPool`, `ArmadaNitroAdjudicator`, and
  `HubCustodian`, deprecating `watcher-v2`, `watcher-ts`, and `Ponder`.
- Storage is unified on SQLite: the daemon and mobile use `rusqlite` with WAL,
  `ON DELETE CASCADE`, per-role isolation, and a chain-state-only namespace
  reset; `apps/web` uses `IndexedDB/OPFS`. `classic-level` is dropped.

### Layer 4 — System

- The system layer composes the three layers above into the shipped products:
  - **Browser** (`apps/web`): the browser client delivering
    `shield -> HubCustodian yield -> shield out`.
  - **Linux daemon** (`crates/daemon`): a standalone native daemon with zero
    Node in production.
  - **Mobile** (`apps/consumer`, `apps/institutional`): native FFI (16 KB
    `arm64-v8a` ELF) + generated TS bindings, zero `nodejs-mobile`, zero
    duplicated TS domain logic.

## Strata 0–6

Each stratum is a stage of the process. The pebble's own phase dispositions
map to these strata. A stratum is **Work** (with acceptance) or **Vacuous**
(no work applies).

| Stratum | Name | Status | Acceptance |
|---|---|---|---|
| 0 | Lexicon/glossary (lkb) | Work | Add cited terms — `core-model`, `rust-watcher`, `translation-validation`, `block-progress`, `hub-custodian`, `gluing-invariant` — to `glossary.md` and `.exophial/lkb/`. |
| 1 | Code generation | Work | Regenerate `InvariantId` union and `INVARIANT_RECORDS` in `packages/invariants/src/invariants_gen.ts` for `AC-000..AC-030`. |
| 2 | Invariant registry | Work | Revise `AC-000..AC-003`, `AC-006..AC-008` and add `AC-030` in `.exophial/invariants.ir.json`; document strata/gates in this file. |
| 3 | Registry validation | Work | Validate IR schema, parent acyclicity, process.md sections, and zero emitter drift in `scripts/test.mjs --verify-registry`. |
| 4 | (vacuous) | Vacuous | No work applies: no new gate kind or new surface is introduced at this stratum. |
| 5 | Compilation | Work | Compile `packages/invariants` and the full workspace with `tsc -b` cleanly. |
| 6 | Final acceptance | Work | Run `npm run check` and `node scripts/test.mjs --verify-registry`, confirming `ok=true`, `count=31`, `process_doc_ok=true`, and `drift_count=0`. |

## Meta-strata: tour, property checks, gluing

- **Stratum 7 — computed minimal transition tour**: the machine's transitions are
  traversed as a minimal tour over the committed state machine, so every state
  and every transition (including failure, terminal, and escalation) is covered
  exactly once. The tour is *computed*, not hand-drawn.
- **Stratum 8 — property + generator-property checks**: each invariant is
  checked by a property (a universally-quantified predicate) and, where the
  domain admits it, by a generator-property check (a generator that produces
  inputs that must satisfy the predicate).
- **Stratum 9 — gluing-invariant refinements**: gluing invariants tie two
  adjacent layers together. A gluing invariant is *refined*, not re-derived by a
  periodic sweeper: if a reconcile pass is needed to repair a divergence, the
  construction is wrong and the shape must be fixed, not patched.

## Executable gates (three kinds)

- **Static gate** — named findings: a static analysis that reports each
  finding by name (rule id, file, line), never a pass/fail boolean.
- **Mutation gate** — exhaustiveness: mutation testing that the inner-loop
  suite actually kills mutants, proving the tests discriminate.
- **Execution gate** — flat `stdout_json`: the acceptance command runs the real
  system and emits a flat JSON object of observations; the derived spec's
  `then` predicates own every verdict. This is the gate the reducer replays
  against the recorded base tree.

All three are executable: none is a mock sink, and none is a self-grading
`pytest`-only handoff.

## Anti-patterns (documented, not allowed)

- **Import-ban fallacy**: banning an import is not a correctness guarantee;
  it hides the coupling. Name the real invariant instead.
- **Dual-core coexistence**: two cores (e.g. a Lean core and a Rust core that
  are not translation-validated) means two sources of truth. There must be
  exactly one authoritative core (`crates/core-model`), verified via
  `Lean -> Rust -> Lean`.
- **Growing declaration nobody runs**: a specification or invariant that is
  written but never executed by a gate is a dead declaration. Every committed
  declaration must be bound to an executable gate.
- **Ratchets / skips / xfails**: no `ratchet` that only moves in one direction,
  no skipped tests, no `xfail` that hides a red test. Every check runs and is
  observed.

## What this file governs

- The unified `Lean -> Rust -> Lean` single core (`crates/core-model`).
- The standalone `rust-watcher` crate (deprecating `watcher-v2`, `watcher-ts`,
  `Ponder`).
- The browser end-goal: `shield -> HubCustodian yield -> shield out`.
- The deprecation of the Node daemon, `watcher-v2`, `watcher-ts`, and `Ponder`
  in production.
