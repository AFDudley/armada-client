# packages/wasm-core/test — real end-to-end WASM execution tests

`wasm-core.test.ts` is the acceptance gate for `crates/armada-wasm`: it
runs `node scripts/build-wasm.mjs` (the real `cargo build --target
wasm32-unknown-unknown --release`), instantiates the real compiled
`dist/armada_wasm.wasm` via `loadArmadaWasm`, and exercises it — no mock,
no stub, the actual binary this repo ships.

- The core-model `describe` block walks the full shield -> HubCustodian
  yield -> watchtower checkpoint -> SHIELD settle -> unshield lifecycle
  plus every named rejection reason (`ZeroAmount`, `InsufficientBalance`,
  `StaleTurn`, `InvalidTransition`), asserting exact JSON against
  hand-derived expected values (the Lean spec's documented `step`
  semantics, never a value captured by running this same build).
- The crypto-primitives `describe` block pins `depositBinding`/
  `depositMergeBinding`/`hubCustodianOperationHash` against the same
  `cast`/`ethers` ground-truth vectors
  `crates/armada-wasm/src/crypto_ffi.rs`'s own unit tests pin, and
  round-trips/tamper-rejects `sealBackup`/`unsealBackup`.

Unlike `src/`, this directory is a test harness, not the browser-safe
surface — `node:fs`/`node:child_process`/`node:path` are fine here.

Run: `npx tsx --test packages/wasm-core/test/wasm-core.test.ts` (builds
the real `.wasm` as its own `before()` hook — no separate build step
needed first).
