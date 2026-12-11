# packages/wasm-core — browser/Node ESM loader for `armada-wasm`

W7: the one place this workspace's TypeScript side loads the real
`crates/armada-wasm` `.wasm` binary (compiled from `armada-core-model` +
`armada-crypto`, SPEC D1 — ZERO duplicated state-machine or crypto logic).
100% browser-safe: `src/index.ts` carries ZERO `node:*` imports — it takes
already-read `ArrayBuffer`/`Uint8Array` bytes and calls the real
`WebAssembly.instantiate` directly, so the identical code path runs in a
browser (`fetch`) and in Node (`readFileSync`, done by the caller, never by
this package).

- `src/index.ts`: `loadArmadaWasm(wasmBytes)` plus the typed
  `ArmadaWasmCore` API (`step`, `depositBinding`, `depositMergeBinding`,
  `hubCustodianOperationHash`, `sealBackup`, `unsealBackup`, `version`) —
  see `src/CLAUDE.md`.
- `test/wasm-core.test.ts`: builds the real `.wasm` via
  `node scripts/build-wasm.mjs` and instantiates it for real — see
  `test/CLAUDE.md`.
- `dist/`: gitignored build output — `tsc -b packages/wasm-core` writes
  `index.js`/`index.d.ts` here; `scripts/build-wasm.mjs` stages
  `armada_wasm.wasm` (+ `.sha256`) into this same directory. Never
  committed.

Build/typecheck: `npx tsc -b packages/wasm-core`.
Build the real `.wasm`: `node scripts/build-wasm.mjs`.
Run the real end-to-end WASM tests:
`npx tsx --test packages/wasm-core/test/wasm-core.test.ts`.
