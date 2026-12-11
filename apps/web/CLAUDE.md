# apps/web — @armada-client/web (browser wallet)

A real, bundled browser wallet UI (`index.html` + `src/`), supporting two
independent client modes against the SAME `core_model::step` state machine:

- **Daemon Mode** — `src/api.ts`: a typed `fetch` client for
  `crates/daemon`'s HTTP API. Every state transition is decided server-side
  by `core_model::step`; this module carries zero duplicated state-machine
  logic, only typed request/response shapes mirroring
  `crates/daemon/src/dto.rs`/`routes.rs`/`watcher.rs` byte-for-byte.
- **Standalone Browser RPC Mode** — `src/browser-chain.ts`: a pure
  `fetch`/`WebCrypto`/`WebAssembly` module needing zero daemon — a
  JSON-RPC 2.0 client, an EIP-1193 (`window.ethereum`) adapter, a
  WebCrypto SHA-256 circuit-artifact verifier (`verifyArtifactSha256`,
  fail-closed), a `snarkjs`-backed Groth16 prover bridge
  (`proveWithSnarkjs`, applies the EIP-197 G2 `[c1,c0]` swap
  `PoolSol.SnarkProof` needs), live `PoolSol`/ERC-20 RPC reads
  (`getPoolTreeStatus`, `getErc20Balance`, ...), and `tryLoadArmadaWasm` — a
  loader for a future compiled `armada_wasm.wasm` core (`WasmCoreAdapter`
  is the typed contract that future adapter must satisfy; neither it nor
  `packages/wasm-core` exists in this worktree yet).
- `src/app.ts` — the DOM controller & view renderer: reads form inputs,
  calls one of the two typed clients above, and renders whatever came
  back. No state-machine logic of its own in either mode.

**ZERO `node:*` imports anywhere in `src/`** — every file here must bundle
and run in a real browser tab. `apps/web/test/web.test.ts` exercises
`api.ts`/`browser-chain.ts` directly under Node only because Node provides
the same `fetch`/`WebCrypto`/`WebAssembly` globals a browser does; the test
file itself (not `src/`) is free to use `node:assert`/`node:crypto` for its
own independent oracles.

## Build

`node build.mjs` (or `npm run build` from this directory): `tsc -b
apps/web --force` emits `dist/api.js`/`dist/app.js`/`dist/browser-chain.js`
(`index.html`'s `<script type="module" src="./dist/app.js">` loads this
native, zero-bare-specifier multi-file ESM graph directly — no bundler
required for it to run), then `esbuild` (already present transitively via
the repo-root `tsx` devDependency — never declared as this package's own
dependency, see `build.mjs`'s own doc comment) bundles the same graph into
one additional self-contained `dist/bundle.js`. `scripts/test.mjs`
(`--verify-stage0-e2e` etc.) only ever needs the first step (`tsc -b
apps/web`) and imports `dist/api.js` directly — unaffected by this file.

## Do not

- Do not edit `crates/`, `packages/`, or `scripts/` from this app — those
  are other workers' scope. `getActionReceipts`/`listChannels`/
  `openChannel`/`proposeTurn`/`signTurn` in `api.ts` are typed forward
  contracts for daemon HTTP routes `crates/daemon` does not wire in this
  worktree yet (same status as `WasmCoreAdapter` above) — documented as
  such at each definition, never silently assumed live.
- Do not add a new npm dependency without checking `package-lock.json`
  already carries it transitively (e.g. `esbuild` via `tsx`) — this
  package's own `package.json` currently declares zero dependencies.
