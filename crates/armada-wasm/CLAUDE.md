# crates/armada-wasm — raw C-ABI WASM core

W7: compiles the real `armada-core-model` (`crates/core-model`) and
`armada-crypto` (`crates/armada-crypto`) directly to
`wasm32-unknown-unknown` — SPEC D1, ZERO duplicated TS state-machine or
crypto logic. `Cargo.toml`'s `crate-type = ["cdylib", "rlib"]`: `cdylib` is
the real `.wasm` artifact `scripts/build-wasm.mjs` stages into
`packages/wasm-core/dist/`; `rlib` lets `cargo test -p armada-wasm` run
this crate's own unit tests on the native host target, no `wasm32` test
runner needed.

Zero `wasm-bindgen`/`wasm-pack`: every export is a plain `extern "C"`
function moving UTF-8 text through this crate's own `alloc`/`dealloc`
linear-memory buffers and a single `last_result` slot — see `src/
CLAUDE.md` for the memory model and module layout, and `Cargo.toml`'s own
comment for why `getrandom`'s "custom" feature (not "js") is the one
non-path dependency this crate adds.

Build the real `.wasm`:
`cargo build --manifest-path crates/armada-wasm/Cargo.toml --target
wasm32-unknown-unknown --release` (also via `node scripts/build-wasm.mjs`,
which stages the result into `packages/wasm-core/dist/`).
Run this crate's own tests (native host, no `wasm32` runtime needed):
`cargo test -p armada-wasm`.
MSRV: 1.86.0 — `cargo +1.86.0 build -p armada-wasm --target
wasm32-unknown-unknown --release` must also pass.
