# packages/wasm-core/src — the WASM FFI bridge

`index.ts` is the whole module: ZERO `node:*` imports anywhere here — only
`WebAssembly`, `TextEncoder`/`TextDecoder`, and `globalThis.crypto`, all
standard in every browser and in Node.

- Domain types `ClientMode`/`ClientEvent`/`ClientEffect`/`RejectionReason`
  mirror `crates/daemon/src/dto.rs`'s JSON wire shape byte-for-byte (same
  `{"type": ...}` external tag scheme `crates/armada-wasm/src/wire.rs`
  encodes/decodes) — this file never reimplements `core_model::step`
  itself, only its JSON envelope.
- `WasmExports`: the raw `extern "C"` surface `crates/armada-wasm/src/
  lib.rs`/`crypto_ffi.rs`/`wire.rs` export — `alloc`/`dealloc`/
  `last_result_ptr`/`last_result_len` plus every `wasm_*` function.
- `writeString`/`readLastResult`/`invoke`: the one memory-marshaling
  pattern every `ArmadaWasmCoreImpl` method shares — write each string
  argument into an `alloc`ed buffer, call the `wasm_*` export with the
  flattened `(ptr, len)` pairs, copy `last_result` out, `dealloc` every
  input buffer, then throw on a non-zero status.
- `loadArmadaWasm`: `WebAssembly.instantiate(bytes, importObject)` plus the
  one WASM import this module supplies — `armada_wasm_host.fill_random`,
  backing `getrandom`'s custom backend
  (`crates/armada-wasm/Cargo.toml`'s comment) via
  `globalThis.crypto.getRandomValues`.
