# crates/armada-wasm/src — the FFI boundary

- `lib.rs`: module declarations, the `alloc`/`dealloc`/`last_result_ptr`/
  `last_result_len` linear-memory primitives every `wasm_*` export shares
  (see the crate-root doc comment for the memory model), the
  `getrandom::register_custom_getrandom!` registration
  (`wasm32`-only — see `Cargo.toml`'s comment), and `wasm_version`.
- `wire.rs`: `WireMode`/`WireEvent`/`WireEffect`/`WireRejectionReason` —
  JSON types matching `crates/daemon/src/dto.rs`'s wire shape
  byte-for-byte — plus `wasm_step`, the one export that calls the real
  `core_model::step`.
- `crypto_ffi.rs`: hex/decimal argument parsing and the flat
  `encode_blob`/`decode_blob` backup-envelope layout, plus every
  `wasm_deposit_binding`/`wasm_deposit_merge_binding`/
  `wasm_hub_custodian_operation_hash`/`wasm_backup_seal`/
  `wasm_backup_unseal` export — each one a thin wrapper over a real
  `armada_crypto` function (`deposit_merge_binding` has no
  `armada-crypto` counterpart yet, so it is built here directly from the
  re-exported `keccak256`, never a second hash implementation).

Every `wasm_*` export follows the same `(i32 status, last_result bytes)`
convention: `crate::finish` is the one place that enforces it, so a new
export never needs to invent its own error-reporting shape.
