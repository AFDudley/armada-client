//! `armada-wasm` — a raw `extern "C"` ABI over the real
//! `armada-core-model::step` and `armada-crypto` primitives, compiled to
//! `wasm32-unknown-unknown` with zero `wasm-bindgen`/`wasm-pack`: every
//! export below moves bytes through this crate's own `alloc`/`dealloc`
//! linear-memory buffers and a single `last_result` slot, so the host side
//! (`packages/wasm-core/src/index.ts`) only ever needs
//! `WebAssembly.instantiate` — no generated JS glue.
//!
//! # Memory model
//!
//! - `alloc(len) -> ptr` / `dealloc(ptr, len)`: the host allocates a buffer
//!   inside this module's linear memory, writes UTF-8 bytes into it (a hex
//!   string, a JSON document, a decimal string — every argument below is
//!   text), passes `(ptr, len)` to a `wasm_*` export, then `dealloc`s its
//!   own input buffers once the call returns. This module never retains a
//!   caller-supplied pointer past the call that read it.
//! - Every `wasm_*` export returns an `i32` status (`0` success, `-1`
//!   error) and stores its UTF-8 payload — the success value on `0`, a
//!   human-readable error message on `-1` — in a single internal
//!   `last_result` buffer, readable via `last_result_ptr()`/
//!   `last_result_len()` immediately after the call returns and before the
//!   next `wasm_*` call (each call overwrites the previous result). The
//!   host must copy it out before calling again; it owns no part of this
//!   buffer and must never `dealloc` it.
//!
//! # Modules
//!
//! - `wire`: `ClientMode`/`ClientEvent`/`ClientEffect` JSON wire types
//!   matching `crates/daemon/src/dto.rs`'s encoding byte-for-byte, and
//!   `wasm_step` — the one place this crate calls the real
//!   `core_model::step`.
//! - `crypto_ffi`: hex/decimal argument parsing plus `wasm_deposit_binding`,
//!   `wasm_deposit_merge_binding`, `wasm_hub_custodian_operation_hash`,
//!   `wasm_backup_seal`, `wasm_backup_unseal` — every one a thin wrapper
//!   over a real `armada_crypto` function, never a reimplementation.

mod crypto_ffi;
mod wire;

use std::cell::RefCell;

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Overwrites the single `last_result` slot every `wasm_*` export reports
/// through. Not thread-safe by design — `wasm32-unknown-unknown` has no
/// threads, and every export here runs to completion before the host can
/// issue another call.
pub(crate) fn set_result(bytes: Vec<u8>) {
    LAST_RESULT.with(|cell| *cell.borrow_mut() = bytes);
}

/// Maps a `Result<String, String>` onto the `(i32 status, last_result)`
/// convention every `wasm_*` export below shares: `Ok` writes the success
/// payload and returns `0`; `Err` writes the error message and returns
/// `-1`.
pub(crate) fn finish(result: Result<String, String>) -> i32 {
    match result {
        Ok(payload) => {
            set_result(payload.into_bytes());
            0
        }
        Err(message) => {
            set_result(message.into_bytes());
            -1
        }
    }
}

/// Reads a UTF-8 string out of this module's own linear memory at
/// `(ptr, len)`. Safety: every caller passes a `(ptr, len)` pair the host
/// obtained from this module's own `alloc` and has not yet `dealloc`d —
/// the host/module boundary is the contract, not Rust's type system.
pub(crate) unsafe fn read_string(ptr: *const u8, len: usize) -> Result<String, String> {
    let slice = std::slice::from_raw_parts(ptr, len);
    std::str::from_utf8(slice).map(str::to_string).map_err(|e| format!("invalid utf8: {e}"))
}

/// Allocates a `len`-byte, zero-initialized buffer inside this module's
/// linear memory and returns its pointer — the host writes its UTF-8
/// argument bytes here before calling a `wasm_*` export, then `dealloc`s
/// it afterward.
#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = vec![0u8; len];
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees a buffer this module's `alloc` returned.
///
/// # Safety
///
/// `ptr`/`len` must be exactly the pair `alloc` returned/was given —
/// never a `last_result` pointer, never a sub-slice, and never called
/// twice for the same `ptr`.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, len, len));
}

/// Pointer to the most recent `wasm_*` export's result bytes. Valid only
/// until the next `wasm_*` call.
#[no_mangle]
pub extern "C" fn last_result_ptr() -> *const u8 {
    LAST_RESULT.with(|cell| cell.borrow().as_ptr())
}

/// Length in bytes of the most recent `wasm_*` export's result.
#[no_mangle]
pub extern "C" fn last_result_len() -> usize {
    LAST_RESULT.with(|cell| cell.borrow().len())
}

/// `getrandom`'s "unsupported target" hook (see `Cargo.toml`'s comment):
/// forwards to a host-supplied WASM import so `armada-crypto`'s
/// `rand_core`-backed dependency graph (`FrostGroup` keygen, never
/// actually called by this crate's exports) links on `wasm32-unknown-
/// unknown`. The import module name (`armada_wasm_host`) is this crate's
/// own contract with `packages/wasm-core/src/index.ts`'s loader, which
/// supplies it via `crypto.getRandomValues`.
#[cfg(target_arch = "wasm32")]
mod host_random {
    #[link(wasm_import_module = "armada_wasm_host")]
    extern "C" {
        fn fill_random(ptr: *mut u8, len: usize);
    }

    pub(super) fn fill(buf: &mut [u8]) -> Result<(), getrandom::Error> {
        // SAFETY: `buf` is a valid Rust slice; the host import fills
        // exactly `buf.len()` bytes starting at `buf.as_mut_ptr()`.
        unsafe { fill_random(buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(host_random::fill);

/// `armada-wasm/core-model` — identifies this FFI boundary and the core it
/// wraps (`crates/core-model` + `crates/armada-crypto`), distinct from any
/// crate version number.
#[no_mangle]
pub extern "C" fn wasm_version() -> i32 {
    set_result(b"armada-wasm/core-model".to_vec());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alloc_dealloc_round_trip_preserves_written_bytes() {
        let text = b"hello wasm";
        let ptr = alloc(text.len());
        unsafe {
            for (i, byte) in text.iter().enumerate() {
                *ptr.add(i) = *byte;
            }
            let read = read_string(ptr, text.len()).expect("valid utf8");
            assert_eq!(read, "hello wasm");
            dealloc(ptr, text.len());
        }
    }

    #[test]
    fn read_string_rejects_invalid_utf8() {
        let len = 3;
        let ptr = alloc(len);
        unsafe {
            // 0xFF is never a valid UTF-8 lead or continuation byte.
            for i in 0..len {
                *ptr.add(i) = 0xFF;
            }
            assert!(read_string(ptr, len).is_err());
            dealloc(ptr, len);
        }
    }

    #[test]
    fn last_result_reflects_most_recent_finish_call() {
        assert_eq!(finish(Ok("hello".to_string())), 0);
        assert_eq!(last_result_len(), 5);
        let bytes = unsafe { std::slice::from_raw_parts(last_result_ptr(), last_result_len()) };
        assert_eq!(bytes, b"hello");

        assert_eq!(finish(Err("boom".to_string())), -1);
        assert_eq!(last_result_len(), 4);
        let bytes = unsafe { std::slice::from_raw_parts(last_result_ptr(), last_result_len()) };
        assert_eq!(bytes, b"boom");
    }

    #[test]
    fn wasm_version_reports_core_model_identity() {
        assert_eq!(wasm_version(), 0);
        let bytes = unsafe { std::slice::from_raw_parts(last_result_ptr(), last_result_len()) };
        assert_eq!(bytes, b"armada-wasm/core-model");
    }
}
