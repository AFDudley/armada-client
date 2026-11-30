//! AC-013: Native spend-key isolation.
//!
//! `ZeroizingBytes` is a buffer that is deterministically zeroed on Drop.
//! Stage 2 (S2-0) replaced the hand-rolled per-byte volatile-write-and-fence
//! + `compiler_fence` loop with `armada_crypto::Zeroize` (RustCrypto's
//! audited `zeroize` crate, reached through the single authoritative crypto
//! core rather than a second direct dependency) — the same audited
//! volatile-write-and-fence primitive `crates/armada-crypto`'s own
//! `Zeroizing` buffers use for the identical guarantee.

use std::mem::ManuallyDrop;

use armada_crypto::Zeroize;

/// A buffer of bytes that is deterministically zeroed on Drop (AC-013).
///
/// The backing `Vec<u8>` is held in a `ManuallyDrop`: `drop` zeroizes every
/// byte in place (`Zeroize::zeroize`, which also wipes the `Vec`'s spare
/// capacity and only then sets its length to 0) and then intentionally
/// never runs the `Vec`'s own destructor, so the (now-zeroed) allocation is
/// leaked rather than freed. This is deliberate: a spend-key buffer is a
/// handful of bytes for the life of the process, and leaking the zeroed
/// allocation means a pointer taken before drop keeps observing valid
/// (zeroed) memory afterward, rather than a freed allocation — reading
/// freed memory would be undefined behavior.
pub struct ZeroizingBytes {
    buf: ManuallyDrop<Vec<u8>>,
}

impl ZeroizingBytes {
    /// Takes ownership of `bytes` into a `Vec`.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            buf: ManuallyDrop::new(bytes.into()),
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Raw const pointer into the buffer's storage, so a caller can observe
    /// the bytes (e.g. after drop) through the same memory.
    pub fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    /// A borrowed view of the buffer's bytes, for use while the buffer is
    /// still alive (e.g. keying an HMAC without copying the key out).
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.buf.zeroize();
        // Intentionally leaked: see the struct doc comment above. The
        // `ManuallyDrop` wrapper means the `Vec`'s destructor (and its
        // `dealloc`) never runs.
    }
}

#[cfg(test)]
mod tests {
    use super::ZeroizingBytes;

    /// AC-013: drop zeroes the buffer's memory. The allocation is leaked
    /// (not freed) by design, so reading through the raw pointer after drop
    /// observes zeroed bytes rather than freed memory.
    #[test]
    fn drop_zeroes_buffer() {
        let zb = ZeroizingBytes::new(vec![1u8, 2, 3, 4]);
        let p = zb.as_ptr();
        let n = zb.len();
        drop(zb);
        assert!(
            (0..n).all(|i| unsafe { *p.add(i) == 0u8 }),
            "drop did not zero the buffer"
        );
    }

    #[test]
    fn len_and_is_empty() {
        let zb = ZeroizingBytes::new(vec![9u8; 3]);
        assert_eq!(zb.len(), 3);
        assert!(!zb.is_empty());
        let empty = ZeroizingBytes::new(Vec::new());
        assert!(empty.is_empty());
    }
}
