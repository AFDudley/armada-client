//! Stage 2 (S2-0): thin wrappers over the single authoritative
//! `crates/armada-crypto` audited crypto core (AC-013, AC-028). Every
//! hand-rolled SHA-256/HMAC/HKDF routine this module used to carry was
//! deleted; the actual FIPS 180-4 / RFC 2104 / RFC 4231 / RFC 5869 logic
//! now lives in `crates/armada-crypto/src/primitives.rs` (RustCrypto's
//! audited `sha2`/`hmac`/`hkdf` crates). Every function below keeps its
//! pre-Stage-2 signature exactly, so every caller in this crate
//! (`attestation.rs`, `intent.rs`, `mpc.rs`, `prover.rs`, `signer.rs`) is
//! unaffected, and the RFC/backup known-answer tests below are unchanged —
//! only the implementation behind them moved.
//!
//! - `sha256` / `hmac_sha256` / `hkdf_extract_sha256` / `hkdf_expand_sha256`:
//!   bound to `armada_crypto`'s exports.
//! - `derive_root_secret`: 32-byte root secret from a 65-byte signature,
//!   HKDF-SHA-256 with salt='armada-v1', info='root' — byte-identical to
//!   `deriveRootSecret` in `packages/core/src/crypto/backup.ts`.
//! - `anti_phish_checksum`: first 6 bytes of `SHA-256(root_secret ||
//!   'armada-check')`, matching `antiPhishChecksumBytes` in the same file.

/// A 65-byte secp256k1 signature (r || s || v) used as HKDF input key
/// material — the wire type is kept exactly 65 bytes so an undersized or
/// oversized signature is refused at the type boundary, never re-checked by
/// every caller.
pub type RootSecretSignature = [u8; 65];

/// SHA-256 (FIPS 180-4): returns the 32-byte digest of `buf`.
pub fn sha256(buf: &[u8]) -> [u8; 32] {
    armada_crypto::sha256(buf)
}

/// HMAC-SHA-256 (RFC 2104 / RFC 4231 known-answer vectors).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    armada_crypto::hmac_sha256(key, msg)
}

/// RFC 5869 HKDF-Extract: `PRK = HMAC-SHA256(salt, IKM)`.
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    armada_crypto::hkdf_extract_sha256(salt, ikm)
}

/// RFC 5869 HKDF-Expand: derives `length` bytes of output keying material
/// from `prk` and `info`. Panics if `length` needs more than 255 blocks
/// (the RFC 5869 limit of `255 * HashLen`).
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    armada_crypto::hkdf_expand_sha256(prk, info, length)
}

/// RFC 5869 full HKDF-SHA-256 (extract then expand) producing a 32-byte key.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let prk = hkdf_extract_sha256(salt, ikm);
    hkdf_expand_sha256(&prk, info, length)
}

// --- Armada-specific derivations (mirrors backup.ts) -------------------------

/// 32-byte root secret from a 65-byte secp256k1 signature (r || s || v),
/// via HKDF-SHA-256 (salt='armada-v1', info='root'), matching
/// `deriveRootSecret` in `backup.ts` byte-for-byte.
pub fn derive_root_secret(signature: &RootSecretSignature) -> [u8; 32] {
    let okm = hkdf_sha256(signature, b"armada-v1", b"root", 32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    out
}

/// First 6 bytes of `SHA-256(root_secret || 'armada-check')` — the anti-phish
/// display checksum, matching `antiPhishChecksumBytes` in `backup.ts`.
pub fn anti_phish_checksum(root_secret: &[u8; 32]) -> [u8; 6] {
    armada_crypto::anti_phish_checksum(root_secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_vec(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "odd-length hex string");
        s.as_bytes()
            .chunks_exact(2)
            .map(|chunk| u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap())
            .collect()
    }

    fn hex_to_32(s: &str) -> [u8; 32] {
        let v = hex_to_vec(s);
        assert_eq!(v.len(), 32);
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    // --- SHA-256 known-answer vectors (FIPS 180-4) --------------------------

    #[test]
    fn sha256_empty() {
        assert_eq!(
            sha256(b""),
            hex_to_32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
    }

    #[test]
    fn sha256_abc_vector() {
        assert_eq!(
            sha256(b"abc"),
            hex_to_32("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
    }

    #[test]
    fn sha256_two_block_vector() {
        // FIPS 180-4 multi-block message test vector.
        let msg = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
        assert_eq!(
            sha256(msg),
            hex_to_32("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
        );
    }

    // --- HMAC-SHA-256 known-answer vectors (RFC 4231) -----------------------

    #[test]
    fn hmac_rfc4231_case1() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            hmac_sha256(&key, data),
            hex_to_32("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
    }

    #[test]
    fn hmac_rfc4231_case2() {
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        assert_eq!(
            hmac_sha256(key, data),
            hex_to_32("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    // --- HKDF-SHA-256 known-answer vectors (RFC 5869, Test Case 1) ----------

    #[test]
    fn hkdf_rfc5869_case1_extract() {
        let ikm = [0x0bu8; 22];
        let salt = hex_to_vec("000102030405060708090a0b0c");
        let prk = hkdf_extract_sha256(&salt, &ikm);
        assert_eq!(
            prk,
            hex_to_32("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")
        );
    }

    #[test]
    fn hkdf_rfc5869_case1_expand() {
        let ikm = [0x0bu8; 22];
        let salt = hex_to_vec("000102030405060708090a0b0c");
        let info = hex_to_vec("f0f1f2f3f4f5f6f7f8f9");
        let prk = hkdf_extract_sha256(&salt, &ikm);
        let okm = hkdf_expand_sha256(&prk, &info, 42);
        assert_eq!(
            okm,
            hex_to_vec(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
            )
        );
    }

    // --- Armada derivations: known-answer vector cross-checked against     --
    // --- Node's `node:crypto` (the same primitives `backup.ts` uses).      --

    #[test]
    fn derive_root_secret_known_answer() {
        // signature = bytes 0x00..=0x40 (65 bytes), as computed via Node's
        // `node:crypto` `hkdfSync("sha256", sig, "armada-v1", "root", 32)`.
        let mut sig = [0u8; 65];
        for (i, b) in sig.iter_mut().enumerate() {
            *b = i as u8;
        }
        let root_secret = derive_root_secret(&sig);
        assert_eq!(
            root_secret,
            hex_to_32("bdcff1e6982f335ee2fb5cd7b8ec3047802436ba5e5499d095b79a3dfc6afc64")
        );

        let checksum = anti_phish_checksum(&root_secret);
        assert_eq!(checksum, [0x70, 0x07, 0x50, 0x10, 0x1a, 0x81]);
    }
}
