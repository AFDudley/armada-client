//! Stage 2 (S2-0) unification: the single authoritative audited SHA-256 /
//! HMAC-SHA-256 / HKDF-SHA-256 primitives, exported so
//! `packages/rust-core/src/crypto.rs` binds to this one crate instead of
//! carrying its own hand-rolled FIPS 180-4 / RFC 2104 / RFC 4231 / RFC 5869
//! implementation (docs/process.md "one audited crypto core — never a
//! hand-rolled or `unsafe` routine", mirrored by this crate's own
//! `#![forbid(unsafe_code)]`). Every primitive here is a thin, total,
//! deterministic function over RustCrypto's `sha2`/`hmac`/`hkdf` crates —
//! no file/network I/O, no hidden RNG.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

/// SHA-256 (FIPS 180-4) via `sha2::Sha256`.
pub fn sha256(buf: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// HMAC-SHA-256 (RFC 2104 / RFC 4231) via `hmac::Hmac<Sha256>`. Any key
/// length is accepted — `Hmac::new_from_slice` never rejects a SHA-256 key
/// (it hashes an over-long key down internally), so this never panics.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC-SHA-256 accepts any key length");
    mac.update(msg);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// RFC 5869 HKDF-Extract: `PRK = HMAC-SHA256(salt, IKM)`.
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

/// RFC 5869 HKDF-Expand: derives `length` bytes of output keying material
/// from `prk` and `info`. Panics if `length` needs more than 255 blocks
/// (the RFC 5869 `255 * HashLen` limit), exactly as RFC 5869 itself bounds
/// it.
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let hk = Hkdf::<Sha256>::from_prk(prk)
        .expect("HKDF-SHA-256 accepts any PRK at least hash-length bytes");
    let mut out = vec![0u8; length];
    hk.expand(info, &mut out)
        .expect("hkdf_expand_sha256: length too long");
    out
}

/// First 6 bytes of `SHA-256(root_secret || "armada-check")` — the
/// anti-phish display checksum, matching `antiPhishChecksumBytes` in
/// `packages/core/src/crypto/backup.ts`.
pub fn anti_phish_checksum(root_secret: &[u8; 32]) -> [u8; 6] {
    let mut hasher = Sha256::new();
    hasher.update(root_secret);
    hasher.update(b"armada-check");
    let digest = hasher.finalize();
    let mut out = [0u8; 6];
    out.copy_from_slice(&digest[..6]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_vec(s: &str) -> Vec<u8> {
        assert_eq!(s.len() % 2, 0, "odd-length hex string");
        s.as_bytes()
            .chunks_exact(2)
            .map(|chunk| u8::from_str_radix(core::str::from_utf8(chunk).unwrap(), 16).unwrap())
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

    // --- Armada anti-phish checksum: cross-checked against `backup.ts` -----

    #[test]
    fn anti_phish_checksum_known_answer() {
        let mut sig = [0u8; 65];
        for (i, b) in sig.iter_mut().enumerate() {
            *b = i as u8;
        }
        let (prk, _) = Hkdf::<Sha256>::extract(Some(b"armada-v1"), &sig);
        let root_secret = hkdf_expand_sha256(&prk, b"root", 32);
        let mut root_secret_arr = [0u8; 32];
        root_secret_arr.copy_from_slice(&root_secret);
        let checksum = anti_phish_checksum(&root_secret_arr);
        assert_eq!(checksum, [0x70, 0x07, 0x50, 0x10, 0x1a, 0x81]);
    }
}
