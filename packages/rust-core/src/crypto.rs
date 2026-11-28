//! Pure-Rust std crypto (AC-013, AC-028).
//!
//! - `sha256`: pure-Rust std SHA-256 (FIPS 180-4).
//! - `hmac_sha256`: HMAC-SHA-256 (RFC 2104 / RFC 4231 known-answer vectors).
//! - `hkdf_extract_sha256` / `hkdf_expand_sha256`: RFC 5869 HKDF-SHA-256.
//! - `derive_root_secret`: 32-byte root secret from a 65-byte signature,
//!   HKDF-SHA-256 with salt='armada-v1', info='root' — byte-identical to
//!   `deriveRootSecret` in `packages/core/src/crypto/backup.ts`.
//! - `anti_phish_checksum`: first 6 bytes of `SHA-256(root_secret ||
//!   'armada-check')`, matching `antiPhishChecksumBytes` in the same file.

// --- SHA-256 (FIPS 180-4) ----------------------------------------------------

const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Unsigned left rotate by `n` bits.
#[inline]
fn rotl(x: u32, n: u32) -> u32 {
    x.rotate_left(n)
}

/// Pure-std SHA-256: returns the 32-byte digest of `buf`.
pub fn sha256(buf: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = SHA256_INIT;

    // Pad input to a multiple of 64 bytes: append 0x80, zero-fill, then a
    // 64-bit big-endian bit-length.
    let n = buf.len();
    let pad_len = ((n + 9 + 63) / 64) * 64;
    let mut padded = vec![0u8; pad_len];
    padded[..n].copy_from_slice(buf);
    padded[n] = 0x80;
    let n_bits = (n as u64) * 8;
    padded[pad_len - 8..].copy_from_slice(&n_bits.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let o = i * 4;
            w[i] = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        for i in 16..64 {
            // σ0(x) = ROTR7(x) ^ ROTR18(x) ^ SHR3(x)
            let x = w[i - 15];
            let s0 = rotl(x, 25) ^ rotl(x, 14) ^ (x >> 3);
            // σ1(x) = ROTR17(x) ^ ROTR19(x) ^ SHR10(x)
            let y = w[i - 2];
            let s1 = rotl(y, 15) ^ rotl(y, 13) ^ (y >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);

        for i in 0..64 {
            // Σ1(e) = ROTR6(e) ^ ROTR11(e) ^ ROTR25(e)
            let big_s1 = rotl(e, 26) ^ rotl(e, 21) ^ rotl(e, 7);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(big_s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            // Σ0(a) = ROTR2(a) ^ ROTR13(a) ^ ROTR22(a)
            let big_s0 = rotl(a, 30) ^ rotl(a, 19) ^ rotl(a, 10);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = big_s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// --- HMAC-SHA-256 (RFC 2104 / RFC 4231) --------------------------------------

const BLOCK_LEN: usize = 64;

/// Pure-std HMAC-SHA-256 (RFC 2104 / RFC 4231 known-answer vectors).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    // A key longer than the block size is first hashed down to 32 bytes.
    let key_hashed;
    let key: &[u8] = if key.len() > BLOCK_LEN {
        key_hashed = sha256(key);
        &key_hashed
    } else {
        key
    };

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for (i, &b) in key.iter().enumerate() {
        ipad[i] ^= b;
        opad[i] ^= b;
    }

    let mut inner = Vec::with_capacity(BLOCK_LEN + msg.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(msg);
    let inner_digest = sha256(&inner);

    let mut outer = Vec::with_capacity(BLOCK_LEN + 32);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_digest);
    sha256(&outer)
}

// --- HKDF-SHA-256 (RFC 5869) --------------------------------------------------

/// RFC 5869 HKDF-Extract: `PRK = HMAC-SHA256(salt, IKM)`.
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

/// RFC 5869 HKDF-Expand: derives `length` bytes of output keying material
/// from `prk` and `info`. Panics if `length` needs more than 255 blocks
/// (the RFC 5869 limit of `255 * HashLen`).
pub fn hkdf_expand_sha256(prk: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let blocks = length.div_ceil(32);
    assert!(blocks <= 255, "hkdf_expand_sha256: length too long");

    let mut out = Vec::with_capacity(blocks * 32);
    let mut t_prev: Vec<u8> = Vec::new();
    for counter in 1u8..=(blocks as u8) {
        let mut buf = Vec::with_capacity(t_prev.len() + info.len() + 1);
        buf.extend_from_slice(&t_prev);
        buf.extend_from_slice(info);
        buf.push(counter);
        let t = hmac_sha256(prk, &buf);
        out.extend_from_slice(&t);
        t_prev = t.to_vec();
    }
    out.truncate(length);
    out
}

/// RFC 5869 full HKDF-SHA-256 (extract then expand) producing a 32-byte key.
pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let prk = hkdf_extract_sha256(salt, ikm);
    hkdf_expand_sha256(&prk, info, length)
}

// --- Armada-specific derivations (mirrors backup.ts) -------------------------

/// A 65-byte secp256k1 signature (r || s || v) used as HKDF input key
/// material — the wire type is kept exactly 65 bytes so an undersized or
/// oversized signature is refused at the type boundary, never re-checked by
/// every caller.
pub type RootSecretSignature = [u8; 65];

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
    let mut concat = Vec::with_capacity(32 + 12);
    concat.extend_from_slice(root_secret);
    concat.extend_from_slice(b"armada-check");
    let digest = sha256(&concat);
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
