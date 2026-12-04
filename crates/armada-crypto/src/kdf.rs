//! HKDF-SHA-256 key derivation matching
//! `packages/core/src/crypto/backup.ts` byte-for-byte: `deriveRootSecret`
//! (HKDF-Extract-then-Expand, salt=`'armada-v1'`, info=`'root'`) and
//! `deriveWalletId` (HKDF-Expand only — the 32-byte root secret is used
//! directly as the pseudorandom key, with no Extract step, info=
//! `'armada-wallet-id:v1'`). A native Rust wallet observes the identical
//! root secret and wallet id a web/mobile client derives from the same
//! signature, so a backup sealed by one side names the same wallet to the
//! other.
//!
//! Also derives MetaLeX engagement keys (AC-037, M1): HKDF-Extract-then-
//! Expand, salt `armada-metalex`, info `engagement/` || the engagement
//! index as a big-endian `u32` — one engagement key per ephemeral/durable
//! engagement index, never reused raw across the JS/Hermes heap (the
//! `Zeroizing` buffer this module returns is the only place the derived
//! bytes live before the caller consumes them).

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const ROOT_SECRET_SIG_LEN: usize = 65;
pub const ROOT_SECRET_LEN: usize = 32;
pub const WALLET_ID_LEN: usize = 16;
const HMAC_SHA256_LEN: usize = 32;

const ROOT_SECRET_SALT: &[u8] = b"armada-v1";
const ROOT_SECRET_INFO: &[u8] = b"root";
const WALLET_ID_INFO: &[u8] = b"armada-wallet-id:v1";

/// MetaLeX engagement key length (AC-037): a 32-byte symmetric key.
pub const METALEX_ENGAGEMENT_KEY_LEN: usize = 32;
const METALEX_ENGAGEMENT_SALT: &[u8] = b"armada-metalex";
const METALEX_ENGAGEMENT_INFO_PREFIX: &[u8] = b"engagement/";

/// Thrown only on a malformed-length input — every other step here is
/// infallible HKDF arithmetic.
#[derive(Debug)]
pub struct KdfError(pub String);

impl core::fmt::Display for KdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for KdfError {}

/// Derives the 32-byte root secret from a 65-byte secp256k1 signature
/// (`r || s || v`) via HKDF-SHA-256 — matches
/// `packages/core/src/crypto/backup.ts::deriveRootSecret`. Zeroized on
/// drop: a root secret is key material, never left in a buffer the
/// allocator can hand back out un-wiped.
pub fn derive_root_secret(signature: &[u8]) -> Result<Zeroizing<[u8; ROOT_SECRET_LEN]>, KdfError> {
    if signature.len() != ROOT_SECRET_SIG_LEN {
        return Err(KdfError(format!(
            "deriveRootSecret: signature must be {ROOT_SECRET_SIG_LEN} bytes, got {}",
            signature.len()
        )));
    }
    let hk = Hkdf::<Sha256>::new(Some(ROOT_SECRET_SALT), signature);
    let mut okm = Zeroizing::new([0u8; ROOT_SECRET_LEN]);
    hk.expand(ROOT_SECRET_INFO, &mut *okm)
        .map_err(|_| KdfError("deriveRootSecret: HKDF expand failed".to_string()))?;
    Ok(okm)
}

/// Derives a 16-byte wallet id from the root secret via HKDF-Expand only
/// (RFC 5869 ยง2.3, `prk` supplied directly — no Extract step) — matches
/// `packages/core/src/crypto/backup.ts::deriveWalletId`.
pub fn derive_wallet_id(root_secret: &[u8; ROOT_SECRET_LEN]) -> [u8; WALLET_ID_LEN] {
    let mut out = [0u8; WALLET_ID_LEN];
    let mut previous: Vec<u8> = Vec::new();
    let blocks = WALLET_ID_LEN.div_ceil(HMAC_SHA256_LEN);
    let mut offset = 0usize;
    for counter in 1..=blocks as u8 {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(root_secret)
            .expect("HMAC-SHA-256 accepts any key length, including 32 bytes");
        mac.update(&previous);
        mac.update(WALLET_ID_INFO);
        mac.update(&[counter]);
        let block = mac.finalize().into_bytes();
        let take = (WALLET_ID_LEN - offset).min(block.len());
        out[offset..offset + take].copy_from_slice(&block[..take]);
        offset += take;
        previous = block.to_vec();
    }
    out
}

/// Derives a MetaLeX engagement key (AC-037) via HKDF-Extract-then-Expand:
/// salt `armada-metalex`, info `engagement/` || `index` as a big-endian
/// `u32`. `ikm` is the engagement's own root key material (never the bare
/// wallet root secret reused directly — the caller derives a
/// per-engagement `ikm` upstream). Zeroized on drop: an engagement key is
/// key material, never left in a buffer the allocator can hand back out
/// un-wiped.
pub fn derive_engagement_key(ikm: &[u8], index: u32) -> Zeroizing<[u8; METALEX_ENGAGEMENT_KEY_LEN]> {
    let mut info = [0u8; METALEX_ENGAGEMENT_INFO_PREFIX.len() + 4];
    info[..METALEX_ENGAGEMENT_INFO_PREFIX.len()].copy_from_slice(METALEX_ENGAGEMENT_INFO_PREFIX);
    info[METALEX_ENGAGEMENT_INFO_PREFIX.len()..].copy_from_slice(&index.to_be_bytes());
    let hk = Hkdf::<Sha256>::new(Some(METALEX_ENGAGEMENT_SALT), ikm);
    let mut okm = Zeroizing::new([0u8; METALEX_ENGAGEMENT_KEY_LEN]);
    hk.expand(&info, &mut *okm)
        .expect("HKDF-SHA-256 expand of 32 bytes never exceeds the 255*32-byte RFC 5869 limit");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ground truth captured by running the real
    // `packages/core/src/crypto/backup.ts` KDF (node:crypto's `hkdfSync` /
    // `createHmac`) against a fixed 65-byte signature (every byte `0x11`):
    // the Rust side must derive the identical root secret and wallet id a
    // web/mobile client derives from the same signature.
    const FIXED_SIGNATURE: [u8; ROOT_SECRET_SIG_LEN] = [0x11; ROOT_SECRET_SIG_LEN];
    const EXPECTED_ROOT_SECRET_HEX: &str = "e45ea5e28fbbedcd179494734e00c7236867d686b567fb0f36d3da95a4c872c9";
    const EXPECTED_WALLET_ID_HEX: &str = "03c90b0143bb4142b4e3de75a523f7d5";

    #[test]
    fn derive_root_secret_matches_the_typescript_implementation() {
        let root_secret = derive_root_secret(&FIXED_SIGNATURE).expect("derives");
        assert_eq!(hex::encode(&*root_secret), EXPECTED_ROOT_SECRET_HEX);
    }

    #[test]
    fn derive_wallet_id_matches_the_typescript_implementation() {
        let root_secret = derive_root_secret(&FIXED_SIGNATURE).expect("derives");
        let wallet_id = derive_wallet_id(&root_secret);
        assert_eq!(hex::encode(wallet_id), EXPECTED_WALLET_ID_HEX);
    }

    #[test]
    fn derive_root_secret_rejects_wrong_length_signature() {
        assert!(derive_root_secret(&[0u8; 64]).is_err());
    }

    // AC-037 known-answer test: ground truth computed independently via
    // Python `hmac`/`hashlib` RFC 5869 HKDF-Extract-then-Expand (salt
    // `armada-metalex`, info `engagement/` || big-endian `u32` index) over
    // a fixed 32-byte IKM (every byte `0x22`) — not derived by running this
    // implementation, so it is independent of it (`docs/the-gates.md` "the
    // oracle must be independent of the implementation").
    const METALEX_FIXED_IKM: [u8; 32] = [0x22; 32];

    #[test]
    fn derive_engagement_key_matches_independent_hkdf_vectors() {
        let vectors: [(u32, &str); 3] = [
            (0, "6a0fa46468340c4105bf8daf319a8f15c624883eab896918b3f6e1ace1f8573d"),
            (1, "348be2dc5e833b84597d25cd0eb668e7468818f0a4f67ea0cae0b17fba0e2c66"),
            (42, "9954994de7e7271daa217bf5f34676085ce105d251f780846d87f77c83e344a7"),
        ];
        for (index, expected_hex) in vectors {
            let key = derive_engagement_key(&METALEX_FIXED_IKM, index);
            assert_eq!(hex::encode(&*key), expected_hex, "index {index}");
        }
    }

    #[test]
    fn derive_engagement_key_differs_across_indices() {
        let a = derive_engagement_key(&METALEX_FIXED_IKM, 7);
        let b = derive_engagement_key(&METALEX_FIXED_IKM, 8);
        assert_ne!(&*a, &*b);
    }
}
