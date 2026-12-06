//! MetaLeX persona KDF (AC-036): a durable, non-ephemeral secp256k1-signer
//! seed per `(persona_tag, index)`, derived via HKDF-Extract-then-Expand —
//! salt `armada-metalex` (the same salt
//! `crate::kdf::derive_engagement_key` uses, but a disjoint `info` domain:
//! `persona/` || `persona_tag` || big-endian `u32` `index`, never
//! `engagement/` || `index`) — reusing the single audited
//! `crate::primitives::{hkdf_extract_sha256, hkdf_expand_sha256}` pair
//! rather than a second hand-rolled HKDF call.
//!
//! # Disjointness (AC-036)
//!
//! A persona key and an engagement key derived from the SAME 32 bytes of
//! root material are cryptographically unrelated values: their `info`
//! strings differ (`persona/<tag><index>` vs `engagement/<index>`), so no
//! HKDF expansion block is shared between them, and `derive_wallet_id`
//! sits in an entirely separate HKDF-Expand-only domain (its `prk` is the
//! raw root secret itself, never HKDF-Extracted under `armada-metalex` at
//! all). A durable persona secret leaking therefore reveals nothing about
//! any engagement key or the wallet id, and vice versa — see this module's
//! `derive_persona_key_is_disjoint_from_engagement_key_and_wallet_id` test.

use zeroize::Zeroizing;

use crate::primitives::{hkdf_expand_sha256, hkdf_extract_sha256};

/// A MetaLeX persona key length (AC-036): a 32-byte secp256k1 signing seed.
pub const PERSONA_KEY_LEN: usize = 32;
const PERSONA_SALT: &[u8] = b"armada-metalex";
const PERSONA_INFO_PREFIX: &[u8] = b"persona/";

/// Thrown only on a malformed input (an empty `persona_tag`) — every other
/// step here is infallible HKDF arithmetic.
#[derive(Debug)]
pub struct MetalexKdfError(pub String);

impl core::fmt::Display for MetalexKdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for MetalexKdfError {}

/// Derives a 32-byte durable persona key (AC-036) from `root_secret` via
/// HKDF-Extract-then-Expand: salt `armada-metalex`, info `persona/` ||
/// `persona_tag` || big-endian `u32` `index`. Rejects an empty
/// `persona_tag` at the boundary — an unnamed persona is not a persona,
/// never silently derived into a key two different callers could collide
/// on.
pub fn derive_persona_key(
    root_secret: &[u8],
    persona_tag: &str,
    index: u32,
) -> Result<Zeroizing<[u8; PERSONA_KEY_LEN]>, MetalexKdfError> {
    if persona_tag.is_empty() {
        return Err(MetalexKdfError("derive_persona_key: persona_tag must not be empty".to_string()));
    }
    let prk = hkdf_extract_sha256(PERSONA_SALT, root_secret);
    let mut info = Vec::with_capacity(PERSONA_INFO_PREFIX.len() + persona_tag.len() + 4);
    info.extend_from_slice(PERSONA_INFO_PREFIX);
    info.extend_from_slice(persona_tag.as_bytes());
    info.extend_from_slice(&index.to_be_bytes());
    let expanded = hkdf_expand_sha256(&prk, &info, PERSONA_KEY_LEN);
    let mut out = Zeroizing::new([0u8; PERSONA_KEY_LEN]);
    out.copy_from_slice(&expanded);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdf::{derive_engagement_key, derive_wallet_id};

    const FIXED_ROOT: [u8; 32] = [0x33; 32];

    #[test]
    fn derive_persona_key_rejects_empty_tag() {
        assert!(derive_persona_key(&FIXED_ROOT, "", 0).is_err());
    }

    #[test]
    fn derive_persona_key_is_deterministic_and_domain_separated() {
        let a = derive_persona_key(&FIXED_ROOT, "wallet", 0).expect("derives");
        let a_again = derive_persona_key(&FIXED_ROOT, "wallet", 0).expect("derives");
        assert_eq!(&*a, &*a_again, "deterministic for the same (root, tag, index)");

        let different_tag = derive_persona_key(&FIXED_ROOT, "trading", 0).expect("derives");
        assert_ne!(&*a, &*different_tag, "persona_tag changes the derived key");

        let different_index = derive_persona_key(&FIXED_ROOT, "wallet", 1).expect("derives");
        assert_ne!(&*a, &*different_index, "index changes the derived key");
    }

    // AC-036: a persona key must be cryptographically unrelated to both the
    // ephemeral engagement key and the wallet id derived from the same root
    // material — disjoint HKDF `info` domains, never a shared expansion.
    #[test]
    fn derive_persona_key_is_disjoint_from_engagement_key_and_wallet_id() {
        let persona = derive_persona_key(&FIXED_ROOT, "wallet", 0).expect("derives");
        let engagement = derive_engagement_key(&FIXED_ROOT, 0);
        let wallet_id = derive_wallet_id(&FIXED_ROOT);

        assert_ne!(&*persona, &*engagement, "persona key must differ from the engagement key");
        assert_ne!(&persona[..wallet_id.len()], &wallet_id[..], "persona key must differ from the wallet id");
    }
}
