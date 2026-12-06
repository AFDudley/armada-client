//! MetaLeX engagement/persona cryptography (M2, AC-036/AC-037):
//! `kdf::derive_persona_key` (a durable persona KDF disjoint from
//! `crate::kdf::derive_engagement_key`'s ephemeral engagement keys and
//! `crate::kdf::derive_wallet_id`) feeding `signer::PersonaSigningKey` (a
//! real `k256` secp256k1 signer with Ethereum address derivation and
//! `(r, s, v)` ECDSA signing/ecrecover). `derive_persona_signing_key` below
//! is the one call `crates/daemon/src/store.rs`'s MetaLeX engagement
//! registry needs to go from `(root_secret, persona_tag, index)` straight
//! to a signing key and its address — no raw key material crosses into
//! JS/TS; only the derived `Address` and signatures do.

pub mod kdf;
pub mod signer;

pub use kdf::{derive_persona_key, MetalexKdfError, PERSONA_KEY_LEN};
pub use signer::{
    ecrecover_address, eip191_digest, eip712_digest, MetalexSignerError, PersonaSigningKey, DIGEST_LEN, SIGNATURE_LEN,
};

/// Either stage of deriving a `PersonaSigningKey` can fail — an empty
/// `persona_tag` (KDF boundary) or out-of-range reduced key material
/// (signer boundary, vanishingly unlikely for real HKDF output). Kept as
/// one error type so callers handle one `Result`, not two nested ones.
#[derive(Debug)]
pub struct MetalexError(pub String);

impl core::fmt::Display for MetalexError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for MetalexError {}

impl From<MetalexKdfError> for MetalexError {
    fn from(e: MetalexKdfError) -> Self {
        MetalexError(e.0)
    }
}
impl From<MetalexSignerError> for MetalexError {
    fn from(e: MetalexSignerError) -> Self {
        MetalexError(e.0)
    }
}

/// `kdf::derive_persona_key` then `signer::PersonaSigningKey::from_key_material`
/// — the one call site a caller needs to go from `(root_secret,
/// persona_tag, index)` straight to a signing key and its Ethereum
/// address.
pub fn derive_persona_signing_key(
    root_secret: &[u8],
    persona_tag: &str,
    index: u32,
) -> Result<PersonaSigningKey, MetalexError> {
    let material = derive_persona_key(root_secret, persona_tag, index)?;
    Ok(PersonaSigningKey::from_key_material(material)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_persona_signing_key_is_deterministic_and_yields_an_address() {
        let root = [0x44u8; 32];
        let a = derive_persona_signing_key(&root, "wallet", 0).expect("derives");
        let b = derive_persona_signing_key(&root, "wallet", 0).expect("derives");
        assert_eq!(a.address, b.address);

        let different = derive_persona_signing_key(&root, "wallet", 1).expect("derives");
        assert_ne!(a.address, different.address);
    }

    #[test]
    fn derive_persona_signing_key_rejects_empty_tag() {
        let root = [0x44u8; 32];
        assert!(derive_persona_signing_key(&root, "", 0).is_err());
    }
}
