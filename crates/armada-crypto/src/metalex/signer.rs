//! MetaLeX k256 secp256k1 signer (AC-037): reduces 32 bytes of persona key
//! material (`super::kdf::derive_persona_key`'s output) into a real
//! `k256::SecretKey`, wrapped in `Zeroizing` end-to-end so the raw scalar
//! never lands in an un-wiped buffer, then signs 32-byte digests with real
//! `k256` ECDSA — the identical low-s-normalizing, Ethereum-`v`-producing
//! `sign_prehash` path `crates/armada-crypto/src/hub_custodian.rs`'s
//! `DelegateKey` already uses (`k256-0.13.4/src/ecdsa.rs`'s
//! `try_sign_prehashed` normalizes `s` to the curve's lower half
//! internally, so this is real low-s normalization, not a bolted-on extra
//! pass). `SecretKey::from_slice` itself refuses the zero scalar or a
//! value `>= n` (parse, don't validate) — HKDF output lands outside that
//! range with probability ~2^-128, vanishing in practice, so this is a
//! typed rejection at construction, never a retry loop.
//!
//! # Ground truth
//!
//! Every known-answer vector below was captured independently via
//! Foundry's `cast wallet sign` / `cast wallet address` against the
//! well-known private key `1` — a completely separate `libsecp256k1`
//! implementation, never this crate signing against itself
//! (`docs/the-gates.md` "the oracle must be independent of the
//! implementation"):
//!
//! ```text
//! $ cast wallet address --private-key 0x0...1
//! 0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf
//! $ D=$(cast keccak "metalex-known-answer-vector")
//! $ cast wallet sign --no-hash --private-key 0x0...1 "$D"
//! $ cast wallet sign --private-key 0x0...1 "hello metalex"
//! $ DOMAIN=$(cast keccak "metalex-domain"); STRUCT=$(cast keccak "metalex-struct")
//! $ DIGEST=$(cast keccak "0x1901${DOMAIN#0x}${STRUCT#0x}")
//! $ cast wallet sign --no-hash --private-key 0x0...1 "$DIGEST"
//! ```

use k256::ecdsa::signature::hazmat::PrehashSigner;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use zeroize::Zeroizing;

use crate::{keccak256, Address};

/// A 32-byte digest length — every signing/recovery function here takes an
/// already-hashed message, never a raw message (hashing is the caller's
/// `eip191_digest`/`eip712_digest` step).
pub const DIGEST_LEN: usize = 32;
/// Ethereum's `(r, s, v)` wire signature length.
pub const SIGNATURE_LEN: usize = 65;

#[derive(Debug)]
pub struct MetalexSignerError(pub String);

impl core::fmt::Display for MetalexSignerError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for MetalexSignerError {}

fn address_from_verifying_key(vk: &VerifyingKey) -> Address {
    let uncompressed = vk.as_affine().to_encoded_point(false);
    let hash = keccak256(&uncompressed.as_bytes()[1..]);
    Address::from_slice(&hash[12..32])
}

/// `keccak256("\x19Ethereum Signed Message:\n" || decimal(len(message)) ||
/// message)` — EIP-191's `personal_sign` digest, matching `cast wallet
/// sign`'s default (non-`--no-hash`) hashing.
pub fn eip191_digest(message: &[u8]) -> [u8; DIGEST_LEN] {
    let mut preimage = Vec::with_capacity(26 + message.len());
    preimage.extend_from_slice(b"\x19Ethereum Signed Message:\n");
    preimage.extend_from_slice(message.len().to_string().as_bytes());
    preimage.extend_from_slice(message);
    keccak256(&preimage).0
}

/// `keccak256(0x1901 || domain_separator || struct_hash)` — EIP-712's
/// top-level typed-data digest.
pub fn eip712_digest(domain_separator: [u8; 32], struct_hash: [u8; 32]) -> [u8; DIGEST_LEN] {
    let mut preimage = [0u8; 2 + 32 + 32];
    preimage[0] = 0x19;
    preimage[1] = 0x01;
    preimage[2..34].copy_from_slice(&domain_separator);
    preimage[34..].copy_from_slice(&struct_hash);
    keccak256(preimage).0
}

/// A MetaLeX persona's real `k256` ECDSA signing key: 32 bytes of key
/// material (`super::kdf::derive_persona_key`'s output) reduced into a
/// valid secp256k1 scalar, plus its Ethereum address (AC-037:
/// `keccak256(uncompressed_pubkey[1..65])[12..32]`).
pub struct PersonaSigningKey {
    signing_key: SigningKey,
    pub address: Address,
}

impl PersonaSigningKey {
    /// Reduces 32 bytes of key material (zeroized on drop either way) into
    /// a `PersonaSigningKey`. `#![forbid(unsafe_code)]` plus `k256`'s own
    /// `SecretKey`/`SigningKey` zeroize-on-drop keeps the raw scalar from
    /// ever landing in an un-wiped buffer after this call returns — the
    /// raw bytes cross from `Zeroizing<[u8; 32]>` straight into `k256`'s
    /// own zeroizing type, never through a bare, un-wiped intermediate.
    pub fn from_key_material(material: Zeroizing<[u8; DIGEST_LEN]>) -> Result<Self, MetalexSignerError> {
        let secret_key = SecretKey::from_slice(material.as_slice())
            .map_err(|e| MetalexSignerError(format!("persona key material is not a valid secp256k1 scalar: {e}")))?;
        let signing_key = SigningKey::from(secret_key);
        let address = address_from_verifying_key(signing_key.verifying_key());
        Ok(Self { signing_key, address })
    }

    /// Ethereum 65-byte `(r, s, v)` over a raw, already-hashed 32-byte
    /// digest — low-s normalized, `v` in `{27, 28}`.
    pub fn sign_raw_digest(&self, digest: [u8; DIGEST_LEN]) -> [u8; SIGNATURE_LEN] {
        let (signature, recovery_id): (Signature, RecoveryId) =
            self.signing_key.sign_prehash(&digest).expect("32-byte prehash signs");
        let mut out = [0u8; SIGNATURE_LEN];
        out[..64].copy_from_slice(&signature.to_bytes());
        out[64] = recovery_id.to_byte() + 27;
        out
    }

    /// EIP-191 `personal_sign` over `message` — `eip191_digest` then
    /// `sign_raw_digest`.
    pub fn sign_eip191_personal(&self, message: &[u8]) -> [u8; SIGNATURE_LEN] {
        self.sign_raw_digest(eip191_digest(message))
    }

    /// EIP-712 typed-data signature over `(domain_separator, struct_hash)`
    /// — `eip712_digest` then `sign_raw_digest`.
    pub fn sign_eip712_digest(&self, domain_separator: [u8; 32], struct_hash: [u8; 32]) -> [u8; SIGNATURE_LEN] {
        self.sign_raw_digest(eip712_digest(domain_separator, struct_hash))
    }
}

/// Ethereum `ecrecover`: recovers the signer's address from a 65-byte
/// `(r, s, v)` signature over `digest` — the round trip this module's
/// `ecrecover_round_trips_every_signing_mode` test checks against every
/// `PersonaSigningKey` signing mode above.
pub fn ecrecover_address(
    digest: [u8; DIGEST_LEN],
    signature: &[u8; SIGNATURE_LEN],
) -> Result<Address, MetalexSignerError> {
    let sig = Signature::from_slice(&signature[..64]).map_err(|e| MetalexSignerError(format!("malformed (r, s): {e}")))?;
    let v = signature[64];
    if v != 27 && v != 28 {
        return Err(MetalexSignerError(format!("recovery id out of Ethereum range: {v}")));
    }
    let recovery_id =
        RecoveryId::from_byte(v - 27).ok_or_else(|| MetalexSignerError("invalid recovery id".to_string()))?;
    let verifying_key = VerifyingKey::recover_from_prehash(&digest, &sig, recovery_id)
        .map_err(|e| MetalexSignerError(format!("ecrecover failed: {e}")))?;
    Ok(address_from_verifying_key(&verifying_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr;

    const PRIVATE_KEY_ONE: [u8; 32] = {
        let mut k = [0u8; 32];
        k[31] = 1;
        k
    };
    const EXPECTED_ADDRESS: &str = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

    fn persona_key_one() -> PersonaSigningKey {
        PersonaSigningKey::from_key_material(Zeroizing::new(PRIVATE_KEY_ONE)).expect("valid scalar")
    }

    fn hex32(s: &str) -> [u8; 32] {
        crate::hex::decode(s).expect("valid hex").try_into().expect("32 bytes")
    }

    fn hex65(s: &str) -> [u8; 65] {
        crate::hex::decode(s).expect("valid hex").try_into().expect("65 bytes")
    }

    #[test]
    fn address_matches_cast_known_answer_vector_for_private_key_one() {
        let key = persona_key_one();
        assert_eq!(key.address, Address::from_str(EXPECTED_ADDRESS).expect("valid address"));
    }

    // Ground truth: `D=$(cast keccak "metalex-known-answer-vector"); cast
    // wallet sign --no-hash --private-key 0x0...1 "$D"`.
    #[test]
    fn sign_raw_digest_matches_cast_known_answer_vector() {
        let digest = hex32("40f91c8f663c0eb6f4a779316b4bbb86dfb053780d952230d1128f442c28f254");
        let sig = persona_key_one().sign_raw_digest(digest);
        assert_eq!(
            sig,
            hex65(
                "f7c737e1524d919810d2ab34f67874880a6038e578b96c9ba74bc11d50114fb8\
                 7afd4a7965eb7b6d4ec8f19cf190ba08756a82805bfe07ac0af56a70d9f571ee1b"
            )
        );
    }

    // Ground truth: `cast wallet sign --private-key 0x0...1 "hello metalex"`.
    #[test]
    fn sign_eip191_personal_matches_cast_known_answer_vector() {
        let sig = persona_key_one().sign_eip191_personal(b"hello metalex");
        assert_eq!(
            sig,
            hex65(
                "aa47e5eddf92476fb0e568b807d6e1b0ace0155c9bdef7a911abffdc1fcabd6f\
                 0127b34929582b1727380a2d7646a536f53bcde9bbe76c42ccbee9fb24888f801b"
            )
        );
    }

    // Ground truth: `DOMAIN=$(cast keccak "metalex-domain");
    // STRUCT=$(cast keccak "metalex-struct");
    // DIGEST=$(cast keccak "0x1901${DOMAIN#0x}${STRUCT#0x}");
    // cast wallet sign --no-hash --private-key 0x0...1 "$DIGEST"`.
    #[test]
    fn sign_eip712_digest_matches_cast_known_answer_vector() {
        let domain = hex32("8495345b10b1dafadcb5217cb645b70171780416e9f8780c8edf57e02241dc4b");
        let struct_hash = hex32("f5a9c3c474209e6e881d3133aca70b09f8f9ff9f4330fc9e6524895f7edcd632");
        let sig = persona_key_one().sign_eip712_digest(domain, struct_hash);
        assert_eq!(
            sig,
            hex65(
                "64e6f9be8e70d3e559d62b25db3014bef9f769addfaa1e72edd4bb9dab70b911\
                 2f196fec20ae64e3dc42d27110a3eacae120443d9346b441a8cc1da9ba545d851c"
            )
        );
    }

    #[test]
    fn ecrecover_round_trips_every_signing_mode() {
        let key = persona_key_one();

        let raw_digest = hex32("40f91c8f663c0eb6f4a779316b4bbb86dfb053780d952230d1128f442c28f254");
        let raw_sig = key.sign_raw_digest(raw_digest);
        assert_eq!(ecrecover_address(raw_digest, &raw_sig).expect("recovers"), key.address);

        let message: &[u8] = b"hello metalex";
        let eip191_sig = key.sign_eip191_personal(message);
        assert_eq!(ecrecover_address(eip191_digest(message), &eip191_sig).expect("recovers"), key.address);

        let domain = [0x11u8; 32];
        let struct_hash = [0x22u8; 32];
        let eip712_sig = key.sign_eip712_digest(domain, struct_hash);
        assert_eq!(
            ecrecover_address(eip712_digest(domain, struct_hash), &eip712_sig).expect("recovers"),
            key.address
        );
    }

    #[test]
    fn ecrecover_rejects_out_of_range_recovery_id() {
        let digest = [0u8; 32];
        let mut sig = [0u8; 65];
        sig[64] = 2;
        assert!(ecrecover_address(digest, &sig).is_err());
    }
}
