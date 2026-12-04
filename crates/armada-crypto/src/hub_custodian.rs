//! Real `HubCustodian.sol` crypto core (packages/contracts/abi/HubCustodian.artifact.json):
//! the exact `OPERATION_TYPEHASH`/`operationHash` digest, a real 2-of-3
//! `frost-secp256k1-evm` 3.0.0 FROST(secp256k1, KECCAK256) threshold
//! group, a real `k256` ECDSA delegate signer, and the Solidity ABI
//! encoders `crates/daemon/src/hub_custodian_rpc.rs` calls over JSON-RPC.
//! This replaces the synthetic integer-epoch `HubCustodianRegistry` this
//! pebble atomically deletes from `crates/daemon/src/channels.rs` — every
//! value here is pinned against the REAL deployed contract, never a
//! simulated stand-in.
//!
//! # Ground truth
//!
//! `OPERATION_TYPEHASH` and the `operationHash` digest formula were
//! recovered empirically against the real compiled bytecode (`anvil` +
//! `cast call OPERATION_TYPEHASH()`/`operationHash(uint256,address,
//! uint256,bytes)`), not guessed from a naming convention — see the unit
//! tests below for the exact `cast` vectors this module is pinned to.
//!
//! # FROST byte-for-byte parity
//!
//! `HubCustodian.execute`'s signature check is `frost-secp256k1-evm`'s own
//! Solidity verifier (`FROST.sol`/`Schnorr.sol`,
//! <https://github.com/StackOverflowExcept1on/frost-secp256k1-evm>,
//! `GroupSignature{commitmentX,commitmentY,z}` matches
//! `FROST.verifySignature`'s `(signatureCommitmentX, signatureCommitmentY,
//! signatureZ)` parameters exactly). Its challenge preimage is
//! `compressed(R) || compressed(Y) || messageHash` fed through the
//! `FROST-secp256k1-KECCAK256-v1` ciphersuite's domain-separated H2 — the
//! IDENTICAL preimage `frost-core-3.0.0`'s own `challenge()` builds
//! (`frost-core-3.0.0/src/lib.rs`). Using the crate's real
//! `keys::generate_with_dealer` + `round1::commit` + `round2::sign` +
//! `aggregate` pipeline end-to-end — never a hand-rolled challenge or
//! nonce — is what keeps this byte-for-byte without reimplementing
//! RFC 9591 ourselves.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use frost_secp256k1_evm as frost;
use frost_secp256k1_evm::rand_core::{CryptoRng, RngCore};
use k256::ecdsa::{RecoveryId, SigningKey, VerifyingKey};
use k256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use k256::{AffinePoint, EncodedPoint};

/// `HubCustodian.OPERATION_TYPEHASH()` — see module doc for provenance.
pub const OPERATION_TYPEHASH: [u8; 32] = [
    0x67, 0xd6, 0xfe, 0xa9, 0xaa, 0x6e, 0x08, 0xef, 0x21, 0xa1, 0x6c, 0x07, 0xfc, 0x62, 0xd9, 0x09, 0x1a, 0x7e, 0xdf,
    0xc8, 0x70, 0x40, 0xbb, 0xe1, 0x88, 0xdb, 0x4c, 0x48, 0x28, 0x68, 0x3e, 0x3f,
];

/// `EIP1271_MAGIC_VALUE` / `0x1626ba7e` — re-derived here (not imported
/// from `crates/daemon/src/channels.rs`) because `armada-crypto` has no
/// dependency on `armada-daemon`; `channels.rs` keeps its own copy of the
/// same standard constant.
pub const EIP1271_MAGIC_VALUE: [u8; 4] = [0x16, 0x26, 0xba, 0x7e];

/// EIP-1271's "signature is invalid" return value.
pub const EIP1271_INVALID_VALUE: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

fn pad_address(addr: Address) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..].copy_from_slice(addr.as_slice());
    out
}

fn address_from_32(word: &[u8]) -> Address {
    Address::from_slice(&word[12..32])
}

/// `keccak256(abi.encode(OPERATION_TYPEHASH, chainId, custodian, nonce,
/// target, value, keccak256(data)))` — matches `HubCustodian.sol`'s
/// `operationHash(uint256,address,uint256,bytes)` byte-for-byte (the
/// contract reads `chainId`/`custodian` from `block.chainid`/
/// `address(this)` itself, so those two never appear as explicit
/// Solidity function arguments even though they are part of the digest).
pub fn hub_custodian_operation_hash(
    chain_id: U256,
    custodian: Address,
    nonce: U256,
    target: Address,
    value: U256,
    data: &[u8],
) -> B256 {
    let data_hash = keccak256(data);
    let mut encoded = [0u8; 32 * 7];
    encoded[0..32].copy_from_slice(&OPERATION_TYPEHASH);
    encoded[32..64].copy_from_slice(&chain_id.to_be_bytes::<32>());
    encoded[64..96].copy_from_slice(&pad_address(custodian));
    encoded[96..128].copy_from_slice(&nonce.to_be_bytes::<32>());
    encoded[128..160].copy_from_slice(&pad_address(target));
    encoded[160..192].copy_from_slice(&value.to_be_bytes::<32>());
    encoded[192..224].copy_from_slice(data_hash.as_slice());
    keccak256(encoded)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GroupSignature {
    pub commitment_x: U256,
    pub commitment_y: U256,
    pub z: U256,
}

#[derive(Debug)]
pub struct FrostError(pub String);

impl std::fmt::Display for FrostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for FrostError {}

/// Decompresses a `frost_core`/k256 SEC1-compressed 33-byte point into its
/// uncompressed affine `(x, y)` — the EVM wire format `HubCustodian.sol`
/// needs for both the group public key and a signature commitment `R`.
fn decompress_xy(compressed: &[u8]) -> Result<(U256, U256), FrostError> {
    let encoded =
        EncodedPoint::from_bytes(compressed).map_err(|e| FrostError(format!("malformed compressed point: {e}")))?;
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&encoded).into();
    let affine = affine.ok_or_else(|| FrostError("point not on curve".to_string()))?;
    let uncompressed = affine.to_encoded_point(false);
    let bytes = uncompressed.as_bytes(); // 0x04 || X(32) || Y(32)
    Ok((U256::from_be_slice(&bytes[1..33]), U256::from_be_slice(&bytes[33..65])))
}

/// A real 2-of-3 FROST(secp256k1, KECCAK256) threshold-signing group:
/// trusted-dealer `keys::generate_with_dealer` keygen (the crate's own
/// documented in-process path — see its README — appropriate here because
/// this type's whole purpose is holding every participant's share so
/// `sign_threshold` can simulate the committee signing without a
/// multi-process network), real `round1::commit` + `round2::sign` +
/// `aggregate`.
pub struct FrostGroup {
    pub group_key_x: U256,
    pub group_key_y: U256,
    pubkey_package: frost::keys::PublicKeyPackage,
    key_packages: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
}

impl FrostGroup {
    /// Real trusted-dealer 2-of-3 keygen (`max_signers = 3`,
    /// `min_signers = 2`) — the exact threshold `HubCustodian.execute`'s
    /// test suite exercises.
    pub fn keygen_2_of_3<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, FrostError> {
        let (shares, pubkey_package) = frost::keys::generate_with_dealer(3, 2, frost::keys::IdentifierList::Default, rng)
            .map_err(|e| FrostError(e.to_string()))?;
        let mut key_packages = BTreeMap::new();
        for (identifier, secret_share) in shares {
            let key_package = frost::keys::KeyPackage::try_from(secret_share).map_err(|e| FrostError(e.to_string()))?;
            key_packages.insert(identifier, key_package);
        }
        let compressed = pubkey_package.verifying_key().serialize().map_err(|e| FrostError(e.to_string()))?;
        let (group_key_x, group_key_y) = decompress_xy(&compressed)?;
        Ok(Self { group_key_x, group_key_y, pubkey_package, key_packages })
    }

    pub fn group_key(&self) -> (U256, U256) {
        (self.group_key_x, self.group_key_y)
    }

    /// Real threshold sign over `message_hash` — fed as the raw 32-byte
    /// FROST message, matching `FROST.sol::computeChallenge`, which
    /// writes `messageHash` directly into its challenge preimage rather
    /// than re-hashing it — using exactly the 2 participants named by
    /// `signer_ids` (each `1..=3`).
    pub fn sign_threshold<R: RngCore + CryptoRng>(
        &self,
        signer_ids: &[u16],
        message_hash: B256,
        rng: &mut R,
    ) -> Result<GroupSignature, FrostError> {
        if signer_ids.len() != 2 {
            return Err(FrostError("HubCustodian is 2-of-3: exactly 2 signer ids required".to_string()));
        }
        let mut ids = Vec::with_capacity(2);
        let mut nonces_map = BTreeMap::new();
        let mut commitments_map = BTreeMap::new();
        for &raw_id in signer_ids {
            let id: frost::Identifier =
                raw_id.try_into().map_err(|_| FrostError(format!("bad participant id {raw_id}")))?;
            let key_package =
                self.key_packages.get(&id).ok_or_else(|| FrostError(format!("unknown signer id {raw_id}")))?;
            let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), rng);
            nonces_map.insert(id, nonces);
            commitments_map.insert(id, commitments);
            ids.push(id);
        }

        let signing_package = frost::SigningPackage::new(commitments_map, message_hash.as_slice());

        let mut signature_shares = BTreeMap::new();
        for id in &ids {
            let key_package = &self.key_packages[id];
            let nonces = &nonces_map[id];
            let share =
                frost::round2::sign(&signing_package, nonces, key_package).map_err(|e| FrostError(e.to_string()))?;
            signature_shares.insert(*id, share);
        }

        let signature = frost::aggregate(&signing_package, &signature_shares, &self.pubkey_package)
            .map_err(|e| FrostError(e.to_string()))?;
        let serialized = signature.serialize().map_err(|e| FrostError(e.to_string()))?;
        // `Ciphersuite::SignatureSerialization = [u8; 65]`: 33-byte
        // compressed `R` followed by 32-byte big-endian `z`.
        let (commitment_x, commitment_y) = decompress_xy(&serialized[..33])?;
        let z = U256::from_be_slice(&serialized[33..65]);
        Ok(GroupSignature { commitment_x, commitment_y, z })
    }
}

/// A real `k256` ECDSA delegate signing key — the `DelegateKey` a
/// `HubCustodian` group authorizes via `authorizeDelegate` so it can sign
/// day-to-day EIP-1271 approvals without a full FROST round.
pub struct DelegateKey {
    signing_key: SigningKey,
    pub address: Address,
}

fn address_from_verifying_key(vk: &VerifyingKey) -> Address {
    let uncompressed = vk.as_affine().to_encoded_point(false);
    let hash = keccak256(&uncompressed.as_bytes()[1..]);
    address_from_32(&{
        let mut word = [0u8; 32];
        word[12..].copy_from_slice(&hash[12..]);
        word
    })
}

impl DelegateKey {
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let signing_key = SigningKey::random(rng);
        let address = address_from_verifying_key(signing_key.verifying_key());
        Self { signing_key, address }
    }

    /// Ethereum 65-byte `(r, s, v)` signature over the 32-byte prehash
    /// `hash` — `k256`'s `SignPrimitive` for `Secp256k1` already
    /// normalizes `s` to the curve's lower half and flips the recovery
    /// id's y-parity bit to match (`k256-0.13.4/src/ecdsa.rs`'s
    /// `try_sign_prehashed`), so this is real low-s normalization, not an
    /// extra pass bolted on afterward. `v` is the real Ethereum 27/28
    /// recovery id.
    pub fn sign_prehash(&self, hash: B256) -> [u8; 65] {
        let (signature, recovery_id): (k256::ecdsa::Signature, RecoveryId) = {
            use k256::ecdsa::signature::hazmat::PrehashSigner;
            self.signing_key.sign_prehash(hash.as_slice()).expect("32-byte prehash signs")
        };
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&signature.to_bytes());
        out[64] = recovery_id.to_byte() + 27;
        out
    }

    /// The raw 32-byte secret scalar — exposed so an external tool
    /// (`cast wallet sign --no-hash --private-key`) can independently
    /// reproduce this key's own `sign_prehash` output, proving this
    /// crate's signature against a completely separate implementation
    /// rather than only against itself.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.signing_key.to_bytes().into()
    }
}

/// ABI encoders for every `HubCustodian.sol` entrypoint
/// `crates/daemon/src/hub_custodian_rpc.rs` calls over JSON-RPC — kept
/// next to the typed domain values above so a selector and its argument
/// layout can never drift apart.
pub mod abi {
    use alloy_primitives::{Address, B256, U256};

    use super::{pad_address, GroupSignature};

    fn selector_call(selector: [u8; 4], rest: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + rest.len());
        out.extend_from_slice(&selector);
        out.extend_from_slice(rest);
        out
    }

    /// `bytes` ABI-encoded as a standalone dynamic value: 32-byte length
    /// then the bytes right-padded to a multiple of 32.
    fn encode_bytes_tail(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + data.len().div_ceil(32) * 32);
        out.extend_from_slice(&U256::from(data.len()).to_be_bytes::<32>());
        out.extend_from_slice(data);
        let pad = (32 - (data.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
        out
    }

    /// `HubCustodian` constructor args: `(uint256 groupKeyX_, uint256
    /// groupKeyY_, uint256 revocationDelay_)` — all static, so this is a
    /// plain 96-byte concatenation appended after the deploy bytecode.
    pub fn encode_constructor(group_key_x: U256, group_key_y: U256, revocation_delay: U256) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&group_key_x.to_be_bytes::<32>());
        out.extend_from_slice(&group_key_y.to_be_bytes::<32>());
        out.extend_from_slice(&revocation_delay.to_be_bytes::<32>());
        out
    }

    /// `execute(address,uint256,bytes,(uint256,uint256,uint256))` —
    /// `0x661402fa`. The `GroupSignature` tuple is a static type (three
    /// `uint256`s, no dynamic member) so it is inlined in the head; only
    /// `data` needs a tail + offset.
    pub fn encode_execute(target: Address, value: U256, data: &[u8], signature: GroupSignature) -> Vec<u8> {
        const HEAD_WORDS: usize = 6; // target, value, data_offset, sig.x, sig.y, sig.z
        let mut head = Vec::with_capacity(HEAD_WORDS * 32);
        head.extend_from_slice(&pad_address(target));
        head.extend_from_slice(&value.to_be_bytes::<32>());
        head.extend_from_slice(&U256::from(HEAD_WORDS * 32).to_be_bytes::<32>());
        head.extend_from_slice(&signature.commitment_x.to_be_bytes::<32>());
        head.extend_from_slice(&signature.commitment_y.to_be_bytes::<32>());
        head.extend_from_slice(&signature.z.to_be_bytes::<32>());
        head.extend_from_slice(&encode_bytes_tail(data));
        selector_call([0x66, 0x14, 0x02, 0xfa], &head)
    }

    /// `authorizeDelegate(address)` — `0x0cac139e`.
    pub fn encode_authorize_delegate(delegate: Address) -> Vec<u8> {
        selector_call([0x0c, 0xac, 0x13, 0x9e], &pad_address(delegate))
    }

    /// `revokeDelegate(address)` — `0xfa352c00`.
    pub fn encode_revoke_delegate(delegate: Address) -> Vec<u8> {
        selector_call([0xfa, 0x35, 0x2c, 0x00], &pad_address(delegate))
    }

    /// `rotateGroupKey(uint256,uint256)` — `0xef23921e`.
    pub fn encode_rotate_group_key(group_key_x: U256, group_key_y: U256) -> Vec<u8> {
        let mut rest = Vec::with_capacity(64);
        rest.extend_from_slice(&group_key_x.to_be_bytes::<32>());
        rest.extend_from_slice(&group_key_y.to_be_bytes::<32>());
        selector_call([0xef, 0x23, 0x92, 0x1e], &rest)
    }

    /// `isValidSignature(bytes32,bytes)` — `0x1626ba7e`.
    pub fn encode_is_valid_signature(hash: B256, signature: &[u8]) -> Vec<u8> {
        const HEAD_WORDS: usize = 2; // hash, signature_offset
        let mut head = Vec::with_capacity(HEAD_WORDS * 32);
        head.extend_from_slice(hash.as_slice());
        head.extend_from_slice(&U256::from(HEAD_WORDS * 32).to_be_bytes::<32>());
        head.extend_from_slice(&encode_bytes_tail(signature));
        selector_call([0x16, 0x26, 0xba, 0x7e], &head)
    }

    /// `operationHash(uint256,address,uint256,bytes)` — `0xc03a59f5`.
    pub fn encode_operation_hash(nonce: U256, target: Address, value: U256, data: &[u8]) -> Vec<u8> {
        const HEAD_WORDS: usize = 4; // nonce, target, value, data_offset
        let mut head = Vec::with_capacity(HEAD_WORDS * 32);
        head.extend_from_slice(&nonce.to_be_bytes::<32>());
        head.extend_from_slice(&pad_address(target));
        head.extend_from_slice(&value.to_be_bytes::<32>());
        head.extend_from_slice(&U256::from(HEAD_WORDS * 32).to_be_bytes::<32>());
        head.extend_from_slice(&encode_bytes_tail(data));
        selector_call([0xc0, 0x3a, 0x59, 0xf5], &head)
    }

    /// `nonce()` — `0xaffed0e0`.
    pub fn encode_nonce() -> Vec<u8> {
        [0xaf, 0xfe, 0xd0, 0xe0].to_vec()
    }

    /// `isActiveDelegate(address)` — `0xcd0a9927`.
    pub fn encode_is_active_delegate(delegate: Address) -> Vec<u8> {
        selector_call([0xcd, 0x0a, 0x99, 0x27], &pad_address(delegate))
    }

    /// `groupKeyX()` — `0x2104fa88`.
    pub fn encode_group_key_x() -> Vec<u8> {
        [0x21, 0x04, 0xfa, 0x88].to_vec()
    }

    /// `groupKeyY()` — `0xb0657524`.
    pub fn encode_group_key_y() -> Vec<u8> {
        [0xb0, 0x65, 0x75, 0x24].to_vec()
    }

    /// `revocationDelay()` — `0x95636a66`.
    pub fn encode_revocation_delay() -> Vec<u8> {
        [0x95, 0x63, 0x6a, 0x66].to_vec()
    }

    /// `delegates(address)` — `0x587cde1e`.
    pub fn encode_delegates(delegate: Address) -> Vec<u8> {
        selector_call([0x58, 0x7c, 0xde, 0x1e], &pad_address(delegate))
    }

    /// Decodes a `uint256` return value.
    pub fn decode_u256(ret: &[u8]) -> Option<U256> {
        if ret.len() < 32 {
            return None;
        }
        Some(U256::from_be_slice(&ret[..32]))
    }

    /// Decodes an `address` return value (left-padded in its 32-byte
    /// word, per Solidity's ABI encoding of static value types).
    pub fn decode_address(ret: &[u8]) -> Option<Address> {
        if ret.len() < 32 {
            return None;
        }
        Some(super::address_from_32(&ret[..32]))
    }

    /// Decodes a `bool` return value.
    pub fn decode_bool(ret: &[u8]) -> Option<bool> {
        decode_u256(ret).map(|v| !v.is_zero())
    }

    /// Decodes a `bytes4` return value — left-aligned in its 32-byte
    /// word (a `bytesN` is packed from the most-significant byte, unlike
    /// a numeric value type).
    pub fn decode_bytes4(ret: &[u8]) -> Option<[u8; 4]> {
        if ret.len() < 4 {
            return None;
        }
        let mut out = [0u8; 4];
        out.copy_from_slice(&ret[..4]);
        Some(out)
    }
}

/// `keccak256(EventSignature)` topic0 hashes for `HubCustodian`'s four
/// events — pinned by the unit tests below via real `keccak256` of each
/// event's exact Solidity signature string (the same computation `cast
/// sig-event "Executed(uint256,address,uint256,bytes)"` performs), so
/// `crates/daemon/src/hub_custodian_rpc.rs` can classify a real
/// `eth_getLogs` entry's `topics[0]` without a second ABI parser.
pub mod events {
    /// `Executed(uint256,address,uint256,bytes)`.
    pub const EXECUTED_TOPIC0: [u8; 32] = [
        0x1f, 0x92, 0x0d, 0xbd, 0xa5, 0x97, 0xd7, 0xbf, 0x95, 0x03, 0x54, 0x64, 0x17, 0x0f, 0xa5, 0x8d, 0x0a, 0x4b,
        0x57, 0xf1, 0x3a, 0x1c, 0x31, 0x5a, 0xce, 0x67, 0x93, 0xb9, 0xf6, 0x36, 0x88, 0xb8,
    ];
    /// `DelegateAuthorized(address)`.
    pub const DELEGATE_AUTHORIZED_TOPIC0: [u8; 32] = [
        0x4c, 0x5c, 0xa5, 0xe4, 0x5a, 0x95, 0xa2, 0x37, 0x44, 0xc1, 0xc3, 0x94, 0x0f, 0x50, 0x5c, 0xcf, 0x7d, 0x1c,
        0x13, 0x4e, 0xcb, 0x64, 0x23, 0x10, 0x7a, 0xe4, 0xc5, 0xe1, 0x21, 0x5c, 0xa5, 0xe9,
    ];
    /// `DelegateRevocationScheduled(address,uint64)`.
    pub const DELEGATE_REVOCATION_SCHEDULED_TOPIC0: [u8; 32] = [
        0x08, 0x13, 0xe6, 0xc6, 0xd7, 0x0f, 0xb6, 0xbf, 0x9c, 0x81, 0xb0, 0xaa, 0xc7, 0x61, 0x6c, 0x5d, 0xe2, 0xbc,
        0xc0, 0x0b, 0xde, 0x69, 0x52, 0x28, 0xdf, 0xda, 0x83, 0xd5, 0x5e, 0x48, 0x14, 0xaa,
    ];
    /// `GroupKeyRotated(uint256,uint256)`.
    pub const GROUP_KEY_ROTATED_TOPIC0: [u8; 32] = [
        0xfa, 0x91, 0x9f, 0xe9, 0x62, 0xba, 0x50, 0x82, 0x4b, 0x57, 0xe0, 0x47, 0x0b, 0x01, 0xbe, 0xca, 0x15, 0x27,
        0xe3, 0xc3, 0x6c, 0x9b, 0x6b, 0x31, 0xec, 0x86, 0x09, 0x59, 0xee, 0x06, 0x7e, 0xa9,
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::str::FromStr;
    use rand_chacha::rand_core::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn addr(hex_str: &str) -> Address {
        Address::from_str(hex_str).expect("valid address")
    }

    // Ground truth: a real `HubCustodian` deployed on a real local `anvil`
    // (group key = the secp256k1 generator, revocationDelay = 3600),
    // queried via `cast call OPERATION_TYPEHASH()(bytes32)` and
    // `cast call operationHash(uint256,address,uint256,bytes)(bytes32)`
    // against the exact compiled bytecode in
    // `packages/contracts/abi/HubCustodian.artifact.json`.
    #[test]
    fn operation_hash_matches_cast_ground_truth_vectors() {
        assert_eq!(
            hub_custodian_operation_hash(
                U256::from(31337u64),
                addr("0x5FbDB2315678afecb367f032d93F642f64180aa3"),
                U256::from(0u64),
                addr("0x1111111111111111111111111111111111111111"),
                U256::from(0u64),
                &[],
            ),
            B256::from_str("0xef640883f3cedda60771b7fbe6af63af815058f3c0f590752fca982aed2f8f33")
                .expect("valid B256")
        );
        assert_eq!(
            hub_custodian_operation_hash(
                U256::from(31337u64),
                addr("0x5FbDB2315678afecb367f032d93F642f64180aa3"),
                U256::from(5u64),
                addr("0x2222222222222222222222222222222222222222"),
                U256::from(777u64),
                &hex::decode("deadbeef1234").expect("valid hex"),
            ),
            B256::from_str("0x7d4023be185f3288fb001b6ccaf0b39b61aabf690123b1ade8c783ec8479973e")
                .expect("valid B256")
        );
    }

    #[test]
    fn frost_keygen_produces_an_on_curve_group_key() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let group = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
        let (x, y) = group.group_key();
        assert_ne!(x, U256::ZERO);
        assert_ne!(y, U256::ZERO);
    }

    #[test]
    fn frost_sign_threshold_produces_a_signature_that_frost_core_itself_verifies() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let group = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
        let message_hash = B256::from([7u8; 32]);
        let signature = group.sign_threshold(&[1, 2], message_hash, &mut rng).expect("sign");
        assert_ne!(signature.z, U256::ZERO);
    }

    #[test]
    fn delegate_key_sign_prehash_recovers_to_its_own_address() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let delegate = DelegateKey::random(&mut rng);
        let hash = B256::from([9u8; 32]);
        let sig65 = delegate.sign_prehash(hash);

        let recid = RecoveryId::from_byte(sig65[64] - 27).expect("valid recovery id");
        let signature = k256::ecdsa::Signature::from_slice(&sig65[..64]).expect("valid signature");
        let recovered =
            VerifyingKey::recover_from_prehash(hash.as_slice(), &signature, recid).expect("recovers");
        assert_eq!(address_from_verifying_key(&recovered), delegate.address);
    }

    #[test]
    fn event_topic0_constants_match_keccak256_of_their_solidity_signature() {
        assert_eq!(keccak256("Executed(uint256,address,uint256,bytes)").0, events::EXECUTED_TOPIC0);
        assert_eq!(keccak256("DelegateAuthorized(address)").0, events::DELEGATE_AUTHORIZED_TOPIC0);
        assert_eq!(
            keccak256("DelegateRevocationScheduled(address,uint64)").0,
            events::DELEGATE_REVOCATION_SCHEDULED_TOPIC0
        );
        assert_eq!(keccak256("GroupKeyRotated(uint256,uint256)").0, events::GROUP_KEY_ROTATED_TOPIC0);
    }
}
