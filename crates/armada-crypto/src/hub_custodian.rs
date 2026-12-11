//! Real `HubCustodian.sol` crypto core (packages/contracts/abi/HubCustodian.artifact.json):
//! the exact `OPERATION_TYPEHASH`/`operationHash` digest, a real 2-of-3
//! `frost-secp256k1-evm` 3.0.0 FROST(secp256k1, KECCAK256) threshold
//! group, and the Solidity ABI encoders
//! `crates/daemon/src/hub_custodian_rpc.rs` calls over JSON-RPC. This
//! replaces the synthetic integer-epoch `HubCustodianRegistry` this
//! pebble atomically deletes from `crates/daemon/src/channels.rs` — every
//! value here is pinned against the REAL deployed contract, never a
//! simulated stand-in. Pebble arc-b15 atomically deleted this crate's
//! `DelegateKey` ECDSA signer and every delegate-management ABI encoder
//! (`authorizeDelegate`/`revokeDelegate`/`isActiveDelegate`): HubCustodian
//! authorization from this workspace is FROST-only — `execute()`'s own
//! threshold signature check (below) is the one authorization path this
//! crate still constructs or manages.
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
//!
//! # Charter cutover and external library linking
//!
//! `HubCustodian.artifact.json` is now the real Charter-emitted,
//! Blanc-verified `HubCustodianSol` (`AFDudley/armada-laconic-mono`
//! `41e48d1fc1`), not the legacy Opus `HubCustodian.sol`
//! (`AFDudley/armada-nitro`) this crate originally pinned against: ZERO
//! delegate ECDSA, ZERO `revocationDelay` — `encode_constructor` below
//! takes only `(groupKeyX, groupKeyY)`. `execute`'s FROST check there
//! is an externally-linked `library FROST` (`public`, not `internal`,
//! visibility ⇒ `DELEGATECALL` through a deployed copy, never inlined):
//! `LinkReference`/`link_library` below splice a deployed
//! `FROSTExternal` (`packages/contracts/abi/FROSTExternal.artifact.json`,
//! `AFDudley/armada-nitro` `92119ea2`) address into the unlinked
//! bytecode's placeholder(s) — `crates/daemon/src/hub_custodian_rpc.rs`'s
//! `deploy_hub_custodian` is the one place this crate's pure core and
//! that crate's real JSON-RPC shell meet to do it.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, B256, U256};
use frost_secp256k1_evm as frost;
use frost_secp256k1_evm::rand_core::{CryptoRng, RngCore};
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

/// One Solidity `linkReferences` placeholder slot inside an unlinked
/// creation/deployed bytecode hex blob: a byte offset + length (always
/// 20, an address) solc leaves unresolved for an externally-linked
/// library (a `public`, not `internal`, library function compiles to a
/// `DELEGATECALL` through a deployed copy of the library, never
/// inlined — see the module doc's "FROST byte-for-byte parity"
/// section). The placeholder bytes themselves are the literal ASCII
/// `__$<keccak hash>$__` marker text, NOT valid hex, so a caller must
/// link every reference here before `hex::decode`ing the bytecode at
/// all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkReference {
    pub start: usize,
    pub length: usize,
}

/// Splices `address`'s 20 bytes (hex-encoded) into every placeholder in
/// `bytecode_hex` — a pure string transform, no I/O. Used to link a
/// deployed `FROSTExternal` library address into
/// `HubCustodian.artifact.json`'s unlinked `bytecode` before deployment
/// (`crates/daemon/src/hub_custodian_rpc.rs::deploy_hub_custodian`).
/// Panics if a placeholder's `start`/`length` falls outside
/// `bytecode_hex` — both artifacts are build-time pinned, compiled
/// data, so an out-of-range reference is a defect in this workspace's
/// own compiled output, never untrusted input.
pub fn link_library(bytecode_hex: &str, placeholders: &[LinkReference], address: Address) -> String {
    let (prefix, body) = match bytecode_hex.strip_prefix("0x") {
        Some(rest) => ("0x", rest),
        None => ("", bytecode_hex),
    };
    let mut chars: Vec<char> = body.chars().collect();
    let addr_hex = hex::encode(address.as_slice());
    let addr_chars: Vec<char> = addr_hex.chars().collect();
    for p in placeholders {
        let start_char = p.start * 2;
        let length_char = p.length * 2;
        chars[start_char..start_char + length_char].clone_from_slice(&addr_chars);
    }
    format!("{prefix}{}", chars.into_iter().collect::<String>())
}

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

impl GroupSignature {
    /// ABI-encodes this signature as the exact 96-byte `HubCustodianSol.isValidSignature`
    /// payload (`commitment_x || commitment_y || z`, big-endian 32-byte words).
    pub fn encode_eip1271_raw(&self) -> [u8; 96] {
        let mut out = [0u8; 96];
        out[0..32].copy_from_slice(&self.commitment_x.to_be_bytes::<32>());
        out[32..64].copy_from_slice(&self.commitment_y.to_be_bytes::<32>());
        out[64..96].copy_from_slice(&self.z.to_be_bytes::<32>());
        out
    }

    /// Decodes a 96-byte `HubCustodianSol.isValidSignature` payload back into a
    /// typed `GroupSignature`. Fails closed on any length other than 96 bytes.
    pub fn decode_eip1271_raw(bytes: &[u8]) -> Result<Self, FrostError> {
        if bytes.len() != 96 {
            return Err(FrostError(format!("expected 96-byte EIP-1271 FROST signature, got {} bytes", bytes.len())));
        }
        Ok(Self {
            commitment_x: U256::from_be_slice(&bytes[0..32]),
            commitment_y: U256::from_be_slice(&bytes[32..64]),
            z: U256::from_be_slice(&bytes[64..96]),
        })
    }
}

/// Fresh 32-byte CSPRNG seed for `ChaCha20Rng` FROST signing rounds — isolated
/// here (mirroring `backup::random_salt_and_nonce`) so `FrostGroup`'s own signing
/// routines stay deterministic over caller-supplied RNGs while the daemon never
/// reuses a FROST nonce.
pub fn random_frost_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    aes_gcm::aead::OsRng.fill_bytes(&mut seed);
    seed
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

/// Compresses an uncompressed secp256k1 affine `(x, y)` point into its 33-byte
/// SEC1 compressed representation, failing closed if `(x, y)` is not on the curve.
fn compress_xy(x: U256, y: U256) -> Result<[u8; 33], FrostError> {
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&x.to_be_bytes::<32>());
    uncompressed[33..65].copy_from_slice(&y.to_be_bytes::<32>());
    let encoded = EncodedPoint::from_bytes(uncompressed)
        .map_err(|e| FrostError(format!("malformed uncompressed point: {e}")))?;
    let affine: Option<AffinePoint> = AffinePoint::from_encoded_point(&encoded).into();
    let affine = affine.ok_or_else(|| FrostError("point not on secp256k1 curve".to_string()))?;
    let compressed = affine.to_encoded_point(true);
    let bytes = compressed.as_bytes();
    <[u8; 33]>::try_from(bytes).map_err(|_| FrostError(format!("unexpected compressed point length {}", bytes.len())))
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

    /// Reconstructs a threshold-signing `FrostGroup` from `frost-signer`-format
    /// serialized `KeyPackage` hex strings (with optional `0x` prefix — the exact
    /// `"key_package"` field written to `/env/share-1`, `/env/share-2`, ... by
    /// `armada-nitro/tools/frost-signer`). Fails closed on invalid hex, malformed
    /// packages, duplicate participant identifiers, mismatched group verifying keys
    /// or thresholds, or fewer than `min_signers` loaded shares.
    pub fn from_serialized_key_packages(hex_packages: &[&str]) -> Result<Self, FrostError> {
        if hex_packages.is_empty() {
            return Err(FrostError("at least min_signers FROST key packages are required".to_string()));
        }
        let mut key_packages = BTreeMap::new();
        let mut expected_vk: Option<frost::VerifyingKey> = None;
        let mut expected_min: Option<u16> = None;
        for (idx, raw) in hex_packages.iter().enumerate() {
            let trimmed = raw.trim();
            let hex_body = trimmed.strip_prefix("0x").unwrap_or(trimmed);
            let bytes =
                hex::decode(hex_body).map_err(|e| FrostError(format!("FROST key_package[{idx}]: invalid hex: {e}")))?;
            let kp = frost::keys::KeyPackage::deserialize(&bytes)
                .map_err(|e| FrostError(format!("FROST key_package[{idx}]: deserialize failed: {e}")))?;
            let vk = *kp.verifying_key();
            let min = *kp.min_signers();
            match expected_vk {
                None => {
                    expected_vk = Some(vk);
                    expected_min = Some(min);
                }
                Some(prev_vk) => {
                    if vk != prev_vk {
                        return Err(FrostError(format!(
                            "FROST key_package[{idx}] belongs to a different group verifying key"
                        )));
                    }
                    if Some(min) != expected_min {
                        return Err(FrostError(format!(
                            "FROST key_package[{idx}] has mismatched min_signers ({min})"
                        )));
                    }
                }
            }
            let id = *kp.identifier();
            if key_packages.insert(id, kp).is_some() {
                return Err(FrostError(format!("duplicate FROST participant identifier at key_package[{idx}]")));
            }
        }
        let min_signers = expected_min.ok_or_else(|| FrostError("missing min_signers".to_string()))?;
        if (key_packages.len() as u16) < min_signers {
            return Err(FrostError(format!(
                "insufficient FROST shares: loaded {}, need at least min_signers={min_signers}",
                key_packages.len()
            )));
        }
        let verifying_key = expected_vk.ok_or_else(|| FrostError("missing verifying_key".to_string()))?;
        let verifying_shares: BTreeMap<frost::Identifier, frost::keys::VerifyingShare> =
            key_packages.iter().map(|(id, kp)| (*id, *kp.verifying_share())).collect();
        let pubkey_package = frost::keys::PublicKeyPackage::new(verifying_shares, verifying_key, Some(min_signers));
        let compressed = verifying_key.serialize().map_err(|e| FrostError(e.to_string()))?;
        let (group_key_x, group_key_y) = decompress_xy(&compressed)?;
        Ok(Self { group_key_x, group_key_y, pubkey_package, key_packages })
    }

    /// Serializes every loaded `KeyPackage` as `0x`-prefixed hex in canonical
    /// identifier order (matching `frost-signer`'s `ShareFile.key_package`).
    pub fn serialize_key_packages(&self) -> Result<Vec<String>, FrostError> {
        self.key_packages
            .values()
            .map(|kp| kp.serialize().map(|b| format!("0x{}", hex::encode(b))).map_err(|e| FrostError(e.to_string())))
            .collect()
    }

    pub fn min_signers(&self) -> u16 {
        self.key_packages.values().next().map(|kp| *kp.min_signers()).unwrap_or(2)
    }

    pub fn loaded_share_count(&self) -> usize {
        self.key_packages.len()
    }

    pub fn group_key(&self) -> (U256, U256) {
        (self.group_key_x, self.group_key_y)
    }

    /// Cryptographically verifies a `GroupSignature` against `(group_key_x,
    /// group_key_y)` and raw 32-byte `message_hash` using `frost-secp256k1-evm`'s
    /// exact Schnorr verifier (byte-for-byte parity with `FROST.sol::verifySignature`).
    pub fn verify_group_signature(
        group_key_x: U256,
        group_key_y: U256,
        message_hash: B256,
        sig: GroupSignature,
    ) -> Result<(), FrostError> {
        let compressed_vk = compress_xy(group_key_x, group_key_y)?;
        let verifying_key = frost::VerifyingKey::deserialize(&compressed_vk)
            .map_err(|e| FrostError(format!("invalid FROST group key: {e}")))?;
        let compressed_r = compress_xy(sig.commitment_x, sig.commitment_y)?;
        let mut sig_bytes = [0u8; 65];
        sig_bytes[0..33].copy_from_slice(&compressed_r);
        sig_bytes[33..65].copy_from_slice(&sig.z.to_be_bytes::<32>());
        let frost_sig = frost::Signature::deserialize(&sig_bytes)
            .map_err(|e| FrostError(format!("invalid FROST signature encoding: {e}")))?;
        verifying_key
            .verify(message_hash.as_slice(), &frost_sig)
            .map_err(|e| FrostError(format!("FROST signature verification failed: {e}")))
    }

    fn sign_with_identifiers<R: RngCore + CryptoRng>(
        &self,
        ids: &[frost::Identifier],
        message_hash: B256,
        rng: &mut R,
    ) -> Result<GroupSignature, FrostError> {
        let mut nonces_map = BTreeMap::new();
        let mut commitments_map = BTreeMap::new();
        for &id in ids {
            let key_package = self
                .key_packages
                .get(&id)
                .ok_or_else(|| FrostError(format!("unknown FROST signer identifier {id:?}")))?;
            let (nonces, commitments) = frost::round1::commit(key_package.signing_share(), rng);
            nonces_map.insert(id, nonces);
            commitments_map.insert(id, commitments);
        }

        let signing_package = frost::SigningPackage::new(commitments_map, message_hash.as_slice());

        let mut signature_shares = BTreeMap::new();
        for &id in ids {
            let key_package = &self.key_packages[&id];
            let nonces = &nonces_map[&id];
            let share =
                frost::round2::sign(&signing_package, nonces, key_package).map_err(|e| FrostError(e.to_string()))?;
            signature_shares.insert(id, share);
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

    /// Real threshold sign over `message_hash` using the first `min_signers`
    /// shares loaded in this group (e.g. `share-1` and `share-2` loaded from
    /// `--frost-shares`).
    pub fn sign_with_loaded_shares<R: RngCore + CryptoRng>(
        &self,
        message_hash: B256,
        rng: &mut R,
    ) -> Result<GroupSignature, FrostError> {
        let needed = self.min_signers() as usize;
        if self.key_packages.len() < needed {
            return Err(FrostError(format!(
                "insufficient FROST shares loaded: have {}, need {needed}",
                self.key_packages.len()
            )));
        }
        let ids: Vec<frost::Identifier> = self.key_packages.keys().copied().take(needed).collect();
        self.sign_with_identifiers(&ids, message_hash, rng)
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
        for &raw_id in signer_ids {
            let id: frost::Identifier =
                raw_id.try_into().map_err(|_| FrostError(format!("bad participant id {raw_id}")))?;
            ids.push(id);
        }
        self.sign_with_identifiers(&ids, message_hash, rng)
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
    /// groupKeyY_)` — the real Charter-emitted `HubCustodianSol`'s
    /// constructor takes ONLY the FROST group public key, never a
    /// `revocationDelay` (that argument, and every delegate-ECDSA entry
    /// point, belonged to the legacy Opus `HubCustodian.sol` this module
    /// replaced — see the module doc comment's "Ground truth" section).
    /// Both are static, so this is a plain 64-byte concatenation
    /// appended after the deploy bytecode.
    pub fn encode_constructor(group_key_x: U256, group_key_y: U256) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&group_key_x.to_be_bytes::<32>());
        out.extend_from_slice(&group_key_y.to_be_bytes::<32>());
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
        selector_call(crate::generated::charter_abi::hub_custodian::EXECUTE_SELECTOR, &head)
    }

    /// `rotateGroupKey(uint256,uint256)` — `0xef23921e`.
    pub fn encode_rotate_group_key(group_key_x: U256, group_key_y: U256) -> Vec<u8> {
        let mut rest = Vec::with_capacity(64);
        rest.extend_from_slice(&group_key_x.to_be_bytes::<32>());
        rest.extend_from_slice(&group_key_y.to_be_bytes::<32>());
        selector_call(crate::generated::charter_abi::hub_custodian::ROTATE_GROUP_KEY_SELECTOR, &rest)
    }

    /// `isValidSignature(bytes32,bytes)` — `0x1626ba7e`.
    pub fn encode_is_valid_signature(hash: B256, signature: &[u8]) -> Vec<u8> {
        const HEAD_WORDS: usize = 2; // hash, signature_offset
        let mut head = Vec::with_capacity(HEAD_WORDS * 32);
        head.extend_from_slice(hash.as_slice());
        head.extend_from_slice(&U256::from(HEAD_WORDS * 32).to_be_bytes::<32>());
        head.extend_from_slice(&encode_bytes_tail(signature));
        selector_call(crate::generated::charter_abi::hub_custodian::IS_VALID_SIGNATURE_SELECTOR, &head)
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
        selector_call(crate::generated::charter_abi::hub_custodian::OPERATION_HASH_SELECTOR, &head)
    }

    /// `nonce()` — `0xaffed0e0`.
    pub fn encode_nonce() -> Vec<u8> {
        crate::generated::charter_abi::hub_custodian::NONCE_SELECTOR.to_vec()
    }

    /// `groupKeyX()` — `0x2104fa88`.
    pub fn encode_group_key_x() -> Vec<u8> {
        crate::generated::charter_abi::hub_custodian::GROUP_KEY_X_SELECTOR.to_vec()
    }

    /// `groupKeyY()` — `0xb0657524`.
    pub fn encode_group_key_y() -> Vec<u8> {
        crate::generated::charter_abi::hub_custodian::GROUP_KEY_Y_SELECTOR.to_vec()
    }

    /// `GroupSignature` ABI-encoded as the raw 96-byte `isValidSignature`
    /// signature payload: three `uint256`s, no offset header (a struct of
    /// static fields is "head-only" when it is the single value being
    /// ABI-decoded, per `HubCustodianSol.isValidSignature`'s
    /// `abi.decode(signature, (GroupSignature))`).
    pub fn encode_group_signature(signature: GroupSignature) -> Vec<u8> {
        let mut out = Vec::with_capacity(96);
        out.extend_from_slice(&signature.commitment_x.to_be_bytes::<32>());
        out.extend_from_slice(&signature.commitment_y.to_be_bytes::<32>());
        out.extend_from_slice(&signature.z.to_be_bytes::<32>());
        out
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
/// events — re-exported from the generated, ABI-derived
/// `crate::generated::charter_abi::hub_custodian` module (never a
/// hand-pasted table) so `crates/daemon/src/hub_custodian_rpc.rs` can
/// classify a real `eth_getLogs` entry's `topics[0]` without a second ABI
/// parser.
pub mod events {
    pub use crate::generated::charter_abi::hub_custodian::{EXECUTED_TOPIC0, GROUP_KEY_ROTATED_TOPIC0};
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

    // Ground truth: the real Charter-emitted `HubCustodianSol` deployed
    // on a real local `anvil` (group key = the secp256k1 generator),
    // queried via `cast call OPERATION_TYPEHASH()(bytes32)` and
    // `cast call operationHash(uint256,address,uint256,bytes)(bytes32)`
    // against the exact compiled bytecode in
    // `packages/contracts/abi/HubCustodian.artifact.json` — identical
    // to the legacy Opus `HubCustodian.sol`'s own values (same
    // `OPERATION_TYPEHASH`/digest formula, re-verified against the real
    // deployed Charter contract), so these vectors did not need to
    // change.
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
        let (gx, gy) = group.group_key();
        FrostGroup::verify_group_signature(gx, gy, message_hash, signature).expect("valid FROST sig verifies");
    }

    #[test]
    fn frost_serialized_key_packages_round_trip_sign_and_verify_eip1271_raw() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let full_group = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
        let all_pkgs = full_group.serialize_key_packages().expect("serialize");
        assert_eq!(all_pkgs.len(), 3);

        // Load only 2 of the 3 shares (matching `--frost-shares share-1,share-2`).
        let loaded = FrostGroup::from_serialized_key_packages(&[&all_pkgs[0], &all_pkgs[1]]).expect("load 2 shares");
        assert_eq!(loaded.group_key(), full_group.group_key());
        assert_eq!(loaded.min_signers(), 2);
        assert_eq!(loaded.loaded_share_count(), 2);

        let message_hash = B256::from([0xab; 32]);
        let sig = loaded.sign_with_loaded_shares(message_hash, &mut rng).expect("sign");
        let raw96 = sig.encode_eip1271_raw();
        let decoded = GroupSignature::decode_eip1271_raw(&raw96).expect("decode 96 bytes");
        assert_eq!(decoded, sig);

        let (gx, gy) = full_group.group_key();
        FrostGroup::verify_group_signature(gx, gy, message_hash, decoded).expect("verifies");

        // Negative: tampered message fails closed.
        let bad_msg = B256::from([0xcd; 32]);
        assert!(FrostGroup::verify_group_signature(gx, gy, bad_msg, decoded).is_err());

        // Negative: tampered z fails closed.
        let mut bad_sig = decoded;
        bad_sig.z ^= U256::from(1u64);
        assert!(FrostGroup::verify_group_signature(gx, gy, message_hash, bad_sig).is_err());

        // Negative: wrong group key fails closed.
        let other_group = FrostGroup::keygen_2_of_3(&mut rng).expect("other keygen");
        let (ox, oy) = other_group.group_key();
        assert!(FrostGroup::verify_group_signature(ox, oy, message_hash, decoded).is_err());

        // Negative: duplicate shares or mismatched group keys fail closed.
        assert!(FrostGroup::from_serialized_key_packages(&[&all_pkgs[0], &all_pkgs[0]]).is_err());
        let other_pkgs = other_group.serialize_key_packages().expect("serialize other");
        assert!(FrostGroup::from_serialized_key_packages(&[&all_pkgs[0], &other_pkgs[1]]).is_err());
        assert!(FrostGroup::from_serialized_key_packages(&[&all_pkgs[0]]).is_err());
        assert!(GroupSignature::decode_eip1271_raw(&raw96[..95]).is_err());
    }

    #[test]
    fn event_topic0_constants_match_keccak256_of_their_solidity_signature() {
        assert_eq!(keccak256("Executed(uint256,address,uint256,bytes)").0, events::EXECUTED_TOPIC0);
        assert_eq!(keccak256("GroupKeyRotated(uint256,uint256)").0, events::GROUP_KEY_ROTATED_TOPIC0);
    }

    #[test]
    fn link_library_splices_an_address_into_every_placeholder_without_disturbing_the_rest() {
        // Two 20-byte placeholder slots (40 hex chars each) inside an
        // otherwise-arbitrary bytecode blob — mirrors the real shape of
        // `HubCustodian.artifact.json`'s `bytecode.linkReferences`
        // (solc's unresolved `__$<hash>$__` marker text is NOT valid
        // hex, so this never round-trips through `hex::decode`).
        let unlinked = format!("0x60{}60{}60", "_".repeat(40), "_".repeat(40));
        let address = addr("0x1111111111111111111111111111111111111111");
        let placeholders =
            [LinkReference { start: 1, length: 20 }, LinkReference { start: 22, length: 20 }];
        let linked = link_library(&unlinked, &placeholders, address);
        assert_eq!(
            linked,
            "0x60111111111111111111111111111111111111111160111111111111111111111111111111111111111160"
        );
    }
}
