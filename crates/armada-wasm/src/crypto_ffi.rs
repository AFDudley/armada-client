//! `extern "C"` wrappers over real `armada_crypto` functions —
//! `deposit_binding`, `hub_custodian_operation_hash`, and the
//! `CipherSuiteId`-headered AES-256-GCM backup envelope. Every
//! cryptographic computation is a direct call into `armada_crypto`; this
//! module's own logic is limited to hex/decimal argument parsing and a
//! flat byte layout for the backup envelope (`encode_blob`/`decode_blob`)
//! so a `BackupBlob`'s several fields can cross the FFI boundary as one
//! hex string.
//!
//! `deposit_merge_binding` (`ArmadaNitroAdjudicator.depositMergeBinding`,
//! selector `0xe85da78c`,
//! `keccak256(abi.encode(bytes32,bytes32,bytes32))`) has no
//! `armada-crypto` counterpart yet — `packages/contracts/src/encoders.ts`
//! is its only existing implementation — so it is built here directly from
//! `armada_crypto::keccak256`, the same re-exported primitive
//! `deposit_binding` itself is built on, never a second hash
//! implementation.

use armada_crypto::backup::{open_bytes, seal_bytes, BackupBlob, CipherSuiteId, NONCE_LEN, SALT_LEN, TAG_LEN};
use armada_crypto::{deposit_binding, hub_custodian_operation_hash, keccak256, Address, U256};
use core::str::FromStr;

/// `crates/daemon/src/routes.rs`'s `DEFAULT_PBKDF2_ITERATIONS` — kept as
/// the same literal rather than importing across the workspace boundary
/// (`armada-daemon` is out of this crate's scope), so every backup sealed
/// through either shell uses the identical PBKDF2 work factor.
const DEFAULT_PBKDF2_ITERATIONS: u32 = 600_000;

fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x").unwrap_or(s)
}

fn parse_bytes32(hex_str: &str) -> Result<[u8; 32], String> {
    let bytes = armada_crypto::hex::decode(strip_0x(hex_str)).map_err(|e| format!("invalid hex: {e}"))?;
    bytes.try_into().map_err(|v: Vec<u8>| format!("expected 32 bytes, got {}", v.len()))
}

fn parse_bytes(hex_str: &str) -> Result<Vec<u8>, String> {
    armada_crypto::hex::decode(strip_0x(hex_str)).map_err(|e| format!("invalid hex: {e}"))
}

fn parse_u256(s: &str) -> Result<U256, String> {
    U256::from_str(s).map_err(|e| format!("invalid u256 '{s}': {e}"))
}

fn parse_address(s: &str) -> Result<Address, String> {
    Address::from_str(s).map_err(|e| format!("invalid address '{s}': {e}"))
}

fn to_hex0x(bytes: &[u8]) -> String {
    format!("0x{}", armada_crypto::hex::encode(bytes))
}

/// `keccak256(abi.encode(bytes32 channelId, uint256 expectedHeld))` —
/// `ArmadaNitroAdjudicator.depositBinding`, delegated entirely to
/// `armada_crypto::deposit_binding`.
pub(crate) fn deposit_binding_hex(channel_id_hex: &str, expected_held_dec: &str) -> Result<String, String> {
    let channel_id = parse_bytes32(channel_id_hex)?;
    let expected_held = parse_u256(expected_held_dec)?;
    Ok(to_hex0x(deposit_binding(channel_id, expected_held).as_slice()))
}

/// `keccak256(abi.encode(bytes32 channelId, bytes32 oldCommitment, bytes32
/// depositCommitment))` — `ArmadaNitroAdjudicator.depositMergeBinding`
/// (selector `0xe85da78c`); `(bytes32, bytes32, bytes32)` are all static
/// ABI types, so `abi.encode` is a plain 96-byte concatenation, exactly
/// like `armada_crypto::deposit_binding`'s own 64-byte case.
pub(crate) fn deposit_merge_binding_hex(
    channel_id_hex: &str,
    old_commitment_hex: &str,
    deposit_commitment_hex: &str,
) -> Result<String, String> {
    let channel_id = parse_bytes32(channel_id_hex)?;
    let old_commitment = parse_bytes32(old_commitment_hex)?;
    let deposit_commitment = parse_bytes32(deposit_commitment_hex)?;
    let mut encoded = [0u8; 96];
    encoded[..32].copy_from_slice(&channel_id);
    encoded[32..64].copy_from_slice(&old_commitment);
    encoded[64..].copy_from_slice(&deposit_commitment);
    Ok(to_hex0x(keccak256(encoded).as_slice()))
}

/// `HubCustodian.sol`'s `operationHash(uint256,address,uint256,bytes)` —
/// delegated entirely to `armada_crypto::hub_custodian_operation_hash`.
pub(crate) fn hub_custodian_operation_hash_hex(
    chain_id_dec: &str,
    custodian_hex: &str,
    nonce_dec: &str,
    target_hex: &str,
    value_dec: &str,
    data_hex: &str,
) -> Result<String, String> {
    let chain_id = parse_u256(chain_id_dec)?;
    let custodian = parse_address(custodian_hex)?;
    let nonce = parse_u256(nonce_dec)?;
    let target = parse_address(target_hex)?;
    let value = parse_u256(value_dec)?;
    let data = parse_bytes(data_hex)?;
    Ok(to_hex0x(hub_custodian_operation_hash(chain_id, custodian, nonce, target, value, &data).as_slice()))
}

/// Flattens a `BackupBlob` into one self-describing byte string —
/// `suite(1) || iterations_be(4) || salt(16) || nonce(12) || ciphertext(N)
/// || tag(16)` — so `wasm_backup_seal`/`wasm_backup_unseal` can cross the
/// FFI boundary as a single hex string instead of a multi-field JSON
/// envelope (`crates/daemon/src/routes.rs`'s `BackupEnvelopeWire` shape is
/// not reused here: that crate is out of this crate's scope, and this
/// boundary's whole point is a single opaque blob the host never
/// introspects).
fn encode_blob(blob: &BackupBlob) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + SALT_LEN + NONCE_LEN + blob.ciphertext.len() + TAG_LEN);
    out.push(blob.suite.to_u8());
    out.extend_from_slice(&blob.iterations.to_be_bytes());
    out.extend_from_slice(&blob.salt);
    out.extend_from_slice(&blob.nonce);
    out.extend_from_slice(&blob.ciphertext);
    out.extend_from_slice(&blob.tag);
    out
}

fn decode_blob(bytes: &[u8]) -> Result<BackupBlob, String> {
    const HEADER_LEN: usize = 1 + 4 + SALT_LEN + NONCE_LEN;
    if bytes.len() < HEADER_LEN + TAG_LEN {
        return Err(format!("sealed blob too short: {} bytes", bytes.len()));
    }
    let suite = CipherSuiteId::from_u8(bytes[0]).ok_or_else(|| format!("unknown cipher suite byte {}", bytes[0]))?;
    let iterations = u32::from_be_bytes(bytes[1..5].try_into().expect("4-byte slice"));
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&bytes[5..5 + SALT_LEN]);
    let nonce_start = 5 + SALT_LEN;
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&bytes[nonce_start..nonce_start + NONCE_LEN]);
    let ciphertext_start = nonce_start + NONCE_LEN;
    let ciphertext = bytes[ciphertext_start..bytes.len() - TAG_LEN].to_vec();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&bytes[bytes.len() - TAG_LEN..]);
    Ok(BackupBlob { suite, salt, iterations, nonce, ciphertext, tag })
}

/// Seals `plaintext_hex` under `(salt_hex, nonce_hex)` — both caller-
/// supplied (e.g. from `globalThis.crypto.getRandomValues` on the
/// `packages/wasm-core` side), never generated inside this `wasm32`
/// module — as a `CipherSuiteId::Aes256GcmPbkdf2HmacSha256V1` envelope,
/// returning `encode_blob`'s flat hex encoding.
pub(crate) fn backup_seal_hex(
    passphrase: &str,
    salt_hex: &str,
    nonce_hex: &str,
    plaintext_hex: &str,
) -> Result<String, String> {
    let salt_bytes = armada_crypto::hex::decode(strip_0x(salt_hex)).map_err(|e| format!("invalid salt hex: {e}"))?;
    let salt: [u8; SALT_LEN] =
        salt_bytes.try_into().map_err(|v: Vec<u8>| format!("salt must be {SALT_LEN} bytes, got {}", v.len()))?;
    let nonce_bytes =
        armada_crypto::hex::decode(strip_0x(nonce_hex)).map_err(|e| format!("invalid nonce hex: {e}"))?;
    let nonce: [u8; NONCE_LEN] =
        nonce_bytes.try_into().map_err(|v: Vec<u8>| format!("nonce must be {NONCE_LEN} bytes, got {}", v.len()))?;
    let plaintext = parse_bytes(plaintext_hex)?;
    let blob = seal_bytes(&plaintext, passphrase, DEFAULT_PBKDF2_ITERATIONS, salt, nonce).map_err(|e| e.0)?;
    Ok(to_hex0x(&encode_blob(&blob)))
}

/// Opens a `backup_seal_hex`-produced blob. Fails closed on a wrong
/// passphrase or any tamper of the ciphertext/tag/header, since
/// `armada_crypto::backup::open_bytes` itself does.
pub(crate) fn backup_unseal_hex(passphrase: &str, sealed_blob_hex: &str) -> Result<String, String> {
    let bytes = parse_bytes(sealed_blob_hex)?;
    let blob = decode_blob(&bytes)?;
    let plaintext = open_bytes(&blob, passphrase).map_err(|e| e.0)?;
    Ok(to_hex0x(&plaintext))
}

#[no_mangle]
pub extern "C" fn wasm_deposit_binding(
    channel_id_ptr: *const u8,
    channel_id_len: usize,
    expected_held_ptr: *const u8,
    expected_held_len: usize,
) -> i32 {
    let result = (|| -> Result<String, String> {
        // SAFETY: both pairs come from the host's own `alloc` calls.
        let channel_id_hex = unsafe { crate::read_string(channel_id_ptr, channel_id_len) }?;
        let expected_held_dec = unsafe { crate::read_string(expected_held_ptr, expected_held_len) }?;
        deposit_binding_hex(&channel_id_hex, &expected_held_dec)
    })();
    crate::finish(result)
}

#[no_mangle]
pub extern "C" fn wasm_deposit_merge_binding(
    channel_id_ptr: *const u8,
    channel_id_len: usize,
    old_commitment_ptr: *const u8,
    old_commitment_len: usize,
    deposit_commitment_ptr: *const u8,
    deposit_commitment_len: usize,
) -> i32 {
    let result = (|| -> Result<String, String> {
        // SAFETY: every pair comes from the host's own `alloc` calls.
        let channel_id_hex = unsafe { crate::read_string(channel_id_ptr, channel_id_len) }?;
        let old_commitment_hex = unsafe { crate::read_string(old_commitment_ptr, old_commitment_len) }?;
        let deposit_commitment_hex = unsafe { crate::read_string(deposit_commitment_ptr, deposit_commitment_len) }?;
        deposit_merge_binding_hex(&channel_id_hex, &old_commitment_hex, &deposit_commitment_hex)
    })();
    crate::finish(result)
}

#[no_mangle]
pub extern "C" fn wasm_hub_custodian_operation_hash(
    chain_id_ptr: *const u8,
    chain_id_len: usize,
    custodian_ptr: *const u8,
    custodian_len: usize,
    nonce_ptr: *const u8,
    nonce_len: usize,
    target_ptr: *const u8,
    target_len: usize,
    value_ptr: *const u8,
    value_len: usize,
    data_hex_ptr: *const u8,
    data_hex_len: usize,
) -> i32 {
    let result = (|| -> Result<String, String> {
        // SAFETY: every pair comes from the host's own `alloc` calls.
        let chain_id = unsafe { crate::read_string(chain_id_ptr, chain_id_len) }?;
        let custodian = unsafe { crate::read_string(custodian_ptr, custodian_len) }?;
        let nonce = unsafe { crate::read_string(nonce_ptr, nonce_len) }?;
        let target = unsafe { crate::read_string(target_ptr, target_len) }?;
        let value = unsafe { crate::read_string(value_ptr, value_len) }?;
        let data_hex = unsafe { crate::read_string(data_hex_ptr, data_hex_len) }?;
        hub_custodian_operation_hash_hex(&chain_id, &custodian, &nonce, &target, &value, &data_hex)
    })();
    crate::finish(result)
}

#[no_mangle]
pub extern "C" fn wasm_backup_seal(
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    salt_hex_ptr: *const u8,
    salt_hex_len: usize,
    nonce_hex_ptr: *const u8,
    nonce_hex_len: usize,
    plaintext_hex_ptr: *const u8,
    plaintext_hex_len: usize,
) -> i32 {
    let result = (|| -> Result<String, String> {
        // SAFETY: every pair comes from the host's own `alloc` calls.
        let passphrase = unsafe { crate::read_string(passphrase_ptr, passphrase_len) }?;
        let salt_hex = unsafe { crate::read_string(salt_hex_ptr, salt_hex_len) }?;
        let nonce_hex = unsafe { crate::read_string(nonce_hex_ptr, nonce_hex_len) }?;
        let plaintext_hex = unsafe { crate::read_string(plaintext_hex_ptr, plaintext_hex_len) }?;
        backup_seal_hex(&passphrase, &salt_hex, &nonce_hex, &plaintext_hex)
    })();
    crate::finish(result)
}

#[no_mangle]
pub extern "C" fn wasm_backup_unseal(
    passphrase_ptr: *const u8,
    passphrase_len: usize,
    sealed_blob_hex_ptr: *const u8,
    sealed_blob_hex_len: usize,
) -> i32 {
    let result = (|| -> Result<String, String> {
        // SAFETY: both pairs come from the host's own `alloc` calls.
        let passphrase = unsafe { crate::read_string(passphrase_ptr, passphrase_len) }?;
        let sealed_blob_hex = unsafe { crate::read_string(sealed_blob_hex_ptr, sealed_blob_hex_len) }?;
        backup_unseal_hex(&passphrase, &sealed_blob_hex)
    })();
    crate::finish(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Ground truth: `cast keccak $(cast abi-encode "f(bytes32,uint256)" <id> <held>)`
    // — the same vector `crates/armada-crypto/src/deposit_binding.rs`'s own
    // unit test pins.
    #[test]
    fn deposit_binding_matches_cast_ground_truth_vector() {
        let got = deposit_binding_hex(
            "0000000000000000000000000000000000000000000000000000000000000001",
            "0",
        )
        .expect("ok");
        assert_eq!(got, "0xada5013122d395ba3c54772283fb069b10426056ef8ca54750cb9bb552a59e7d");
    }

    // Ground truth: `ethers.keccak256(AbiCoder.defaultAbiCoder().encode(
    // ["bytes32","bytes32","bytes32"], [channelId, oldCommitment,
    // depositCommitment]))` — computed independently via `ethers` (the
    // same library `packages/contracts/test/contracts.test.ts`'s own
    // `depositMergeBinding` test exercises against the real
    // `ArmadaNitroAdjudicator.depositMergeBinding` selector `0xe85da78c`),
    // never derived from this crate's own `keccak256` call.
    #[test]
    fn deposit_merge_binding_matches_ethers_ground_truth_vectors() {
        let got = deposit_merge_binding_hex(
            "0x0000000000000000000000000000000000000000000000000000000000000001",
            "0x0000000000000000000000000000000000000000000000000000000000000002",
            "0x0000000000000000000000000000000000000000000000000000000000000003",
        )
        .expect("ok");
        assert_eq!(got, "0x6e0c627900b24bd432fe7b1f713f1b0744091a646a9fe4a65a18dfed21f2949c");

        let got = deposit_merge_binding_hex(
            "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "0x1111111111111111111111111111111111111111111111111111111111111111",
            "0x2222222222222222222222222222222222222222222222222222222222222222",
        )
        .expect("ok");
        assert_eq!(got, "0x18f322af8aa6421d5c7967ac045c9dbbc3ce51618c6637339cc562b4ac13c06e");
    }

    #[test]
    fn deposit_merge_binding_rejects_short_channel_id() {
        let zero32 = format!("0x{}", "00".repeat(32));
        assert!(deposit_merge_binding_hex("0x01", &zero32, &zero32).is_err());
    }

    // Ground truth: `cast call operationHash(...)` against the real
    // compiled `HubCustodianSol` bytecode — the same vectors
    // `crates/armada-crypto/src/hub_custodian.rs`'s own unit test pins.
    #[test]
    fn hub_custodian_operation_hash_matches_cast_ground_truth_vectors() {
        let got = hub_custodian_operation_hash_hex(
            "31337",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
            "0",
            "0x1111111111111111111111111111111111111111",
            "0",
            "",
        )
        .expect("ok");
        assert_eq!(got, "0xef640883f3cedda60771b7fbe6af63af815058f3c0f590752fca982aed2f8f33");

        let got = hub_custodian_operation_hash_hex(
            "31337",
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
            "5",
            "0x2222222222222222222222222222222222222222",
            "777",
            "deadbeef1234",
        )
        .expect("ok");
        assert_eq!(got, "0x7d4023be185f3288fb001b6ccaf0b39b61aabf690123b1ade8c783ec8479973e");
    }

    #[test]
    fn backup_seal_unseal_round_trips_arbitrary_plaintext() {
        let salt_hex = "00".repeat(SALT_LEN);
        let nonce_hex = "11".repeat(NONCE_LEN);
        let plaintext_hex = "deadbeefcafef00d";
        let blob_hex = backup_seal_hex("correct horse battery staple", &salt_hex, &nonce_hex, plaintext_hex)
            .expect("seals");
        let recovered = backup_unseal_hex("correct horse battery staple", &blob_hex).expect("opens");
        assert_eq!(recovered, format!("0x{plaintext_hex}"));
    }

    #[test]
    fn backup_unseal_rejects_wrong_passphrase() {
        let salt_hex = "00".repeat(SALT_LEN);
        let nonce_hex = "11".repeat(NONCE_LEN);
        let blob_hex = backup_seal_hex("right passphrase", &salt_hex, &nonce_hex, "cafe").expect("seals");
        assert!(backup_unseal_hex("wrong passphrase", &blob_hex).is_err());
    }

    #[test]
    fn backup_unseal_rejects_tampered_ciphertext() {
        let salt_hex = "00".repeat(SALT_LEN);
        let nonce_hex = "11".repeat(NONCE_LEN);
        let blob_hex = backup_seal_hex("passphrase", &salt_hex, &nonce_hex, "cafe").expect("seals");
        let mut blob_bytes = armada_crypto::hex::decode(strip_0x(&blob_hex)).expect("valid hex");
        let last = blob_bytes.len() - 1;
        blob_bytes[last] ^= 0xff; // flip a tag byte
        let tampered_hex = to_hex0x(&blob_bytes);
        assert!(backup_unseal_hex("passphrase", &tampered_hex).is_err());
    }
}
