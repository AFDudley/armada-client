//! Real on-chain `HubCustodian.sol` EVM test suite (pebble arc-a67): every
//! test here drives a REAL `anvil` (via `tests/support/mod.rs::Anvil`)
//! running the REAL compiled bytecode in
//! `packages/contracts/abi/HubCustodian.artifact.json` — the real
//! Charter-emitted, Blanc-verified `HubCustodianSol`, linked against a
//! deployed `packages/contracts/abi/FROSTExternal.artifact.json`
//! (`HubCustodianRpcClient::deploy_hub_custodian` does both) — through
//! `armada_daemon::hub_custodian_rpc::HubCustodianRpcClient` and real
//! `armada_crypto::FrostGroup` signatures — never a simulated contract or
//! a self-grading assertion embedded in production code. Pebble arc-b15
//! atomically deleted every delegate-management test below
//! (`authorizeDelegate`/`revokeDelegate`/`isActiveDelegate`/delegate
//! EIP-1271 signing): HubCustodian authorization here is FROST-only —
//! including `isValidSignature`, which the real Charter contract checks
//! directly against a 96-byte `abi.encode(GroupSignature)` and the
//! on-chain FROST group key, no delegate registry at all.

mod support;

use std::str::FromStr;

use armada_crypto::{hub_custodian_operation_hash, Address, FrostGroup, GroupSignature, U256};
use armada_daemon::hub_custodian_rpc::HubCustodianEvent;
use armada_crypto::rand_chacha::rand_core::SeedableRng;
use armada_crypto::rand_chacha::ChaCha20Rng;
use support::Anvil;

const NO_OP_TARGET: &str = "0x33333333333333333333333333333333333333dd";

fn rng_for(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// Deploys a real `HubCustodian` with a real FROST group key, returning
/// everything a test needs to keep signing against it.
fn deploy(anvil: &Anvil, seed: u64) -> (FrostGroup, Address) {
    let mut rng = rng_for(seed);
    let group = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
    let (x, y) = group.group_key();
    let custodian = anvil
        .client
        .deploy_hub_custodian(anvil.accounts[0], x, y)
        .expect("deploy HubCustodian with a real on-curve FROST group key");
    (group, custodian)
}

fn chain_id(anvil: &Anvil) -> U256 {
    anvil.client.chain_id().expect("eth_chainId")
}

/// Real FROST-signs `execute(target, value, data)` against `custodian`'s
/// CURRENT on-chain nonce using `group` and exactly the two participants
/// named by `signer_ids`.
fn sign_execute(
    anvil: &Anvil,
    group: &FrostGroup,
    custodian: Address,
    target: Address,
    data: &[u8],
    signer_ids: &[u16],
    rng: &mut ChaCha20Rng,
) -> GroupSignature {
    let nonce = anvil.client.nonce(custodian).expect("nonce()");
    let hash = hub_custodian_operation_hash(chain_id(anvil), custodian, nonce, target, U256::ZERO, data);
    group.sign_threshold(signer_ids, hash, rng).expect("real FROST threshold sign")
}

#[test]
fn off_curve_group_key_constructor_reverts() {
    let anvil = Anvil::spawn();
    // (1, 1) is not a point on secp256k1 (y^2 != x^3 + 7 at x=1) — a
    // deliberately off-curve "group key".
    let result = anvil.client.deploy_hub_custodian(anvil.accounts[0], U256::from(1u64), U256::from(1u64));
    assert!(result.is_err(), "off-curve group key must revert the constructor, got {result:?}");
}

#[test]
fn operation_hash_matches_the_real_deployed_contract() {
    let anvil = Anvil::spawn();
    let (_, custodian) = deploy(&anvil, 101);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");

    let offchain = hub_custodian_operation_hash(chain_id(&anvil), custodian, U256::from(0u64), target, U256::from(42u64), b"hello");
    let onchain = anvil.client.operation_hash(custodian, U256::from(0u64), target, U256::from(42u64), b"hello").expect("operationHash()");
    assert_eq!(offchain, onchain);
}

#[test]
fn frost_2_of_3_execute_succeeds_for_all_three_pairs_and_advances_nonce() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 102);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");
    let mut rng = rng_for(9102);

    for (i, pair) in [[1u16, 2u16], [1, 3], [2, 3]].into_iter().enumerate() {
        let nonce_before = anvil.client.nonce(custodian).expect("nonce() before");
        assert_eq!(nonce_before, U256::from(i as u64));

        let signature = sign_execute(&anvil, &group, custodian, target, &[], &pair, &mut rng);
        let receipt = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], signature).expect("execute() transport");
        assert!(receipt.status, "pair {pair:?} execute() must succeed on-chain");

        let nonce_after = anvil.client.nonce(custodian).expect("nonce() after");
        assert_eq!(nonce_after, U256::from((i + 1) as u64), "nonce must advance exactly once per successful execute()");
    }
}

#[test]
fn replayed_signature_is_rejected() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 103);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");
    let mut rng = rng_for(9103);

    let signature = sign_execute(&anvil, &group, custodian, target, &[], &[1, 2], &mut rng);
    let first = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], signature).expect("first execute() transport");
    assert!(first.status, "first execute() must succeed");

    let replay = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], signature).expect("replay execute() transport");
    assert!(!replay.status, "a replayed (stale-nonce) signature must revert");
}

#[test]
fn signature_for_a_different_custodian_is_rejected() {
    let anvil = Anvil::spawn();
    let (group_a, custodian_a) = deploy(&anvil, 104);
    let (_group_b, custodian_b) = deploy(&anvil, 105);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");
    let mut rng = rng_for(9104);

    // Sign an operation hash computed against custodian_b's address, but
    // submit it to custodian_a — the two contracts' own `operationHash`
    // digests differ (each embeds its own `address(this)`), so
    // custodian_a's on-chain recomputation will never match what was
    // actually signed.
    let nonce = anvil.client.nonce(custodian_a).expect("nonce()");
    let wrong_hash = hub_custodian_operation_hash(chain_id(&anvil), custodian_b, nonce, target, U256::ZERO, &[]);
    let signature = group_a.sign_threshold(&[1, 2], wrong_hash, &mut rng).expect("sign");

    let receipt = anvil.client.execute(anvil.accounts[0], custodian_a, target, U256::ZERO, &[], signature).expect("execute() transport");
    assert!(!receipt.status, "a signature computed for a different custodian address must revert");
}

#[test]
fn signature_from_the_wrong_frost_group_is_rejected() {
    let anvil = Anvil::spawn();
    let (_group, custodian) = deploy(&anvil, 106);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");
    let mut rng = rng_for(9106);

    // A second, independent FROST group never registered as this
    // custodian's key.
    let impostor = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
    let nonce = anvil.client.nonce(custodian).expect("nonce()");
    let hash = hub_custodian_operation_hash(chain_id(&anvil), custodian, nonce, target, U256::ZERO, &[]);
    let signature = impostor.sign_threshold(&[1, 2], hash, &mut rng).expect("sign");

    let receipt = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], signature).expect("execute() transport");
    assert!(!receipt.status, "a signature from an unregistered FROST group must revert");
}

/// EIP-1271 (real Charter cutover): `isValidSignature(bytes32,bytes)`
/// checks a 96-byte `abi.encode(GroupSignature)` directly against the
/// on-chain FROST group key — no delegate ECDSA, no registry, ever
/// (pebble arc-b15 deleted every delegate-management surface this
/// workspace could have used instead). A real 2-of-3 FROST signature
/// over `hash` returns the EIP-1271 magic value; a signature from an
/// unregistered FROST group, or anything that is not exactly 96 bytes,
/// is rejected exactly the same way (`0xffffffff`).
#[test]
fn is_valid_signature_accepts_a_real_frost_signature_and_rejects_everything_else() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 108);
    let mut rng = rng_for(9108);
    let approval_hash = armada_crypto::B256::from([0x42u8; 32]);

    let valid_sig = group.sign_threshold(&[1, 2], approval_hash, &mut rng).expect("real FROST threshold sign");
    let valid_bytes = armada_crypto::hub_custodian_abi::encode_group_signature(valid_sig);
    let accepted = anvil.client.is_valid_signature(custodian, approval_hash, &valid_bytes).expect("isValidSignature (valid FROST signature)");
    assert_eq!(
        accepted,
        armada_crypto::HUB_CUSTODIAN_EIP1271_MAGIC_VALUE,
        "a real 2-of-3 FROST signature over `hash` must return the EIP-1271 magic value"
    );

    let impostor = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen (unregistered FROST group)");
    let wrong_sig = impostor.sign_threshold(&[1, 2], approval_hash, &mut rng).expect("sign");
    let wrong_bytes = armada_crypto::hub_custodian_abi::encode_group_signature(wrong_sig);
    let rejected = anvil.client.is_valid_signature(custodian, approval_hash, &wrong_bytes).expect("isValidSignature (wrong FROST group)");
    assert_eq!(rejected, armada_crypto::EIP1271_INVALID_VALUE, "a signature from an unregistered FROST group must be rejected");

    let malformed = anvil.client.is_valid_signature(custodian, approval_hash, &[0xde, 0xad, 0xbe, 0xef]).expect("isValidSignature (malformed length)");
    assert_eq!(
        malformed,
        armada_crypto::EIP1271_INVALID_VALUE,
        "a signature that is not exactly 96 bytes must be rejected, never panic or default-accept"
    );
}

#[test]
fn rotate_group_key_retires_the_old_frost_key_and_accepts_the_new_one() {
    let anvil = Anvil::spawn();
    let (old_group, custodian) = deploy(&anvil, 110);
    let mut rng = rng_for(9110);
    let new_group = FrostGroup::keygen_2_of_3(&mut rng).expect("new FROST group keygen");
    let (new_x, new_y) = new_group.group_key();

    let rotate_calldata = armada_crypto::hub_custodian_abi::encode_rotate_group_key(new_x, new_y);
    let rotate_sig = sign_execute(&anvil, &old_group, custodian, custodian, &rotate_calldata, &[1, 2], &mut rng);
    let rotate_receipt = anvil
        .client
        .rotate_group_key(anvil.accounts[0], custodian, custodian, rotate_sig, new_x, new_y)
        .expect("rotateGroupKey transport");
    assert!(rotate_receipt.status, "rotateGroupKey via execute() must succeed");
    assert_eq!(anvil.client.group_key_x(custodian).expect("groupKeyX"), new_x);
    assert_eq!(anvil.client.group_key_y(custodian).expect("groupKeyY"), new_y);

    let target = Address::from_str(NO_OP_TARGET).expect("valid address");

    // The OLD group's signature is no longer accepted post-rotation.
    let old_sig = sign_execute(&anvil, &old_group, custodian, target, &[], &[1, 3], &mut rng);
    let old_receipt = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], old_sig).expect("old-key execute() transport");
    assert!(!old_receipt.status, "a retired FROST group's signature must be rejected after rotation");

    // The NEW group's signature IS accepted.
    let new_sig = sign_execute(&anvil, &new_group, custodian, target, &[], &[2, 3], &mut rng);
    let new_receipt = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], new_sig).expect("new-key execute() transport");
    assert!(new_receipt.status, "the newly rotated FROST group's signature must be accepted");
}

#[test]
fn eth_get_logs_decodes_real_executed_and_group_key_rotated_events() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 111);
    let mut rng = rng_for(9111);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");

    let exec_sig = sign_execute(&anvil, &group, custodian, target, &[], &[1, 2], &mut rng);
    let exec_receipt = anvil.client.execute(anvil.accounts[0], custodian, target, U256::ZERO, &[], exec_sig).expect("execute transport");
    assert!(exec_receipt.status);

    let new_group = FrostGroup::keygen_2_of_3(&mut rng).expect("new FROST group keygen");
    let (new_x, new_y) = new_group.group_key();
    let rotate_calldata = armada_crypto::hub_custodian_abi::encode_rotate_group_key(new_x, new_y);
    let rotate_sig = sign_execute(&anvil, &group, custodian, custodian, &rotate_calldata, &[2, 3], &mut rng);
    let rotate_receipt = anvil
        .client
        .rotate_group_key(anvil.accounts[0], custodian, custodian, rotate_sig, new_x, new_y)
        .expect("rotateGroupKey transport");
    assert!(rotate_receipt.status);

    let logs = anvil.client.get_hub_custodian_logs(custodian).expect("real eth_getLogs");
    let executed_found = logs.iter().any(|(_, decoded)| {
        matches!(decoded, Some(HubCustodianEvent::Executed { nonce, target: t, .. }) if *nonce == U256::ZERO && *t == target)
    });
    assert!(executed_found, "a real Executed log must be ingestible via eth_getLogs");

    let rotated_found = logs
        .iter()
        .any(|(_, decoded)| matches!(decoded, Some(HubCustodianEvent::GroupKeyRotated { group_key_x, group_key_y }) if *group_key_x == new_x && *group_key_y == new_y));
    assert!(rotated_found, "a real GroupKeyRotated log must be ingestible via eth_getLogs");
}

// --- Daemon HTTP route coverage (GET/POST /hub-custodian/*) ---
// Exercises `armada_daemon::server::handle` directly (the same real
// dispatch `crates/daemon/src/main.rs` serves over a real `TcpListener`)
// against a real `AppState` wired to the real `Anvil` above via
// `AppState::set_hub_custodian` — never a mocked `AppState` or a
// hand-built JSON fixture standing in for a route's response.

use armada_daemon::http::Request;
use armada_daemon::server::{handle, AppState, HubCustodianConfig};
use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;

fn http_req(method: &str, path: &str, body: &str) -> Request {
    Request { method: method.to_string(), path: path.to_string(), query: String::new(), body: body.as_bytes().to_vec() }
}

fn scratch_db(name: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("hub-custodian-routes");
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = std::fs::remove_file(&db);
    db
}

#[test]
fn hub_custodian_routes_are_404_when_not_configured() {
    let mut state = AppState::open(scratch_db("disabled"), false).expect("open");
    assert_eq!(handle(&mut state, &http_req("GET", "/hub-custodian/status", "")).status, 404);
    assert_eq!(handle(&mut state, &http_req("POST", "/hub-custodian/execute", "{}")).status, 404);
    assert_eq!(handle(&mut state, &http_req("POST", "/hub-custodian/verify-signature", "{}")).status, 404);
    assert_eq!(handle(&mut state, &http_req("POST", "/hub-custodian/sync-logs", "")).status, 404);
}

#[test]
fn hub_custodian_status_route_reports_the_real_deployed_contract() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 301);
    let (x, y) = group.group_key();

    // A second, independent `HubCustodianRpcClient` against the SAME
    // real `anvil` process — this is what `--evm-rpc-url` wires a real
    // `armada-daemon` process to, exercised here through `AppState`
    // directly rather than a spawned child process.
    let client = HubCustodianRpcClient::new(&anvil.rpc_url).expect("valid RPC url");
    let mut state = AppState::open(scratch_db("status"), false).expect("open");
    state.set_hub_custodian(HubCustodianConfig { client, custodian });

    let response = handle(&mut state, &http_req("GET", "/hub-custodian/status", ""));
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).expect("valid JSON");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["nonce_hex"], "0x0");
    assert_eq!(body["group_key_x_hex"].as_str().expect("string"), format!("0x{x:x}"));
    assert_eq!(body["group_key_y_hex"].as_str().expect("string"), format!("0x{y:x}"));
}

#[test]
fn hub_custodian_execute_and_verify_routes_drive_the_real_contract() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 302);
    let client = HubCustodianRpcClient::new(&anvil.rpc_url).expect("valid RPC url");
    let mut state = AppState::open(scratch_db("execute"), false).expect("open");
    state.set_hub_custodian(HubCustodianConfig { client, custodian });

    let mut rng = rng_for(9302);
    let new_group = FrostGroup::keygen_2_of_3(&mut rng).expect("new FROST group keygen");
    let (new_x, new_y) = new_group.group_key();
    let rotate_calldata = armada_crypto::hub_custodian_abi::encode_rotate_group_key(new_x, new_y);
    let signature = sign_execute(&anvil, &group, custodian, custodian, &rotate_calldata, &[1, 2], &mut rng);

    let execute_body = serde_json::json!({
        "from_hex": anvil.accounts[0].to_string(),
        "target_hex": custodian.to_string(),
        "value_hex": "0x0",
        "data_hex": format!("0x{}", armada_crypto::hex::encode(&rotate_calldata)),
        "signature_commitment_x_hex": format!("0x{:x}", signature.commitment_x),
        "signature_commitment_y_hex": format!("0x{:x}", signature.commitment_y),
        "signature_z_hex": format!("0x{:x}", signature.z),
    });
    let execute_response = handle(&mut state, &http_req("POST", "/hub-custodian/execute", &execute_body.to_string()));
    assert_eq!(execute_response.status, 200);
    let execute_json: serde_json::Value = serde_json::from_str(&execute_response.body).expect("valid JSON");
    assert_eq!(execute_json["status"], true);
    assert_eq!(execute_json["nonce_hex"], "0x1");
    assert_eq!(execute_json["events"][0]["kind"], "GroupKeyRotated");

    // The real deployed contract's `isValidSignature` is FROST-only (see
    // `is_valid_signature_accepts_a_real_frost_signature_and_rejects_everything_else`
    // above): an arbitrary legacy-shaped 65-byte blob is not a valid
    // 96-byte ABI-encoded `GroupSignature`, so `/hub-custodian/verify-signature`
    // must honestly report it as invalid, never a fabricated "valid".
    let approval_hash = armada_crypto::B256::from([0x11u8; 32]);
    let verify_body = serde_json::json!({
        "hash_hex": approval_hash.to_string(),
        "signature_hex": format!("0x{}", "ab".repeat(65)),
    });
    let verify_response =
        handle(&mut state, &http_req("POST", "/hub-custodian/verify-signature", &verify_body.to_string()));
    assert_eq!(verify_response.status, 200);
    let verify_json: serde_json::Value = serde_json::from_str(&verify_response.body).expect("valid JSON");
    assert_eq!(verify_json["valid"], false);
    assert_eq!(verify_json["magic_hex"], "0xffffffff");

    let sync_response = handle(&mut state, &http_req("POST", "/hub-custodian/sync-logs", ""));
    assert_eq!(sync_response.status, 200);
    let sync_json: serde_json::Value = serde_json::from_str(&sync_response.body).expect("valid JSON");
    assert!(sync_json["events"].as_array().expect("array").iter().any(|e| e["kind"] == "GroupKeyRotated"));
}
