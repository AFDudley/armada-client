//! Real on-chain `HubCustodian.sol` EVM test suite (pebble arc-a67): every
//! test here drives a REAL `anvil` (via `tests/support/mod.rs::Anvil`)
//! running the REAL compiled bytecode in
//! `packages/contracts/abi/HubCustodian.artifact.json`, through
//! `armada_daemon::hub_custodian_rpc::HubCustodianRpcClient` and real
//! `armada_crypto::FrostGroup`/`DelegateKey` signatures — never a
//! simulated contract or a self-grading assertion embedded in production
//! code.

mod support;

use std::str::FromStr;

use armada_crypto::{hub_custodian_operation_hash, Address, DelegateKey, FrostGroup, GroupSignature, U256};
use armada_daemon::hub_custodian_rpc::HubCustodianEvent;
use armada_crypto::rand_chacha::rand_core::SeedableRng;
use armada_crypto::rand_chacha::ChaCha20Rng;
use support::Anvil;

const REVOCATION_DELAY: u64 = 60;
const NO_OP_TARGET: &str = "0x33333333333333333333333333333333333333dd";

fn rng_for(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// Deploys a real `HubCustodian` with a real FROST group key + the given
/// `revocation_delay`, returning everything a test needs to keep signing
/// against it.
fn deploy(anvil: &Anvil, seed: u64, revocation_delay: u64) -> (FrostGroup, Address) {
    let mut rng = rng_for(seed);
    let group = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
    let (x, y) = group.group_key();
    let custodian = anvil
        .client
        .deploy_hub_custodian(anvil.accounts[0], x, y, U256::from(revocation_delay))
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
    let result = anvil.client.deploy_hub_custodian(anvil.accounts[0], U256::from(1u64), U256::from(1u64), U256::from(REVOCATION_DELAY));
    assert!(result.is_err(), "off-curve group key must revert the constructor, got {result:?}");
}

#[test]
fn operation_hash_matches_the_real_deployed_contract() {
    let anvil = Anvil::spawn();
    let (_, custodian) = deploy(&anvil, 101, REVOCATION_DELAY);
    let target = Address::from_str(NO_OP_TARGET).expect("valid address");

    let offchain = hub_custodian_operation_hash(chain_id(&anvil), custodian, U256::from(0u64), target, U256::from(42u64), b"hello");
    let onchain = anvil.client.operation_hash(custodian, U256::from(0u64), target, U256::from(42u64), b"hello").expect("operationHash()");
    assert_eq!(offchain, onchain);
}

#[test]
fn frost_2_of_3_execute_succeeds_for_all_three_pairs_and_advances_nonce() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 102, REVOCATION_DELAY);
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
    let (group, custodian) = deploy(&anvil, 103, REVOCATION_DELAY);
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
    let (group_a, custodian_a) = deploy(&anvil, 104, REVOCATION_DELAY);
    let (_group_b, custodian_b) = deploy(&anvil, 105, REVOCATION_DELAY);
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
    let (_group, custodian) = deploy(&anvil, 106, REVOCATION_DELAY);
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

#[test]
fn authorize_delegate_requires_execute_not_a_direct_call() {
    let anvil = Anvil::spawn();
    let (_group, custodian) = deploy(&anvil, 107, REVOCATION_DELAY);
    let delegate = DelegateKey::random(&mut rng_for(9107));

    // Direct call (not through `execute`) — `msg.sender` is the EOA, not
    // `address(this)`, so `OnlySelf` must revert it.
    let calldata = armada_crypto::hub_custodian_abi::encode_authorize_delegate(delegate.address);
    let ret = anvil.client.eth_call(custodian, &calldata);
    assert!(ret.is_err(), "authorizeDelegate() called directly (not via execute) must revert, got {ret:?}");
}

#[test]
fn authorized_delegate_eip1271_signature_is_accepted_and_a_stranger_is_rejected() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 108, REVOCATION_DELAY);
    let mut rng = rng_for(9108);
    let delegate = DelegateKey::random(&mut rng);
    let stranger = DelegateKey::random(&mut rng);

    let authorize_calldata = armada_crypto::hub_custodian_abi::encode_authorize_delegate(delegate.address);
    let signature = sign_execute(&anvil, &group, custodian, custodian, &authorize_calldata, &[1, 3], &mut rng);
    let receipt = anvil
        .client
        .authorize_delegate(anvil.accounts[0], custodian, custodian, signature, delegate.address)
        .expect("authorizeDelegate execute() transport");
    assert!(receipt.status, "authorizeDelegate via execute() must succeed");
    assert!(anvil.client.is_active_delegate(custodian, delegate.address).expect("isActiveDelegate"));

    let approval_hash = armada_crypto::B256::from([0x42u8; 32]);
    let delegate_sig = delegate.sign_prehash(approval_hash);
    let magic = anvil.client.is_valid_signature(custodian, approval_hash, &delegate_sig).expect("isValidSignature (delegate)");
    assert_eq!(magic, armada_crypto::HUB_CUSTODIAN_EIP1271_MAGIC_VALUE, "an authorized delegate's signature must return the EIP-1271 magic value");

    let stranger_sig = stranger.sign_prehash(approval_hash);
    let rejected = anvil.client.is_valid_signature(custodian, approval_hash, &stranger_sig).expect("isValidSignature (stranger)");
    assert_eq!(rejected, armada_crypto::EIP1271_INVALID_VALUE, "an unauthorized stranger's well-formed signature must be rejected");

    let malformed = anvil.client.is_valid_signature(custodian, approval_hash, &[0xde, 0xad, 0xbe, 0xef]).expect("isValidSignature (malformed)");
    assert_eq!(malformed, armada_crypto::EIP1271_INVALID_VALUE, "a malformed signature must be rejected, not accepted");
}

#[test]
fn revoke_delegate_schedules_revocation_honored_after_the_delay() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 109, REVOCATION_DELAY);
    let mut rng = rng_for(9109);
    let delegate = DelegateKey::random(&mut rng);

    let authorize_calldata = armada_crypto::hub_custodian_abi::encode_authorize_delegate(delegate.address);
    let authorize_sig = sign_execute(&anvil, &group, custodian, custodian, &authorize_calldata, &[1, 2], &mut rng);
    let authorize_receipt = anvil
        .client
        .authorize_delegate(anvil.accounts[0], custodian, custodian, authorize_sig, delegate.address)
        .expect("authorizeDelegate transport");
    assert!(authorize_receipt.status);

    let revoke_calldata = armada_crypto::hub_custodian_abi::encode_revoke_delegate(delegate.address);
    let revoke_sig = sign_execute(&anvil, &group, custodian, custodian, &revoke_calldata, &[2, 3], &mut rng);
    let revoke_receipt = anvil
        .client
        .revoke_delegate(anvil.accounts[0], custodian, custodian, revoke_sig, delegate.address)
        .expect("revokeDelegate transport");
    assert!(revoke_receipt.status, "revokeDelegate via execute() must succeed");

    let scheduled = revoke_receipt
        .logs
        .iter()
        .filter_map(armada_daemon::hub_custodian_rpc::decode_log)
        .find_map(|event| match event {
            HubCustodianEvent::DelegateRevocationScheduled { delegate: d, revoked_at } if d == delegate.address => {
                Some(revoked_at)
            }
            _ => None,
        })
        .expect("DelegateRevocationScheduled event with this delegate");

    let approval_hash = armada_crypto::B256::from([0x7bu8; 32]);
    let delegate_sig = delegate.sign_prehash(approval_hash);

    let now = anvil.client.block_timestamp().expect("block timestamp");
    assert!(scheduled > now, "revocation must be scheduled strictly in the future");

    // One second before the scheduled revocation: still an active, valid
    // delegate. `set_next_block_timestamp` pins this EXACT absolute
    // timestamp (unlike the wall-clock-relative `increase_time`), so the
    // boundary does not drift under `cargo test --workspace`'s parallel
    // anvil load (pebble arc-5cb).
    anvil.client.set_next_block_timestamp(scheduled - 1).expect("evm_setNextBlockTimestamp before revocation");
    let still_valid = anvil.client.is_valid_signature(custodian, approval_hash, &delegate_sig).expect("isValidSignature before revocation");
    assert_eq!(still_valid, armada_crypto::HUB_CUSTODIAN_EIP1271_MAGIC_VALUE, "delegate must remain valid up to (not including) the scheduled revocation time");

    // Cross the scheduled revocation instant (two seconds past the prior
    // exact pin, mirroring the original `increase_time(2)` offset).
    anvil.client.set_next_block_timestamp(scheduled + 1).expect("evm_setNextBlockTimestamp past revocation");
    let now_rejected = anvil.client.is_valid_signature(custodian, approval_hash, &delegate_sig).expect("isValidSignature after revocation");
    assert_eq!(now_rejected, armada_crypto::EIP1271_INVALID_VALUE, "a revoked delegate's signature must be rejected after the revocation delay elapses");
}

#[test]
fn rotate_group_key_retires_the_old_frost_key_and_accepts_the_new_one() {
    let anvil = Anvil::spawn();
    let (old_group, custodian) = deploy(&anvil, 110, REVOCATION_DELAY);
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
    let (group, custodian) = deploy(&anvil, 111, REVOCATION_DELAY);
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
    assert_eq!(handle(&mut state, &http_req("POST", "/hub-custodian/verify-delegate", "{}")).status, 404);
    assert_eq!(handle(&mut state, &http_req("POST", "/hub-custodian/sync-logs", "")).status, 404);
}

#[test]
fn hub_custodian_status_route_reports_the_real_deployed_contract() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 301, REVOCATION_DELAY);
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
fn hub_custodian_execute_and_verify_delegate_routes_drive_the_real_contract() {
    let anvil = Anvil::spawn();
    let (group, custodian) = deploy(&anvil, 302, REVOCATION_DELAY);
    let client = HubCustodianRpcClient::new(&anvil.rpc_url).expect("valid RPC url");
    let mut state = AppState::open(scratch_db("execute"), false).expect("open");
    state.set_hub_custodian(HubCustodianConfig { client, custodian });

    let mut rng = rng_for(9302);
    let delegate = DelegateKey::random(&mut rng);
    let authorize_calldata = armada_crypto::hub_custodian_abi::encode_authorize_delegate(delegate.address);
    let signature = sign_execute(&anvil, &group, custodian, custodian, &authorize_calldata, &[1, 2], &mut rng);

    let execute_body = serde_json::json!({
        "from_hex": anvil.accounts[0].to_string(),
        "target_hex": custodian.to_string(),
        "value_hex": "0x0",
        "data_hex": format!("0x{}", armada_crypto::hex::encode(&authorize_calldata)),
        "signature_commitment_x_hex": format!("0x{:x}", signature.commitment_x),
        "signature_commitment_y_hex": format!("0x{:x}", signature.commitment_y),
        "signature_z_hex": format!("0x{:x}", signature.z),
    });
    let execute_response = handle(&mut state, &http_req("POST", "/hub-custodian/execute", &execute_body.to_string()));
    assert_eq!(execute_response.status, 200);
    let execute_json: serde_json::Value = serde_json::from_str(&execute_response.body).expect("valid JSON");
    assert_eq!(execute_json["status"], true);
    assert_eq!(execute_json["nonce_hex"], "0x1");
    assert_eq!(execute_json["events"][0]["kind"], "DelegateAuthorized");

    let approval_hash = armada_crypto::B256::from([0x11u8; 32]);
    let delegate_sig = delegate.sign_prehash(approval_hash);
    let verify_body = serde_json::json!({
        "hash_hex": approval_hash.to_string(),
        "signature_hex": format!("0x{}", armada_crypto::hex::encode(delegate_sig)),
    });
    let verify_response =
        handle(&mut state, &http_req("POST", "/hub-custodian/verify-delegate", &verify_body.to_string()));
    assert_eq!(verify_response.status, 200);
    let verify_json: serde_json::Value = serde_json::from_str(&verify_response.body).expect("valid JSON");
    assert_eq!(verify_json["valid"], true);
    assert_eq!(verify_json["magic_hex"], "0x1626ba7e");

    let sync_response = handle(&mut state, &http_req("POST", "/hub-custodian/sync-logs", ""));
    assert_eq!(sync_response.status, 200);
    let sync_json: serde_json::Value = serde_json::from_str(&sync_response.body).expect("valid JSON");
    assert!(sync_json["events"].as_array().expect("array").iter().any(|e| e["kind"] == "DelegateAuthorized"));
}
