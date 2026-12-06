//! Pebble arc-28e: proves `crates/daemon`'s relayer wire contract against
//! both callers it must now serve — the pre-existing `armada-client`
//! (snake_case, explicit `declared_value`) and a real `armada-interface`
//! frontend (camelCase, `declaredValue`/`idempotencyKey` never
//! `declared_value`) — through `armada_daemon::server::handle`, the SAME
//! public entrypoint every other `tests/*.rs` integration test drives
//! (never a mocked `AppState`). The real-RPC-broadcast tests at the
//! bottom drive a REAL TCP JSON-RPC server (`mod mock_rpc` below) over a
//! real socket — the same transport
//! `armada_daemon::hub_custodian_rpc::HubCustodianRpcClient` speaks to a
//! real `anvil` in `tests/hub_custodian_evm.rs` — standing in for `anvil`
//! here only because this suite's own budget
//! (`scripts/test.mjs --verify-interface-relayer`, 180s, cold `cargo
//! build` already ~60s) has no room for a second anvil-backed suite on
//! top of `--verify-hub-custodian-evm`'s.

mod mock_rpc;

use std::fs;
use std::path::PathBuf;

use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::http::Request;
use armada_daemon::relay::RelayConfig;
use armada_daemon::server::{handle, AppState};

const POOL: &str = "0x0000000000000000000000000000000000000001";
const ADJUDICATOR: &str = "0x0000000000000000000000000000000000000003";
const TRANSACT_SELECTOR: &str = "0x407ae1b2";
/// Real ABI-encoded `depositFromNote` calldata carrying a sufficient
/// (5000) USDC fee output for this relayer's default identity — the SAME
/// fixture `crates/daemon/src/transact_abi.rs`'s own tests use, generated
/// via the real `ethers::Interface` over `ArmadaNitroAdjudicator.json`
/// (ground truth independent of this daemon's own decoder).
const DEPOSIT_FROM_NOTE_SUFFICIENT_FEE: &str = "0x10a8754009090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";

/// `transact(Transaction[])` version of `DEPOSIT_FROM_NOTE_SUFFICIENT_FEE`
/// above (pebble arc-7da requirement 4 — a `transact`-selector stub no
/// longer auto-passes step 5 regardless of `declaredValue`): rebased
/// from the SAME real fixture (strip `depositFromNote`'s two leading
/// static words, re-point the single array-offset head word) — the
/// array region is byte-for-byte identical since every offset inside it
/// is relative to its own local base, never to the top of `args`.
const TRANSACT_SUFFICIENT_FEE: &str = "0x407ae1b2000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("interface_relayer");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&db);
    db
}

fn req(method: &str, path: &str, body: &str) -> Request {
    let mut parts = path.splitn(2, '?');
    let p = parts.next().unwrap_or("").to_string();
    let q = parts.next().unwrap_or("").to_string();
    Request { method: method.to_string(), path: p, query: q, body: body.as_bytes().to_vec() }
}

fn enabled_state(name: &str) -> AppState {
    AppState::open(scratch_db(name), true).expect("open")
}

/// `enabled_state` wired to a real (mock-backed — see this file's own
/// doc comment on why `mock_rpc` stands in for `anvil` here) chain-31337
/// `ChainBroadcast`. Pebble arc-994 deleted the offline synthetic
/// tx-hash fallback `prepare_relay` used to fall back to with no
/// `evm_by_chain` entry wired — every test below whose claim depends on
/// an actual successful submission (dedup, idempotency replay, a real
/// status lookup) now needs a real chain wired, never a bare
/// `enabled_state`.
fn enabled_state_with_broadcast(name: &str, sender: &str) -> (AppState, mock_rpc::MockRpc) {
    let rpc = mock_rpc::spawn(sender);
    let mut state = enabled_state(name);
    state.relay.configure(RelayConfig::default());
    let client = HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client");
    let sender_address: armada_crypto::Address = sender.parse().expect("valid address");
    state.relay.set_evm_broadcast(31337, client, sender_address);
    (state, rpc)
}

fn json(resp: &armada_daemon::http::Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).expect("valid json response body")
}

#[test]
fn fees_response_carries_both_camel_and_snake_case_fields_live_over_handle() {
    let mut state = enabled_state("fees-both-cases");
    let resp = handle(&mut state, &req("GET", "/fees", ""));
    assert_eq!(resp.status, 200);
    let body = json(&resp);
    assert!(body["cacheId"].as_str().is_some());
    assert!(body["cache_id"].as_str().is_some());
    assert_eq!(body["chainId"], 31337);
    assert_eq!(body["chain_id"], 31337);
    assert!(body["broadcasterShieldedAddress"].as_str().is_some());
    assert!(body["broadcasterRailgunAddress"].as_str().is_some());
    assert!(body["broadcaster_railgun_address"].as_str().is_some());
    assert!(body["fees"]["crossContract"].as_str().is_some());
    assert!(body["fees"]["crossChainShield"].as_str().is_some());
    assert!(body["fees"]["crossChainUnshield"].as_str().is_some());
    assert!(body["fees"]["shield"].as_str().is_some());
    assert!(body["fees"]["shieldXchain"].as_str().is_some());
    assert!(body["fees"]["yield"].as_str().is_some());
}

#[test]
fn fees_rejects_a_mismatched_chain_id_query_param_with_400_invalid_chain() {
    let mut state = enabled_state("fees-chain-mismatch");
    let resp = handle(&mut state, &req("GET", "/fees?chainId=999", ""));
    assert_eq!(resp.status, 400);
    let body = json(&resp);
    assert_eq!(body["error"], "unsupported chainId");
    assert_eq!(body["code"], "INVALID_CHAIN");
}

/// CRITICAL (armada-interface never sends declaredValue): an omitted
/// `declaredValue`/`declared_value` succeeds with `200`, never a `402`.
/// Pebble arc-994: this now needs a real (mock-backed) chain wired —
/// the deleted offline fallback used to let this pass with no
/// `evm_by_chain` entry at all.
#[test]
fn relay_succeeds_with_camel_case_fields_and_omitted_declared_value() {
    let (mut state, _rpc) = enabled_state_with_broadcast("relay-camel-omitted", "0x5555555555555555555555555555555555555555");
    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": 31337,
        "to": ADJUDICATOR,
        "data": DEPOSIT_FROM_NOTE_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
        "idempotencyKey": "camel-1",
    })
    .to_string();
    let resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(resp.status, 200, "{}", resp.body);
    let parsed = json(&resp);
    assert!(parsed["txHash"].as_str().is_some());
    assert!(parsed["tx_hash"].as_str().is_some());
    assert_eq!(parsed["status"], "pending");
    assert!(parsed["declared_value"].is_null());
}

#[test]
fn relay_rejects_an_explicit_low_declared_value_with_fee_too_low_and_legacy_error() {
    let mut state = enabled_state("relay-fee-too-low");
    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cache_id"].as_str().expect("cache_id").to_string();

    let body = serde_json::json!({
        "chain_id": 31337,
        "to": POOL,
        "data": TRANSACT_SELECTOR,
        "cache_id": cache_id,
        "declared_value": "1",
    })
    .to_string();
    let resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(resp.status, 402);
    let parsed = json(&resp);
    assert_eq!(parsed["error"], "FEE_INSUFFICIENT");
    assert_eq!(parsed["code"], "FEE_TOO_LOW");
}

/// Pebble arc-994: a real (mock-backed) chain must be wired for this to
/// mean anything — with no `evm_by_chain` entry, BOTH calls now answer
/// the SAME `503 RELAYER_UNAVAILABLE` and this assertion would pass
/// vacuously, proving nothing about the idempotency replay it names.
#[test]
fn relay_idempotency_key_replay_returns_the_original_tx_hash_without_resubmitting() {
    let (mut state, _rpc) = enabled_state_with_broadcast("relay-idempotency", "0x6666666666666666666666666666666666666666");
    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": 31337,
        "to": POOL,
        "data": TRANSACT_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
        "idempotencyKey": "idem-1",
    })
    .to_string();
    let first = json(&handle(&mut state, &req("POST", "/relay", &body)));
    assert!(first["txHash"].as_str().is_some(), "{first}");
    let replay = json(&handle(&mut state, &req("POST", "/relay", &body)));
    assert_eq!(replay["txHash"], first["txHash"]);
    assert_eq!(replay["tx_hash"], first["tx_hash"]);
}

/// The SAME calldata resubmitted under a DIFFERENT idempotencyKey is a
/// conflicting resubmission (409), distinct from
/// `relay_idempotency_key_replay_...` above (SAME key -> 200 replay).
/// Pebble arc-994: needs a real (mock-backed) chain wired for the FIRST
/// submission to genuinely succeed and record a real `prior_tx_hash`.
#[test]
fn relay_duplicate_calldata_under_a_different_idempotency_key_is_409() {
    let (mut state, _rpc) = enabled_state_with_broadcast("relay-duplicate", "0x7777777777777777777777777777777777777777");
    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cache_id"].as_str().expect("cache_id").to_string();

    let first_body = serde_json::json!({
        "chain_id": 31337, "to": POOL, "data": TRANSACT_SUFFICIENT_FEE, "cache_id": cache_id, "idempotency_key": "dup-a",
    })
    .to_string();
    let first = json(&handle(&mut state, &req("POST", "/relay", &first_body)));
    assert!(first["tx_hash"].as_str().is_some(), "{first}");

    let second_body = serde_json::json!({
        "chain_id": 31337, "to": POOL, "data": TRANSACT_SUFFICIENT_FEE, "cache_id": cache_id, "idempotency_key": "dup-b",
    })
    .to_string();
    let second = handle(&mut state, &req("POST", "/relay", &second_body));
    assert_eq!(second.status, 409, "{}", second.body);
    let second_json = json(&second);
    assert_eq!(second_json["error"], "DUPLICATE_TX");
    assert_eq!(second_json["code"], "DUPLICATE_TX");
    assert_eq!(second_json["prior_tx_hash"], first["tx_hash"]);
    assert!(second_json["message"].as_str().expect("message").contains(first["tx_hash"].as_str().expect("tx_hash")));
}

#[test]
fn relay_invalid_target_is_400_with_matching_error_and_code() {
    let mut state = enabled_state("relay-invalid-target");
    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": 31337,
        "to": "0x0000000000000000000000000000000000000099",
        "data": TRANSACT_SELECTOR,
        "feesCacheId": cache_id,
    })
    .to_string();
    let resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(resp.status, 400);
    let parsed = json(&resp);
    assert_eq!(parsed["error"], "INVALID_TARGET");
    assert_eq!(parsed["code"], "INVALID_TARGET");
}

#[test]
fn health_reports_generated_at_and_a_chains_array_alongside_every_legacy_field() {
    let mut state = enabled_state("health-chains");
    let resp = handle(&mut state, &req("GET", "/health", ""));
    assert_eq!(resp.status, 200);
    let body = json(&resp);
    assert_eq!(body["status"], "healthy");
    assert!(body["core_model"].as_str().is_some(), "legacy field must survive");
    assert_eq!(body["relayer_enabled"], true);
    assert!(body["mode"].is_object(), "legacy field must survive");
    assert!(body["generatedAt"].as_str().is_some());

    let chains = body["chains"].as_array().expect("chains array");
    assert_eq!(chains.len(), 1);
    let chain = &chains[0];
    assert_eq!(chain["chainName"], "local");
    assert_eq!(chain["domain"], 100);
    assert_eq!(chain["status"], "healthy");
    assert_eq!(chain["lagBlocks"], 0);
    assert!(chain["lastScanAt"].as_str().is_some());
    assert!(chain["lastError"].is_null());
    assert!(chain["lastProcessedBlock"].is_u64());
    assert!(chain["chainHead"].is_u64());
    assert!(chain["pendingCount"].is_u64());
}

/// Real JSON-RPC broadcast: `--evm-rpc-url` wired to `mock_rpc`'s real TCP
/// JSON-RPC server (not `anvil` — see this file's own doc comment for
/// why). `POST /relay` broadcasts a REAL `eth_sendTransaction`, and
/// `GET /status/:txHash` reflects `mock_rpc`'s real
/// `eth_getTransactionReceipt` answer through all three wire states.
#[test]
fn relay_broadcasts_a_real_eth_send_transaction_and_status_reflects_the_real_receipt() {
    let sender = "0x1111111111111111111111111111111111111111";
    let rpc = mock_rpc::spawn(sender);

    let mut state = enabled_state("relay-real-broadcast");
    state.relay.configure(RelayConfig::default());
    let client = HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client");
    let sender_address: armada_crypto::Address = sender.parse().expect("valid address");
    state.relay.set_evm_broadcast(31337, client, sender_address);

    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();
    let body = serde_json::json!({
        "chainId": 31337, "to": POOL, "data": TRANSACT_SUFFICIENT_FEE, "feesCacheId": cache_id,
    })
    .to_string();
    let submit_resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(submit_resp.status, 200);
    let submit = json(&submit_resp);
    let tx_hash = submit["txHash"].as_str().expect("real broadcast txHash").to_string();
    assert_eq!(submit["status"], "pending");

    // Not yet mined (mock has no receipt for it) -> pending.
    let pending_resp = handle(&mut state, &req("GET", &format!("/status/{tx_hash}"), ""));
    assert_eq!(pending_resp.status, 200);
    assert_eq!(json(&pending_resp)["status"], "pending");

    // Mined and succeeded (status 0x1) -> confirmed with the real blockNumber.
    rpc.set_receipt(&tx_hash, true, 7);
    let confirmed_resp = handle(&mut state, &req("GET", &format!("/status/{tx_hash}"), ""));
    assert_eq!(confirmed_resp.status, 200);
    let confirmed = json(&confirmed_resp);
    assert_eq!(confirmed["status"], "confirmed");
    assert_eq!(confirmed["blockNumber"], 7);

    // Mined and reverted (status 0x0) -> failed, never silently folded
    // into "confirmed" or "pending".
    rpc.set_receipt(&tx_hash, false, 8);
    let failed_resp = handle(&mut state, &req("GET", &format!("/status/{tx_hash}"), ""));
    assert_eq!(failed_resp.status, 200);
    let failed = json(&failed_resp);
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["blockNumber"], 8);
    assert_eq!(failed["error"], "Transaction reverted");

    // Pebble arc-994: a malformed (not real hex/wrong-length) txHash on
    // a chain with a real `ChainBroadcast` wired is still a `404` — the
    // ONLY `404` `status_onchain` can produce, never a `503` (this
    // chain IS wired; the hash itself just cannot name a real receipt).
    let unknown_resp = handle(&mut state, &req("GET", "/status/0xdoesnotexist", ""));
    assert_eq!(unknown_resp.status, 404);
    assert_eq!(json(&unknown_resp)["code"], "NOT_FOUND");
}

/// Pebble arc-ccc (AC-012 step 7): a real `eth_estimateGas` failure
/// (mirroring a real node rejecting a would-revert transaction) fails
/// closed with `502 GAS_ESTIMATION_FAILED` BEFORE any `eth_sendTransaction`
/// is ever attempted — never a synthetic/fallback success.
#[test]
fn relay_fails_closed_with_gas_estimation_failed_when_the_real_rpc_rejects_the_estimate() {
    let sender = "0x4444444444444444444444444444444444444444";
    let rpc = mock_rpc::spawn(sender);
    rpc.fail_gas_estimates();

    let mut state = enabled_state("relay-gas-estimation-failed");
    state.relay.configure(RelayConfig::default());
    let client = HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client");
    let sender_address: armada_crypto::Address = sender.parse().expect("valid address");
    state.relay.set_evm_broadcast(31337, client, sender_address);

    let fees = json(&handle(&mut state, &req("GET", "/fees", "")));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();
    let body = serde_json::json!({
        "chainId": 31337, "to": POOL, "data": TRANSACT_SUFFICIENT_FEE, "feesCacheId": cache_id,
    })
    .to_string();
    let resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(resp.status, 502, "{}", resp.body);
    let parsed = json(&resp);
    assert_eq!(parsed["code"], "GAS_ESTIMATION_FAILED");
}

/// `--relayer-sender` omitted: `lib.rs::run`'s `eth_accounts()[0]` fetch is
/// exercised directly against `HubCustodianRpcClient`, the same client
/// `relay.rs::submit` uses — proving the client call the CLI wiring
/// depends on, not re-implementing the CLI argv parse here.
#[test]
fn evm_accounts_resolves_the_mock_rpcs_configured_sender() {
    let sender = "0x2222222222222222222222222222222222222222";
    let rpc = mock_rpc::spawn(sender);
    let client = HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client");
    let accounts = client.accounts().expect("eth_accounts");
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].to_string().to_lowercase(), sender.to_lowercase());
}
