//! Pebble arc-1c5: proves `crates/daemon`'s relayer wire contract once it
//! speaks the FULL `armada-interface` relayer target surface — hub
//! `GaslessShieldWrapper`/`ArmadaYieldAdapter` selectors, strict
//! target-to-selector pairing across a mismatch, a genuinely
//! multi-chain client relay (two independent real TCP JSON-RPC peers,
//! never one peer standing in for two chains), `/health`'s multi-chain
//! `chains[]`, and `GET /cctp-status/:messageHash` — through
//! `armada_daemon::server::handle`, the SAME public entrypoint every
//! other `tests/*.rs` integration test drives (never a mocked
//! `AppState`). Mirrors `tests/interface_relayer.rs`'s own `mod mock_rpc`
//! real-TCP-JSON-RPC pattern rather than a real `anvil`, for the same
//! budget reason that file's doc comment explains.

mod mock_rpc;

use std::fs;
use std::path::PathBuf;

use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::http::Request;
use armada_daemon::relay::{CctpDeliveryState, ClientChainConfig, RelayConfig};
use armada_daemon::server::{handle, AppState};

const HUB_POOL: &str = "0x0000000000000000000000000000000000000001";
const TRANSACT_SELECTOR: &str = "0x407ae1b2";
const SHIELD_SELECTOR: &str = "0xcd6a3d7f";
const GASLESS_SHIELD_SELECTOR: &str = "0x6e53fbcb";
const LEND_AND_SHIELD_SELECTOR: &str = "0x11dd9dcf";
const REDEEM_AND_SHIELD_SELECTOR: &str = "0x4ad454fa";
const GASLESS_CROSS_CHAIN_SHIELD_SELECTOR: &str = "0xd34e1968";

/// `transact(Transaction[])` calldata carrying a sufficient (5000) USDC
/// fee output (pebble arc-7da requirement 4 — a bare selector no longer
/// auto-passes step 5) — the SAME fixture
/// `crates/daemon/tests/interface_relayer.rs` and
/// `crates/daemon/src/transact_abi.rs` use, rebased from
/// `depositFromNote`'s own real ABI-encoded calldata.
const TRANSACT_SUFFICIENT_FEE: &str = "0x407ae1b2000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";
const LEND_AND_SHIELD_PAYLOAD: &str = "0xf2987ad100000000000000000000000000000000000000000000000000000000000000c0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000008aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000011111111111111111111111111111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000000000122222222222222222222222222222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007a690000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const REDEEM_AND_SHIELD_PAYLOAD: &str = "0x7e2207590000000000000000000000000000000000000000000000000000000000000180aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000138800000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000008aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000011111111111111111111111111111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000000000122222222222222222222222222222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007a690000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000012000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const GASLESS_XCHAIN_SUFFICIENT_FEE: &str = "0xd34e1968000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be400000000000000000000000000000000000000000000000000000000000000000700000000000000000000000000000000000000000000000000000000000003e800000000000000000000000000000000000000000000000000000000000007d0000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000002e0aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000186a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e00000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000021234000000000000000000000000000000000000000000000000000000000000";
const SHIELD_SUFFICIENT_PAYLOAD: &str = "0xcd6a3d7f000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000186a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const GASLESS_SHIELD_SUFFICIENT_FEE: &str = "0x6e53fbcb000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be40000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000160000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000186a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const FEE_SHIELD_RANDOM: &str = "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a";

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("interface_relayer_multichain");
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

/// `enabled_state` wired to a real (mock-backed, mirroring
/// `tests/interface_relayer.rs`'s own helper of the same shape)
/// chain-31337 `ChainBroadcast` — pebble arc-994 deleted the offline
/// synthetic tx-hash fallback these hub gasless/yield-adapter tests used
/// to lean on with no `evm_by_chain` entry wired.
fn enabled_state_with_broadcast(name: &str, sender: &str) -> AppState {
    let rpc = mock_rpc::spawn(sender);
    let mut state = enabled_state(name);
    let client = HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client");
    let sender_address: armada_crypto::Address = sender.parse().expect("valid address");
    state.relay.set_evm_broadcast(31337, client, sender_address);
    state
}

fn json(resp: &armada_daemon::http::Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).expect("valid json response body")
}

/// Swaps calldata's leading 4-byte selector for `new_selector` — every
/// v2-shaped selector (`transact_abi::V2TransactionSummary`'s own doc
/// comment) decodes purely by shape, so one fixture built for one
/// selector in that family is reused verbatim for a sibling by this
/// rebase alone.
fn with_selector(data: &str, new_selector: &str) -> String {
    format!("0x{}{}", new_selector.trim_start_matches("0x"), &data[10..])
}

fn current_cache_id(state: &mut AppState, query: &str) -> String {
    json(&handle(state, &req("GET", &format!("/fees{query}"), "")))["cacheId"]
        .as_str()
        .expect("cacheId")
        .to_string()
}

#[test]
fn hub_gasless_shield_relays_through_a_configured_gasless_wrapper() {
    let mut state = enabled_state_with_broadcast("hub-gasless-shield", "0x0000000000000000000000000000000000008001");
    let gasless_wrapper = "0x0000000000000000000000000000000000000031";
    state.relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper.parse().unwrap()), ..RelayConfig::default() });

    let cache_id = current_cache_id(&mut state, "");
    let body = serde_json::json!({
        "chainId": 31337,
        "to": gasless_wrapper,
        "data": GASLESS_SHIELD_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
        "idempotencyKey": "gasless-1",
        "feeShieldRandom": FEE_SHIELD_RANDOM,
    })
    .to_string();
    let resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(resp.status, 200, "{}", resp.body);
    assert!(json(&resp)["txHash"].as_str().is_some());
}

#[test]
fn hub_yield_adapter_relays_both_lend_and_shield_and_redeem_and_shield() {
    let mut state = enabled_state_with_broadcast("hub-yield-adapter", "0x0000000000000000000000000000000000008002");
    let yield_adapter = "0x0000000000000000000000000000000000000032";
    state.relay.configure(RelayConfig { yield_adapter: Some(yield_adapter.parse().unwrap()), ..RelayConfig::default() });

    let cache_id = current_cache_id(&mut state, "");
    let lend_body = serde_json::json!({
        "chainId": 31337, "to": yield_adapter, "data": LEND_AND_SHIELD_PAYLOAD, "feesCacheId": cache_id,
        "idempotencyKey": "lend-1",
    })
    .to_string();
    let lend_resp = handle(&mut state, &req("POST", "/relay", &lend_body));
    assert_eq!(lend_resp.status, 200, "{}", lend_resp.body);

    let cache_id = current_cache_id(&mut state, "");
    let redeem_body = serde_json::json!({
        "chainId": 31337, "to": yield_adapter, "data": REDEEM_AND_SHIELD_PAYLOAD, "feesCacheId": cache_id,
        "idempotencyKey": "redeem-1", "feeShieldRandom": FEE_SHIELD_RANDOM,
    })
    .to_string();
    let redeem_resp = handle(&mut state, &req("POST", "/relay", &redeem_body));
    assert_eq!(redeem_resp.status, 200, "{}", redeem_resp.body);
}

/// Strict target-to-selector pairing (requirement 2): `gaslessShield`'s
/// selector is legal on `gasless_wrapper`, never on the pool — even
/// though the pool is itself a valid, configured target on this exact
/// chain.
#[test]
fn selector_target_mismatch_is_400_invalid_data() {
    let mut state = enabled_state("selector-target-mismatch");
    let gasless_wrapper = "0x0000000000000000000000000000000000000033";
    state.relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper.parse().unwrap()), ..RelayConfig::default() });

    let cache_id = current_cache_id(&mut state, "");
    let body = serde_json::json!({
        "chainId": 31337, "to": HUB_POOL, "data": GASLESS_SHIELD_SELECTOR, "feesCacheId": cache_id,
    })
    .to_string();
    let resp = handle(&mut state, &req("POST", "/relay", &body));
    assert_eq!(resp.status, 400);
    let parsed = json(&resp);
    assert_eq!(parsed["error"], "INVALID_DATA");
    assert_eq!(parsed["code"], "INVALID_DATA");
}

/// Two REAL TCP JSON-RPC peers — the hub's and a configured client
/// chain's — proving `/fees?chainId=`, `POST /relay`, and
/// `GET /status/:txHash?chainId=` each resolve to the CORRECT peer, never
/// the other one.
#[test]
fn multi_chain_client_relay_fees_and_status_against_two_mock_rpc_servers() {
    let hub_sender = "0x1111111111111111111111111111111111111111";
    let client_sender = "0x2222222222222222222222222222222222222222";
    let hub_rpc = mock_rpc::spawn(hub_sender);
    let client_rpc = mock_rpc::spawn(client_sender);

    let client_pool = "0x0000000000000000000000000000000000000041";
    let client_gasless = "0x0000000000000000000000000000000000000042";

    let mut state = enabled_state("multi-chain-client-relay");
    state.relay.configure(RelayConfig {
        client_chains: vec![ClientChainConfig {
            chain_id: 31338,
            rpc_url: client_rpc.base_url.clone(),
            pool: client_pool.parse().unwrap(),
            gasless_wrapper_client: client_gasless.parse().unwrap(),
        }],
        ..RelayConfig::default()
    });
    state.relay.set_evm_broadcast(
        31337,
        HubCustodianRpcClient::new(&hub_rpc.base_url).expect("hub mock rpc client"),
        hub_sender.parse().expect("valid hub sender"),
    );
    state.relay.set_evm_broadcast(
        31338,
        HubCustodianRpcClient::new(&client_rpc.base_url).expect("client mock rpc client"),
        client_sender.parse().expect("valid client sender"),
    );

    // GET /fees?chainId=31338 — accepted (a configured client chain),
    // and the response reflects THAT chain id back, not the hub's.
    let fees_resp = handle(&mut state, &req("GET", "/fees?chainId=31338", ""));
    assert_eq!(fees_resp.status, 200);
    let fees = json(&fees_resp);
    assert_eq!(fees["chainId"], 31338);
    assert_eq!(fees["chain_id"], 31338);
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    // POST /relay against the client chain's pool — broadcasts a REAL
    // eth_sendTransaction against client_rpc, never hub_rpc.
    let relay_body = serde_json::json!({
        "chainId": 31338,
        "to": client_pool,
        "data": TRANSACT_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
        "idempotencyKey": "client-chain-1",
    })
    .to_string();
    let relay_resp = handle(&mut state, &req("POST", "/relay", &relay_body));
    assert_eq!(relay_resp.status, 200, "{}", relay_resp.body);
    let tx_hash = json(&relay_resp)["txHash"].as_str().expect("txHash").to_string();

    // GET /status/:txHash?chainId=31338 — explicit chainId routes to
    // client_rpc's real receipt, confirming the SAME chain it was
    // submitted on.
    client_rpc.set_receipt(&tx_hash, true, 55);
    let status_with_chain = handle(&mut state, &req("GET", &format!("/status/{tx_hash}?chainId=31338"), ""));
    assert_eq!(status_with_chain.status, 200);
    let status_with_chain_json = json(&status_with_chain);
    assert_eq!(status_with_chain_json["status"], "confirmed");
    assert_eq!(status_with_chain_json["blockNumber"], 55);

    // GET /status/:txHash without ?chainId= still resolves to the
    // RECORDED chain (31338, from the relay above), never silently
    // defaulting to the hub.
    let status_without_chain = handle(&mut state, &req("GET", &format!("/status/{tx_hash}"), ""));
    assert_eq!(status_without_chain.status, 200);
    assert_eq!(json(&status_without_chain)["status"], "confirmed");

    // The client chain's own gaslessWrapperClient target + selector also
    // relays successfully (strict pairing: this selector is INVALID_DATA
    // on the pool, legal only here).
    let fees_for_cross = json(&handle(&mut state, &req("GET", "/fees?chainId=31338", "")));
    let cross_body = serde_json::json!({
        "chainId": 31338,
        "to": client_gasless,
        "data": GASLESS_XCHAIN_SUFFICIENT_FEE,
        "feesCacheId": fees_for_cross["cacheId"],
        "idempotencyKey": "client-chain-cross-1",
        "feeShieldRandom": FEE_SHIELD_RANDOM,
    })
    .to_string();
    let cross_resp = handle(&mut state, &req("POST", "/relay", &cross_body));
    assert_eq!(cross_resp.status, 200, "{}", cross_resp.body);

    // An unconfigured chain id is still a hard 400, never silently
    // routed to either mock peer.
    let fees_for_unknown = json(&handle(&mut state, &req("GET", "/fees", "")));
    let unknown_chain_body = serde_json::json!({
        "chainId": 999,
        "to": client_pool,
        "data": TRANSACT_SELECTOR,
        "feesCacheId": fees_for_unknown["cacheId"],
    })
    .to_string();
    let unknown_chain_resp = handle(&mut state, &req("POST", "/relay", &unknown_chain_body));
    assert_eq!(unknown_chain_resp.status, 400);
    assert_eq!(json(&unknown_chain_resp)["code"], "INVALID_CHAIN");

    // The hub's own pool/shield selector still works unaffected by the
    // client chain being configured alongside it.
    let fees_for_hub = json(&handle(&mut state, &req("GET", "/fees", "")));
    let hub_shield_body = serde_json::json!({
        "chainId": 31337,
        "to": HUB_POOL,
        "data": SHIELD_SUFFICIENT_PAYLOAD,
        "feesCacheId": fees_for_hub["cacheId"],
        "idempotencyKey": "hub-shield-1",
    })
    .to_string();
    let hub_shield_resp = handle(&mut state, &req("POST", "/relay", &hub_shield_body));
    assert_eq!(hub_shield_resp.status, 200, "{}", hub_shield_resp.body);
}

#[test]
fn health_reports_the_hub_plus_every_configured_client_chain() {
    let client_sender = "0x3333333333333333333333333333333333333333";
    let client_rpc = mock_rpc::spawn(client_sender);

    let mut state = enabled_state("health-multichain");
    state.relay.configure(RelayConfig {
        client_chains: vec![ClientChainConfig {
            chain_id: 31338,
            rpc_url: client_rpc.base_url.clone(),
            pool: "0x0000000000000000000000000000000000000051".parse().unwrap(),
            gasless_wrapper_client: "0x0000000000000000000000000000000000000052".parse().unwrap(),
        }],
        ..RelayConfig::default()
    });
    state.relay.set_evm_broadcast(
        31338,
        HubCustodianRpcClient::new(&client_rpc.base_url).expect("client mock rpc client"),
        client_sender.parse().expect("valid client sender"),
    );

    let resp = handle(&mut state, &req("GET", "/health", ""));
    assert_eq!(resp.status, 200);
    let body = json(&resp);
    let chains = body["chains"].as_array().expect("chains array");
    assert_eq!(chains.len(), 2, "hub + one configured client chain");
    assert_eq!(chains[0]["chainName"], "local");
    let client_chain = &chains[1];
    assert_eq!(client_chain["domain"], 31338);
    assert!(client_chain["chainName"].as_str().expect("chainName").contains("31338"));
    // A real RPC is configured for the client chain, so its chainHead is
    // whatever mock_rpc answers eth_blockNumber with — never left at the
    // hub-only fallback of 0.
    assert!(client_chain["chainHead"].is_u64());
}

#[test]
fn cctp_status_rejects_malformed_hash_defaults_unknown_to_pending_and_reports_a_recorded_outcome() {
    let mut state = enabled_state("cctp-status");

    let bad = handle(&mut state, &req("GET", "/cctp-status/not-a-real-hash", ""));
    assert_eq!(bad.status, 400);
    assert_eq!(json(&bad)["code"], "INVALID_DATA");

    let unknown_hash = format!("0x{}", "11".repeat(32));
    let unknown = handle(&mut state, &req("GET", &format!("/cctp-status/{unknown_hash}"), ""));
    assert_eq!(unknown.status, 200);
    assert_eq!(json(&unknown)["status"], "pending");

    let delivered_hash = format!("0x{}", "22".repeat(32));
    state.relay.record_cctp_delivery(
        &delivered_hash,
        CctpDeliveryState::Delivered {
            dest_tx_hash: format!("0x{}", "33".repeat(32)),
            amount: "500000".to_string(),
            fee_executed: "50".to_string(),
        },
    );
    let delivered = handle(&mut state, &req("GET", &format!("/cctp-status/{delivered_hash}"), ""));
    assert_eq!(delivered.status, 200);
    let delivered_json = json(&delivered);
    assert_eq!(delivered_json["status"], "delivered");
    assert_eq!(delivered_json["amount"], "500000");
    assert_eq!(delivered_json["feeExecuted"], "50");
    assert!(delivered_json["destTxHash"].as_str().is_some());

    let failed_hash = format!("0x{}", "44".repeat(32));
    state.relay.record_cctp_delivery(&failed_hash, CctpDeliveryState::Failed { error: "timed out".to_string() });
    let failed = handle(&mut state, &req("GET", &format!("/cctp-status/{failed_hash}"), ""));
    assert_eq!(failed.status, 200);
    let failed_json = json(&failed);
    assert_eq!(failed_json["status"], "failed");
    assert_eq!(failed_json["error"], "timed out");
}

#[test]
fn cctp_status_is_404_when_the_relayer_is_disabled() {
    let mut state = AppState::open(scratch_db("cctp-status-disabled"), false).expect("open");
    let resp = handle(&mut state, &req("GET", &format!("/cctp-status/0x{}", "55".repeat(32)), ""));
    assert_eq!(resp.status, 404);
}
