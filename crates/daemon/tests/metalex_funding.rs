//! Pebble arc-2dc (M6): proves the MetaLeX AC-038 pool-funding/pool-return
//! HTTP surface — `POST /metalex/fund-from-pool` and
//! `POST /metalex/return-to-pool` — through `armada_daemon::server::handle`,
//! the SAME public entrypoint every other `tests/*.rs` integration test
//! drives (never a mocked `AppState`). Mirrors
//! `tests/metalex_cybersign.rs`'s real (mocked) TCP JSON-RPC pattern — zero
//! anvil contract deployment.
//!
//! Confirms: a funding target that was never derived via
//! `POST /metalex/engagements` is refused before any chain read happens
//! (`non_derived_target_rejected_ok`); a real inbound ERC-20 `Transfer` log
//! to the derived clean address, observed from the configured
//! `PrivacyPool` address, is accepted (`provenance_assertion_ok`'s positive
//! half); the IDENTICAL claim is refused once the observed `from` is some
//! other address — a tainted source (`provenance_assertion_ok`'s negative
//! half); and a real outbound return to a `"0zk..."` destination, backed by
//! a real outbound Transfer log landing at the configured pool, is
//! accepted and transitions the engagement to `Returned`.

mod mock_rpc;

use std::fs;
use std::path::PathBuf;

use armada_daemon::http::Request;
use armada_daemon::relay::RelayConfig;
use armada_daemon::server::{handle, AppState};

const CHAIN_ID: u64 = 31337;
const POOL: &str = "0x0000000000000000000000000000000000000001";
const USDC: &str = "0x0000000000000000000000000000000000000002";

fn scratch_db(name: &str) -> PathBuf {
    let dir = std::env::var("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("metalex-funding");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let path = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&path);
    path
}

fn req(method: &str, path: &str, body: &str) -> Request {
    Request { method: method.to_string(), path: path.to_string(), query: String::new(), body: body.as_bytes().to_vec() }
}

fn enabled_state(name: &str) -> AppState {
    AppState::open(scratch_db(name), true).expect("open")
}

fn json(resp: &armada_daemon::http::Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).expect("valid json response body")
}

fn post(state: &mut AppState, path: &str, body: serde_json::Value) -> armada_daemon::http::Response {
    handle(state, &req("POST", path, &body.to_string()))
}

const TRANSFER_EVENT_TOPIC0: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

fn padded_topic(addr_hex40: &str) -> String {
    format!("0x{}{}", "0".repeat(24), addr_hex40)
}

fn transfer_log(token: &str, from_hex40: &str, to_hex40: &str) -> serde_json::Value {
    serde_json::json!({
        "address": token,
        "topics": [TRANSFER_EVENT_TOPIC0, padded_topic(from_hex40), padded_topic(to_hex40)],
        "data": format!("0x{}", "0".repeat(64)),
        "blockNumber": "0x1",
        "blockHash": format!("0x{}", "11".repeat(32)),
        "transactionHash": format!("0x{}", "22".repeat(32)),
        "logIndex": "0x0",
    })
}

fn create_ephemeral_engagement(state: &mut AppState, root_secret_hex: &str, index: u64) -> String {
    let created = post(
        state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": index }),
    );
    assert_eq!(created.status, 200, "{}", created.body);
    json(&created)["address"].as_str().expect("address").to_string()
}

#[test]
fn non_derived_target_is_rejected_before_any_chain_read() {
    let mut state = enabled_state("non-derived-target");
    state.relay.configure(RelayConfig { chain_id: CHAIN_ID, pool: POOL.parse().unwrap(), usdc: USDC.parse().unwrap(), ..RelayConfig::default() });
    // Deliberately no `set_evm_broadcast` — if this route reads the chain
    // before checking derivation, this request fails with `NO_RPC_FOR_CHAIN`
    // instead of `target_not_derived`, proving the rejection order.
    let resp = post(
        &mut state,
        "/metalex/fund-from-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "target_address": "0x9999999999999999999999999999999999999999", "source": "privacy_pool" }),
    );
    assert_eq!(resp.status, 422, "{}", resp.body);
    let body = json(&resp);
    assert_eq!(body["accepted"], false);
    assert_eq!(body["rejection"], "target_not_derived");
}

#[test]
fn inbound_funding_from_the_configured_pool_is_accepted_and_persists_across_restart() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    let pool_hex40 = "0000000000000000000000000000000000000001";
    rpc.set_block_number("0x10");

    let db_path = scratch_db("inbound-accepted");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));

    {
        let mut state = AppState::open(db_path.clone(), true).expect("open");
        state.relay.configure(RelayConfig { chain_id: CHAIN_ID, pool: POOL.parse().unwrap(), usdc: USDC.parse().unwrap(), ..RelayConfig::default() });
        state.relay.set_evm_broadcast(
            CHAIN_ID,
            armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"),
            sender.parse().expect("valid sender"),
        );

        let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
        let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();
        rpc.set_logs(vec![transfer_log(USDC, pool_hex40, &clean_hex40)]);

        let resp = post(
            &mut state,
            "/metalex/fund-from-pool",
            serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address, "source": "privacy_pool" }),
        );
        assert_eq!(resp.status, 200, "{}", resp.body);
        let body = json(&resp);
        assert_eq!(body["accepted"], true);
        assert_eq!(body["source"], "privacy_pool");

        // Already-funded: a second `fund-from-pool` against the same
        // engagement is refused by the pure core itself.
        let second = post(
            &mut state,
            "/metalex/fund-from-pool",
            serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address, "source": "privacy_pool" }),
        );
        assert_eq!(second.status, 422, "{}", second.body);
        assert_eq!(json(&second)["rejection"], "engagement_already_funded");
    }

    // AC-007: a fresh `AppState` against the SAME db file resumes the
    // identical `Funded` state — never re-fundable after a restart.
    {
        let mut state = AppState::open(db_path, true).expect("reopen");
        state.relay.configure(RelayConfig { chain_id: CHAIN_ID, pool: POOL.parse().unwrap(), usdc: USDC.parse().unwrap(), ..RelayConfig::default() });
        state.relay.set_evm_broadcast(
            CHAIN_ID,
            armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"),
            sender.parse().expect("valid sender"),
        );
        let clean_address_rows = {
            let listed = handle(&mut state, &req("GET", "/metalex/engagements", ""));
            json(&listed)["engagements"][0]["address"].as_str().expect("address").to_string()
        };
        let resp = post(
            &mut state,
            "/metalex/fund-from-pool",
            serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address_rows, "source": "privacy_pool" }),
        );
        assert_eq!(resp.status, 422, "{}", resp.body);
        assert_eq!(json(&resp)["rejection"], "engagement_already_funded");
    }
}

#[test]
fn inbound_funding_from_a_tainted_source_is_refused() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");

    let mut state = enabled_state("inbound-tainted");
    state.relay.configure(RelayConfig { chain_id: CHAIN_ID, pool: POOL.parse().unwrap(), usdc: USDC.parse().unwrap(), ..RelayConfig::default() });
    state.relay.set_evm_broadcast(
        CHAIN_ID,
        armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"),
        sender.parse().expect("valid sender"),
    );

    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
    let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();

    // The observed inbound transfer's `from` is some random address, NOT
    // the configured `PrivacyPool` — a tainted source.
    let tainted_from = "5555555555555555555555555555555555555555";
    rpc.set_logs(vec![transfer_log(USDC, tainted_from, &clean_hex40)]);

    let resp = post(
        &mut state,
        "/metalex/fund-from-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address, "source": "privacy_pool" }),
    );
    assert_eq!(resp.status, 422, "{}", resp.body);
    let body = json(&resp);
    assert_eq!(body["accepted"], false);
    assert_eq!(body["rejection"], "provenance_rejected");
}

#[test]
fn outbound_return_to_a_zero_zk_destination_backed_by_a_real_transfer_to_the_pool_succeeds() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");

    let mut state = enabled_state("outbound-accepted");
    state.relay.configure(RelayConfig { chain_id: CHAIN_ID, pool: POOL.parse().unwrap(), usdc: USDC.parse().unwrap(), ..RelayConfig::default() });
    state.relay.set_evm_broadcast(
        CHAIN_ID,
        armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"),
        sender.parse().expect("valid sender"),
    );

    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
    let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();
    let pool_hex40 = "0000000000000000000000000000000000000001";

    rpc.set_logs(vec![transfer_log(USDC, pool_hex40, &clean_hex40)]);
    let fund_resp = post(
        &mut state,
        "/metalex/fund-from-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address, "source": "privacy_pool" }),
    );
    assert_eq!(fund_resp.status, 200, "{}", fund_resp.body);

    // A non-`0zk` destination is refused by the pure core before any
    // chain read — `WithdrawalDestination::External`.
    let external = post(
        &mut state,
        "/metalex/return-to-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "source_address": clean_address, "destination": "0xdeadbeef" }),
    );
    assert_eq!(external.status, 422, "{}", external.body);
    assert_eq!(json(&external)["rejection"], "outbound_not_zero_zk");

    // The real outbound Transfer log off `clean_address` lands at the
    // configured pool — the ONLY way funds actually reach a 0zk note.
    rpc.set_logs(vec![transfer_log(USDC, &clean_hex40, pool_hex40)]);
    let returned = post(
        &mut state,
        "/metalex/return-to-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "source_address": clean_address, "destination": "0zk1qyqqqqdlxjkjvp2h8jay" }),
    );
    assert_eq!(returned.status, 200, "{}", returned.body);
    assert_eq!(json(&returned)["accepted"], true);

    // Terminal: a second return against the same (now `Returned`)
    // engagement is refused.
    let second = post(
        &mut state,
        "/metalex/return-to-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "source_address": clean_address, "destination": "0zk1qyqqqqdlxjkjvp2h8jay" }),
    );
    assert_eq!(second.status, 422, "{}", second.body);
    assert_eq!(json(&second)["rejection"], "no_active_engagement");
}
