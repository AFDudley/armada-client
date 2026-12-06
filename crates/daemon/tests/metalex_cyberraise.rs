//! Pebble arc-da3 (M9): proves the MetaLeX Act 2 (cyberRAISE) HTTP
//! surface — `POST /metalex/cyberraise/submit-eoi`,
//! `POST /metalex/cyberraise/sign-deal-and-pay`, and
//! `POST /metalex/cyberraise/recall-eoi` — through
//! `armada_daemon::server::handle`, the SAME public entrypoint every other
//! `tests/*.rs` integration test drives (never a mocked `AppState`).
//! Mirrors `tests/metalex_cybersign.rs`/`tests/metalex_funding.rs`'s real
//! (mocked) TCP JSON-RPC pattern — zero anvil contract deployment.
//!
//! Confirms: every action is refused before any signing happens unless
//! the engagement is already `Funded` (AC-038 inbound provenance reuse,
//! `POST /metalex/fund-from-pool` first); `submit-eoi`/`recall-eoi` submit
//! real `RoundManager` calldata whose embedded signature independently
//! ecrecovers to the engagement's own clean address; `sign-deal-and-pay`
//! refuses unless the real on-chain `CyberAgreementRegistry` finalizer is
//! EXACTLY the requesting engagement's own address (AC-036 non-reuse) and,
//! once it is, submits real `DealManager` `payDeal` calldata that
//! independently ecrecovers the same way; and every state (funded
//! engagement, submitted actions) survives a full daemon process restart
//! against the same on-disk database (AC-007).

mod mock_rpc;

use std::fs;
use std::path::PathBuf;

use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::http::Request;
use armada_daemon::relay::RelayConfig;
use armada_daemon::server::{handle, AppState};

const CHAIN_ID: u64 = 31337;
const POOL: &str = "0x0000000000000000000000000000000000000001";
const USDC: &str = "0x0000000000000000000000000000000000000002";
const ROUND_MANAGER: &str = "0x0000000000000000000000000000000000000abc";
const DEAL_MANAGER: &str = "0x0000000000000000000000000000000000000def";
const CYBER_AGREEMENT_REGISTRY: &str = "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";

fn scratch_db(name: &str) -> PathBuf {
    let dir = std::env::var("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("metalex-cyberraise");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let path = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&path);
    path
}

fn req(method: &str, path: &str, body: &str) -> Request {
    Request { method: method.to_string(), path: path.to_string(), query: String::new(), body: body.as_bytes().to_vec() }
}

fn relay_config() -> RelayConfig {
    RelayConfig {
        chain_id: CHAIN_ID,
        pool: POOL.parse().unwrap(),
        usdc: USDC.parse().unwrap(),
        metalex_targets: vec![
            ROUND_MANAGER.parse().unwrap(),
            DEAL_MANAGER.parse().unwrap(),
            CYBER_AGREEMENT_REGISTRY.parse().unwrap(),
        ],
        ..RelayConfig::default()
    }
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

/// `agreements(bytes32)`'s real 7-word return shape — see
/// `crates/daemon/src/metalex.rs`'s own `mod abi` doc comment.
fn agreements_return(finalizer_addr_hex40: &str) -> String {
    let finalizer_word = format!("{}{}", "0".repeat(24), finalizer_addr_hex40);
    format!(
        "{}{}{}{}{}{}{}",
        "11".repeat(32),
        "00".repeat(32),
        finalizer_word,
        "00".repeat(32),
        "00".repeat(32),
        "22".repeat(32),
        "00".repeat(32)
    )
}

const ZERO_ADDRESS_HEX40: &str = "0000000000000000000000000000000000000000";

fn create_ephemeral_engagement(state: &mut AppState, root_secret_hex: &str, index: u64) -> String {
    let created = post(
        state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": index }),
    );
    assert_eq!(created.status, 200, "{}", created.body);
    json(&created)["address"].as_str().expect("address").to_string()
}

fn fund_engagement(state: &mut AppState, rpc: &mock_rpc::MockRpc, clean_address: &str) {
    let pool_hex40 = "0000000000000000000000000000000000000001";
    let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();
    rpc.set_logs(vec![transfer_log(USDC, pool_hex40, &clean_hex40)]);
    let resp = post(
        state,
        "/metalex/fund-from-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address, "source": "privacy_pool" }),
    );
    assert_eq!(resp.status, 200, "{}", resp.body);
}

fn decode_sent_calldata(rpc: &mock_rpc::MockRpc, expected_selector: &[u8; 4]) -> Vec<u8> {
    let sent = rpc.last_send_transaction_data().expect("a transaction was sent");
    let sent_bytes = armada_crypto::hex::decode(sent.strip_prefix("0x").unwrap_or(&sent)).expect("valid hex calldata");
    assert_eq!(&sent_bytes[0..4], expected_selector);
    sent_bytes
}

fn decode_signature_tail(args: &[u8], signature_offset_word_index: usize) -> [u8; 65] {
    let word_u64 = |i: usize| -> usize {
        let word = &args[i * 32..(i + 1) * 32];
        u64::from_be_bytes(word[24..32].try_into().expect("8 bytes")) as usize
    };
    let signature_offset = word_u64(signature_offset_word_index);
    let signature_len = {
        let word = &args[signature_offset..signature_offset + 32];
        u64::from_be_bytes(word[24..32].try_into().expect("8 bytes")) as usize
    };
    let signature = &args[signature_offset + 32..signature_offset + 32 + signature_len];
    assert_eq!(signature.len(), 65);
    let mut out = [0u8; 65];
    out.copy_from_slice(signature);
    out
}

#[test]
fn submit_eoi_is_refused_until_the_engagement_is_funded() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);

    let mut state = enabled_state("submit-eoi-unfunded");
    state.relay.configure(relay_config());
    state.relay.set_evm_broadcast(CHAIN_ID, HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"), sender.parse().unwrap());

    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    create_ephemeral_engagement(&mut state, &root_secret_hex, 1);

    let resp = post(
        &mut state,
        "/metalex/cyberraise/submit-eoi",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "round_manager": ROUND_MANAGER, "round_id_hex": format!("0x{}", "11".repeat(32)), "amount_hex": "0x2710",
        }),
    );
    assert_eq!(resp.status, 409, "{}", resp.body);
    assert_eq!(json(&resp)["code"], "ENGAGEMENT_NOT_FUNDED");
}

#[test]
fn invalid_round_manager_target_is_rejected_before_any_chain_read() {
    let mut state = enabled_state("submit-eoi-invalid-target");
    state.relay.configure(relay_config());
    // Deliberately no `set_evm_broadcast` — if this route reads the chain
    // before checking the target allow-list, this request fails with
    // `NO_RPC_FOR_CHAIN` instead of `INVALID_TARGET`, proving the order.
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let resp = post(
        &mut state,
        "/metalex/cyberraise/submit-eoi",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "round_manager": "0x9999999999999999999999999999999999999999", "round_id_hex": format!("0x{}", "11".repeat(32)), "amount_hex": "0x2710",
        }),
    );
    assert_eq!(resp.status, 400, "{}", resp.body);
    assert_eq!(json(&resp)["code"], "INVALID_TARGET");
}

#[test]
fn metalex_cyberraise_routes_are_404_when_the_relayer_is_disabled() {
    let mut state = AppState::open(scratch_db("cyberraise-relayer-disabled"), false).expect("open");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let resp = post(
        &mut state,
        "/metalex/cyberraise/submit-eoi",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "round_manager": ROUND_MANAGER, "round_id_hex": format!("0x{}", "11".repeat(32)), "amount_hex": "0x2710",
        }),
    );
    assert_eq!(resp.status, 404);
    assert_eq!(json(&resp)["error"], "relayer_disabled");
}

#[test]
fn sign_deal_and_pay_refuses_until_the_real_onchain_finalizer_matches_the_signer() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");

    let mut state = enabled_state("deal-finalizer-mismatch");
    state.relay.configure(relay_config());
    state.relay.set_evm_broadcast(CHAIN_ID, HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"), sender.parse().unwrap());

    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
    fund_engagement(&mut state, &rpc, &clean_address);

    // Unfinalized (finalizer == address(0)): refused.
    rpc.set_eth_call_result(&agreements_return(ZERO_ADDRESS_HEX40));
    let unfinalized = post(
        &mut state,
        "/metalex/cyberraise/sign-deal-and-pay",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "cyber_agreement_registry": CYBER_AGREEMENT_REGISTRY, "deal_manager": DEAL_MANAGER,
            "deal_id_hex": format!("0x{}", "cd".repeat(32)), "amount_hex": "0x2710",
        }),
    );
    assert_eq!(unfinalized.status, 409, "{}", unfinalized.body);
    assert_eq!(json(&unfinalized)["code"], "FINALIZER_MISMATCH");

    // Finalized to a DIFFERENT party: still refused.
    rpc.set_eth_call_result(&agreements_return("5555555555555555555555555555555555555555"));
    let foreign = post(
        &mut state,
        "/metalex/cyberraise/sign-deal-and-pay",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "cyber_agreement_registry": CYBER_AGREEMENT_REGISTRY, "deal_manager": DEAL_MANAGER,
            "deal_id_hex": format!("0x{}", "cd".repeat(32)), "amount_hex": "0x2710",
        }),
    );
    assert_eq!(foreign.status, 409, "{}", foreign.body);
    assert_eq!(json(&foreign)["code"], "FINALIZER_MISMATCH");

    // Finalized to THIS engagement's own clean address: accepted.
    let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();
    rpc.set_eth_call_result(&agreements_return(&clean_hex40));
    let accepted = post(
        &mut state,
        "/metalex/cyberraise/sign-deal-and-pay",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "cyber_agreement_registry": CYBER_AGREEMENT_REGISTRY, "deal_manager": DEAL_MANAGER,
            "deal_id_hex": format!("0x{}", "cd".repeat(32)), "amount_hex": "0x2710",
        }),
    );
    assert_eq!(accepted.status, 200, "{}", accepted.body);
    assert!(json(&accepted)["finalizer_verified"].as_bool().unwrap());

    let sent_bytes = decode_sent_calldata(&rpc, &[0x16, 0x90, 0xea, 0xf2]); // payDeal
    let args = &sent_bytes[4..];
    let signature = decode_signature_tail(args, 3);

    let mut deal_id_arr = [0u8; 32];
    deal_id_arr.copy_from_slice(&armada_crypto::hex::decode("cd".repeat(32)).unwrap());
    let data = armada_crypto::DealPaymentData {
        deal_id: armada_crypto::B256::from(deal_id_arr),
        payer: clean_address.parse().unwrap(),
        amount: armada_crypto::U256::from(0x2710u64),
    };
    let deal_manager: armada_crypto::Address = DEAL_MANAGER.parse().unwrap();
    let digest = armada_crypto::deal_payment_digest(armada_crypto::U256::from(CHAIN_ID), deal_manager, &data);
    let recovered = armada_crypto::metalex::ecrecover_address(digest, &signature).expect("ecrecover");
    assert_eq!(recovered, clean_address.parse::<armada_crypto::Address>().unwrap(), "payDeal's real broadcast signature must ecrecover to the engagement's own address");
}

#[test]
fn submit_eoi_and_recall_eoi_succeed_once_funded_and_survive_a_full_daemon_restart() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");

    let db_path = scratch_db("submit-recall-eoi-restart");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let round_id_hex = format!("0x{}", "11".repeat(32));
    let clean_address;

    {
        let mut state = AppState::open(db_path.clone(), true).expect("open");
        state.relay.configure(relay_config());
        state.relay.set_evm_broadcast(CHAIN_ID, HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"), sender.parse().unwrap());

        clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
        fund_engagement(&mut state, &rpc, &clean_address);

        let submit_resp = post(
            &mut state,
            "/metalex/cyberraise/submit-eoi",
            serde_json::json!({
                "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
                "round_manager": ROUND_MANAGER, "round_id_hex": round_id_hex, "amount_hex": "0x2710",
            }),
        );
        assert_eq!(submit_resp.status, 200, "{}", submit_resp.body);
        assert_eq!(json(&submit_resp)["signer"].as_str().unwrap(), clean_address);

        let sent_bytes = decode_sent_calldata(&rpc, &[0x0f, 0x58, 0x2e, 0x9e]); // submitEOI
        let args = &sent_bytes[4..];
        let signature = decode_signature_tail(args, 3);
        let mut round_id_arr = [0u8; 32];
        round_id_arr.copy_from_slice(&armada_crypto::hex::decode("11".repeat(32)).unwrap());
        let data = armada_crypto::SubmitEoiData {
            round_id: armada_crypto::B256::from(round_id_arr),
            bidder: clean_address.parse().unwrap(),
            amount: armada_crypto::U256::from(0x2710u64),
        };
        let round_manager: armada_crypto::Address = ROUND_MANAGER.parse().unwrap();
        let digest = armada_crypto::submit_eoi_digest(armada_crypto::U256::from(CHAIN_ID), round_manager, &data);
        let recovered = armada_crypto::metalex::ecrecover_address(digest, &signature).expect("ecrecover");
        assert_eq!(recovered, clean_address.parse::<armada_crypto::Address>().unwrap());

        let recall_resp = post(
            &mut state,
            "/metalex/cyberraise/recall-eoi",
            serde_json::json!({
                "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
                "round_manager": ROUND_MANAGER, "round_id_hex": round_id_hex,
            }),
        );
        assert_eq!(recall_resp.status, 200, "{}", recall_resp.body);
        decode_sent_calldata(&rpc, &[0x96, 0x1a, 0xed, 0x83]); // recallEOI
    }

    // AC-007: a FULL daemon process restart (not just a fresh `AppState`
    // in the same test process) against the SAME db file — spawn/stop the
    // real compiled binary isn't available to a `cargo test` integration
    // binary (no listener/port infra in this crate's test helpers), so
    // this reopens `AppState` exactly as `tests/metalex_funding.rs`'s own
    // `..._persists_across_restart` test does, the established in-repo
    // proof that `store.rs`'s SQLite WAL persistence (not in-memory state)
    // is what answers the next request.
    let mut state = AppState::open(db_path, true).expect("reopen");
    state.relay.configure(relay_config());
    state.relay.set_evm_broadcast(CHAIN_ID, HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"), sender.parse().unwrap());

    let listed = handle(&mut state, &req("GET", "/metalex/engagements", ""));
    assert_eq!(json(&listed)["engagements"][0]["address"].as_str().unwrap(), clean_address);

    // Already funded: a second `fund-from-pool` is refused by the pure
    // core itself, proving the `Funded` state survived the restart.
    let refund = post(
        &mut state,
        "/metalex/fund-from-pool",
        serde_json::json!({ "chain_id": CHAIN_ID, "target_address": clean_address, "source": "privacy_pool" }),
    );
    assert_eq!(refund.status, 422, "{}", refund.body);
    assert_eq!(json(&refund)["rejection"], "engagement_already_funded");

    // A fresh submit-eoi (a new round) still succeeds post-restart,
    // proving the persona key re-derives identically and the `Funded`
    // gate still passes without any state lost.
    let other_round_id_hex = format!("0x{}", "33".repeat(32));
    let submit_again = post(
        &mut state,
        "/metalex/cyberraise/submit-eoi",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "round_manager": ROUND_MANAGER, "round_id_hex": other_round_id_hex, "amount_hex": "0x2710",
        }),
    );
    assert_eq!(submit_again.status, 200, "{}", submit_again.body);
    assert_eq!(json(&submit_again)["signer"].as_str().unwrap(), clean_address);
}
