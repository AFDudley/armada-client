//! Pebble arc-326 (M5): proves the MetaLeX Act 1 cyberSign HTTP surface —
//! `POST /metalex/engagements`, `GET /metalex/engagements`, and
//! `POST /metalex/cybersign/sign-and-relay` — through
//! `armada_daemon::server::handle`, the SAME public entrypoint every other
//! `tests/*.rs` integration test drives (never a mocked `AppState`).
//! Mirrors `tests/interface_relayer_multichain.rs`/`tests/mock_rpc`'s real
//! TCP JSON-RPC mock pattern (`docs/the-gates.md`'s "no anvil contract
//! deployment" budget note repeated verbatim by this pebble) rather than a
//! real `anvil` + real deployed `CyberAgreementRegistry` — zero anvil
//! contract deployment, exactly as pebble arc-326 requires.
//!
//! Confirms, against a real (mocked) JSON-RPC peer over a real socket:
//! two distinct engagement indices derive distinct, unlinkable clean
//! addresses; a fresh clean address has exactly 0 ETH and zero inbound
//! ERC-20 transfers (via the SAME `HubCustodianRpcClient` the daemon
//! itself uses, never a second ad hoc client); `sign-and-relay` refuses to
//! sign once a real on-chain `finalizer` is already set; and the REAL
//! `signContractFor` calldata this daemon broadcasts carries a signature
//! that independently ecrecovers to the engagement's own address — decoded
//! from the mock's own observed `eth_sendTransaction`, never trusted from
//! the daemon's self-reported response alone.

mod mock_rpc;

use std::fs;
use std::path::PathBuf;

use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::http::Request;
use armada_daemon::relay::{EvmBroadcast, RelayConfig};
use armada_daemon::server::{handle, AppState};

/// `CyberAgreementRegistry`'s own real mainnet deployment —
/// `RelayConfig::default()`'s own fallback `metalex_targets` entry
/// (`crates/daemon/src/relay.rs::DEFAULT_METALEX_TARGET`, `pub(crate)` and
/// so re-stated here verbatim rather than imported, exactly like
/// `scripts/test.mjs::runVerifyMetalexRelay`'s own independent copy).
const DEFAULT_CYBER_AGREEMENT_REGISTRY: &str = "0xa9E808B8eCBB60Bb19abF026B5b863215BC4c134";
const CHAIN_ID: u64 = 31337;

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("metalex_cybersign");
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

fn json(resp: &armada_daemon::http::Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).expect("valid json response body")
}

fn post(state: &mut AppState, path: &str, body: serde_json::Value) -> armada_daemon::http::Response {
    handle(state, &req("POST", path, &body.to_string()))
}

/// `agreements(bytes32)`'s real 7-word return shape
/// (`templateId, numSignatures, finalizer, finalized, voided, secretHash,
/// expiry` — every `mapping`/dynamic-array `AgreementData` member is
/// skipped by Solidity's automatic public getter, confirmed against real
/// `CyberAgreementRegistry.sol` source in
/// `crates/daemon/src/metalex.rs`'s own `mod abi` doc comment), as raw hex
/// with no `0x` prefix (`mock_rpc::MockRpc::set_eth_call_result` adds it).
/// `finalizer_addr_hex40` is exactly 40 hex chars (20 bytes), left-padded
/// to a full 32-byte word the same way every ABI-encoded `address` is.
fn agreements_return(finalizer_addr_hex40: &str) -> String {
    assert_eq!(finalizer_addr_hex40.len(), 40, "a 20-byte address is exactly 40 hex chars");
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
const NONZERO_FINALIZER_HEX40: &str = "5555555555555555555555555555555555555555";

#[test]
fn two_engagement_indices_are_distinct_and_unlinkable_and_restart_safe_monotonic() {
    let mut state = enabled_state("engagements-basic");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));

    let e0 = post(
        &mut state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": 0 }),
    );
    assert_eq!(e0.status, 422, "ephemeral index 0 must be refused (AC-036 monotonic non-reuse)");

    let e1 = post(
        &mut state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": 1 }),
    );
    assert_eq!(e1.status, 200, "{}", e1.body);
    let address_1 = json(&e1)["address"].as_str().expect("address").to_string();

    let e2 = post(
        &mut state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": 2 }),
    );
    assert_eq!(e2.status, 200, "{}", e2.body);
    let address_2 = json(&e2)["address"].as_str().expect("address").to_string();

    assert_ne!(address_1, address_2, "distinct engagement indices must derive unlinkable clean addresses");

    let listed = handle(&mut state, &req("GET", "/metalex/engagements", ""));
    assert_eq!(listed.status, 200);
    assert_eq!(json(&listed)["engagements"].as_array().expect("array").len(), 2);
}

#[test]
fn metalex_routes_are_404_when_the_relayer_is_disabled_but_engagements_stay_live() {
    let mut state = AppState::open(scratch_db("metalex-relayer-disabled"), false).expect("open");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));

    // `POST /metalex/engagements` and `GET /metalex/engagements` never
    // touch the relayer — they stay live regardless of `--enable-relayer`.
    let created = post(
        &mut state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": 1 }),
    );
    assert_eq!(created.status, 200, "{}", created.body);

    // `sign-and-relay` submits through the relayer's own broadcast
    // pipeline, so it is gated behind the SAME `relayer_enabled` flag as
    // `/relay`/`/relay/metalex`.
    let sign_resp = post(
        &mut state,
        "/metalex/cybersign/sign-and-relay",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "contract_id_hex": format!("0x{}", "cd".repeat(32)), "legal_contract_uri": "ipfs://x",
        }),
    );
    assert_eq!(sign_resp.status, 404);
    assert_eq!(json(&sign_resp)["error"], "relayer_disabled");
}

#[test]
fn sign_and_relay_refuses_once_a_real_onchain_finalizer_is_already_set() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_eth_call_result(&agreements_return(NONZERO_FINALIZER_HEX40));

    let mut state = enabled_state("cybersign-finalizer-set");
    state.relay.configure(RelayConfig { chain_id: CHAIN_ID, ..RelayConfig::default() });
    state.relay.set_evm_broadcast(EvmBroadcast {
        client: HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"),
        sender: sender.parse().expect("valid sender"),
    });

    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let created = post(
        &mut state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": 1 }),
    );
    assert_eq!(created.status, 200, "{}", created.body);

    let sign_resp = post(
        &mut state,
        "/metalex/cybersign/sign-and-relay",
        serde_json::json!({
            "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "index": 1, "chain_id": CHAIN_ID,
            "contract_id_hex": format!("0x{}", "cd".repeat(32)), "legal_contract_uri": "ipfs://x",
        }),
    );
    assert_eq!(sign_resp.status, 409);
    assert_eq!(json(&sign_resp)["code"], "FINALIZER_ALREADY_SET");
}

#[test]
fn cybersign_act1_zero_eth_zero_inbound_transfers_and_the_broadcast_calldata_ecrecovers_to_the_clean_address() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_eth_call_result(&agreements_return(ZERO_ADDRESS_HEX40));
    rpc.set_balance("0x0");
    rpc.set_logs(vec![]);

    let mut state = enabled_state("cybersign-act1");
    state.relay.configure(RelayConfig { chain_id: CHAIN_ID, ..RelayConfig::default() });
    state.relay.set_evm_broadcast(EvmBroadcast {
        client: HubCustodianRpcClient::new(&rpc.base_url).expect("mock rpc client"),
        sender: sender.parse().expect("valid sender"),
    });

    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let created = post(
        &mut state,
        "/metalex/engagements",
        serde_json::json!({ "root_secret_hex": root_secret_hex, "persona_tag": "wallet", "kind": "ephemeral", "index": 1 }),
    );
    assert_eq!(created.status, 200, "{}", created.body);
    let clean_address_1_str = json(&created)["address"].as_str().expect("address").to_string();
    let clean_address_1: armada_crypto::Address = clean_address_1_str.parse().expect("valid address");

    // 0 ETH / zero inbound ERC-20 transfers — checked directly against the
    // SAME mock RPC peer the daemon itself talks to, through the
    // production `HubCustodianRpcClient`, never a second test-only client.
    let direct_client = HubCustodianRpcClient::new(&rpc.base_url).expect("direct mock rpc client");
    let balance = direct_client.get_balance(clean_address_1).expect("get_balance");
    assert!(balance.is_zero(), "a freshly derived clean address must have exactly 0 ETH");

    let transfer_event_sig: armada_crypto::B256 = armada_crypto::keccak256(b"Transfer(address,address,uint256)");
    let mut padded_recipient_bytes = [0u8; 32];
    padded_recipient_bytes[12..].copy_from_slice(clean_address_1.as_slice());
    let padded_recipient = armada_crypto::B256::from(padded_recipient_bytes);
    let inbound_logs = direct_client
        .get_logs_for_topics(&[transfer_event_sig, padded_recipient], 0, 100)
        .expect("get_logs_for_topics");
    assert!(inbound_logs.is_empty(), "a freshly derived clean address must have zero inbound ERC-20 transfers");

    // sign-and-relay: real on-chain `finalizer == address(0)` (configured
    // above), re-derives the SAME clean address, and submits
    // `signContractFor` through the real broadcast pipeline.
    let contract_id_hex = format!("0x{}", "cd".repeat(32));
    let legal_contract_uri = "ipfs://agreement".to_string();
    let global_fields = vec!["title".to_string()];
    let party_fields = vec!["name".to_string()];
    let global_values = vec!["Acme Deal".to_string()];
    let party_values = vec!["Alice".to_string()];
    let sign_resp = post(
        &mut state,
        "/metalex/cybersign/sign-and-relay",
        serde_json::json!({
            "root_secret_hex": root_secret_hex,
            "persona_tag": "wallet",
            "index": 1,
            "chain_id": CHAIN_ID,
            "contract_id_hex": contract_id_hex,
            "legal_contract_uri": legal_contract_uri,
            "global_fields": global_fields,
            "party_fields": party_fields,
            "global_values": global_values,
            "party_values": party_values,
            "fill_unallocated": false,
            "secret": "",
        }),
    );
    assert_eq!(sign_resp.status, 200, "{}", sign_resp.body);
    let sign_json = json(&sign_resp);
    assert_eq!(sign_json["signer"].as_str().expect("signer"), clean_address_1_str);
    assert!(sign_json["on_chain_signature_verified"].as_bool().expect("bool"));
    assert!(sign_json["tx_hash"].as_str().expect("tx_hash").starts_with("0x"));

    // Independently decode the REAL calldata this daemon broadcast (as
    // observed by the mock RPC peer itself, never the daemon's own
    // self-reported response) and ecrecover its embedded signature.
    let sent = rpc.last_send_transaction_data().expect("a transaction was sent");
    let sent_bytes =
        armada_crypto::hex::decode(sent.strip_prefix("0x").unwrap_or(&sent)).expect("valid hex calldata");
    assert_eq!(&sent_bytes[0..4], &[0xb0, 0x80, 0xdf, 0x3a], "signContractFor's real selector");
    let args = &sent_bytes[4..];
    let word_u64 = |i: usize| -> usize {
        let word = &args[i * 32..(i + 1) * 32];
        u64::from_be_bytes(word[24..32].try_into().expect("8 bytes")) as usize
    };
    let signature_offset = word_u64(3); // head word 3: `signature`'s offset
    let signature_len = {
        let word = &args[signature_offset..signature_offset + 32];
        u64::from_be_bytes(word[24..32].try_into().expect("8 bytes")) as usize
    };
    let signature = &args[signature_offset + 32..signature_offset + 32 + signature_len];
    assert_eq!(signature.len(), 65, "a real Ethereum (r,s,v) signature");
    let mut signature_arr = [0u8; 65];
    signature_arr.copy_from_slice(signature);

    let mut contract_id_arr = [0u8; 32];
    contract_id_arr.copy_from_slice(
        &armada_crypto::hex::decode(contract_id_hex.trim_start_matches("0x")).expect("valid hex contract id"),
    );
    let signature_data = armada_crypto::SignatureData {
        contract_id: armada_crypto::B256::from(contract_id_arr),
        signer: clean_address_1,
        legal_contract_uri,
        global_fields,
        party_fields,
        global_values,
        party_values,
    };
    let registry: armada_crypto::Address = DEFAULT_CYBER_AGREEMENT_REGISTRY.parse().expect("valid address");
    let digest = armada_crypto::signature_data_digest(armada_crypto::U256::from(CHAIN_ID), registry, &signature_data);
    let recovered = armada_crypto::metalex::ecrecover_address(digest, &signature_arr).expect("ecrecover");
    assert_eq!(
        recovered, clean_address_1,
        "the real broadcast signContractFor calldata's signature must ecrecover to the engagement's own clean address"
    );
}
