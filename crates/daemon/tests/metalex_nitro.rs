//! Pebble arc-622d (M7): proves the MetaLeX HubCustodian standing-inventory
//! Nitro-hub funding HTTP surface — `POST /metalex/fund-from-nitro` —
//! through `armada_daemon::server::handle`, the SAME public entrypoint
//! every other `tests/*.rs` integration test drives (never a mocked
//! `AppState`). Mirrors `tests/metalex_funding.rs`'s real (mocked) TCP
//! JSON-RPC pattern — zero anvil contract deployment — while using REAL
//! `armada_crypto::FrostGroup` cryptography throughout (the mock RPC
//! stands in only for the chain transport, never for the FROST signing
//! math). The co-signed channel update's own 96-byte ABI-encoded FROST
//! `GroupSignature` is a REAL threshold signature
//! (`hub_custodian_abi::encode_group_signature`'s own wire shape, the
//! exact payload Charter `HubCustodianSol.isValidSignature` decodes):
//! `mock_rpc`'s `eth_call` answers a fixed configured
//! `isValidSignature` result regardless of its input, so these tests
//! never cryptographically verify that result against the real on-chain
//! contract itself (`tests/hub_custodian_evm.rs` already does, against a
//! live `anvil`) — only the digest-match/revert/provenance wiring this
//! module's own doc below describes.
//!
//! Confirms: a funding target that was never derived via
//! `POST /metalex/engagements` is refused before any chain read
//! (`target_not_derived`); an unconfigured `--hub-custodian` is a hard
//! `502` before any chain read either; a channel update whose claimed
//! digest does not match the real recomputed
//! `armada_crypto::deposit_binding(channel_id, amount)` is refused
//! (`channel_update_wrong_binding`) — `channel_update_signed_ok`'s
//! negative half; a REAL FROST-signed `HubCustodian.execute` that
//! reverts on-chain is refused (`HUB_PAYOUT_REVERTED`) and leaves the
//! engagement unfunded (`hub_inventory_payout_ok`'s negative half); a
//! confirmed payout whose resulting `Transfer` log does not originate
//! from the configured custodian is refused (`provenance_rejected`,
//! `provenance_assertion_ok`'s negative half); and the full real pipeline
//! — a real FROST-signed channel update, real FROST-signed
//! `execute(usdc, 0, transfer(target, amount), signature)` calldata
//! (independently re-decoded, never trusted from the daemon's own
//! self-report), and a real resulting `Transfer` log from the custodian —
//! succeeds, persists `Funded`, and survives a full daemon restart
//! (AC-007).

mod mock_rpc;

use std::fs;
use std::path::PathBuf;

use armada_crypto::rand_chacha::rand_core::SeedableRng;
use armada_crypto::rand_chacha::ChaCha20Rng;
use armada_crypto::{deposit_binding, hex, hub_custodian_abi, Address, FrostGroup, U256};
use armada_daemon::http::Request;
use armada_daemon::relay::RelayConfig;
use armada_daemon::server::{handle, AppState, HubCustodianConfig};

const CHAIN_ID: u64 = 31337;
const POOL: &str = "0x0000000000000000000000000000000000000001";
const USDC: &str = "0x0000000000000000000000000000000000000002";
const CUSTODIAN: &str = "0x00000000000000000000000000000000000ab1de";

fn scratch_db(name: &str) -> PathBuf {
    let dir = std::env::var("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir())
        .join("metalex-nitro");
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

/// Independent ERC-20 `transfer(address,uint256)` encoder — built from
/// the public ABI spec, never imported from `crate::metalex_nitro`'s own
/// (private) encoder, so this test's expected calldata is a genuine
/// second, independently-derived oracle.
fn erc20_transfer_calldata(to: &str, amount: u64) -> Vec<u8> {
    let mut data = Vec::with_capacity(4 + 64);
    data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&hex::decode(to.trim_start_matches("0x")).expect("valid hex address"));
    data.extend_from_slice(&U256::from(amount).to_be_bytes::<32>());
    data
}

fn configure(state: &mut AppState, rpc_base_url: &str, sender: &str) {
    state.relay.configure(RelayConfig { chain_id: CHAIN_ID, pool: POOL.parse().unwrap(), usdc: USDC.parse().unwrap(), ..RelayConfig::default() });
    state.relay.set_evm_broadcast(
        CHAIN_ID,
        armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(rpc_base_url).expect("mock rpc client"),
        sender.parse().expect("valid sender"),
    );
    state.set_hub_custodian(HubCustodianConfig {
        client: armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(rpc_base_url).expect("mock rpc client"),
        custodian: CUSTODIAN.parse().expect("valid custodian"),
    });
}

fn rng_for(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

/// A real 96-byte ABI-encoded FROST `GroupSignature` over `digest` — the
/// exact wire shape the real deployed Charter `HubCustodianSol.
/// isValidSignature` decodes (`abi.decode(signature, (GroupSignature))`).
/// `mock_rpc`'s `eth_call` answers a fixed configured result regardless
/// of its input (see this module's own doc comment), but `seed` still
/// drives a genuinely distinct real FROST threshold signature per call
/// site, never a hand-picked opaque blob.
fn frost_channel_update_signature(digest: armada_crypto::B256, seed: u64) -> [u8; 96] {
    let group = FrostGroup::keygen_2_of_3(&mut rng_for(seed)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], digest, &mut rng_for(seed.wrapping_add(1))).expect("sign");
    let encoded = hub_custodian_abi::encode_group_signature(sig);
    let mut out = [0u8; 96];
    out.copy_from_slice(&encoded);
    out
}

/// `0x1626ba7e` (EIP-1271 magic value), left-aligned in its 32-byte word
/// — the real deployed `HubCustodian.isValidSignature`'s accepted return
/// shape (`decode_bytes4` reads the first 4 bytes).
fn eip1271_magic_word() -> String {
    format!("1626ba7e{}", "0".repeat(56))
}

fn fund_from_nitro_request(
    target: &str,
    channel_id_hex: &str,
    amount: u64,
    channel_update_digest_hex: &str,
    channel_update_signature_hex: &str,
    signature: &armada_crypto::GroupSignature,
) -> serde_json::Value {
    serde_json::json!({
        "chain_id": CHAIN_ID,
        "target_address": target,
        "channel_id_hex": channel_id_hex,
        "amount_hex": format!("0x{amount:x}"),
        "channel_update_digest_hex": channel_update_digest_hex,
        "channel_update_signature_hex": channel_update_signature_hex,
        "execute_signature_commitment_x_hex": format!("0x{:x}", signature.commitment_x),
        "execute_signature_commitment_y_hex": format!("0x{:x}", signature.commitment_y),
        "execute_signature_z_hex": format!("0x{:x}", signature.z),
    })
}

#[test]
fn target_not_derived_is_rejected_before_any_chain_read() {
    let mut state = enabled_state("non-derived-target");
    // Deliberately no `configure` at all — if this route reads the chain
    // (or even checks `hub_custodian`) before checking derivation, this
    // request fails some other way instead of `target_not_derived`.
    let group = FrostGroup::keygen_2_of_3(&mut rng_for(1)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], armada_crypto::B256::ZERO, &mut rng_for(2)).expect("sign");
    let resp = post(
        &mut state,
        "/metalex/fund-from-nitro",
        fund_from_nitro_request(
            "0x9999999999999999999999999999999999999999",
            &format!("0x{}", "11".repeat(32)),
            1_000_000,
            &format!("0x{}", "00".repeat(32)),
            &format!("0x{}", "00".repeat(96)),
            &sig,
        ),
    );
    assert_eq!(resp.status, 422, "{}", resp.body);
    assert_eq!(json(&resp)["rejection"], "target_not_derived");
}

#[test]
fn unconfigured_hub_custodian_is_a_502_before_any_chain_read() {
    let mut state = enabled_state("no-hub-custodian");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
    // Deliberately no `set_hub_custodian` / `set_evm_broadcast`.
    let group = FrostGroup::keygen_2_of_3(&mut rng_for(1)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], armada_crypto::B256::ZERO, &mut rng_for(2)).expect("sign");
    let resp = post(
        &mut state,
        "/metalex/fund-from-nitro",
        fund_from_nitro_request(
            &clean_address,
            &format!("0x{}", "11".repeat(32)),
            1_000_000,
            &format!("0x{}", "00".repeat(32)),
            &format!("0x{}", "00".repeat(96)),
            &sig,
        ),
    );
    assert_eq!(resp.status, 502, "{}", resp.body);
    assert_eq!(json(&resp)["code"], "NO_HUB_CUSTODIAN_CONFIGURED");
}

#[test]
fn a_channel_update_digest_that_does_not_match_the_recomputed_deposit_binding_is_rejected() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");

    let mut state = enabled_state("wrong-binding");
    configure(&mut state, &rpc.base_url, sender);
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);

    let group = FrostGroup::keygen_2_of_3(&mut rng_for(1)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], armada_crypto::B256::ZERO, &mut rng_for(2)).expect("sign");

    // `channel_update_digest_hex` is some unrelated hash, not
    // `deposit_binding(channel_id, amount)` — the daemon recomputes the
    // real digest itself and must refuse the mismatch.
    let resp = post(
        &mut state,
        "/metalex/fund-from-nitro",
        fund_from_nitro_request(
            &clean_address,
            &format!("0x{}", "11".repeat(32)),
            1_000_000,
            &format!("0x{}", "ff".repeat(32)),
            &format!("0x{}", "00".repeat(96)),
            &sig,
        ),
    );
    assert_eq!(resp.status, 422, "{}", resp.body);
    assert_eq!(json(&resp)["rejection"], "channel_update_wrong_binding");
}

#[test]
fn a_reverted_hub_custodian_payout_is_refused_and_leaves_the_engagement_unfunded() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");
    rpc.set_eth_call_result(&eip1271_magic_word());

    let mut state = enabled_state("payout-reverted");
    configure(&mut state, &rpc.base_url, sender);
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);

    let channel_id: [u8; 32] = [0x11; 32];
    let amount = 1_000_000u64;
    let digest = deposit_binding(channel_id, U256::from(amount));
    let channel_update_signature = frost_channel_update_signature(digest, 3);

    let group = FrostGroup::keygen_2_of_3(&mut rng_for(1)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], armada_crypto::B256::ZERO, &mut rng_for(2)).expect("sign");

    // The execute() transaction mines but REVERTS (`status: false`) — a
    // real on-chain rejection, never distinguished from a transport
    // failure.
    let tx_hash = format!("0x{:064x}", 1);
    rpc.set_receipt(&tx_hash, false, 1);

    let resp = post(
        &mut state,
        "/metalex/fund-from-nitro",
        fund_from_nitro_request(
            &clean_address,
            &format!("0x{}", hex::encode(channel_id)),
            amount,
            &format!("0x{}", hex::encode(digest)),
            &format!("0x{}", hex::encode(channel_update_signature)),
            &sig,
        ),
    );
    assert_eq!(resp.status, 502, "{}", resp.body);
    assert_eq!(json(&resp)["code"], "HUB_PAYOUT_REVERTED");

    // Never persisted: the engagement is still eligible for a (real)
    // funding attempt.
    let listed = handle(&mut state, &req("GET", "/metalex/engagements", ""));
    assert_eq!(json(&listed)["engagements"][0]["address"], clean_address);
}

#[test]
fn a_confirmed_payout_whose_transfer_log_does_not_originate_from_the_custodian_is_refused() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");
    rpc.set_eth_call_result(&eip1271_magic_word());

    let mut state = enabled_state("tainted-provenance");
    configure(&mut state, &rpc.base_url, sender);
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
    let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();

    let channel_id: [u8; 32] = [0x22; 32];
    let amount = 2_000_000u64;
    let digest = deposit_binding(channel_id, U256::from(amount));
    let channel_update_signature = frost_channel_update_signature(digest, 4);

    let group = FrostGroup::keygen_2_of_3(&mut rng_for(1)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], armada_crypto::B256::ZERO, &mut rng_for(2)).expect("sign");

    let tx_hash = format!("0x{:064x}", 1);
    rpc.set_receipt(&tx_hash, true, 1);
    // The resulting Transfer log's `from` is some other address, NOT the
    // configured custodian — a tainted source.
    let tainted_from = "5555555555555555555555555555555555555555";
    rpc.set_logs(vec![transfer_log(USDC, tainted_from, &clean_hex40)]);

    let resp = post(
        &mut state,
        "/metalex/fund-from-nitro",
        fund_from_nitro_request(
            &clean_address,
            &format!("0x{}", hex::encode(channel_id)),
            amount,
            &format!("0x{}", hex::encode(digest)),
            &format!("0x{}", hex::encode(channel_update_signature)),
            &sig,
        ),
    );
    assert_eq!(resp.status, 422, "{}", resp.body);
    assert_eq!(json(&resp)["rejection"], "provenance_rejected");
}

#[test]
fn a_real_delegate_signed_channel_update_and_frost_signed_payout_succeeds_and_persists_across_restart() {
    let sender = "0x3333333333333333333333333333333333333333";
    let rpc = mock_rpc::spawn(sender);
    rpc.set_block_number("0x10");
    rpc.set_eth_call_result(&eip1271_magic_word());

    let db_path = scratch_db("happy-path");
    let root_secret_hex = format!("0x{}", "ab".repeat(32));
    let custodian_hex40 = CUSTODIAN.trim_start_matches("0x").to_lowercase();

    let channel_id: [u8; 32] = [0x33; 32];
    let amount = 3_000_000u64;
    let digest = deposit_binding(channel_id, U256::from(amount));
    let channel_update_signature = frost_channel_update_signature(digest, 5);

    let group = FrostGroup::keygen_2_of_3(&mut rng_for(1)).expect("keygen");
    let sig = group.sign_threshold(&[1, 2], armada_crypto::B256::ZERO, &mut rng_for(2)).expect("sign");

    let clean_address = {
        let mut state = AppState::open(db_path.clone(), true).expect("open");
        configure(&mut state, &rpc.base_url, sender);
        let clean_address = create_ephemeral_engagement(&mut state, &root_secret_hex, 1);
        let clean_hex40 = clean_address.trim_start_matches("0x").to_lowercase();

        let tx_hash = format!("0x{:064x}", 1);
        rpc.set_receipt(&tx_hash, true, 1);
        rpc.set_logs(vec![transfer_log(USDC, &custodian_hex40, &clean_hex40)]);

        let resp = post(
            &mut state,
            "/metalex/fund-from-nitro",
            fund_from_nitro_request(
                &clean_address,
                &format!("0x{}", hex::encode(channel_id)),
                amount,
                &format!("0x{}", hex::encode(digest)),
                &format!("0x{}", hex::encode(channel_update_signature)),
                &sig,
            ),
        );
        assert_eq!(resp.status, 200, "{}", resp.body);
        let body = json(&resp);
        assert_eq!(body["accepted"], true);
        assert_eq!(body["channel_update_verified"], true);
        assert_eq!(body["payout_status"], true);

        // Independently re-decode the REAL broadcast calldata — never
        // trust the daemon's own self-report. `execute(target, value,
        // data, signature)`'s `target` is the configured USDC token, and
        // the inner `data` is a plain ERC-20 `transfer(clean, amount)`.
        let sent = rpc.last_send_transaction_data().expect("a transaction was broadcast");
        let sent_bytes = hex::decode(sent.trim_start_matches("0x")).expect("valid hex calldata");
        let inner = erc20_transfer_calldata(&clean_address, amount);
        let expected =
            hub_custodian_abi::encode_execute(USDC.parse::<Address>().unwrap(), U256::ZERO, &inner, sig);
        assert_eq!(sent_bytes, expected, "the real broadcast execute() calldata must match an independently re-derived encoding");

        // Already-funded: a second attempt against the same engagement is
        // refused by the pure core itself.
        let second = post(
            &mut state,
            "/metalex/fund-from-nitro",
            fund_from_nitro_request(
                &clean_address,
                &format!("0x{}", hex::encode(channel_id)),
                amount,
                &format!("0x{}", hex::encode(digest)),
                &format!("0x{}", hex::encode(channel_update_signature)),
                &sig,
            ),
        );
        assert_eq!(second.status, 422, "{}", second.body);
        assert_eq!(json(&second)["rejection"], "engagement_already_funded");

        clean_address
    };

    // AC-007: a fresh `AppState` against the SAME db file resumes the
    // identical `Funded` state — never re-fundable after a restart.
    {
        let mut state = AppState::open(db_path, true).expect("reopen");
        configure(&mut state, &rpc.base_url, sender);
        let resp = post(
            &mut state,
            "/metalex/fund-from-nitro",
            fund_from_nitro_request(
                &clean_address,
                &format!("0x{}", hex::encode(channel_id)),
                amount,
                &format!("0x{}", hex::encode(digest)),
                &format!("0x{}", hex::encode(channel_update_signature)),
                &sig,
            ),
        );
        assert_eq!(resp.status, 422, "{}", resp.body);
        assert_eq!(json(&resp)["rejection"], "engagement_already_funded");
    }
}
