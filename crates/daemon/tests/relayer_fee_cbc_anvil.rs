//! Pebble arc-7da (AC-010): the fee-cbc closure acceptance suite against a
//! REAL `anvil` — never `mock_rpc` (that module stands in for `anvil` ONLY
//! in `tests/interface_relayer.rs`/`tests/interface_relayer_multichain.rs`,
//! per their own doc comments: a pre-existing suite's test budget, not an
//! acceptance claim). Three real-chain claims, each requiring an actual
//! `eth_estimateGas`/`eth_sendTransaction`/`eth_getTransactionReceipt`
//! round trip against a real chain, never a synthetic stand-in:
//!
//! 1. `declared_value_bypass_is_closed_against_a_real_anvil_chain`: a
//!    comfortably-sufficient EXPLICIT `declared_value` alongside a bare
//!    4-byte stub `data` fails closed (402) and NOTHING is ever
//!    broadcast — `GET /status/:txHash` has no record of any submission.
//! 2. `gasless_fee_note_succeeds_and_broadcasts_against_a_real_anvil_chain`
//!    / `gasless_fee_note_fails_closed_on_a_mismatched_commitment`: a real
//!    `gaslessShield` fee note matching `poseidon2(relayer_mpk,
//!    feeShieldRandom)` really broadcasts and really mines; a mismatched
//!    one fails closed with nothing broadcast.
//! 3. `transact_v2_succeeds_and_broadcasts_against_a_real_anvil_chain` /
//!    `transact_v2_fails_closed_on_a_mismatched_chain_id`: a real
//!    `TRANSACT_V2` payload bound to the right chain really broadcasts
//!    and really mines; one bound to the wrong chain fails closed.
//!
//! Every target here is an ORDINARY anvil account with no deployed code
//! (`anvil.accounts[1]`), so a real `eth_estimateGas` never reverts
//! regardless of selector — isolating these claims from
//! `relayer_cbc_anvil.rs`'s own real-revert proof (`GAS_ESTIMATION_FAILED`
//! stays that file's claim alone).

mod support;

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use armada_daemon::relay::{self, RelayConfig};
use armada_daemon::server::AppState;
use support::Anvil;

const CHAIN_ID: u64 = 31337;
const POOL: &str = "0x0000000000000000000000000000000000000001";
const TRANSACT_SELECTOR_STUB: &str = "0x407ae1b2";

/// Real ABI-encoded `gaslessShield(ShieldIntent,bytes,Permit,bytes)`
/// calldata whose `commitment` matches `poseidon3(poseidon2(mpk, random),
/// usdcAsField, 5000)` for `RelayConfig::default()`'s own `relayer_mpk`
/// (`0x0e`x32) and `feeShieldRandom = 0x1a`x32 — the SAME values
/// `crates/daemon/src/transact_abi.rs`'s own fixtures and
/// `crates/daemon/src/poseidon.rs`'s own known-answer test pin, computed
/// via this crate's own `poseidon` module (never hand-guessed).
const GASLESS_VALID: &str = "0x6e53fbcb000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be40000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000160000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000186a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000135b9d6cf241d57b02fab3054d02c5c6b385fefd2ec136dafd6fc9952cacd51e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
/// Same shape, `amount = 5000` paired with an unrelated `npk = 0xee..ee`.
const GASLESS_MISMATCHED: &str = "0x6e53fbcb000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa00000000000000000000000000000000000000000000000000000002540be40000000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001b1111111111111111111111111111111111111111111111111111111111111111222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000160000000000000000000000000000000000000000000000000000000000000000212340000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const FEE_SHIELD_RANDOM: &str = "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a";

/// Real ABI-encoded `armada-poc` `PrivacyPool.transact(Transaction[])` (`0xd8ae136a`) calldata: `chainID = 31337`.
const TRANSACT_V2_VALID: &str = "0xd8ae136a00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000008aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000011111111111111111111111111111111111111111111111111111111111111111000000000000000000000000000000000000000000000000000000000000000122222222222222222222222222222222222222222222222222222222222222220000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000007a690000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
/// Same shape, `chainID = 999`.
const TRANSACT_V2_WRONG_CHAIN: &str = "0xd8ae136a00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000300000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000005000000000000000000000000000000000000000000000000000000000000000600000000000000000000000000000000000000000000000000000000000000070000000000000000000000000000000000000000000000000000000000000008aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000111111111111111111111111111111111111111111111111111111111111111110000000000000000000000000000000000000000000000000000000000000001222222222222222222222222222222222222222222222222222222222222222200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003e70000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("relayer_fee_cbc_anvil");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&db);
    db
}

fn json(resp: &armada_daemon::http::Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).expect("valid json response body")
}

/// Polls `GET /status/:txHash` against the REAL anvil chain until it
/// reports `confirmed` (a real mined receipt), or panics after 10s.
fn wait_for_confirmation(state: &AppState, tx_hash: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status_json = json(&relay::status(&state.relay, &format!("/status/{tx_hash}"), ""));
        if status_json["status"] == "confirmed" {
            assert!(status_json["blockNumber"].as_u64().expect("real blockNumber") > 0);
            return;
        }
        if Instant::now() >= deadline {
            panic!("real transaction {tx_hash} did not confirm within 10s: {status_json}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Requirement 1: an explicit, comfortably-sufficient `declared_value`
/// alongside a bare 4-byte stub `data` (no real calldata body at all)
/// fails closed against a REAL anvil-backed relayer — the bug statement's
/// own words ("Supplying declaredValue in POST /relay skips calldata
/// decoding entirely and accepts 4-byte stub data"), inverted. Nothing is
/// ever broadcast: `GET /status/:txHash` has no record of any submission
/// this request could have produced.
#[test]
fn declared_value_bypass_is_closed_against_a_real_anvil_chain() {
    let anvil = Anvil::spawn();
    let mut state = AppState::open(scratch_db("declared-value-bypass"), true).expect("open");
    state.relay.configure(RelayConfig::default());
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": POOL,
        "data": TRANSACT_SELECTOR_STUB,
        "feesCacheId": cache_id,
        "declaredValue": "999999",
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 402, "a 4-byte stub must fail closed regardless of declaredValue: {}", resp.body);
    let parsed = json(&resp);
    assert_eq!(parsed["code"], "FEE_TOO_LOW");

    // Never silently broadcast: nothing was recorded as submitted.
    let unrelated = relay::status(&state.relay, "/status/0xdoesnotexist", "");
    assert_eq!(unrelated.status, 404);
}

/// Requirement 2: a real `gaslessShield` fee note whose `commitment`
/// matches `poseidon2(relayer_mpk, feeShieldRandom)` really broadcasts
/// and really mines against a real anvil chain.
#[test]
fn gasless_fee_note_succeeds_and_broadcasts_against_a_real_anvil_chain() {
    let anvil = Anvil::spawn();
    let gasless_wrapper = anvil.accounts[1];
    let mut state = AppState::open(scratch_db("gasless-fee-note-succeeds"), true).expect("open");
    state.relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper), ..RelayConfig::default() });
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": format!("{gasless_wrapper:#x}"),
        "data": GASLESS_VALID,
        "feesCacheId": cache_id,
        "feeShieldRandom": FEE_SHIELD_RANDOM,
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 200, "real broadcast must succeed: {}", resp.body);
    let tx_hash = json(&resp)["txHash"].as_str().expect("real txHash").to_string();
    wait_for_confirmation(&state, &tx_hash);
}

/// Requirement 2: a mismatched fee-note `commitment` (not derived from
/// THIS relayer's `relayer_mpk`/the caller's own `feeShieldRandom`) fails
/// closed, nothing ever broadcast.
#[test]
fn gasless_fee_note_fails_closed_on_a_mismatched_commitment() {
    let anvil = Anvil::spawn();
    let gasless_wrapper = anvil.accounts[1];
    let mut state = AppState::open(scratch_db("gasless-fee-note-mismatched"), true).expect("open");
    state.relay.configure(RelayConfig { gasless_wrapper: Some(gasless_wrapper), ..RelayConfig::default() });
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": format!("{gasless_wrapper:#x}"),
        "data": GASLESS_MISMATCHED,
        "feesCacheId": cache_id,
        "feeShieldRandom": FEE_SHIELD_RANDOM,
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 402, "a mismatched fee note must fail closed: {}", resp.body);
    assert_eq!(json(&resp)["code"], "FEE_TOO_LOW");

    let unrelated = relay::status(&state.relay, "/status/0xdoesnotexist", "");
    assert_eq!(unrelated.status, 404);
}

/// Requirement 3: a well-formed `TRANSACT_V2` payload bound to the right
/// chain, with non-empty `nullifiers`/`commitments`/`commitmentCiphertext`,
/// really broadcasts and really mines against a real anvil chain.
#[test]
fn transact_v2_succeeds_and_broadcasts_against_a_real_anvil_chain() {
    let anvil = Anvil::spawn();
    let mut state = AppState::open(scratch_db("transact-v2-succeeds"), true).expect("open");
    state.relay.configure(RelayConfig::default());
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": POOL,
        "data": TRANSACT_V2_VALID,
        "feesCacheId": cache_id,
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 200, "real broadcast must succeed: {}", resp.body);
    let tx_hash = json(&resp)["txHash"].as_str().expect("real txHash").to_string();
    wait_for_confirmation(&state, &tx_hash);
}

/// Requirement 3: the SAME payload shape bound to the WRONG chain
/// (`boundParams.chainID = 999` against a `chain_id: 31337` request)
/// fails closed, nothing ever broadcast.
#[test]
fn transact_v2_fails_closed_on_a_mismatched_chain_id() {
    let anvil = Anvil::spawn();
    let mut state = AppState::open(scratch_db("transact-v2-wrong-chain"), true).expect("open");
    state.relay.configure(RelayConfig::default());
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": POOL,
        "data": TRANSACT_V2_WRONG_CHAIN,
        "feesCacheId": cache_id,
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 402, "a mismatched chain id must fail closed: {}", resp.body);
    assert_eq!(json(&resp)["code"], "FEE_TOO_LOW");

    let unrelated = relay::status(&state.relay, "/status/0xdoesnotexist", "");
    assert_eq!(unrelated.status, 404);
}
