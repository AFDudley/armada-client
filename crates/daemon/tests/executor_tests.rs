//! Tests for `crates/daemon/src/executor.rs` (W7): pure unit coverage for
//! the fail-closed `execute_and_commit_action`/`MultiStepPlan` semantics
//! plus one hermetic, real-socket check that the raw EIP-1559 transaction
//! `LiveEvmExecutor` actually broadcasts recovers to `LocalSigner`'s own
//! address with every field intact — against a tiny real HTTP JSON-RPC
//! responder this file spawns itself (not `tests/mock_rpc/mod.rs`, which
//! has no `eth_getTransactionCount`/`eth_maxPriorityFeePerGas`/
//! `eth_getBlockByNumber`/`eth_sendRawTransaction` support and is shared
//! infrastructure other `tests/*.rs` files already own). No new Anvil
//! suite here by design — RLP signature recovery and fail-closed
//! semantics are both fully checkable without a live chain; a real PoS
//! `geth` fixturenet run is out of scope for this pebble (see the task
//! brief this file was written against).

use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use armada_crypto::{keccak256, Address, B256, U256};
use armada_daemon::core_model::{ClientEffect, ClientEvent, ClientMode};
use armada_daemon::executor::{
    ActionCommitOutcome, DeployedContracts, EffectPayload, LiveEvmExecutor, MultiStepPlan, PlanStep, ShieldCalldata,
};
use armada_daemon::http::{read_request, write_response, Response};
use armada_daemon::pool_wallet::{CommitmentPreimage, ShieldCiphertext, ShieldRequest, TokenData, TokenType};
use armada_daemon::raw_tx::LocalSigner;

/// `keccak256("allowance(address,address)")[0..4]` — restated here (never
/// imported: `executor::ALLOWANCE_SELECTOR` is private) so `FakeNode`'s own
/// `eth_call` dispatch can answer a real allowance query distinctly from a
/// plain preflight check; cross-checked against the same ground truth
/// `executor.rs`'s own `allowance_selector_matches_the_eip20_standard` unit
/// test uses.
const ALLOWANCE_SELECTOR: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];

// ---------------------------------------------------------------------
// A tiny real HTTP JSON-RPC responder — real socket I/O (the same
// `Content-Length`-framed HTTP/1.1 `hub_custodian_rpc.rs::call` speaks),
// never an in-process stand-in for `LiveEvmExecutor`'s own RPC client.
// ---------------------------------------------------------------------

struct FakeNode {
    base_url: String,
    nonce: Arc<AtomicU64>,

    /// Per-broadcast outcome queue (FIFO): `true` for a real `status: 0x1`
    /// receipt, `false` for a real `status: 0x0` revert. Empty queue
    /// defaults to `true` (a plain-success node).
    outcomes: Arc<Mutex<Vec<bool>>>,
    /// `Some(message)` makes every `eth_call` answer a real JSON-RPC
    /// `error` (a preflight revert) instead of `"0x"`.
    eth_call_error: Arc<Mutex<Option<String>>>,
    /// `Some(message)` makes every `eth_estimateGas` answer a real
    /// JSON-RPC `error` (an RPC/transport-level failure, never a revert).
    estimate_gas_error: Arc<Mutex<Option<String>>>,
    raw_txs: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The real `IERC20.allowance(signer, pool)` value every `eth_call`
    /// whose `data` starts with `ALLOWANCE_SELECTOR` answers — defaults to
    /// an ample value so every pre-existing shield test (which cares about
    /// generic `Submit*` success/revert semantics, never the auto-approve
    /// pre-step specifically) sees a sufficient allowance and takes the
    /// plain one-transaction path; only `set_allowance` lowers it to
    /// exercise `execute_shield_with_auto_approve`'s own approve branch.
    allowance: Arc<Mutex<U256>>,
}

impl FakeNode {
    fn set_outcomes(&self, outcomes: Vec<bool>) {
        *self.outcomes.lock().expect("outcomes lock") = outcomes;
    }
    fn set_eth_call_error(&self, message: Option<&str>) {
        *self.eth_call_error.lock().expect("eth_call_error lock") = message.map(str::to_string);
    }
    fn set_estimate_gas_error(&self, message: Option<&str>) {
        *self.estimate_gas_error.lock().expect("estimate_gas_error lock") = message.map(str::to_string);
    }
    fn set_allowance(&self, value: U256) {
        *self.allowance.lock().expect("allowance lock") = value;
    }
    fn raw_txs(&self) -> Vec<Vec<u8>> {
        self.raw_txs.lock().expect("raw_txs lock").clone()
    }
    fn nonce(&self) -> u64 {
        self.nonce.load(Ordering::SeqCst)
    }
}

fn spawn_fake_node() -> FakeNode {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind fake node listener");
    let addr = listener.local_addr().expect("fake node local_addr");
    let base_url = format!("http://{addr}");

    let nonce = Arc::new(AtomicU64::new(0));
    let tx_counter = Arc::new(AtomicU64::new(1));
    let outcomes: Arc<Mutex<Vec<bool>>> = Arc::new(Mutex::new(Vec::new()));
    let eth_call_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let estimate_gas_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let raw_txs: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let allowance: Arc<Mutex<U256>> = Arc::new(Mutex::new(U256::from(u128::MAX)));
    let polled_once: Arc<Mutex<HashMap<String, bool>>> = Arc::new(Mutex::new(HashMap::new()));
    // tx_hash -> (status_ok)
    let outcome_by_hash: Arc<Mutex<HashMap<String, bool>>> = Arc::new(Mutex::new(HashMap::new()));

    let nonce_t = Arc::clone(&nonce);
    let tx_counter_t = Arc::clone(&tx_counter);
    let outcomes_t = Arc::clone(&outcomes);
    let eth_call_error_t = Arc::clone(&eth_call_error);
    let estimate_gas_error_t = Arc::clone(&estimate_gas_error);
    let raw_txs_t = Arc::clone(&raw_txs);
    let allowance_t = Arc::clone(&allowance);
    let polled_once_t = Arc::clone(&polled_once);
    let outcome_by_hash_t = Arc::clone(&outcome_by_hash);

    std::thread::spawn(move || {
        for incoming in listener.incoming() {
            let stream = match incoming {
                Ok(stream) => stream,
                Err(_) => continue,
            };
            let request = match read_request(&stream) {
                Ok(request) => request,
                Err(_) => continue,
            };
            let body: serde_json::Value = match serde_json::from_slice(&request.body) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
            let id = body.get("id").cloned().unwrap_or(serde_json::json!(1));

            let error: Option<String> = match method {
                "eth_call" => eth_call_error_t.lock().expect("eth_call_error lock").clone(),
                "eth_estimateGas" => estimate_gas_error_t.lock().expect("estimate_gas_error lock").clone(),
                _ => None,
            };
            if let Some(message) = error {
                let response_body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": message },
                })
                .to_string();
                let _ = write_response(&stream, &Response::json(200, response_body));
                continue;
            }

            let result = match method {
                "eth_getTransactionCount" => serde_json::json!(format!("0x{:x}", nonce_t.load(Ordering::SeqCst))),
                "eth_maxPriorityFeePerGas" => serde_json::json!("0x3b9aca00"),
                "eth_getBlockByNumber" => serde_json::json!({
                    "number": "0x1",
                    "baseFeePerGas": "0x3b9aca00",
                }),
                "eth_call" => {
                    let data_hex = body["params"][0]["data"].as_str().unwrap_or("").to_string();
                    let data_bytes =
                        armada_crypto::hex::decode(data_hex.strip_prefix("0x").unwrap_or(&data_hex)).unwrap_or_default();
                    if data_bytes.len() >= 4 && data_bytes[0..4] == ALLOWANCE_SELECTOR {
                        let allowance_value = *allowance_t.lock().expect("allowance lock");
                        serde_json::json!(format!("0x{}", armada_crypto::hex::encode(allowance_value.to_be_bytes::<32>())))
                    } else {
                        serde_json::json!("0x")
                    }
                }
                "eth_estimateGas" => serde_json::json!("0x5208"),
                "eth_sendRawTransaction" => {
                    let raw_hex = body["params"][0].as_str().unwrap_or("").to_string();
                    let raw_bytes = armada_crypto::hex::decode(raw_hex.strip_prefix("0x").unwrap_or(&raw_hex))
                        .unwrap_or_default();
                    raw_txs_t.lock().expect("raw_txs lock").push(raw_bytes);
                    let n = tx_counter_t.fetch_add(1, Ordering::SeqCst);
                    let tx_hash = format!("0x{n:064x}");
                    let status_ok = {
                        let mut guard = outcomes_t.lock().expect("outcomes lock");
                        if guard.is_empty() {
                            true
                        } else {
                            guard.remove(0)
                        }
                    };
                    outcome_by_hash_t.lock().expect("outcome_by_hash lock").insert(tx_hash.clone(), status_ok);
                    // Real "pending" nonce semantics: the broadcasting
                    // sender's next nonce is already bumped the instant the
                    // node accepts this transaction into its mempool.
                    nonce_t.fetch_add(1, Ordering::SeqCst);
                    serde_json::json!(tx_hash)
                }
                "eth_getTransactionReceipt" => {
                    let tx_hash = body["params"][0].as_str().unwrap_or("").to_string();
                    let first_poll = {
                        let mut polled = polled_once_t.lock().expect("polled_once lock");
                        polled.insert(tx_hash.clone(), true).is_none()
                    };
                    if first_poll {
                        serde_json::Value::Null
                    } else {
                        let status_ok = outcome_by_hash_t
                            .lock()
                            .expect("outcome_by_hash lock")
                            .get(&tx_hash)
                            .copied()
                            .unwrap_or(true);
                        serde_json::json!({
                            "status": if status_ok { "0x1" } else { "0x0" },
                            "blockNumber": "0x10",
                            "gasUsed": "0x5208",
                        })
                    }
                }
                other => serde_json::json!({ "unsupported_method": other }),
            };
            let response_body = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string();
            let _ = write_response(&stream, &Response::json(200, response_body));
        }
    });


    FakeNode {
        base_url,
        nonce,
        outcomes,
        eth_call_error,
        estimate_gas_error,
        raw_txs,
        allowance,
    }
}

fn local_signer_one() -> LocalSigner {
    LocalSigner::from_private_key_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
        .expect("valid private key")
}

fn test_contracts() -> DeployedContracts {
    DeployedContracts {
        usdc: Address::from_slice(&[0x11; 20]),
        pool: Address::from_slice(&[0x22; 20]),
        adjudicator: Address::from_slice(&[0x33; 20]),
        hub_custodian: Address::from_slice(&[0x44; 20]),
        consensus_app: Address::from_slice(&[0x55; 20]),
    }
}

fn test_db_path(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("executor-tests-{label}-{}-{}", std::process::id(), label.len()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join(format!("{label}.sqlite3"))
}

/// Real `PoolSol.shield(ShieldRequest[], address)` calldata encoding one
/// request whose `preimage.value` is `gross_value` — built through the
/// real `pool_wallet::encode_pool_shield` encoder (never hand-rolled), so
/// `execute_shield_with_auto_approve`'s own `decode_shield_total_gross`
/// decode is exercised against the exact same real encoder production
/// code uses.
fn shield_payload_with_value(gross_value: u128) -> EffectPayload {
    let request = ShieldRequest {
        preimage: CommitmentPreimage {
            npk: B256::from_slice(&[0x11; 32]),
            token: TokenData { token_type: TokenType::Erc20, token_address: Address::from_slice(&[0x22; 20]), token_sub_id: U256::ZERO },
            value: gross_value,
        },
        ciphertext: ShieldCiphertext {
            encrypted_bundle: [B256::from_slice(&[0x33; 32]); 3],
            shield_key: B256::from_slice(&[0x44; 32]),
        },
    };
    let calldata = armada_daemon::pool_wallet::encode_pool_shield(&[request], Address::ZERO);
    EffectPayload::Shield(ShieldCalldata::parse_hex(&format!("0x{}", armada_crypto::hex::encode(calldata))).expect("real selector"))
}

fn shield_payload() -> EffectPayload {
    shield_payload_with_value(100)
}

// ---------------------------------------------------------------------
// Fail-closed `execute_and_commit_action` semantics
// ---------------------------------------------------------------------

#[test]
fn execute_and_commit_action_does_not_advance_mode_when_estimate_gas_fails() {
    let node = spawn_fake_node();
    node.set_estimate_gas_error(Some("execution reverted"));
    let db_path = test_db_path("estimate-gas-fails");
    armada_daemon::store::init(&db_path).expect("init store");
    let (mode_before, count_before) = armada_daemon::store::load_current(&db_path).expect("load_current");

    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let outcome = executor.execute_and_commit_action(
        ClientMode::Idle,
        ClientEvent::Shield { amount: 100 },
        Some(&shield_payload()),
    );
    assert!(outcome.is_err(), "an eth_estimateGas transport failure must be Err, never a silent success");

    let (mode_after, count_after) = armada_daemon::store::load_current(&db_path).expect("load_current");
    assert_eq!(mode_after, mode_before, "mode must not advance when the prepared tx could not even be estimated");
    assert_eq!(count_after, count_before, "history must not grow when the prepared tx could not even be estimated");
    assert!(node.raw_txs().is_empty(), "a transaction that failed gas estimation must never be broadcast");
}

#[test]
fn execute_and_commit_action_refuses_a_submit_effect_with_no_payload() {
    let node = spawn_fake_node();
    let db_path = test_db_path("missing-payload");
    armada_daemon::store::init(&db_path).expect("init store");
    let (mode_before, count_before) = armada_daemon::store::load_current(&db_path).expect("load_current");

    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let outcome = executor
        .execute_and_commit_action(ClientMode::Idle, ClientEvent::Shield { amount: 100 }, None)
        .expect("a missing payload is a refusal, not a transport error");
    assert_eq!(outcome, ActionCommitOutcome::MissingPayload { effect_kind: "SubmitShield" });

    let (mode_after, count_after) = armada_daemon::store::load_current(&db_path).expect("load_current");
    assert_eq!(mode_after, mode_before);
    assert_eq!(count_after, count_before);
    assert!(node.raw_txs().is_empty(), "a refused action must never reach the broadcast step");
}

#[test]
fn execute_and_commit_action_records_a_revert_but_never_advances_mode() {
    let node = spawn_fake_node();
    node.set_outcomes(vec![false]); // the one broadcast transaction mines with status == 0x0
    let db_path = test_db_path("revert");
    armada_daemon::store::init(&db_path).expect("init store");
    let (mode_before, count_before) = armada_daemon::store::load_current(&db_path).expect("load_current");

    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let outcome = executor
        .execute_and_commit_action(ClientMode::Idle, ClientEvent::Shield { amount: 100 }, Some(&shield_payload()))
        .expect("a real on-chain revert is Ok(Reverted), never Err");
    let ActionCommitOutcome::Reverted { receipt, .. } = outcome else {
        panic!("expected Reverted, got {outcome:?}");
    };
    assert!(!receipt.status);
    assert_eq!(receipt.effect_kind, "SubmitShield");

    let (mode_after, count_after) = armada_daemon::store::load_current(&db_path).expect("load_current");
    assert_eq!(mode_after, mode_before, "a reverted transaction must never advance the persisted mode");
    assert_eq!(count_after, count_before, "a reverted transaction must never append core_model history");

    let ledger = armada_daemon::executor::list_receipts(&db_path).expect("list_receipts");
    assert_eq!(ledger.len(), 1, "the reverted transaction's receipt must still be recorded in the ledger");
    assert!(!ledger[0].status);
}

#[test]
fn execute_and_commit_action_advances_mode_and_history_on_real_success() {
    let node = spawn_fake_node();
    let db_path = test_db_path("success");
    armada_daemon::store::init(&db_path).expect("init store");
    let (_, count_before) = armada_daemon::store::load_current(&db_path).expect("load_current");

    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let outcome = executor
        .execute_and_commit_action(ClientMode::Idle, ClientEvent::Shield { amount: 100 }, Some(&shield_payload()))
        .expect("a mined, successful transaction is Ok(Committed)");
    let ActionCommitOutcome::Committed { mode, effect, receipt, receipts } = outcome else {
        panic!("expected Committed, got {outcome:?}");
    };
    assert_eq!(mode, ClientMode::Shielded { balance: 100 });
    assert_eq!(effect, ClientEffect::SubmitShield { amount: 100 });
    assert!(receipt.expect("a Submit* effect always carries a receipt").status);
    assert_eq!(receipts.len(), 1, "a sufficient allowance must skip the auto-approve pre-step entirely");

    let (mode_after, count_after) = armada_daemon::store::load_current(&db_path).expect("load_current");
    assert_eq!(count_after, count_before + 1, "a committed action must append exactly one history row");
    assert!(mode_after.contains("Shielded"), "mode_after = {mode_after}");

    let ledger = armada_daemon::executor::list_receipts(&db_path).expect("list_receipts");
    assert_eq!(ledger.len(), 1);
    assert!(ledger[0].status);
}

#[test]
fn execute_and_commit_action_shield_runs_a_real_approve_pre_step_when_allowance_is_insufficient() {
    let node = spawn_fake_node();
    node.set_allowance(U256::ZERO);
    let db_path = test_db_path("shield-auto-approve");
    armada_daemon::store::init(&db_path).expect("init store");
    let (_, count_before) = armada_daemon::store::load_current(&db_path).expect("load_current");

    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let outcome = executor
        .execute_and_commit_action(ClientMode::Idle, ClientEvent::Shield { amount: 100 }, Some(&shield_payload_with_value(100)))
        .expect("a mined, successful two-step plan is Ok(Committed)");
    let ActionCommitOutcome::Committed { mode, receipt, receipts, .. } = outcome else {
        panic!("expected Committed, got {outcome:?}");
    };
    assert_eq!(mode, ClientMode::Shielded { balance: 100 });
    assert_eq!(receipts.len(), 2, "an insufficient allowance must run a real approve() pre-step ahead of shield()");
    assert_eq!(receipts[0].effect_kind, "Erc20Approve");
    assert_eq!(receipts[1].effect_kind, "SubmitShield");
    assert_eq!(receipt.expect("the final step's own receipt").effect_kind, "SubmitShield");
    assert_eq!(node.raw_txs().len(), 2, "both the approve() and shield() transactions must actually broadcast");

    let (_, count_after) = armada_daemon::store::load_current(&db_path).expect("load_current");
    assert_eq!(count_after, count_before + 1, "the two-step plan must still append exactly one core_model history row");

    let ledger = armada_daemon::executor::list_receipts(&db_path).expect("list_receipts");
    assert_eq!(ledger.len(), 2);
    assert!(ledger.iter().all(|r| r.status));
}

// ---------------------------------------------------------------------
// Sequential multi-step nonce assignment + stop-on-first-failure
// ---------------------------------------------------------------------

#[test]
fn multi_step_plan_stops_immediately_on_first_revert() {
    let node = spawn_fake_node();
    node.set_outcomes(vec![false, true]); // step 1 reverts; step 2 would succeed but must never be sent
    let db_path = test_db_path("plan-stop");
    armada_daemon::store::init(&db_path).expect("init store");
    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let plan = MultiStepPlan::approve_then(
        test_contracts().usdc,
        test_contracts().pool,
        U256::from(1_000u64),
        50_000,
        PlanStep { to: test_contracts().pool, data: vec![0xaa, 0xbb], gas_limit: 50_000, step_kind: "ShieldStep".to_string() },
    );

    let receipts = executor.execute_plan(&plan).expect("execute_plan transport-level ok");
    assert_eq!(receipts.len(), 1, "a reverted first step must stop the plan before the second step broadcasts");
    assert!(!receipts[0].status);
    assert_eq!(node.raw_txs().len(), 1, "the second (shield) step must never actually be broadcast");
}

#[test]
fn multi_step_plan_assigns_strictly_increasing_nonces_when_every_step_succeeds() {
    let node = spawn_fake_node();
    let db_path = test_db_path("plan-nonces");
    armada_daemon::store::init(&db_path).expect("init store");
    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let starting_nonce = node.nonce();
    let plan = MultiStepPlan::approve_then(
        test_contracts().usdc,
        test_contracts().pool,
        U256::from(1_000u64),
        50_000,
        PlanStep { to: test_contracts().pool, data: vec![0xaa, 0xbb], gas_limit: 50_000, step_kind: "ShieldStep".to_string() },
    );

    let receipts = executor.execute_plan(&plan).expect("execute_plan");
    assert_eq!(receipts.len(), 2);
    assert!(receipts.iter().all(|r| r.status));

    let raw_txs = node.raw_txs();
    assert_eq!(raw_txs.len(), 2);
    let decoded = raw_txs.iter().map(|raw| decode_eip1559(raw)).collect::<Vec<_>>();
    assert_eq!(decoded[0].nonce, starting_nonce);
    assert_eq!(decoded[1].nonce, starting_nonce + 1, "the second broadcast must use the very next nonce");
}

// ---------------------------------------------------------------------
// Preflight revert decoding
// ---------------------------------------------------------------------

#[test]
fn preflight_check_surfaces_the_real_revert_selector() {
    let node = spawn_fake_node();
    node.set_eth_call_error(Some(
        r#"{"code":-32000,"message":"execution reverted","data":"0x08c379a000000000"}"#,
    ));
    let db_path = test_db_path("preflight-revert");
    armada_daemon::store::init(&db_path).expect("init store");
    let executor =
        LiveEvmExecutor::new(&node.base_url, local_signer_one(), 31337, test_contracts(), db_path.clone()).expect("new executor");

    let prepared = armada_daemon::executor::PreparedTx {
        to: test_contracts().pool,
        value: U256::ZERO,
        data: vec![0xca, 0xfe],
        gas_limit: 50_000,
        effect_kind: "SubmitShield".to_string(),
    };
    let err = executor.preflight_check(&prepared).expect_err("a configured eth_call error must surface as Err");
    assert!(err.0.contains("0x08c379a0"), "error message must surface the real revert selector: {}", err.0);
}

// ---------------------------------------------------------------------
// Real broadcast raw EIP-1559 transaction: RLP signature recovery
// ---------------------------------------------------------------------

#[test]
fn broadcast_raw_eip1559_transaction_recovers_to_the_local_signer_and_matches_every_field() {
    let node = spawn_fake_node();
    let db_path = test_db_path("rlp-recovery");
    armada_daemon::store::init(&db_path).expect("init store");
    let signer = local_signer_one();
    let executor = LiveEvmExecutor::new(&node.base_url, local_signer_one(), 999_u64, test_contracts(), db_path.clone())
        .expect("new executor");

    let calldata = vec![0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03];
    let prepared = armada_daemon::executor::PreparedTx {
        to: test_contracts().pool,
        value: U256::ZERO,
        data: calldata.clone(),
        gas_limit: 50_000,
        effect_kind: "SubmitShield".to_string(),
    };
    let expected_nonce = node.nonce();
    let receipt = executor.submit_and_wait(&prepared).expect("submit_and_wait");
    assert!(receipt.status);

    let raw_txs = node.raw_txs();
    assert_eq!(raw_txs.len(), 1);
    let decoded = decode_eip1559(&raw_txs[0]);

    assert_eq!(decoded.chain_id, 999);
    assert_eq!(decoded.nonce, expected_nonce);
    assert_eq!(decoded.gas_limit, 50_000);
    assert_eq!(decoded.to, test_contracts().pool);
    assert_eq!(decoded.value, U256::ZERO);
    assert_eq!(decoded.data, calldata);

    // Independent re-encoding of the 9 signed fields (never calling into
    // `raw_tx.rs`'s own RLP encoder) + `armada_crypto::metalex::ecrecover_address`
    // (a totally separate code path from `PersonaSigningKey::sign_raw_digest`)
    // — a genuine round-trip oracle, not a tautology against this crate's
    // own signer.
    let digest = keccak256(&decoded.signing_preimage).0;
    let mut sig = [0u8; 65];
    sig[0..32].copy_from_slice(&decoded.r);
    sig[32..64].copy_from_slice(&decoded.s);
    sig[64] = decoded.y_parity + 27;
    let recovered = armada_crypto::metalex::ecrecover_address(digest, &sig).expect("ecrecover");
    assert_eq!(recovered, signer.address, "the broadcast raw tx must recover to LocalSigner's own real address");
}

// ---------------------------------------------------------------------
// A minimal, independent RLP decoder (the dual of `raw_tx.rs`'s own
// encoder, written apart from it) — used only by this test file to
// verify the production broadcast path's real output.
// ---------------------------------------------------------------------

struct DecodedEip1559 {
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    to: Address,
    value: U256,
    data: Vec<u8>,
    y_parity: u8,
    r: [u8; 32],
    s: [u8; 32],
    /// `0x02 || rlp([chainId, nonce, maxPriorityFeePerGas, maxFeePerGas,
    /// gasLimit, to, value, data, accessList])` — the exact bytes EIP-1559
    /// signs over, reconstructed from the 9 decoded field encodings
    /// (contiguous in the original buffer) plus an independently
    /// recomputed outer list header.
    signing_preimage: Vec<u8>,
}

fn be_to_usize(bytes: &[u8]) -> usize {
    bytes.iter().fold(0usize, |acc, b| (acc << 8) | *b as usize)
}

fn be_to_u64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b))
}

/// Total encoded length (header + payload) of the RLP item starting at
/// `data[pos]`.
fn rlp_item_span(data: &[u8], pos: usize) -> usize {
    let b0 = data[pos];
    if b0 < 0x80 {
        1
    } else if b0 <= 0xb7 {
        1 + (b0 - 0x80) as usize
    } else if b0 <= 0xbf {
        let lenlen = (b0 - 0xb7) as usize;
        1 + lenlen + be_to_usize(&data[pos + 1..pos + 1 + lenlen])
    } else if b0 <= 0xf7 {
        1 + (b0 - 0xc0) as usize
    } else {
        let lenlen = (b0 - 0xf7) as usize;
        1 + lenlen + be_to_usize(&data[pos + 1..pos + 1 + lenlen])
    }
}

/// The payload bytes (header stripped) of a string-type RLP item at `pos`.
fn rlp_string_payload(data: &[u8], pos: usize) -> &[u8] {
    let b0 = data[pos];
    if b0 < 0x80 {
        &data[pos..pos + 1]
    } else if b0 <= 0xb7 {
        let len = (b0 - 0x80) as usize;
        &data[pos + 1..pos + 1 + len]
    } else {
        let lenlen = (b0 - 0xb7) as usize;
        let len = be_to_usize(&data[pos + 1..pos + 1 + lenlen]);
        &data[pos + 1 + lenlen..pos + 1 + lenlen + len]
    }
}

fn rlp_list_header(len: usize) -> Vec<u8> {
    if len < 56 {
        vec![0xc0 + len as u8]
    } else {
        let mut len_bytes = Vec::new();
        let mut v = len as u64;
        while v > 0 {
            len_bytes.push((v & 0xff) as u8);
            v >>= 8;
        }
        len_bytes.reverse();
        let mut out = vec![0xf7 + len_bytes.len() as u8];
        out.extend_from_slice(&len_bytes);
        out
    }
}

fn left_pad_32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[32 - bytes.len()..].copy_from_slice(bytes);
    out
}

fn decode_eip1559(raw: &[u8]) -> DecodedEip1559 {
    assert_eq!(raw[0], 0x02, "must be a real EIP-1559 (type 0x02) transaction");
    let b0 = raw[1];
    assert!((0xc0..=0xff).contains(&b0), "expected an outer RLP list");
    let content: &[u8] = if b0 <= 0xf7 {
        let len = (b0 - 0xc0) as usize;
        &raw[2..2 + len]
    } else {
        let lenlen = (b0 - 0xf7) as usize;
        let len = be_to_usize(&raw[2..2 + lenlen]);
        &raw[2 + lenlen..2 + lenlen + len]
    };

    let mut starts = Vec::with_capacity(12);
    let mut pos = 0usize;
    for _ in 0..12 {
        starts.push(pos);
        pos += rlp_item_span(content, pos);
    }

    let chain_id = be_to_u64(rlp_string_payload(content, starts[0]));
    let nonce = be_to_u64(rlp_string_payload(content, starts[1]));
    let gas_limit = be_to_u64(rlp_string_payload(content, starts[4]));
    let to_bytes = rlp_string_payload(content, starts[5]);
    assert_eq!(to_bytes.len(), 20, "to must be a 20-byte address");
    let to = Address::from_slice(to_bytes);
    let value = U256::from_be_slice(rlp_string_payload(content, starts[6]));
    let data = rlp_string_payload(content, starts[7]).to_vec();
    let y_parity = {
        let p = rlp_string_payload(content, starts[9]);
        if p.is_empty() {
            0
        } else {
            p[0]
        }
    };
    let r = left_pad_32(rlp_string_payload(content, starts[10]));
    let s = left_pad_32(rlp_string_payload(content, starts[11]));

    // items 0..=8 (chainId..accessList) are contiguous in `content`.
    let first9 = &content[0..starts[9]];
    let mut signing_preimage = Vec::with_capacity(1 + 9 + first9.len());
    signing_preimage.push(0x02);
    signing_preimage.extend_from_slice(&rlp_list_header(first9.len()));
    signing_preimage.extend_from_slice(first9);

    DecodedEip1559 { chain_id, nonce, gas_limit, to, value, data, y_parity, r, s, signing_preimage }
}
