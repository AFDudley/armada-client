//! A REAL TCP JSON-RPC server answering `eth_accounts`/`eth_estimateGas`/
//! `eth_sendTransaction`/`eth_getTransactionReceipt` — `tests/interface_relayer.rs`'s
//! stand-in for a real `anvil` node (that suite's own doc comment explains
//! why: budget, not fidelity). Driven over the SAME real socket transport
//! `armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::call` speaks
//! (`armada_daemon::http::read_request`/`write_response`, the exact
//! `Content-Length`-framed HTTP/1.1 the production client sends), never an
//! in-process fake of the client itself. Lives under `tests/mock_rpc/`
//! (not `tests/mock_rpc.rs`) specifically so cargo does NOT treat it as
//! its own top-level integration-test binary — mirroring
//! `tests/support/mod.rs`'s own doc comment on exactly this point.

use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use armada_daemon::http::{read_request, write_response, Response};

pub struct MockRpc {
    pub base_url: String,
    receipts: Arc<Mutex<HashMap<String, serde_json::Value>>>,
    /// `eth_call`'s configured raw hex return data (no `0x` prefix) —
    /// `None` until `set_eth_call_result` is called, in which case
    /// `eth_call` answers `"0x"` (an empty return, matching a real node
    /// asked about a view function nothing configured it to answer).
    eth_call_result: Arc<Mutex<Option<String>>>,
    /// `eth_getBalance`'s configured wei balance, as a `0x`-prefixed hex
    /// quantity — `"0x0"` until `set_balance` is called.
    balance: Arc<Mutex<String>>,
    /// `eth_getCode`'s configured raw hex return (no `0x` prefix) for
    /// `eth_getCode` — a non-empty default (`"01"`) so
    /// `HubCustodianRpcClient::has_code` answers `true` for every test
    /// that never calls `set_code` itself (mirrors a real node reporting
    /// a deployed contract at the configured custodian address, the
    /// common case every existing caller of this mock implicitly
    /// assumes).
    code: Arc<Mutex<String>>,
    /// `eth_blockNumber`'s configured chain head, as a `0x`-prefixed hex
    /// quantity — `"0x0"` until `set_block_number` is called.
    block_number: Arc<Mutex<String>>,
    /// `eth_getLogs`'s configured result array — empty until `set_logs`
    /// is called, matching a real node's honest "nothing matched" answer.
    logs: Arc<Mutex<Vec<serde_json::Value>>>,
    /// The `data` field of the most recent `eth_sendTransaction` this
    /// mock observed — lets a test independently decode/ecrecover the
    /// REAL calldata the daemon under test actually broadcast, rather
    /// than trusting the daemon's own self-report of what it sent.
    last_send_transaction_data: Arc<Mutex<Option<String>>>,
    // Read only by `tests/interface_relayer.rs`'s `fail_next_gas_estimate`
    // test, not `tests/interface_relayer_multichain.rs` — each `tests/*.rs`
    // file is its own compiled binary (mirrors `tests/support/mod.rs`'s own
    // `#[allow(dead_code)]` doc comment on exactly this point).
    #[allow(dead_code)]
    fail_gas_estimate: Arc<AtomicBool>,
}

impl MockRpc {
    /// Record the receipt a later `eth_getTransactionReceipt(tx_hash)`
    /// must answer — `confirmed` maps to the real `status` hex
    /// (`"0x1"`/`"0x0"`), `block_number` to the real `blockNumber` hex.
    /// Absent until this is called, so a fresh broadcast's first status
    /// poll sees `null` (pending), exactly a real not-yet-mined
    /// transaction. `logs` is always present (empty by default) so
    /// `HubCustodianRpcClient::execute`'s own `parse_receipt` (which
    /// requires a `logs` array, unlike `get_transaction_receipt_status`'s
    /// lighter parse) never fails on a receipt this mock produced.
    pub fn set_receipt(&self, tx_hash: &str, confirmed: bool, block_number: u64) {
        self.set_receipt_with_logs(tx_hash, confirmed, block_number, Vec::new());
    }

    /// `set_receipt`'s own sibling for a caller that needs the resulting
    /// receipt to carry specific logs (`HubCustodianRpcClient::execute`'s
    /// real event-decoding callers) — never a second receipt map.
    #[allow(dead_code)]
    pub fn set_receipt_with_logs(&self, tx_hash: &str, confirmed: bool, block_number: u64, logs: Vec<serde_json::Value>) {
        let mut guard = self.receipts.lock().expect("receipts lock");
        guard.insert(
            tx_hash.to_lowercase(),
            serde_json::json!({
                "status": if confirmed { "0x1" } else { "0x0" },
                "blockNumber": format!("0x{block_number:x}"),
                "logs": logs,
            }),
        );
    }

    /// `eth_call`'s raw return bytes (no `0x` prefix) for every call this
    /// mock receives from now on — a single configured response is
    /// enough for every oracle driving this mock against one view
    /// function at a time (`CyberAgreementRegistry.agreements`).
    pub fn set_eth_call_result(&self, hex_no_prefix: &str) {
        *self.eth_call_result.lock().expect("eth_call_result lock") = Some(hex_no_prefix.to_string());
    }

    /// `eth_getBalance`'s wei balance, as a `0x`-prefixed hex quantity.
    pub fn set_balance(&self, hex_quantity: &str) {
        *self.balance.lock().expect("balance lock") = hex_quantity.to_string();
    }

    /// `eth_blockNumber`'s configured chain head, as a `0x`-prefixed hex
    /// quantity.
    #[allow(dead_code)]
    pub fn set_block_number(&self, hex_quantity: &str) {
        *self.block_number.lock().expect("block_number lock") = hex_quantity.to_string();
    }

    /// `eth_getCode`'s raw hex return (no `0x` prefix) — defaults to a
    /// non-empty `"01"` (see this field's own doc comment on `MockRpc`).
    #[allow(dead_code)]
    pub fn set_code(&self, hex_no_prefix: &str) {
        *self.code.lock().expect("code lock") = hex_no_prefix.to_string();
    }

    /// `eth_getLogs`'s result array.
    pub fn set_logs(&self, logs: Vec<serde_json::Value>) {
        *self.logs.lock().expect("logs lock") = logs;
    }

    /// The most recent `eth_sendTransaction`'s `data` field (a
    /// `0x`-prefixed hex string), if any transaction has been sent yet.
    pub fn last_send_transaction_data(&self) -> Option<String> {
        self.last_send_transaction_data.lock().expect("last_send_transaction_data lock").clone()
    }

    /// Forces every subsequent `eth_estimateGas` to answer a real
    /// JSON-RPC `error` (mirroring a real node's revert-during-estimation)
    /// — `relay.rs` step 7's `GAS_ESTIMATION_FAILED` fail-closed path.
    #[allow(dead_code)]
    pub fn fail_gas_estimates(&self) {
        self.fail_gas_estimate.store(true, Ordering::SeqCst);
    }
}

/// Spawns the server on an OS-assigned loopback port, answering forever
/// in a detached thread (the test process exiting cleans it up — the same
/// lifetime `tests/support/mod.rs::Anvil` manages explicitly via `Drop`
/// for its own real child process; this mock has no child process to
/// reap).
pub fn spawn(account: &str) -> MockRpc {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock RPC listener");
    let addr = listener.local_addr().expect("mock RPC local_addr");
    let base_url = format!("http://{addr}");
    let receipts: Arc<Mutex<HashMap<String, serde_json::Value>>> = Arc::new(Mutex::new(HashMap::new()));
    let eth_call_result: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let balance: Arc<Mutex<String>> = Arc::new(Mutex::new("0x0".to_string()));
    let code: Arc<Mutex<String>> = Arc::new(Mutex::new("01".to_string()));
    let block_number: Arc<Mutex<String>> = Arc::new(Mutex::new("0x0".to_string()));
    let logs: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
    let last_send_transaction_data: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let receipts_for_thread = Arc::clone(&receipts);
    let eth_call_result_for_thread = Arc::clone(&eth_call_result);
    let balance_for_thread = Arc::clone(&balance);
    let code_for_thread = Arc::clone(&code);
    let block_number_for_thread = Arc::clone(&block_number);
    let logs_for_thread = Arc::clone(&logs);
    let last_send_transaction_data_for_thread = Arc::clone(&last_send_transaction_data);
    let fail_gas_estimate = Arc::new(AtomicBool::new(false));
    let fail_gas_estimate_for_thread = Arc::clone(&fail_gas_estimate);
    let account = account.to_string();
    let tx_counter = AtomicU64::new(1);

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

            if method == "eth_estimateGas" && fail_gas_estimate_for_thread.load(Ordering::SeqCst) {
                let response_body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32000, "message": "execution reverted" },
                })
                .to_string();
                let _ = write_response(&stream, &Response::json(200, response_body));
                continue;
            }

            let result = match method {
                "eth_accounts" => serde_json::json!([account]),
                "eth_estimateGas" => serde_json::json!("0x5208"),
                "eth_sendTransaction" => {
                    if let Some(data) = body["params"][0].get("data").and_then(|d| d.as_str()) {
                        *last_send_transaction_data_for_thread.lock().expect("last_send_transaction_data lock") =
                            Some(data.to_string());
                    }
                    let n = tx_counter.fetch_add(1, Ordering::SeqCst);
                    serde_json::json!(format!("0x{n:064x}"))
                }
                "eth_getTransactionReceipt" => {
                    let tx_hash = body["params"][0].as_str().unwrap_or("").to_lowercase();
                    let guard = receipts_for_thread.lock().expect("receipts lock");
                    guard.get(&tx_hash).cloned().unwrap_or(serde_json::Value::Null)
                }
                "eth_call" => {
                    let guard = eth_call_result_for_thread.lock().expect("eth_call_result lock");
                    serde_json::json!(format!("0x{}", guard.as_deref().unwrap_or("")))
                }
                "eth_getBalance" => {
                    serde_json::json!(balance_for_thread.lock().expect("balance lock").clone())
                }
                "eth_blockNumber" => {
                    serde_json::json!(block_number_for_thread.lock().expect("block_number lock").clone())
                }
                "eth_getLogs" => {
                    serde_json::json!(logs_for_thread.lock().expect("logs lock").clone())
                }
                "eth_getCode" => {
                    serde_json::json!(format!("0x{}", code_for_thread.lock().expect("code lock").clone()))
                }
                other => serde_json::json!({ "unsupported_method": other }),
            };
            let response_body = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string();
            let _ = write_response(&stream, &Response::json(200, response_body));
        }
    });

    MockRpc { base_url, receipts, eth_call_result, balance, code, block_number, logs, last_send_transaction_data, fail_gas_estimate }
}
