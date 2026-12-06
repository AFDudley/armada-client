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
    /// transaction.
    pub fn set_receipt(&self, tx_hash: &str, confirmed: bool, block_number: u64) {
        let mut guard = self.receipts.lock().expect("receipts lock");
        guard.insert(
            tx_hash.to_lowercase(),
            serde_json::json!({
                "status": if confirmed { "0x1" } else { "0x0" },
                "blockNumber": format!("0x{block_number:x}"),
            }),
        );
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
    let receipts_for_thread = Arc::clone(&receipts);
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
                    let n = tx_counter.fetch_add(1, Ordering::SeqCst);
                    serde_json::json!(format!("0x{n:064x}"))
                }
                "eth_getTransactionReceipt" => {
                    let tx_hash = body["params"][0].as_str().unwrap_or("").to_lowercase();
                    let guard = receipts_for_thread.lock().expect("receipts lock");
                    guard.get(&tx_hash).cloned().unwrap_or(serde_json::Value::Null)
                }
                other => serde_json::json!({ "unsupported_method": other }),
            };
            let response_body = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string();
            let _ = write_response(&stream, &Response::json(200, response_body));
        }
    });

    MockRpc { base_url, receipts, fail_gas_estimate }
}
