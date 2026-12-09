//! Pebble arc-465: outer-loop & integration verification for:
//! - Pure-Rust BN254 circomlib PoseidonT4 (`poseidon::poseidon3`) against
//!   both exact `@armada/sdk` known-answer vectors.
//! - Solidity ABI decoding of real-layout `Shield`, `Transact`, `Nullified`,
//!   `Unshield`, and `ChallengeRegistered` EVM logs (`watcher`).
//! - Raw EVM JSON-RPC `get_logs` + `get_block_by_number` (`hub_custodian_rpc`).
//! - Live `armada-daemon` background EVM poller against a real TCP JSON-RPC
//!   server populating `GET /v2/quick-sync/:chainId` and
//!   `GET /watchtower/responses` autonomously (and deduping across restarts).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use armada_crypto::{hex, keccak256, Address, B256, U256};
use armada_daemon::http::{read_request, write_response, Response};
use armada_daemon::hub_custodian_rpc::{HubCustodianRpcClient, Log};
use armada_daemon::poseidon::{poseidon3, SNARK_SCALAR_FIELD};
use armada_daemon::watcher::{
    challenge_registered_topic0, decode_challenge_registered_turn, decode_pool_log, nullified_topic0, shield_topic0,
    transact_topic0, unshield_topic0, DecodedPoolLog,
};

const POOL_ADDR: &str = "0x1111111111111111111111111111111111111111";
const ADJ_ADDR: &str = "0x2222222222222222222222222222222222222222";
const SENDER_ADDR: &str = "0x3333333333333333333333333333333333333333";

struct Daemon {
    child: Child,
    base_url: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("evm_poller");
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = std::fs::remove_file(&db);
    let _ = std::fs::remove_file(db.with_extension("sqlite3-wal"));
    let _ = std::fs::remove_file(db.with_extension("sqlite3-shm"));
    remove_stale_rust_watcher_sidecars(&dir, name);
    db
}

/// See `tests/poller_cbc_anvil.rs`'s own doc comment on this same helper:
/// a leftover `EvmPoller` sidecar store from a PRIOR run of this scratch
/// name must not survive into a run against a FRESH `PollerMockRpc` (whose
/// own `head_block` always restarts low).
fn remove_stale_rust_watcher_sidecars(dir: &std::path::Path, name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let prefix = format!("{name}.rust-watcher.");
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn spawn_daemon(db: &std::path::Path, extra_args: &[&str]) -> Daemon {
    let mut args = vec!["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string()];
    args.push(db.to_string_lossy().into_owned());
    for a in extra_args {
        args.push((*a).to_string());
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_armada-daemon"))
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn armada-daemon");
    let stdout = child.stdout.take().expect("daemon stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read BOUND_ADDR line");
    let base_url = line
        .trim()
        .strip_prefix("BOUND_ADDR=")
        .unwrap_or_else(|| panic!("expected BOUND_ADDR line, got '{line}'"))
        .to_string();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = reader.read_to_end(&mut buf);
    });
    Daemon { child, base_url }
}

fn http_get(base_url: &str, path: &str) -> (u16, String) {
    let addr = base_url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nContent-Length: 0\r\n\r\n").as_bytes())
        .expect("write");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read");
    split_status_and_body(&response)
}

fn http_post(base_url: &str, path: &str, body: &str) -> (u16, String) {
    let addr = base_url.trim_start_matches("http://");
    let mut stream = TcpStream::connect(addr).expect("connect");
    let req = format!(
        "POST {path} HTTP/1.1\r\nContent-Length: {}\r\nContent-Type: application/json\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).expect("write");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read");
    split_status_and_body(&response)
}

fn split_status_and_body(response: &str) -> (u16, String) {
    let mut parts = response.splitn(2, "\r\n\r\n");
    let head = parts.next().unwrap_or("");
    let body = parts.next().unwrap_or("").to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (status, body)
}

fn pad_u256(v: U256) -> [u8; 32] {
    v.to_be_bytes::<32>()
}

fn pad_u64(v: u64) -> [u8; 32] {
    pad_u256(U256::from(v))
}

fn pad_addr(addr: &str) -> [u8; 32] {
    let parsed: Address = addr.parse().expect("valid addr");
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(parsed.as_slice());
    word
}

fn pad_bytes_tail(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&pad_u64(bytes.len() as u64));
    out.extend_from_slice(bytes);
    let rem = bytes.len() % 32;
    if rem != 0 {
        out.extend(std::iter::repeat_n(0u8, 32 - rem));
    }
    out
}

/// Real Solidity ABI layout for:
/// `Shield(uint256 treeNumber, uint256 startPosition, (bytes32 npk, (uint8 tokenType, address tokenAddress, uint256 tokenSubID) token, uint120 value)[] commitments, (bytes32[3] encryptedBundle, bytes32 shieldKey)[] shieldCiphertext, uint256[] fees)`
fn encode_shield_data(
    tree_number: u64,
    start_position: u64,
    commitments: &[([u8; 32], u8, &str, U256, U256)],
    ciphertexts: &[([[u8; 32]; 3], [u8; 32])],
    fees: &[U256],
) -> Vec<u8> {
    // 5 head words = 160 bytes
    let commitments_off = 160usize;
    let commitments_size = 32 + commitments.len() * 160;
    let cipher_off = commitments_off + commitments_size;
    let cipher_size = 32 + ciphertexts.len() * 128;
    let fees_off = cipher_off + cipher_size;

    let mut out = Vec::new();
    out.extend_from_slice(&pad_u64(tree_number));
    out.extend_from_slice(&pad_u64(start_position));
    out.extend_from_slice(&pad_u64(commitments_off as u64));
    out.extend_from_slice(&pad_u64(cipher_off as u64));
    out.extend_from_slice(&pad_u64(fees_off as u64));

    out.extend_from_slice(&pad_u64(commitments.len() as u64));
    for (npk, token_type, token_addr, token_sub_id, value) in commitments {
        out.extend_from_slice(npk);
        out.extend_from_slice(&pad_u64(*token_type as u64));
        out.extend_from_slice(&pad_addr(token_addr));
        out.extend_from_slice(&pad_u256(*token_sub_id));
        out.extend_from_slice(&pad_u256(*value));
    }

    out.extend_from_slice(&pad_u64(ciphertexts.len() as u64));
    for (bundle, shield_key) in ciphertexts {
        for word in bundle {
            out.extend_from_slice(word);
        }
        out.extend_from_slice(shield_key);
    }

    out.extend_from_slice(&pad_u64(fees.len() as u64));
    for fee in fees {
        out.extend_from_slice(&pad_u256(*fee));
    }
    out
}

/// Real Solidity ABI layout for:
/// `Transact(uint256 treeNumber, uint256 startPosition, bytes32[] hash, (bytes32[4] ciphertext, bytes32 blindedSenderViewingKey, bytes32 blindedReceiverViewingKey, bytes annotationData, bytes memo)[] ciphertext)`
fn encode_transact_data(
    tree_number: u64,
    start_position: u64,
    hashes: &[[u8; 32]],
    items: &[([[u8; 32]; 4], [u8; 32], [u8; 32], &[u8], &[u8])],
) -> Vec<u8> {
    let hashes_off = 128usize;
    let hashes_size = 32 + hashes.len() * 32;
    let items_off = hashes_off + hashes_size;

    // Encode each dynamic tuple element relative to its own start.
    let mut encoded_elems: Vec<Vec<u8>> = Vec::with_capacity(items.len());
    for (ct, bsvk, brvk, ann, memo) in items {
        let mut elem = Vec::new();
        // 4 + 1 + 1 + 2 = 8 head words = 256 bytes
        let ann_off = 256usize;
        let ann_tail = pad_bytes_tail(ann);
        let memo_off = ann_off + ann_tail.len();
        let memo_tail = pad_bytes_tail(memo);
        for word in ct {
            elem.extend_from_slice(word);
        }
        elem.extend_from_slice(bsvk);
        elem.extend_from_slice(brvk);
        elem.extend_from_slice(&pad_u64(ann_off as u64));
        elem.extend_from_slice(&pad_u64(memo_off as u64));
        elem.extend_from_slice(&ann_tail);
        elem.extend_from_slice(&memo_tail);
        encoded_elems.push(elem);
    }

    let mut out = Vec::new();
    out.extend_from_slice(&pad_u64(tree_number));
    out.extend_from_slice(&pad_u64(start_position));
    out.extend_from_slice(&pad_u64(hashes_off as u64));
    out.extend_from_slice(&pad_u64(items_off as u64));

    out.extend_from_slice(&pad_u64(hashes.len() as u64));
    for h in hashes {
        out.extend_from_slice(h);
    }

    out.extend_from_slice(&pad_u64(encoded_elems.len() as u64));
    let mut cur_rel_off = encoded_elems.len() * 32;
    for elem in &encoded_elems {
        out.extend_from_slice(&pad_u64(cur_rel_off as u64));
        cur_rel_off += elem.len();
    }
    for elem in &encoded_elems {
        out.extend_from_slice(elem);
    }
    out
}

/// Real Solidity ABI layout for `Nullified(uint16 treeNumber, bytes32[] nullifier)`
fn encode_nullified_data(tree_number: u64, nullifiers: &[[u8; 32]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&pad_u64(tree_number));
    out.extend_from_slice(&pad_u64(64));
    out.extend_from_slice(&pad_u64(nullifiers.len() as u64));
    for n in nullifiers {
        out.extend_from_slice(n);
    }
    out
}

/// Real Solidity ABI layout for `Unshield(address to, (uint8 tokenType, address tokenAddress, uint256 tokenSubID) token, uint256 amount, uint256 fee)`
fn encode_unshield_data(to: &str, token_type: u8, token_addr: &str, token_sub_id: U256, amount: U256, fee: U256) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&pad_addr(to));
    out.extend_from_slice(&pad_u64(token_type as u64));
    out.extend_from_slice(&pad_addr(token_addr));
    out.extend_from_slice(&pad_u256(token_sub_id));
    out.extend_from_slice(&pad_u256(amount));
    out.extend_from_slice(&pad_u256(fee));
    out
}

/// Real full-Nitro Charter `AdjudicatorSol` ABI layout for
/// `ChallengeRegistered(bytes32 indexed channelId, uint256 finalizesAt,
/// SignedVariablePart[] proof, SignedVariablePart candidate)` —
/// `channelId` is `indexed` (lives in `topics[1]`, never `data`); `data`
/// is `(finalizesAt, proof, candidate)` ABI-encoded via
/// `armada_daemon::nitro_abi` (the SAME typed encoder `checkpoint_abi.rs`
/// uses for `checkpoint()`), with an otherwise-empty `candidate` carrying
/// only `turnNum` and an empty `proof` array — never the legacy flat
/// `(turnNumRecord, finalizesAt, challenger)` 3-word layout.
fn encode_challenge_registered_data(turn_num: u64, finalizes_at: u64) -> Vec<u8> {
    use armada_daemon::nitro_abi::{encode_signed_variable_part, SignedVariablePart, VariablePart};
    let candidate = SignedVariablePart {
        variable_part: VariablePart { outcome: vec![], app_data: vec![], turn_num, is_final: false },
        sigs: vec![],
    };
    let candidate_block = encode_signed_variable_part(&candidate);
    let proof_block = pad_u64(0); // empty SignedVariablePart[] proof: just its own length word (0)

    let head_len = 3 * 32;
    let mut out = Vec::new();
    out.extend_from_slice(&U256::from(finalizes_at).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(head_len as u64).to_be_bytes::<32>()); // proof offset
    out.extend_from_slice(&U256::from((head_len + proof_block.len()) as u64).to_be_bytes::<32>()); // candidate offset
    out.extend_from_slice(&proof_block);
    out.extend_from_slice(&candidate_block);
    out
}

#[derive(Default)]
struct RpcState {
    head_block: u64,
    logs: Vec<serde_json::Value>,
    get_logs_calls: Vec<(String, u64, u64)>,
    /// One synthetic (>=32-byte, per `rust_watcher::types::receipt_trie_root_and_proof`'s
    /// own doc comment on why a tiny fixture receipt is unsafe) RLP-shaped
    /// receipt blob per `(block_number, tx_index)` — `tx_index` IS
    /// `push_log`'s own `log_index` (this fixture models one pushed log as
    /// one transaction, so the two coincide), needed so this mock can
    /// answer `debug_getRawReceipts`/`eth_getBlockByNumber.receiptsRoot`
    /// with a REAL, independently re-derivable Merkle-Patricia receipt
    /// trie — the same real trie math `rust_watcher::rpc::JsonRpcBlockSource`
    /// cross-checks against in multi-contract (receipt-trie) mode.
    receipts_by_block: HashMap<u64, Vec<Vec<u8>>>,
}

struct PollerMockRpc {
    base_url: String,
    state: Arc<Mutex<RpcState>>,
    stop: Arc<AtomicBool>,
}

impl Drop for PollerMockRpc {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl PollerMockRpc {
    fn spawn(initial_head: u64) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().expect("local_addr");
        listener.set_nonblocking(true).expect("set_nonblocking");
        let state = Arc::new(Mutex::new(RpcState { head_block: initial_head, ..Default::default() }));
        let stop = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&state);
        let sp = Arc::clone(&stop);

        std::thread::spawn(move || {
            while !sp.load(Ordering::SeqCst) {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let req = match read_request(&stream) {
                    Ok(r) => r,
                    Err(_) => continue,
                };
                let body: serde_json::Value = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                let method = body.get("method").and_then(|v| v.as_str()).unwrap_or("");
                let id = body.get("id").cloned().unwrap_or(serde_json::json!(1));
                let result = match method {
                    "eth_accounts" => serde_json::json!([SENDER_ADDR]),
                    "eth_chainId" => serde_json::json!("0x7a69"),
                    "eth_blockNumber" => {
                        let g = st.lock().unwrap();
                        serde_json::json!(format!("0x{:x}", g.head_block))
                    }
                    "eth_getBlockByNumber" => {
                        let num_hex = body["params"][0].as_str().unwrap_or("0x0");
                        let num = if num_hex == "latest" {
                            st.lock().unwrap().head_block
                        } else {
                            u64::from_str_radix(num_hex.strip_prefix("0x").unwrap_or(num_hex), 16).unwrap_or(0)
                        };
                        let parent = if num == 0 { 0 } else { num - 1 };
                        let g = st.lock().unwrap();
                        let receipts_root = match g.receipts_by_block.get(&num) {
                            Some(receipts) => {
                                format!("0x{}", hex::encode(rust_watcher::receipt_trie_root_and_proof(receipts, 0).0))
                            }
                            // Never cross-checked when this block carries no
                            // pushed log (`parse_log_receipt`'s own `raw_logs`
                            // loop never iterates) — any syntactically valid
                            // 32-byte hex answers it.
                            None => "0x0000000000000000000000000000000000000000000000000000000000000000".to_string(),
                        };
                        drop(g);
                        serde_json::json!({
                            "number": format!("0x{num:x}"),
                            "hash": format!("0x{:064x}", num + 0x1000),
                            "parentHash": format!("0x{:064x}", parent + 0x1000),
                            "timestamp": "0x67000000",
                            "receiptsRoot": receipts_root,
                        })
                    }
                    "debug_getRawReceipts" => {
                        let hash_hex = body["params"][0].as_str().unwrap_or("0x0");
                        let hash_val = u64::from_str_radix(hash_hex.trim_start_matches("0x"), 16).unwrap_or(0);
                        let num = hash_val.saturating_sub(0x1000);
                        let g = st.lock().unwrap();
                        let receipts = g.receipts_by_block.get(&num).cloned().unwrap_or_default();
                        serde_json::json!(receipts.iter().map(|r| format!("0x{}", hex::encode(r))).collect::<Vec<_>>())
                    }
                    "eth_getLogs" => {
                        let filter = &body["params"][0];
                        // `rust_watcher::rpc::JsonRpcBlockSource`'s multi-contract mode
                        // always sends an ARRAY of addresses (even for one watched
                        // contract) — the legacy single-address-string shape
                        // `HubCustodianRpcClient::get_logs` sent is no longer the only
                        // shape this mock must answer.
                        let addr_filter: Vec<String> = match filter.get("address") {
                            Some(serde_json::Value::String(s)) => vec![s.to_lowercase()],
                            Some(serde_json::Value::Array(arr)) => {
                                arr.iter().filter_map(|v| v.as_str().map(|s| s.to_lowercase())).collect()
                            }
                            _ => vec![],
                        };
                        let from_hex = filter["fromBlock"].as_str().unwrap_or("0x0");
                        let to_hex = filter["toBlock"].as_str().unwrap_or("0x0");
                        let from_b = u64::from_str_radix(from_hex.strip_prefix("0x").unwrap_or(from_hex), 16).unwrap_or(0);
                        let to_b = u64::from_str_radix(to_hex.strip_prefix("0x").unwrap_or(to_hex), 16).unwrap_or(0);
                        let topic0_filter: Option<Vec<String>> = filter.get("topics").and_then(|t| {
                            t.as_array().and_then(|arr| arr.first()).map(|first| {
                                if let Some(s) = first.as_str() {
                                    vec![s.to_lowercase()]
                                } else if let Some(sub) = first.as_array() {
                                    sub.iter().filter_map(|x| x.as_str().map(|s| s.to_lowercase())).collect()
                                } else {
                                    vec![]
                                }
                            })
                        });
                        let mut g = st.lock().unwrap();
                        g.get_logs_calls.push((addr_filter.join(","), from_b, to_b));
                        let matching: Vec<serde_json::Value> = g
                            .logs
                            .iter()
                            .filter(|log| {
                                let l_addr = log["address"].as_str().unwrap_or("").to_lowercase();
                                let bn_hex = log["blockNumber"].as_str().unwrap_or("0x0");
                                let bn = u64::from_str_radix(bn_hex.strip_prefix("0x").unwrap_or(bn_hex), 16).unwrap_or(0);
                                let t0 = log["topics"][0].as_str().unwrap_or("").to_lowercase();
                                let topic_ok = match &topic0_filter {
                                    None => true,
                                    Some(list) => list.iter().any(|x| x == &t0),
                                };
                                let addr_ok = addr_filter.is_empty() || addr_filter.iter().any(|a| a == &l_addr);
                                addr_ok && bn >= from_b && bn <= to_b && topic_ok
                            })
                            .cloned()
                            .collect();
                        serde_json::json!(matching)
                    }
                    other => serde_json::json!({ "unsupported": other }),
                };
                let resp_body = serde_json::json!({ "jsonrpc": "2.0", "id": id, "result": result }).to_string();
                let _ = write_response(&stream, &Response::json(200, resp_body));
            }
        });

        Self { base_url: format!("http://{addr}"), state, stop }
    }

    fn push_log(&self, addr: &str, topics: Vec<String>, data: &[u8], block_number: u64, log_index: u64, tx_hash: &str) {
        let mut g = self.state.lock().unwrap();
        if block_number > g.head_block {
            g.head_block = block_number;
        }
        g.logs.push(serde_json::json!({
            "address": addr,
            "topics": topics,
            "data": format!("0x{}", hex::encode(data)),
            "blockNumber": format!("0x{block_number:x}"),
            "blockHash": format!("0x{:064x}", block_number + 0x1000),
            "transactionHash": tx_hash,
            "logIndex": format!("0x{log_index:x}"),
            "transactionIndex": format!("0x{log_index:x}"),
        }));
        // One synthetic (>=32-byte) receipt blob per `(block_number,
        // log_index)` — see `RpcState::receipts_by_block`'s own doc
        // comment on why `log_index` doubles as this fixture's `tx_index`.
        let receipts = g.receipts_by_block.entry(block_number).or_default();
        if receipts.len() <= log_index as usize {
            receipts.resize((log_index as usize) + 1, vec![0xab; 64]);
        }
    }
}

#[test]
fn poseidon_t4_matches_exact_armada_sdk_known_answer_vectors() {
    assert_eq!(
        poseidon3(U256::ZERO, U256::ZERO, U256::ZERO),
        U256::from_str_radix("0bc188d27dcceadc1dcfb6af0a7af08fe2864eecec96c5ae7cee6db31ba599aa", 16).unwrap()
    );
    assert_eq!(
        poseidon3(
            U256::from(1u64),
            U256::from_str_radix("5fbdb2315678afecb367f032d93f642f64180aa3", 16).unwrap(),
            U256::from(1_000_000u64),
        ),
        U256::from_str_radix("09dfe038a8e24ca7e324730f864faa87bf078140b8eab5425755e9839ef5418f", 16).unwrap()
    );
}

#[test]
fn abi_decodes_real_layout_shield_transact_nullified_unshield_and_challenge_registered() {
    let pool: Address = POOL_ADDR.parse().unwrap();
    let adj: Address = ADJ_ADDR.parse().unwrap();
    let tx_hash: B256 = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".parse().unwrap();
    let block_hash: B256 = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".parse().unwrap();

    // 1. Shield (2 commitments: ERC20 + non-ERC20)
    let mut npk1 = [0u8; 32];
    npk1[31] = 1;
    let mut npk2 = [0u8; 32];
    npk2[31] = 2;
    let shield_data = encode_shield_data(
        0,
        4,
        &[
            (npk1, 0, "0x5FbDB2315678afecb367f032d93F642f64180aa3", U256::ZERO, U256::from(1_000_000u64)),
            (npk2, 1, "0x1111111111111111111111111111111111111111", U256::from(42u64), U256::from(500u64)),
        ],
        &[
            ([[0xaa; 32], [0xbb; 32], [0xcc; 32]], [0xdd; 32]),
            ([[0x11; 32], [0x22; 32], [0x33; 32]], [0x44; 32]),
        ],
        &[U256::from(2500u64)],
    );
    let shield_log = Log {
        address: pool,
        topics: vec![shield_topic0()],
        data: shield_data,
        block_number: 10,
        block_hash,
        transaction_hash: tx_hash,
        log_index: 0,
    };
    let DecodedPoolLog::Shield(shields) = decode_pool_log(&shield_log).expect("decode").expect("shield") else {
        panic!("expected shield");
    };
    assert_eq!(shields.len(), 2);
    assert_eq!(shields[0].tree, 0);
    assert_eq!(shields[0].position, 4);
    assert_eq!(shields[0].hash, "09dfe038a8e24ca7e324730f864faa87bf078140b8eab5425755e9839ef5418f");
    assert_eq!(shields[0].fee.as_deref(), Some("2500"));
    assert_eq!(shields[0].token_data.token_address, "0x5fbdb2315678afecb367f032d93f642f64180aa3");
    assert!(shields[1].fee.is_none());

    // Non-ERC20 tokenHash check: keccak256(abi.encode(tokenData)) % SNARK_SCALAR_FIELD
    let mut tok_enc = [0u8; 96];
    tok_enc[31] = 1;
    tok_enc[44..64].copy_from_slice(&[0x11; 20]);
    tok_enc[64..96].copy_from_slice(&U256::from(42u64).to_be_bytes::<32>());
    let tok_hash = U256::from_be_bytes(keccak256(tok_enc).0) % SNARK_SCALAR_FIELD;
    let expected_h2 = poseidon3(U256::from(2u64), tok_hash, U256::from(500u64));
    assert_eq!(shields[1].hash, format!("{expected_h2:064x}"));

    // 2. Transact
    let transact_data = encode_transact_data(
        1,
        10,
        &[[0xab; 32], [0xcd; 32]],
        &[
            ([[0x01; 32], [0x02; 32], [0x03; 32], [0x04; 32]], [0x05; 32], [0x06; 32], &[0xde, 0xad], &[0xca, 0xfe]),
            ([[0x10; 32], [0x20; 32], [0x30; 32], [0x40; 32]], [0x50; 32], [0x60; 32], &[], &[0x12, 0x34]),
        ],
    );
    let transact_log = Log {
        address: pool,
        topics: vec![transact_topic0()],
        data: transact_data,
        block_number: 10,
        block_hash,
        transaction_hash: tx_hash,
        log_index: 1,
    };
    let DecodedPoolLog::Transact(transacts) = decode_pool_log(&transact_log).expect("decode").expect("transact") else {
        panic!("expected transact");
    };
    assert_eq!(transacts.len(), 2);
    assert_eq!(transacts[0].position, 10);
    assert_eq!(transacts[0].ciphertext.annotation_data, "dead");
    assert_eq!(transacts[0].ciphertext.memo, "cafe");
    assert_eq!(transacts[1].position, 11);
    assert_eq!(transacts[1].ciphertext.annotation_data, "");
    assert_eq!(transacts[1].ciphertext.memo, "1234");

    // 3. Nullified
    let mut nul1 = [0u8; 32];
    nul1[31] = 42;
    let mut nul2 = [0u8; 32];
    nul2[30] = 1;
    let nullified_data = encode_nullified_data(2, &[nul1, nul2]);
    let nullified_log = Log {
        address: pool,
        topics: vec![nullified_topic0()],
        data: nullified_data,
        block_number: 10,
        block_hash,
        transaction_hash: tx_hash,
        log_index: 2,
    };
    let DecodedPoolLog::Nullifier(nullifiers) = decode_pool_log(&nullified_log).expect("decode").expect("nullifier") else {
        panic!("expected nullifier");
    };
    assert_eq!(nullifiers.len(), 2);
    assert_eq!(nullifiers[0].tree, 2);
    assert_eq!(nullifiers[0].nullifier, "42");
    assert_eq!(nullifiers[1].nullifier, "256");

    // 4. Unshield
    let unshield_data = encode_unshield_data(
        "0x2222222222222222222222222222222222222222",
        0,
        "0x5fbdb2315678afecb367f032d93f642f64180aa3",
        U256::ZERO,
        U256::from(999_000u64),
        U256::from(1000u64),
    );
    let unshield_log = Log {
        address: pool,
        topics: vec![unshield_topic0()],
        data: unshield_data,
        block_number: 10,
        block_hash,
        transaction_hash: tx_hash,
        log_index: 3,
    };
    let DecodedPoolLog::Unshield(unshield) = decode_pool_log(&unshield_log).expect("decode").expect("unshield") else {
        panic!("expected unshield");
    };
    assert_eq!(unshield.to, "0x2222222222222222222222222222222222222222");
    assert_eq!(unshield.amount, "999000");
    assert_eq!(unshield.fee, "1000");

    // 5. ChallengeRegistered
    let challenge_log = Log {
        address: adj,
        topics: vec![challenge_registered_topic0(), B256::ZERO],
        data: encode_challenge_registered_data(7, 999),
        block_number: 11,
        block_hash,
        transaction_hash: tx_hash,
        log_index: 0,
    };
    let turn = decode_challenge_registered_turn(&challenge_log).expect("decode").expect("turn");
    assert_eq!(turn, 7);
}

#[test]
fn live_daemon_poller_populates_quicksync_and_watchtower_autonomously() {
    // Start mock RPC at a small initial head so the daemon's first catch-up
    // scan (`deploy_block=5` through here) is cheap — `rust_watcher`'s own
    // per-block MPT receipt-trie proof verification (RW-004) means every
    // block in range gets its own `eth_getLogs`/`eth_getBlockByNumber` round
    // trip (never the legacy bulk-chunked `eth_getLogs` scan this daemon's
    // OLD ad-hoc poller used), so a huge empty range is no longer a cheap
    // thing to span.
    let rpc = PollerMockRpc::spawn(12);

    // Also verify HubCustodianRpcClient::get_logs & get_block_by_number directly.
    let rpc_client = HubCustodianRpcClient::new(&rpc.base_url).expect("rpc client");
    let hdr = rpc_client.get_block_by_number(10).expect("get_block_by_number").expect("some");
    assert_eq!(hdr.number, 10);

    let db = scratch_db("live-poller");
    let daemon = spawn_daemon(
        &db,
        &[
            "--evm-rpc-url",
            &rpc.base_url,
            "--pool",
            POOL_ADDR,
            "--adjudicator",
            ADJ_ADDR,
            "--chain-id",
            "31337",
            "--poll-interval-ms",
            "50",
            "--deploy-block",
            "5",
        ],
    );

    // Wait until the initial empty scan reaches head block 12 (testing
    // zero-log `syncedThroughBlock` update).
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (st, body) = http_get(&daemon.base_url, "/v2/quick-sync/31337");
        assert_eq!(st, 200);
        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
        if parsed["syncedThroughBlock"].as_u64() == Some(12) {
            break;
        }
        assert!(Instant::now() < deadline, "did not sync empty range to 12: {body}");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Every `eth_getLogs` call now covers EXACTLY one block (never a
    // multi-thousand-block chunk the legacy poller used to issue): the real
    // `rust_watcher::engine::WatcherEngine` header-syncs one block at a
    // time so every one can carry its own MPT receipt-trie proof (RW-004).
    {
        let g = rpc.state.lock().unwrap();
        assert!(!g.get_logs_calls.is_empty());
        assert_eq!(g.get_logs_calls[0].1, 5);
        for (_, from_b, to_b) in &g.get_logs_calls {
            assert_eq!(from_b, to_b, "each eth_getLogs call must cover exactly one block: {from_b}..={to_b}");
        }
    }

    // Drive channel open (turn_num = 3) so stale ChallengeRegistered (turnNum = 1) triggers SubmitCheckpoint.
    assert_eq!(http_post(&daemon.base_url, "/action", r#"{"type":"Shield","amount":100}"#).0, 200);
    assert_eq!(
        http_post(&daemon.base_url, "/action", r#"{"type":"OpenYieldChannel","channel_id":1,"amount":100}"#).0,
        200
    );
    assert_eq!(http_post(&daemon.base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#).0, 200);
    assert_eq!(http_post(&daemon.base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#).0, 200);

    // Emit Shield, Transact, Nullified, Unshield at block 13 and ChallengeRegistered at block 14.
    let mut npk1 = [0u8; 32];
    npk1[31] = 1;
    let shield_data = encode_shield_data(
        0,
        0,
        &[(npk1, 0, "0x5FbDB2315678afecb367f032d93F642f64180aa3", U256::ZERO, U256::from(1_000_000u64))],
        &[([[0xaa; 32], [0xbb; 32], [0xcc; 32]], [0xdd; 32])],
        &[],
    );
    rpc.push_log(
        POOL_ADDR,
        vec![shield_topic0().to_string()],
        &shield_data,
        13,
        0,
        "0x1111111111111111111111111111111111111111111111111111111111111111",
    );

    let transact_data = encode_transact_data(
        0,
        1,
        &[[0xef; 32]],
        &[([[0x01; 32], [0x02; 32], [0x03; 32], [0x04; 32]], [0x05; 32], [0x06; 32], &[0xaa], &[0xbb])],
    );
    rpc.push_log(
        POOL_ADDR,
        vec![transact_topic0().to_string()],
        &transact_data,
        13,
        1,
        "0x2222222222222222222222222222222222222222222222222222222222222222",
    );

    let mut nul = [0u8; 32];
    nul[31] = 99;
    let nullified_data = encode_nullified_data(0, &[nul]);
    rpc.push_log(
        POOL_ADDR,
        vec![nullified_topic0().to_string()],
        &nullified_data,
        13,
        2,
        "0x3333333333333333333333333333333333333333333333333333333333333333",
    );

    let unshield_data = encode_unshield_data(
        "0x4444444444444444444444444444444444444444",
        0,
        "0x5fbdb2315678afecb367f032d93f642f64180aa3",
        U256::ZERO,
        U256::from(500_000u64),
        U256::from(500u64),
    );
    rpc.push_log(
        POOL_ADDR,
        vec![unshield_topic0().to_string()],
        &unshield_data,
        13,
        3,
        "0x4444444444444444444444444444444444444444444444444444444444444444",
    );

    let challenge_data = encode_challenge_registered_data(1, 1234);
    rpc.push_log(
        ADJ_ADDR,
        vec![
            challenge_registered_topic0().to_string(),
            format!("0x{:064x}", 1),
        ],
        &challenge_data,
        14,
        0,
        "0x5555555555555555555555555555555555555555555555555555555555555555",
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let (_, qs_body) = http_get(&daemon.base_url, "/v2/quick-sync/31337");
        let (_, wt_body) = http_get(&daemon.base_url, "/watchtower/responses");
        let qs: serde_json::Value = serde_json::from_str(&qs_body).unwrap();
        let wt: serde_json::Value = serde_json::from_str(&wt_body).unwrap();
        if qs["syncedThroughBlock"].as_u64().unwrap_or(0) >= 14
            && !wt["responses"].as_array().unwrap().is_empty()
        {
            assert_eq!(qs["schemaVersion"], 1);
            assert_eq!(qs["shields"].as_array().unwrap().len(), 1);
            assert_eq!(qs["shields"][0]["hash"], "09dfe038a8e24ca7e324730f864faa87bf078140b8eab5425755e9839ef5418f");
            assert_eq!(qs["transacts"].as_array().unwrap().len(), 1);
            assert_eq!(qs["nullifiers"].as_array().unwrap().len(), 1);
            assert_eq!(qs["nullifiers"][0]["nullifier"], "99");
            assert_eq!(qs["unshields"].as_array().unwrap().len(), 1);
            assert_eq!(wt["responses"].as_array().unwrap().len(), 1);
            assert_eq!(wt["responses"][0]["channel_id"], 1);
            assert_eq!(wt["responses"][0]["held_turn"], 3);
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for autonomous poll: qs={qs_body} wt={wt_body}");
        std::thread::sleep(Duration::from_millis(25));
    }

    // Drop and restart daemon against the same DB to ensure no duplicate watchtower_response.
    drop(daemon);
    let daemon2 = spawn_daemon(
        &db,
        &[
            "--evm-rpc-url",
            &rpc.base_url,
            "--pool",
            POOL_ADDR,
            "--adjudicator",
            ADJ_ADDR,
            "--chain-id",
            "31337",
            "--poll-interval-ms",
            "50",
            "--deploy-block",
            "0",
        ],
    );
    std::thread::sleep(Duration::from_millis(200));
    let (_, wt_body2) = http_get(&daemon2.base_url, "/watchtower/responses");
    let wt2: serde_json::Value = serde_json::from_str(&wt_body2).unwrap();
    assert_eq!(wt2["responses"].as_array().unwrap().len(), 1, "must not duplicate watchtower responses on restart");
}
