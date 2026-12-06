//! Pebble arc-dc6 (AC-006/AC-008/AC-030): the real on-chain watchtower
//! checkpoint broadcast + real CCTP delivery observation acceptance suite
//! against REAL `anvil` instances — never `mock_rpc` (AC-010).
//!
//! This repo ships no compiled bytecode for `ArmadaNitroAdjudicator`'s own
//! full Nitro business logic, nor for Circle's CCTP `MessageTransmitter`
//! (no `packages/contracts/abi/` entry exists for either), so — exactly
//! like `tests/poller_cbc_anvil.rs`'s own documented precedent — every
//! test below deploys a tiny hand-assembled stand-in contract instead of
//! the real one, and drives it with real ABI-encoded calldata: a REAL
//! anvil mines REAL transactions and REAL logs an unmodified
//! `eth_getLogs`/`eth_getTransactionByHash` retrieves; only the
//! contracts' own BUSINESS LOGIC is stood in for, never the RPC
//! transport, the calldata encoding, or the decode path under test.
//!
//! Two claims, each needing real chains:
//!
//! 1. `onchain_checkpoint_tx_ok`: a stale `ChallengeRegistered` really
//!    triggers a real broadcast `ArmadaNitroAdjudicator.checkpoint()`
//!    transaction — mined with `status: 0x1`, `input` byte-for-byte equal
//!    to `checkpoint_abi::encode_checkpoint_calldata`'s own output, and
//!    its tx hash recorded on the real `watchtower_response` row
//!    (`GET /watchtower/responses`).
//!
//! 2. `cctp_delivery_observed_ok`: a real `MessageSent` on one real anvil
//!    chain (the "source" domain) and a real `MessageReceived` on a
//!    SECOND, independent real anvil chain (the "destination" domain),
//!    correlated purely from their real on-chain `(sourceDomain, nonce)`
//!    fields, produce a real `delivered` answer from
//!    `GET /cctp-status/:messageHash` — keyed by the real
//!    `messageHash = keccak256(message)`.
//!
//! The adjudicator stand-in below is NOT the same unconditional
//! "log-anything" contract `poller_cbc_anvil.rs` deploys: it must also be
//! the REAL broadcast target for the watchtower's own `checkpoint()`
//! calldata, so it selector-guards — it only emits a `ChallengeRegistered`-
//! shaped log for calldata that is NOT the real `checkpoint_abi::
//! checkpoint_selector()`, and silently accepts (no log, no revert) a real
//! `checkpoint()` call. Without that guard, the watchtower's own
//! `checkpoint()` broadcast would itself look like another
//! `ChallengeRegistered` log to the SAME poller that scans this address,
//! an artifact of this stand-in's simplicity that a real deployed
//! `ArmadaNitroAdjudicator` (whose `checkpoint()` never re-emits
//! `ChallengeRegistered`) would never exhibit.

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use armada_crypto::{keccak256, Address, B256, U256};
use armada_daemon::cctp::{message_received_topic0, message_sent_topic0};
use armada_daemon::checkpoint_abi::{checkpoint_selector, encode_checkpoint_calldata};
use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::watcher::challenge_registered_topic0;
use support::Anvil;

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("watchtower_cctp_anvil");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&db);
    db
}

/// Real Solidity ABI layout for `ChallengeRegistered(bytes32 indexed
/// channelId, uint48 finalizesAt, SignedVariablePart[] proof,
/// SignedVariablePart candidate)` — same derivation as
/// `tests/poller_cbc_anvil.rs::encode_challenge_registered_data` (each
/// `tests/*.rs` binary is its own compiled crate, so this is re-derived
/// here rather than shared). `decode_challenge_registered_turn` only ever
/// reads `candidate.variablePart.turnNum` from the non-indexed data.
fn encode_challenge_registered_data(finalizes_at: u64, turn_num: u64) -> Vec<u8> {
    fn pad_u64(v: u64) -> [u8; 32] {
        U256::from(v).to_be_bytes::<32>()
    }
    let mut out = Vec::new();
    out.extend_from_slice(&pad_u64(finalizes_at)); // finalizesAt
    out.extend_from_slice(&pad_u64(3 * 32)); // proof offset
    out.extend_from_slice(&pad_u64(3 * 32 + 32)); // candidate offset
    out.extend_from_slice(&pad_u64(0)); // proof.length = 0
                                        // candidate: SignedVariablePart = (variablePart, sigs)
    out.extend_from_slice(&pad_u64(2 * 32)); // variablePart offset
    out.extend_from_slice(&pad_u64(2 * 32 + 4 * 32 + 32)); // sigs offset
                                                            // variablePart: (outcome, appData, turnNum, isFinal)
    out.extend_from_slice(&pad_u64(4 * 32)); // outcome offset
    out.extend_from_slice(&pad_u64(4 * 32 + 32)); // appData offset
    out.extend_from_slice(&pad_u64(turn_num));
    out.extend_from_slice(&pad_u64(0)); // isFinal = false
    out.extend_from_slice(&pad_u64(0)); // outcome.length = 0
    out.extend_from_slice(&pad_u64(0)); // appData.length = 0
    out.extend_from_slice(&pad_u64(0)); // sigs.length = 0
    out
}

/// Hand-assembled EVM init code for a contract that, on any calldata whose
/// first 4 bytes are NOT `guard_selector`, emits that calldata as one real
/// `LOG1` under `topic0` (mirrors `tests/poller_cbc_anvil.rs::
/// logger_init_bytecode` exactly) — and on calldata that DOES start with
/// `guard_selector`, silently accepts it (no log, no revert). See this
/// file's own doc comment for why the guard exists.
///
/// Runtime: `PUSH1 0 CALLDATALOAD PUSH1 0xE0 SHR PUSH4 <guard_selector> EQ
/// PUSH1 <dest> JUMPI CALLDATASIZE PUSH1 0 PUSH1 0 CALLDATACOPY PUSH32
/// <topic0> CALLDATASIZE PUSH1 0 LOG1 STOP JUMPDEST STOP`.
fn guarded_logger_init_bytecode(guard_selector: [u8; 4], topic0: B256) -> Vec<u8> {
    let mut runtime: Vec<u8> = Vec::new();
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0
    runtime.push(0x35); // CALLDATALOAD
    runtime.push(0x60);
    runtime.push(0xe0); // PUSH1 0xE0
    runtime.push(0x1c); // SHR
    runtime.push(0x63); // PUSH4
    runtime.extend_from_slice(&guard_selector);
    runtime.push(0x14); // EQ
    runtime.push(0x60);
    runtime.push(0x3b); // PUSH1 0x3B (JUMPDEST offset, computed below)
    runtime.push(0x57); // JUMPI
    runtime.push(0x36); // CALLDATASIZE
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0 (offset)
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0 (destOffset)
    runtime.push(0x37); // CALLDATACOPY
    runtime.push(0x7f); // PUSH32
    runtime.extend_from_slice(topic0.as_slice());
    runtime.push(0x36); // CALLDATASIZE (length)
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0 (offset)
    runtime.push(0xa1); // LOG1
    runtime.push(0x00); // STOP
    runtime.push(0x5b); // JUMPDEST  <- offset 0x3b = 59
    runtime.push(0x00); // STOP
    assert_eq!(runtime.len(), 61, "guarded_logger runtime must be exactly 61 bytes for the hand-computed JUMPDEST offset 0x3b to land correctly");
    assert_eq!(runtime[59], 0x5b, "JUMPDEST must land at byte offset 59 (0x3b)");

    let runtime_len = u8::try_from(runtime.len()).expect("fits in one byte");
    let init_len: u8 = 11;
    let mut init = vec![0x60, runtime_len, 0x80, 0x60, init_len, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    init.extend_from_slice(&runtime);
    init
}

/// Hand-assembled EVM init code for a contract that, on ANY calldata
/// shaped `[topic1_word(32)][topic2_word(32)][topic3_word(32)][data...]`,
/// emits a real `LOG4(topic0, topic1, topic2, topic3, data)` — `data` is
/// everything after the first 96 bytes. Used to drive a real CCTP V2
/// `MessageReceived`-shaped log (`caller`/`nonce`/
/// `finalityThresholdExecuted` indexed, matching the real Circle V2 ABI).
///
/// Runtime: `PUSH1 0x60 CALLDATASIZE SUB PUSH1 0x60 PUSH1 0 CALLDATACOPY
/// PUSH1 0x40 CALLDATALOAD PUSH1 0x20 CALLDATALOAD PUSH1 0 CALLDATALOAD
/// PUSH32 <topic0> PUSH1 0x60 CALLDATASIZE SUB PUSH1 0 LOG4 STOP`.
fn logger4_init_bytecode(topic0: B256) -> Vec<u8> {
    let mut runtime: Vec<u8> = Vec::new();
    runtime.push(0x60);
    runtime.push(0x60); // PUSH1 0x60
    runtime.push(0x36); // CALLDATASIZE
    runtime.push(0x03); // SUB -> len = calldatasize - 0x60
    runtime.push(0x60);
    runtime.push(0x60); // PUSH1 0x60 (offset)
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0 (destOffset)
    runtime.push(0x37); // CALLDATACOPY(destOffset=0, offset=0x60, length)
    runtime.push(0x60);
    runtime.push(0x40); // PUSH1 0x40
    runtime.push(0x35); // CALLDATALOAD -> topic4 candidate (finalityThresholdExecuted)
    runtime.push(0x60);
    runtime.push(0x20); // PUSH1 0x20
    runtime.push(0x35); // CALLDATALOAD -> topic3 candidate (nonce)
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0
    runtime.push(0x35); // CALLDATALOAD -> topic2 candidate (caller)
    runtime.push(0x7f); // PUSH32 topic0 (topic1)
    runtime.extend_from_slice(topic0.as_slice());
    runtime.push(0x60);
    runtime.push(0x60); // PUSH1 0x60
    runtime.push(0x36); // CALLDATASIZE
    runtime.push(0x03); // SUB -> size
    runtime.push(0x60);
    runtime.push(0x00); // PUSH1 0 (offset)
    runtime.push(0xa4); // LOG4
    runtime.push(0x00); // STOP
    assert_eq!(runtime.len(), 59, "logger4 runtime must be exactly 59 bytes");

    let runtime_len = u8::try_from(runtime.len()).expect("fits in one byte");
    let init_len: u8 = 11;
    let mut init = vec![0x60, runtime_len, 0x80, 0x60, init_len, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    init.extend_from_slice(&runtime);
    init
}

fn deploy_guarded_logger(client: &HubCustodianRpcClient, deployer: Address, guard_selector: [u8; 4], topic0: B256) -> Address {
    client.deploy_raw(deployer, &guarded_logger_init_bytecode(guard_selector, topic0)).expect("deploy guarded logger")
}

fn deploy_plain_logger(client: &HubCustodianRpcClient, deployer: Address, topic0: B256) -> Address {
    // Mirrors `tests/poller_cbc_anvil.rs::logger_init_bytecode` exactly
    // (echo calldata as one LOG1 under a fixed topic0) — used for the
    // `MessageSent` stand-in, which needs no selector guard (nothing ever
    // broadcasts TO it; this daemon only ever reads its logs).
    let mut runtime: Vec<u8> = Vec::new();
    runtime.push(0x36);
    runtime.push(0x60);
    runtime.push(0x00);
    runtime.push(0x60);
    runtime.push(0x00);
    runtime.push(0x37);
    runtime.push(0x7f);
    runtime.extend_from_slice(topic0.as_slice());
    runtime.push(0x36);
    runtime.push(0x60);
    runtime.push(0x00);
    runtime.push(0xa1);
    runtime.push(0x00);
    let runtime_len = u8::try_from(runtime.len()).expect("fits in one byte");
    let init_len: u8 = 11;
    let mut init = vec![0x60, runtime_len, 0x80, 0x60, init_len, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    init.extend_from_slice(&runtime);
    client.deploy_raw(deployer, &init).expect("deploy plain logger")
}

fn deploy_logger4(client: &HubCustodianRpcClient, deployer: Address, topic0: B256) -> Address {
    client.deploy_raw(deployer, &logger4_init_bytecode(topic0)).expect("deploy logger4")
}

struct Daemon {
    child: std::process::Child,
    base_url: String,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_daemon_args(args: &[String]) -> Daemon {
    let bin = env!("CARGO_BIN_EXE_armada-daemon");
    let mut child =
        Command::new(bin).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn armada-daemon");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut reader = std::io::BufReader::new(stdout);
    use std::io::BufRead;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut base_url = None;
    let mut line = String::new();
    while Instant::now() < deadline {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if let Some(rest) = line.trim_end().strip_prefix("BOUND_ADDR=") {
                    base_url = Some(rest.to_string());
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let base_url = base_url.unwrap_or_else(|| {
        let _ = child.kill();
        panic!("armada-daemon did not print BOUND_ADDR within 10s");
    });
    Daemon { child, base_url }
}

fn http_get(base_url: &str, path: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let url = format!("{base_url}{path}");
    let without_scheme = url.strip_prefix("http://").expect("http url");
    let (authority, p) = without_scheme.split_once('/').map(|(a, rest)| (a, format!("/{rest}"))).unwrap_or((without_scheme, "/".to_string()));
    let mut stream = std::net::TcpStream::connect(authority).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    write!(stream, "GET {p} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let status_line = response.split("\r\n").next().unwrap_or("");
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

fn http_post(base_url: &str, path: &str, body: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let url = format!("{base_url}{path}");
    let without_scheme = url.strip_prefix("http://").expect("http url");
    let (authority, p) = without_scheme.split_once('/').map(|(a, rest)| (a, format!("/{rest}"))).unwrap_or((without_scheme, "/".to_string()));
    let mut stream = std::net::TcpStream::connect(authority).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    write!(
        stream,
        "POST {p} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .expect("write head");
    stream.write_all(body.as_bytes()).expect("write body");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let status_line = response.split("\r\n").next().unwrap_or("");
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let resp_body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, resp_body)
}

fn wait_for<F: FnMut() -> bool>(mut pred: F, timeout: Duration, what: &str) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for: {what}");
}

/// Drives the channel open with `turn_num = 3` so a later stale
/// `ChallengeRegistered(challenge_turn = 1)` triggers a real
/// `SubmitCheckpoint` watchtower response (mirrors
/// `tests/poller_cbc_anvil.rs::open_channel`).
fn open_channel(base_url: &str) {
    assert_eq!(http_post(base_url, "/action", r#"{"type":"Shield","amount":100}"#).0, 200);
    assert_eq!(http_post(base_url, "/action", r#"{"type":"OpenYieldChannel","channel_id":1,"amount":100}"#).0, 200);
    assert_eq!(http_post(base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#).0, 200);
    assert_eq!(http_post(base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#).0, 200);
}

fn abi_encode_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(data.len() as u64).to_be_bytes::<32>());
    out.extend_from_slice(data);
    let pad = (32 - (data.len() % 32)) % 32;
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

/// A real CCTP V2 message (`MessageV2.sol`'s packed 148-byte header +
/// `BurnMessageV2.sol`'s packed burn body) — see `cctp.rs`'s own doc
/// comment for the ground truth these byte offsets come from. `nonce` is
/// a real `bytes32` (V2, not V1's `uint64`); `fee_executed` is embedded
/// as a genuine non-zero on-chain fact, never hardcoded.
fn build_cctp_message_v2(source_domain: u32, destination_domain: u32, nonce: B256, amount: u64, fee_executed: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_be_bytes()); // BurnMessageV2 version
    body.extend_from_slice(&[0xc0; 32]); // burnToken
    body.extend_from_slice(&[0xd0; 32]); // mintRecipient
    body.extend_from_slice(&U256::from(amount).to_be_bytes::<32>()); // amount
    body.extend_from_slice(&[0xe0; 32]); // messageSender
    body.extend_from_slice(&U256::ZERO.to_be_bytes::<32>()); // maxFee
    body.extend_from_slice(&U256::from(fee_executed).to_be_bytes::<32>()); // feeExecuted
    body.extend_from_slice(&U256::ZERO.to_be_bytes::<32>()); // expirationBlock
    assert_eq!(body.len(), 228);

    let mut message = Vec::new();
    message.extend_from_slice(&1u32.to_be_bytes()); // version
    message.extend_from_slice(&source_domain.to_be_bytes());
    message.extend_from_slice(&destination_domain.to_be_bytes());
    message.extend_from_slice(nonce.as_slice());
    message.extend_from_slice(&[0xaa; 32]); // sender
    message.extend_from_slice(&[0xbb; 32]); // recipient
    message.extend_from_slice(&[0u8; 32]); // destinationCaller
    message.extend_from_slice(&3000u32.to_be_bytes()); // minFinalityThreshold
    message.extend_from_slice(&2000u32.to_be_bytes()); // finalityThresholdExecuted
    message.extend_from_slice(&body);
    message
}

/// `onchain_checkpoint_tx_ok`: a real stale `ChallengeRegistered` on a
/// real anvil chain really triggers a real broadcast
/// `ArmadaNitroAdjudicator.checkpoint()` transaction, mined on-chain with
/// `status: 0x1` and `input` byte-for-byte equal to
/// `checkpoint_abi::encode_checkpoint_calldata(1, 3)`.
#[test]
fn real_anvil_stale_challenge_triggers_a_real_mined_checkpoint_broadcast() {
    let anvil = Anvil::spawn();
    let deployer = anvil.accounts[0];
    let adjudicator = deploy_guarded_logger(&anvil.client, deployer, checkpoint_selector(), challenge_registered_topic0());

    let db = scratch_db("checkpoint-broadcast");
    let daemon = spawn_daemon_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        db.to_string_lossy().to_string(),
        "--evm-rpc-url".to_string(),
        anvil.rpc_url.clone(),
        "--chain-id".to_string(),
        "31337".to_string(),
        "--adjudicator".to_string(),
        adjudicator.to_string(),
        "--relayer-sender".to_string(),
        deployer.to_string(),
        "--poll-interval-ms".to_string(),
        "50".to_string(),
        "--deploy-block".to_string(),
        "0".to_string(),
    ]);
    let base_url = daemon.base_url.clone();

    open_channel(&base_url); // turn_num == 3

    let challenge_data = encode_challenge_registered_data(1234, 1); // stale: 1 < turn_num 3
    anvil.client.call_and_wait(deployer, adjudicator, &challenge_data).expect("emit real challenge log");

    let mut watchtower = serde_json::Value::Null;
    wait_for(
        || {
            let (_, body) = http_get(&base_url, "/watchtower/responses");
            watchtower = serde_json::from_str(&body).expect("valid json");
            watchtower["responses"].as_array().map(|a| !a.is_empty() && a[0]["tx_hash"].is_string()).unwrap_or(false)
        },
        Duration::from_secs(10),
        "a real broadcast checkpoint tx hash recorded against the watchtower response",
    );

    let responses = watchtower["responses"].as_array().expect("array");
    assert_eq!(responses.len(), 1, "stale challenge must produce exactly one watchtower response");
    assert_eq!(responses[0]["channel_id"], 1);
    assert_eq!(responses[0]["held_turn"], 3);
    let tx_hash_str = responses[0]["tx_hash"].as_str().expect("tx_hash is a string");
    let tx_hash: B256 = tx_hash_str.parse().expect("valid tx hash");

    // Real on-chain confirmation (AC-006/AC-008): the broadcast tx is
    // genuinely mined and did not revert.
    let receipt_status =
        anvil.client.get_transaction_receipt_status(tx_hash).expect("eth_getTransactionReceipt").expect("tx is mined");
    assert!(receipt_status.confirmed, "checkpoint() broadcast must mine with status 0x1");

    // Real on-chain calldata proof: the mined transaction's OWN `input`
    // (read back from the chain, never re-derived from this test's own
    // belief) is byte-for-byte the real `checkpoint()` calldata this
    // channel/turn produces.
    let input = anvil.client.get_transaction_input(tx_hash).expect("eth_getTransactionByHash");
    assert_eq!(input, encode_checkpoint_calldata(1, 3), "mined checkpoint() calldata must match the real encoder's output exactly");
    assert_eq!(&input[0..4], &checkpoint_selector(), "mined calldata must start with the real checkpoint() selector");
}

/// `cctp_v2_two_chain_anvil_ok`: a real CCTP V2 `MessageSent` on one real
/// anvil chain (source domain) and a real V2 `MessageReceived` on a
/// SECOND, independent real anvil chain (destination domain) —
/// correlated purely via their real on-chain `(sourceDomain, bytes32
/// nonce)` — produce a real `delivered` answer from
/// `GET /cctp-status/:messageHash`, with the exact real `destTxHash`,
/// the real decoded `amount`, AND a real non-zero `feeExecuted` (never
/// the V1-era hardcoded `0`).
#[test]
fn real_cross_chain_message_sent_and_received_produce_a_real_delivered_cctp_status() {
    let source_chain = Anvil::spawn();
    let dest_chain = Anvil::spawn();
    let source_deployer = source_chain.accounts[0];
    let dest_deployer = dest_chain.accounts[0];

    let message_transmitter_source = deploy_plain_logger(&source_chain.client, source_deployer, message_sent_topic0());
    let message_transmitter_dest = deploy_logger4(&dest_chain.client, dest_deployer, message_received_topic0());

    let db = scratch_db("cctp-delivery");
    let daemon = spawn_daemon_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--enable-relayer".to_string(),
        "--db".to_string(),
        db.to_string_lossy().to_string(),
        "--evm-rpc-url".to_string(),
        source_chain.rpc_url.clone(),
        "--chain-id".to_string(),
        "31337".to_string(),
        "--relayer-sender".to_string(),
        source_deployer.to_string(),
        "--client-chain".to_string(),
        format!(
            "31338={}|0x0000000000000000000000000000000000000031|0x0000000000000000000000000000000000000032",
            dest_chain.rpc_url
        ),
        "--cctp-message-transmitter".to_string(),
        format!("31337={message_transmitter_source}"),
        "--cctp-message-transmitter".to_string(),
        format!("31338={message_transmitter_dest}"),
        "--poll-interval-ms".to_string(),
        "50".to_string(),
        "--deploy-block".to_string(),
        "0".to_string(),
    ]);
    let base_url = daemon.base_url.clone();

    let source_domain: u32 = 3;
    let destination_domain: u32 = 9;
    let nonce = B256::from(U256::from(42u64).to_be_bytes::<32>());
    let amount: u64 = 777_000;
    let fee_executed: u64 = 1_500;
    let message = build_cctp_message_v2(source_domain, destination_domain, nonce, amount, fee_executed);
    let message_hash = keccak256(&message);

    // Real `MessageSent(bytes message)` on the source chain.
    source_chain
        .client
        .call_and_wait(source_deployer, message_transmitter_source, &abi_encode_bytes(&message))
        .expect("emit real MessageSent log");

    // Before the destination side lands, the real daemon must still
    // honestly report `pending` (never a fabricated `delivered`).
    let message_hash_hex = format!("0x{}", armada_crypto::hex::encode(message_hash.as_slice()));
    wait_for(
        || {
            let (status, body) = http_get(&base_url, &format!("/cctp-status/{message_hash_hex}"));
            assert_eq!(status, 200);
            let json: serde_json::Value = serde_json::from_str(&body).expect("valid json");
            json["status"] == "pending"
        },
        Duration::from_secs(5),
        "cctp-status to honestly report pending before the destination MessageReceived lands",
    );

    // Real CCTP V2 `MessageReceived(address indexed caller, uint32
    // sourceDomain, bytes32 indexed nonce, bytes32 sender, uint32 indexed
    // finalityThresholdExecuted, bytes messageBody)` on the SECOND,
    // independent real anvil chain — calldata shaped
    // `[caller(32)][nonce(32)][finalityThresholdExecuted(32)]
    // [sourceDomain(32)][sender(32)][messageBody offset(32)][messageBody
    // length(32)][messageBody bytes]` for `logger4_init_bytecode` to emit
    // as a real `LOG4`.
    let mut received_calldata = Vec::new();
    received_calldata.extend_from_slice(&{
        let mut caller = [0u8; 32];
        caller[12..32].copy_from_slice(dest_deployer.as_slice());
        caller
    });
    received_calldata.extend_from_slice(nonce.as_slice());
    received_calldata.extend_from_slice(&U256::from(2000u64).to_be_bytes::<32>()); // finalityThresholdExecuted
    received_calldata.extend_from_slice(&U256::from(source_domain).to_be_bytes::<32>());
    received_calldata.extend_from_slice(&[0xaa; 32]); // sender (matches build_cctp_message_v2's sender)
    let message_body = &message[148..];
    received_calldata.extend_from_slice(&U256::from(0xa0u64).to_be_bytes::<32>()); // messageBody offset
    received_calldata.extend_from_slice(&U256::from(message_body.len() as u64).to_be_bytes::<32>());
    received_calldata.extend_from_slice(message_body);
    let pad = (32 - (message_body.len() % 32)) % 32;
    received_calldata.extend(std::iter::repeat_n(0u8, pad));

    let receipt = dest_chain
        .client
        .call_and_wait(dest_deployer, message_transmitter_dest, &received_calldata)
        .expect("emit real MessageReceived log");
    assert!(receipt.status, "MessageReceived stand-in call must not revert");
    let dest_tx_hash = receipt.logs.first().map(|l| l.transaction_hash).unwrap_or(B256::ZERO);

    let mut cctp_status = serde_json::Value::Null;
    wait_for(
        || {
            let (status, body) = http_get(&base_url, &format!("/cctp-status/{message_hash_hex}"));
            assert_eq!(status, 200);
            cctp_status = serde_json::from_str(&body).expect("valid json");
            cctp_status["status"] == "delivered"
        },
        Duration::from_secs(10),
        "a real cross-chain CCTP V2 delivery to be observed and reported as delivered",
    );

    assert_eq!(cctp_status["amount"], amount.to_string());
    assert_eq!(cctp_status["feeExecuted"], fee_executed.to_string(), "feeExecuted must be the REAL decoded BurnMessageV2 value, never a hardcoded 0");
    assert_ne!(cctp_status["feeExecuted"], "0", "feeExecuted must be genuinely non-zero, never the V1-era hardcoded placeholder");
    let reported_dest_tx_hash: B256 = cctp_status["destTxHash"].as_str().expect("destTxHash is a string").parse().expect("valid tx hash");
    assert_eq!(reported_dest_tx_hash, dest_tx_hash, "reported destTxHash must be the REAL destination-chain MessageReceived transaction");
}
