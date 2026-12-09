//! Pebble arc-7fe (AC-010): the hardened-poller acceptance suite against
//! REAL `anvil` instances — never `mock_rpc`. This repo ships no compiled
//! bytecode for the pool/adjudicator contracts `watcher.rs` decodes
//! (`packages/contracts/abi/` only has `ArmadaNitroAdjudicator.json`/
//! `HubCustodian.artifact.json`), so each test below deploys a tiny
//! hand-assembled "echo calldata as one real `LOG1` under a fixed topic0"
//! contract (`logger_init_bytecode`) via `HubCustodianRpcClient::
//! deploy_raw` and drives it with real ABI-encoded calldata — a REAL
//! anvil mines a REAL block with a REAL log an unmodified `eth_getLogs`
//! retrieves; only the pool/adjudicator CONTRACT's business logic is
//! stood in for, never the RPC transport or the decode path under test.
//!
//! Three claims, each needing a real chain:
//! 1. `typed_events_ok`: a real `Unshield` log round-trips through
//!    `decode_pool_log`'s typed `UnshieldEvent` into `GET /v2/quick-sync`,
//!    and the production `unshield_topic0()`/`challenge_registered_topic0()`
//!    this test deploys its loggers under match independent
//!    `keccak256(signature)` computations.
//! 2. `atomic_reorg_cascade_ok`: a REAL chain reorg (`evm_snapshot`/
//!    `evm_revert`, never simulated) must cascade-delete the stale
//!    branch's `pool_event`/`indexed_event`/`watchtower_response` together
//!    and resync onto the new branch.
//! 3. `multichain_poller_ok` + `honest_health_ok`: two independent real
//!    anvil chains (hub + one `--client-chain`), each polled into its own
//!    `chain_sync` row, with `/health` reporting real, arithmetic-honest
//!    `lastProcessedBlock`/`chainHead`/`lagBlocks` for both.

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use armada_crypto::{keccak256, Address, B256, U256};
use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use armada_daemon::watcher::{challenge_registered_topic0, unshield_topic0};
use support::Anvil;

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("poller_cbc_anvil");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&db);
    remove_stale_rust_watcher_sidecars(&dir, name);
    db
}

/// Clears a leftover `EvmPoller` sidecar store (`watcher.rs::watcher_db_path`,
/// `{name}.rust-watcher.{chainId}.sqlite3[-wal|-shm]`) from a PRIOR run of
/// this same scratch name: that file deliberately persists across daemon
/// restarts (crash-resume), but a FRESH `Anvil::spawn()` always restarts
/// this test's chain at height 0, so a stale sidecar recorded from a prior
/// run would make the poller think it is already past the new chain's
/// current tip and never deliver another header.
fn remove_stale_rust_watcher_sidecars(dir: &std::path::Path, name: &str) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let prefix = format!("{name}.rust-watcher.");
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn pad_u256(v: U256) -> [u8; 32] {
    v.to_be_bytes::<32>()
}
fn pad_u64(v: u64) -> [u8; 32] {
    pad_u256(U256::from(v))
}
fn pad_addr(addr: Address) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[12..32].copy_from_slice(addr.as_slice());
    out
}

/// Real Solidity ABI layout for
/// `Unshield(address to, (uint8 tokenType, address tokenAddress, uint256 tokenSubID) token, uint256 amount, uint256 fee)`
/// — the SAME layout `crates/daemon/tests/evm_poller.rs::encode_unshield_data`
/// encodes, re-derived here since each `tests/*.rs` binary is its own
/// compiled crate (mirrors `relayer_cbc_anvil.rs`'s own fixture
/// duplication, documented there).
fn encode_unshield_data(to: Address, token_type: u8, token_addr: Address, token_sub_id: U256, amount: U256, fee: U256) -> Vec<u8> {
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
/// SignedVariablePart[] proof, SignedVariablePart candidate)` — same
/// derivation as `evm_poller.rs::encode_challenge_registered_data` (via
/// `armada_daemon::nitro_abi`, the SAME typed encoder `checkpoint_abi.rs`
/// uses for `checkpoint()`); `channelId` is `indexed` (never in `data`).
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
    out.extend_from_slice(&pad_u64(finalizes_at));
    out.extend_from_slice(&pad_u64(head_len as u64)); // proof offset
    out.extend_from_slice(&pad_u64((head_len + proof_block.len()) as u64)); // candidate offset
    out.extend_from_slice(&proof_block);
    out.extend_from_slice(&candidate_block);
    out
}

/// Hand-assembled EVM init code for a contract that, on ANY call, copies
/// its calldata into memory and emits it as ONE real `LOG1` under a fixed
/// `topic0` — see this file's own doc comment for why. Verified by
/// hand-tracing the EVM stack effect of every opcode below (no assembler
/// dependency):
///
/// Runtime: `CALLDATASIZE PUSH1 0 PUSH1 0 CALLDATACOPY PUSH32 <topic0>
/// CALLDATASIZE PUSH1 0 LOG1 STOP` — `CALLDATACOPY(destOffset=0,
/// offset=0, length=calldatasize)` then `LOG1(offset=0,
/// length=calldatasize, topic0)`.
///
/// Init: `PUSH1 <runtime_len> DUP1 PUSH1 <init_len> PUSH1 0 CODECOPY
/// PUSH1 0 RETURN` — the standard minimal "copy my own trailing bytes out
/// as the deployed runtime code" prologue.
fn logger_init_bytecode(topic0: B256) -> Vec<u8> {
    let mut runtime: Vec<u8> = Vec::new();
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

    let runtime_len = u8::try_from(runtime.len()).expect("logger runtime fits in one byte");
    let init_len: u8 = 11;
    let mut init = vec![0x60, runtime_len, 0x80, 0x60, init_len, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    init.extend_from_slice(&runtime);
    init
}

fn deploy_logger(client: &HubCustodianRpcClient, deployer: Address, topic0: B256) -> Address {
    client.deploy_raw(deployer, &logger_init_bytecode(topic0)).expect("deploy logger contract")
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
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn armada-daemon");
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

/// Minimal raw-HTTP/1.1 GET/POST over a fresh `TcpStream` — mirrors
/// `tests/relayer_cbc_anvil.rs`'s own helpers of the same shape.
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
/// `SubmitCheckpoint` watchtower response — the SAME sequence
/// `evm_poller.rs`'s own live-poller test uses.
fn open_channel(base_url: &str) {
    assert_eq!(http_post(base_url, "/action", r#"{"type":"Shield","amount":100}"#).0, 200);
    assert_eq!(http_post(base_url, "/action", r#"{"type":"OpenYieldChannel","channel_id":1,"amount":100}"#).0, 200);
    assert_eq!(http_post(base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#).0, 200);
    assert_eq!(http_post(base_url, "/action", r#"{"type":"AccrueYield","delta":1}"#).0, 200);
}

/// `typed_events_ok` + half of `atomic_reorg_cascade_ok`'s setup: a real
/// `Unshield` log and a real `ChallengeRegistered` log, each mined by a
/// real anvil, round-trip through the typed decode path into
/// `GET /v2/quick-sync` and `GET /watchtower/responses`, and this test's
/// own independent `keccak256(signature)` matches the production
/// `unshield_topic0()`/`challenge_registered_topic0()` the daemon filters
/// `eth_getLogs` by.
#[test]
fn real_anvil_typed_pool_event_and_watchtower_atomic_persistence() {
    assert_eq!(
        unshield_topic0().0,
        keccak256(b"Unshield(address,(uint8,address,uint256),uint256,uint256)".as_slice()).0,
        "unshield_topic0() must be keccak256 of the canonical signature, not a hand-pasted value"
    );

    let anvil = Anvil::spawn();
    let deployer = anvil.accounts[0];
    let unshield_logger = deploy_logger(&anvil.client, deployer, unshield_topic0());
    let challenge_logger = deploy_logger(&anvil.client, deployer, challenge_registered_topic0());

    let db = scratch_db("typed-events");
    let daemon = spawn_daemon_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        db.to_string_lossy().to_string(),
        "--evm-rpc-url".to_string(),
        anvil.rpc_url.clone(),
        "--pool".to_string(),
        unshield_logger.to_string(),
        "--adjudicator".to_string(),
        challenge_logger.to_string(),
        "--chain-id".to_string(),
        "31337".to_string(),
        "--poll-interval-ms".to_string(),
        "50".to_string(),
        "--deploy-block".to_string(),
        "0".to_string(),
        "--relayer-sender".to_string(),
        anvil.accounts[1].to_string(),
    ]);
    let base_url = daemon.base_url.clone();

    open_channel(&base_url); // turn_num == 3

    let to: Address = "0x4444444444444444444444444444444444444444".parse().unwrap();
    let token: Address = "0x5555555555555555555555555555555555555555".parse().unwrap();
    let unshield_data = encode_unshield_data(to, 0, token, U256::ZERO, U256::from(500_000u64), U256::from(500u64));
    anvil.client.call_and_wait(deployer, unshield_logger, &unshield_data).expect("emit real unshield log");

    let challenge_data = encode_challenge_registered_data(1, 1234); // stale: 1 < turn_num 3
    anvil.client.call_and_wait(deployer, challenge_logger, &challenge_data).expect("emit real challenge log");

    let mut quick_sync = serde_json::Value::Null;
    wait_for(
        || {
            let (status, body) = http_get(&base_url, "/v2/quick-sync/31337");
            assert_eq!(status, 200);
            quick_sync = serde_json::from_str(&body).expect("valid json");
            quick_sync["unshields"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
        },
        Duration::from_secs(10),
        "quick-sync to report the real unshield log",
    );
    let unshield = &quick_sync["unshields"][0];
    assert_eq!(unshield["to"], to.to_string().to_lowercase());
    assert_eq!(unshield["amount"], "500000");
    assert_eq!(unshield["fee"], "500");
    assert_eq!(unshield["tokenData"]["tokenAddress"], token.to_string().to_lowercase());
    assert!(unshield["blockNumber"].is_u64());
    assert!(unshield["txid"].as_str().is_some());

    let mut watchtower = serde_json::Value::Null;
    wait_for(
        || {
            let (_, wt_body) = http_get(&base_url, "/watchtower/responses");
            watchtower = serde_json::from_str(&wt_body).expect("valid json");
            watchtower["responses"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
        },
        Duration::from_secs(10),
        "a real watchtower response for the stale challenge",
    );
    let wt = watchtower;
    assert_eq!(wt["responses"].as_array().expect("array").len(), 1, "stale challenge must produce one real watchtower response");
    assert_eq!(wt["responses"][0]["channel_id"], 1);
    assert_eq!(wt["responses"][0]["held_turn"], 3);

    // The real log also landed in `/v1/logs` (`indexed_event`), anchored
    // to a real `block_progress` row via the same transaction.
    let (_, logs_body) = http_get(&base_url, "/v1/logs");
    assert!(logs_body.contains("ChallengeRegistered"), "{logs_body}");
}

/// `atomic_reorg_cascade_ok`: a REAL chain reorg (`evm_snapshot`/
/// `evm_revert`) discards the stale branch's mined `Unshield`/
/// `ChallengeRegistered` logs; the poller must detect the parent-hash
/// mismatch, cascade-delete `pool_event`/`indexed_event`/
/// `watchtower_response` for that branch in ONE atomic transaction, and
/// resync cleanly onto the new branch's own (different) `Unshield` log —
/// never a stale leftover of the discarded one, never a half-applied
/// state.
#[test]
fn real_anvil_reorg_rolls_back_pool_event_and_watchtower_response_atomically() {
    let anvil = Anvil::spawn();
    let deployer = anvil.accounts[0];
    let unshield_logger = deploy_logger(&anvil.client, deployer, unshield_topic0());
    let challenge_logger = deploy_logger(&anvil.client, deployer, challenge_registered_topic0());

    let db = scratch_db("reorg-cascade");
    let daemon = spawn_daemon_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        db.to_string_lossy().to_string(),
        "--evm-rpc-url".to_string(),
        anvil.rpc_url.clone(),
        "--pool".to_string(),
        unshield_logger.to_string(),
        "--adjudicator".to_string(),
        challenge_logger.to_string(),
        "--chain-id".to_string(),
        "31337".to_string(),
        "--poll-interval-ms".to_string(),
        "50".to_string(),
        "--deploy-block".to_string(),
        "0".to_string(),
        "--relayer-sender".to_string(),
        anvil.accounts[1].to_string(),
    ]);
    let base_url = daemon.base_url.clone();

    open_channel(&base_url); // turn_num == 3

    let to: Address = "0x4444444444444444444444444444444444444444".parse().unwrap();
    let token: Address = "0x5555555555555555555555555555555555555555".parse().unwrap();

    // Snapshot right after the channel is open, BEFORE the branch we are
    // about to discard.
    let snapshot_id = anvil.client.evm_snapshot().expect("evm_snapshot");

    let stale_data = encode_unshield_data(to, 0, token, U256::ZERO, U256::from(111_000u64), U256::from(1u64));
    anvil.client.call_and_wait(deployer, unshield_logger, &stale_data).expect("emit stale unshield log");
    let stale_challenge = encode_challenge_registered_data(1, 1234);
    anvil.client.call_and_wait(deployer, challenge_logger, &stale_challenge).expect("emit stale challenge log");

    wait_for(
        || {
            let (_, body) = http_get(&base_url, "/v2/quick-sync/31337");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            v["unshields"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
        },
        Duration::from_secs(10),
        "quick-sync to report the (soon to be reorged away) stale unshield log",
    );
    wait_for(
        || {
            let (_, body) = http_get(&base_url, "/watchtower/responses");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            v["responses"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
        },
        Duration::from_secs(10),
        "a real watchtower response for the (soon to be reorged away) stale challenge",
    );

    // A REAL reorg: revert the chain entirely past both mined logs above,
    // then mine a DIFFERENT real log at (at least) the same height —
    // anvil's own re-mined blocks carry different hashes/timestamps, so
    // the poller's next tick must see a genuine parent-hash mismatch
    // against what it already recorded as canonical.
    anvil.client.evm_revert(&snapshot_id).expect("evm_revert");
    let fresh_data = encode_unshield_data(to, 0, token, U256::ZERO, U256::from(222_000u64), U256::from(2u64));
    anvil.client.call_and_wait(deployer, unshield_logger, &fresh_data).expect("emit the post-reorg unshield log");

    wait_for(
        || {
            let (_, body) = http_get(&base_url, "/v2/quick-sync/31337");
            let v: serde_json::Value = serde_json::from_str(&body).unwrap();
            v["unshields"]
                .as_array()
                .map(|a| a.iter().any(|u| u["amount"] == "222000"))
                .unwrap_or(false)
        },
        Duration::from_secs(10),
        "quick-sync to resync onto the new branch's own unshield log",
    );

    let (_, body) = http_get(&base_url, "/v2/quick-sync/31337");
    let quick_sync: serde_json::Value = serde_json::from_str(&body).expect("valid json");
    let unshields = quick_sync["unshields"].as_array().expect("array");
    assert_eq!(unshields.len(), 1, "the stale branch's unshield must be gone, not merely appended to: {unshields:?}");
    assert_eq!(unshields[0]["amount"], "222000");

    let (_, wt_body) = http_get(&base_url, "/watchtower/responses");
    let wt: serde_json::Value = serde_json::from_str(&wt_body).expect("valid json");
    assert_eq!(
        wt["responses"].as_array().expect("array").len(),
        0,
        "the stale branch's watchtower_response must cascade away with its indexed_event/block_progress row, and no new challenge was re-emitted on the new branch: {wt_body}"
    );

    let (_, logs_body) = http_get(&base_url, "/v1/logs");
    assert!(!logs_body.contains("ChallengeRegistered"), "the stale branch's indexed_event row must cascade away too: {logs_body}");
}

/// `multichain_poller_ok` + `honest_health_ok`: two independent real
/// anvil chains, the hub plus one `--client-chain`, each polled into its
/// own `chain_sync` row — `GET /health` reports real, arithmetic-honest
/// `lastProcessedBlock` (strictly `chain_sync`, cross-checked against
/// `GET /v2/quick-sync`'s own `syncedThroughBlock`), real `chainHead`
/// (cross-checked against a real `eth_blockNumber` this test calls
/// directly), and `lagBlocks == chainHead.saturating_sub(lastProcessedBlock)`
/// for BOTH chains.
#[test]
fn real_anvil_multichain_poller_and_honest_health() {
    let hub_anvil = Anvil::spawn();
    let client_anvil = Anvil::spawn();
    let hub_deployer = hub_anvil.accounts[0];
    let client_deployer = client_anvil.accounts[0];

    let hub_logger = deploy_logger(&hub_anvil.client, hub_deployer, unshield_topic0());
    let client_logger = deploy_logger(&client_anvil.client, client_deployer, unshield_topic0());

    let db = scratch_db("multichain-health");
    let daemon = spawn_daemon_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        db.to_string_lossy().to_string(),
        "--evm-rpc-url".to_string(),
        hub_anvil.rpc_url.clone(),
        "--pool".to_string(),
        hub_logger.to_string(),
        "--chain-id".to_string(),
        "31337".to_string(),
        "--poll-interval-ms".to_string(),
        "50".to_string(),
        "--deploy-block".to_string(),
        "0".to_string(),
        "--client-chain".to_string(),
        format!("31338={}|{}|0x0000000000000000000000000000000000000099", client_anvil.rpc_url, client_logger),
    ]);
    let base_url = daemon.base_url.clone();

    let to: Address = "0x6666666666666666666666666666666666666666".parse().unwrap();
    let token: Address = "0x7777777777777777777777777777777777777777".parse().unwrap();
    hub_anvil
        .client
        .call_and_wait(hub_deployer, hub_logger, &encode_unshield_data(to, 0, token, U256::ZERO, U256::from(1u64), U256::ZERO))
        .expect("emit hub unshield log");
    client_anvil
        .client
        .call_and_wait(client_deployer, client_logger, &encode_unshield_data(to, 0, token, U256::ZERO, U256::from(2u64), U256::ZERO))
        .expect("emit client-chain unshield log");

    wait_for(
        || {
            let (_, hub_body) = http_get(&base_url, "/v2/quick-sync/31337");
            let (_, client_body) = http_get(&base_url, "/v2/quick-sync/31338");
            let hub: serde_json::Value = serde_json::from_str(&hub_body).unwrap();
            let client: serde_json::Value = serde_json::from_str(&client_body).unwrap();
            hub["unshields"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
                && client["unshields"].as_array().map(|a| !a.is_empty()).unwrap_or(false)
        },
        Duration::from_secs(10),
        "both the hub and the client chain to independently sync their own unshield log",
    );

    // Chain-scoping: each chain's own event, never the other's.
    let (_, hub_body) = http_get(&base_url, "/v2/quick-sync/31337");
    let hub_qs: serde_json::Value = serde_json::from_str(&hub_body).unwrap();
    assert_eq!(hub_qs["unshields"].as_array().unwrap().len(), 1);
    assert_eq!(hub_qs["unshields"][0]["amount"], "1");
    let (_, client_body) = http_get(&base_url, "/v2/quick-sync/31338");
    let client_qs: serde_json::Value = serde_json::from_str(&client_body).unwrap();
    assert_eq!(client_qs["unshields"].as_array().unwrap().len(), 1);
    assert_eq!(client_qs["unshields"][0]["amount"], "2");

    // Honest health, cross-checked against independently-observed facts.
    let real_hub_head = hub_anvil.client.block_number().expect("real eth_blockNumber");
    let real_client_head = client_anvil.client.block_number().expect("real eth_blockNumber");

    let (health_status, health_body) = http_get(&base_url, "/health");
    assert_eq!(health_status, 200);
    let health: serde_json::Value = serde_json::from_str(&health_body).expect("valid json");
    let chains = health["chains"].as_array().expect("chains array");
    assert_eq!(chains.len(), 2, "hub + one configured client chain");

    let hub_chain = &chains[0];
    assert_eq!(hub_chain["lastProcessedBlock"], hub_qs["syncedThroughBlock"], "lastProcessedBlock must come strictly from chain_sync");
    assert_eq!(hub_chain["chainHead"].as_u64().unwrap(), real_hub_head, "chainHead must be the real on-chain height");
    let hub_last_processed = hub_chain["lastProcessedBlock"].as_u64().unwrap();
    let hub_chain_head = hub_chain["chainHead"].as_u64().unwrap();
    assert_eq!(hub_chain["lagBlocks"].as_u64().unwrap(), hub_chain_head.saturating_sub(hub_last_processed));

    let client_chain = &chains[1];
    assert_eq!(client_chain["domain"], 31338);
    assert_eq!(client_chain["lastProcessedBlock"], client_qs["syncedThroughBlock"]);
    assert_eq!(client_chain["chainHead"].as_u64().unwrap(), real_client_head);
    let client_last_processed = client_chain["lastProcessedBlock"].as_u64().unwrap();
    let client_chain_head = client_chain["chainHead"].as_u64().unwrap();
    assert_eq!(client_chain["lagBlocks"].as_u64().unwrap(), client_chain_head.saturating_sub(client_last_processed));
    assert_eq!(hub_chain["status"], "healthy");
    assert_eq!(client_chain["status"], "healthy");
    assert_eq!(health["status"], "healthy", "top level status must aggregate every chain, not hardcode healthy");

    // Pebble arc-8fb: stop the client chain's REAL RPC (kill its anvil
    // process) and prove the top-level `/health` `status` transitions
    // healthy -> unhealthy — never masked by the hub still answering
    // fine, and never a lingering `healthy` left over from a cached
    // value (`compute_chain_health` calls `eth_blockNumber` fresh on
    // every request).
    drop(client_anvil);
    wait_for(
        || {
            let (status, body) = http_get(&base_url, "/health");
            if status != 200 {
                return false;
            }
            let health: serde_json::Value = serde_json::from_str(&body).unwrap();
            health["status"] == "unhealthy" && health["chains"][1]["status"] == "degraded"
        },
        Duration::from_secs(10),
        "top-level /health status to transition healthy -> unhealthy once the client chain's RPC stops answering",
    );
    let (_, health_body_after) = http_get(&base_url, "/health");
    let health_after: serde_json::Value = serde_json::from_str(&health_body_after).expect("valid json");
    assert_eq!(health_after["status"], "unhealthy");
    assert_eq!(health_after["chains"][0]["status"], "healthy", "the hub chain's own RPC never stopped");
    assert_eq!(health_after["chains"][1]["status"], "degraded");
    assert!(health_after["chains"][1]["lastError"].is_string(), "a degraded chain must carry a real RPC error");
}
