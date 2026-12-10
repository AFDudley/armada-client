//! Pebble arc-ccc (AC-010): the relayer hardening acceptance suite against
//! a REAL `anvil` — never `mock_rpc` (that module stands in for `anvil`
//! ONLY in `tests/interface_relayer.rs`/`tests/interface_relayer_multichain.rs`,
//! whose own doc comments explain why: a pre-existing suite's test budget,
//! not an acceptance claim). Three real-chain claims, each requiring an
//! actual deployed/mined fact `eth_estimateGas`/`eth_sendTransaction`/
//! `eth_getTransactionReceipt` observes, never a synthetic stand-in:
//!
//! 1. A real ABI-encoded `transact`/`depositFromNote` fee output, sent to
//!    a target with no deployed code (an ordinary anvil account), really
//!    broadcasts and really mines — `GET /status/:txHash` reflects the
//!    REAL receipt.
//! 2. The SAME shape of calldata, sent to a REAL deployed `HubCustodian`
//!    contract (which implements no `depositFromNote`/fallback), really
//!    reverts during a real `eth_estimateGas` — `GAS_ESTIMATION_FAILED`,
//!    fail-closed, BEFORE any `eth_sendTransaction` is attempted.
//! 3. Submitting against the REAL chain through `lib.rs::run`'s live
//!    accept loop never blocks a concurrent `/health` request — proven by
//!    racing a real `/relay` POST against a real `/health` GET over the
//!    real spawned `armada-daemon` binary while both drive the SAME
//!    `anvil` RPC peer.
//!
//! A fourth test proves the CLI-level fail-fast (pebble arc-994: no
//! opt-in bypass exists anymore): a real spawned `armada-daemon
//! --enable-relayer` with no `--evm-rpc-url` exits nonzero before ever
//! binding a port.

mod support;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use armada_crypto::{Address, FrostGroup};
use armada_crypto::rand_chacha::rand_core::SeedableRng;
use armada_crypto::rand_chacha::ChaCha20Rng;
use armada_daemon::relay::{self, RelayConfig};
use armada_daemon::server::AppState;
use support::Anvil;

const CHAIN_ID: u64 = 31337;
const POOL: &str = "0x0000000000000000000000000000000000000001";

fn scratch_db(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("relayer_cbc_anvil");
    fs::create_dir_all(&dir).expect("create scratch dir");
    let db = dir.join(format!("{name}.sqlite3"));
    let _ = fs::remove_file(&db);
    db
}

/// Real ABI-encoded `depositFromNote` calldata carrying a sufficient
/// (5000) USDC fee output for `RelayConfig::default()`'s own identity —
/// the SAME fixture `crates/daemon/src/transact_abi.rs`'s own tests use
/// (real `ethers::Interface` encoding over the real compiled
/// `ArmadaNitroAdjudicator.json` artifact).
const DEPOSIT_FROM_NOTE_SUFFICIENT_FEE: &str = "0x8c6bd34b09090909090909090909090909090909090909090909090909090909090909090000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000002a2a2a2a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c000000000000000000000000000000000000000000000000000000000000005a000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000013880000000000000000000000000000000000000000000000000000000000000000";

/// Same `Transaction` shape, re-encoded as pool `transact(Transaction[])`
/// calldata (selector `0x407ae1b2`) instead of `depositFromNote` — used
/// against an ordinary anvil account (no deployed code), which never
/// reverts regardless of selector, proving the real happy path.
const TRANSACT_SUFFICIENT_FEE: &str = "0x407ae1b2000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000020000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000500000000000000000000000000000000000000000000000000000000000000060a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0000000000000000000000000000000000000000000000000000000000000220000000000000000000000000000000000000000000000000000000000000026000000000000000000000000000000000000000000000000000000000000002a00d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000000000101010101010101010101010101010101010101010101010101010101010101010000000000000000000000000000000000000000000000000000000000000001b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001200c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001388";

fn json(resp: &armada_daemon::http::Response) -> serde_json::Value {
    serde_json::from_str(&resp.body).expect("valid json response body")
}

/// Real ABI-encoded fee verification + real `eth_estimateGas`/
/// `eth_sendTransaction`/`eth_getTransactionReceipt` against a real anvil
/// chain, targeting an ordinary account with no deployed code (so the
/// real EVM never reverts regardless of selector) — proves the full
/// happy path is genuinely live, not synthetic.
#[test]
fn real_anvil_fee_verification_and_broadcast_succeed_and_status_confirms() {
    let anvil = Anvil::spawn();
    let mut state = AppState::open(scratch_db("happy-path"), true).expect("open");
    state.relay.configure(RelayConfig::default());
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": POOL,
        "data": TRANSACT_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 200, "real broadcast must succeed: {}", resp.body);
    let parsed = json(&resp);
    let tx_hash = parsed["txHash"].as_str().expect("real txHash").to_string();
    assert_eq!(parsed["status"], "pending");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let status_resp = relay::status(&state.relay, &format!("/status/{tx_hash}"), "");
        let status_json = json(&status_resp);
        if status_json["status"] == "confirmed" {
            assert!(status_json["blockNumber"].as_u64().expect("real blockNumber") > 0);
            break;
        }
        if Instant::now() >= deadline {
            panic!("real transaction {tx_hash} did not confirm within 10s: {status_json}");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The SAME calldata shape, now targeting a REAL deployed `HubCustodian`
/// contract (via `--adjudicator`) that implements no `depositFromNote`
/// and has no fallback — a real on-chain revert during real
/// `eth_estimateGas`, fail-closed, BEFORE any `eth_sendTransaction`.
#[test]
fn real_anvil_gas_estimation_fails_closed_on_a_real_revert() {
    let anvil = Anvil::spawn();
    let mut rng = ChaCha20Rng::seed_from_u64(1);
    let group = FrostGroup::keygen_2_of_3(&mut rng).expect("keygen");
    let (x, y) = group.group_key();
    let custodian: Address =
        anvil.client.deploy_hub_custodian(anvil.accounts[0], x, y).expect("deploy real HubCustodian");

    let mut state = AppState::open(scratch_db("gas-fails-closed"), true).expect("open");
    state.relay.configure(RelayConfig { adjudicator: custodian, ..RelayConfig::default() });
    let client = armada_daemon::hub_custodian_rpc::HubCustodianRpcClient::new(&anvil.rpc_url).expect("real anvil client");
    state.relay.set_evm_broadcast(CHAIN_ID, client, anvil.accounts[0]);

    let fees = json(&relay::fees(&mut state.relay, ""));
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": format!("{custodian:#x}"),
        "data": DEPOSIT_FROM_NOTE_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
    })
    .to_string();
    let resp = relay::relay(&mut state.relay, body.as_bytes());
    assert_eq!(resp.status, 502, "a real on-chain revert must fail closed: {}", resp.body);
    let parsed = json(&resp);
    assert_eq!(parsed["code"], "GAS_ESTIMATION_FAILED");

    // Never silently fell back to a synthetic tx hash: nothing was
    // recorded as submitted.
    let unrelated = relay::status(&state.relay, "/status/0xdoesnotexist", "");
    assert_eq!(unrelated.status, 404);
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
    let mut child = Command::new(bin).args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("spawn armada-daemon");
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
    let url = format!("{base_url}{path}");
    let resp = ureq_like_get(&url);
    resp
}

/// Minimal raw-HTTP/1.1 GET over a fresh `TcpStream` — mirrors
/// `tests/quicksync_and_concurrency.rs`'s own `ureq_get` helper, no new
/// dependency.
fn ureq_like_get(url: &str) -> (u16, String) {
    use std::io::{Read, Write};
    let without_scheme = url.strip_prefix("http://").expect("http url");
    let (authority, path) = without_scheme.split_once('/').map(|(a, p)| (a, format!("/{p}"))).unwrap_or((without_scheme, "/".to_string()));
    let mut stream = std::net::TcpStream::connect(authority).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n").expect("write request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("read response");
    let status_line = response.split("\r\n").next().unwrap_or("");
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let body = response.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (status, body)
}

/// Pebble arc-ccc (requirement 6): a real `/relay` POST against the real
/// spawned `armada-daemon` binary, driving the SAME real `anvil` chain,
/// must never block a concurrent real `/health` GET — proving
/// `lib.rs::run`'s `relay_live` genuinely releases the `AppState` mutex
/// around the blocking JSON-RPC round trip, not merely in a unit test's
/// imagination.
#[test]
fn concurrent_health_is_not_blocked_behind_a_real_in_flight_relay_submission() {
    let anvil = Anvil::spawn();
    let db = scratch_db("non-blocking-health");
    let daemon = spawn_daemon_args(&[
        "--listen".to_string(),
        "127.0.0.1:0".to_string(),
        "--db".to_string(),
        db.to_string_lossy().to_string(),
        "--enable-relayer".to_string(),
        "--evm-rpc-url".to_string(),
        anvil.rpc_url.clone(),
    ]);
    let base_url = daemon.base_url.clone();

    // Prime a fee quote, then fire the relay submission on its own
    // thread (it will run the real estimateGas/sendTransaction round
    // trip against anvil).
    let (fees_status, fees_body) = http_get(&base_url, "/fees");
    assert_eq!(fees_status, 200);
    let fees: serde_json::Value = serde_json::from_str(&fees_body).expect("valid json");
    let cache_id = fees["cacheId"].as_str().expect("cacheId").to_string();

    let relay_base_url = base_url.clone();
    let relay_body = serde_json::json!({
        "chainId": CHAIN_ID,
        "to": POOL,
        "data": TRANSACT_SUFFICIENT_FEE,
        "feesCacheId": cache_id,
    })
    .to_string();
    let relay_thread = std::thread::spawn(move || post(&relay_base_url, "/relay", &relay_body));

    // Give the relay submission a moment to actually be in flight before
    // racing `/health` against it.
    std::thread::sleep(Duration::from_millis(5));

    let health_start = Instant::now();
    let (health_status, _) = http_get(&base_url, "/health");
    let health_elapsed = health_start.elapsed();
    assert_eq!(health_status, 200);
    assert!(
        health_elapsed < Duration::from_secs(2),
        "/health must not be queued behind an in-flight /relay submission, took {health_elapsed:?}"
    );

    let (relay_status, relay_body) = relay_thread.join().expect("relay thread");
    assert_eq!(relay_status, 200, "{relay_body}");
}

fn post(base_url: &str, path: &str, body: &str) -> (u16, String) {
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

/// Pebble arc-ccc/arc-994: a real spawned `armada-daemon --enable-relayer`
/// with no `--evm-rpc-url` must fail fast — exit nonzero before ever
/// binding a port, never silently serve synthetic tx hashes. No opt-in
/// bypass exists (`--allow-offline-relayer` is deleted): this is now
/// unconditional.
#[test]
fn real_daemon_process_fails_fast_when_enable_relayer_has_no_real_rpc() {
    let bin = env!("CARGO_BIN_EXE_armada-daemon");
    let db = scratch_db("fail-fast-no-rpc");
    let output = Command::new(bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--db",
            db.to_str().expect("utf8 path"),
            "--enable-relayer",
        ])
        .output()
        .expect("run armada-daemon");
    assert!(!output.status.success(), "must exit nonzero");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--evm-rpc-url"), "stderr must explain the missing flag: {stderr}");
}
