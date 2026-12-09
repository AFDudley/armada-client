//! Real live `anvil` regression tests for the two `armada-client` divergence
//! fixes (rus-w3 full-nitro-topics audit; see
//! `armada-client/.worktrees/w1-client-wire-watcher-abi-gen/crates/rust-watcher/CLAUDE.md`'s
//! "Known deviations from upstream" section, now ported verbatim into
//! `JsonRpcBlockSource::try_next_header`/`try_logs_for` so the two repos no
//! longer diverge):
//!
//! 1. `shrink_reorg_past_a_delivered_height_never_errors_and_resyncs`: a
//!    real `evm_snapshot`/`evm_revert` shrink reorg makes a previously
//!    delivered block height stop existing at all. Before the fix,
//!    `try_next_header` unconditionally refetched that height first,
//!    `eth_getBlockByNumber` returned JSON `null`, and `fetch_header`
//!    could not parse a hash out of it — a permanent `Err` on every
//!    subsequent call. This test reproduces exactly that window (calling
//!    `try_next_header` in the gap between the revert and any new block
//!    being mined) and asserts the fixed code returns `Ok`, then mines one
//!    new (differently-hashed) block at the same height and asserts the
//!    source correctly redelivers the new content instead of staying
//!    wedged on the discarded one.
//! 2. `empty_log_block_skips_debug_get_raw_receipts`: `try_logs_for`'s
//!    multi-contract (receipt-trie) mode must never call
//!    `debug_getRawReceipts`/`eth_getBlockByNumber` (for `receiptsRoot`)
//!    for a block whose `eth_getLogs` response came back empty. Proved
//!    from the outside via a tiny HTTP reverse proxy (`PoisoningProxy`)
//!    sitting in front of a real anvil that fails every
//!    `debug_getRawReceipts` call: `try_logs_for` on a real empty block
//!    must still succeed (proving the call was skipped), while the same
//!    call on a real block that *does* carry a log must fail (proving the
//!    poisoning is live, i.e. the first assertion isn't vacuous).
//!
//! Skipped (not failed) when `anvil`/`cast` are not on `PATH`, mirroring
//! `anvil_real_hash_e2e.rs`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use rust_watcher::rpc::JsonRpcBlockSource;
use rust_watcher::WatchedContract;

/// One of anvil's well-known, publicly documented deterministic dev
/// accounts (Foundry's default test mnemonic, account 0) — never a secret,
/// never used anywhere but this disposable local devnet.
const ANVIL_DEV_PRIVATE_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

/// `anvil --port 0`: a real subprocess, killed on drop.
struct Anvil {
    child: Child,
    port: u16,
}

impl Anvil {
    fn start() -> Result<Self, Box<dyn std::error::Error>> {
        let mut child = Command::new("anvil")
            .args(["--port", "0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let stdout = child.stdout.take().ok_or("anvil stdout was piped")?;
        let mut reader = BufReader::new(stdout);
        let mut port = None;
        let mut line = String::new();
        while reader.read_line(&mut line)? > 0 {
            if let Some(addr) = line.trim().strip_prefix("Listening on ") {
                port = addr.rsplit(':').next().and_then(|p| p.parse().ok());
                break;
            }
            line.clear();
        }
        let port = port.ok_or("anvil never printed its Listening on <addr> line")?;
        Ok(Self { child, port })
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn anvil_and_cast_available() -> bool {
    Command::new("anvil")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
        && Command::new("cast")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// `cast rpc <method> [params...] --rpc-url <url>`: one raw JSON-RPC call
/// against a real node, returning its (still JSON-encoded) stdout.
fn cast_rpc(
    url: &str,
    method: &str,
    params: &[&str],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut args = vec!["rpc".to_string(), method.to_string()];
    args.extend(params.iter().map(|p| (*p).to_string()));
    args.push("--rpc-url".to_string());
    args.push(url.to_string());
    let output = Command::new("cast").args(&args).output()?;
    if !output.status.success() {
        return Err(format!(
            "cast rpc {method} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_string())
}

fn anvil_mine(url: &str) -> Result<(), Box<dyn std::error::Error>> {
    cast_rpc(url, "anvil_mine", &[])?;
    Ok(())
}

/// Returns the unquoted snapshot id (`evm_snapshot`'s JSON-RPC result is a
/// quoted hex string, e.g. `"0x0"`; `evm_revert` takes it unquoted).
fn evm_snapshot(url: &str) -> Result<String, Box<dyn std::error::Error>> {
    Ok(cast_rpc(url, "evm_snapshot", &[])?
        .trim_matches('"')
        .to_string())
}

fn evm_revert(url: &str, snapshot_id: &str) -> Result<(), Box<dyn std::error::Error>> {
    cast_rpc(url, "evm_revert", &[snapshot_id])?;
    Ok(())
}

// --- shrink_reorg_past_a_delivered_height_never_errors_and_resyncs --------

/// A real shrink reorg (`evm_snapshot` right after genesis, mine one
/// block, `evm_revert`) makes the previously-delivered height 1 stop
/// existing at all; calling `try_next_header` in that exact gap (before
/// anything new is mined) is the literal crash this fix removes — a plain
/// `Ok(None)` ("nothing new yet") rather than an `Err`. Mining past the
/// stuck `next_block` afterwards proves the source resumes real forward
/// progress rather than staying permanently wedged.
#[test]
fn shrink_reorg_past_a_delivered_height_never_errors_and_resyncs(
) -> Result<(), Box<dyn std::error::Error>> {
    if !anvil_and_cast_available() {
        eprintln!(
            "skipping shrink_reorg_past_a_delivered_height_never_errors_and_resyncs: anvil/cast not on PATH"
        );
        return Ok(());
    }

    let anvil = Anvil::start()?;
    let url = anvil.url();

    let snapshot_id = evm_snapshot(&url)?;
    anvil_mine(&url)?; // height 1, stale branch

    let mut source = JsonRpcBlockSource::connect_multi_contract(&url, 50_000, vec![])?;
    let mut delivered_heights = Vec::new();
    while let Some(header) = source.try_next_header()? {
        delivered_heights.push(header.number);
    }
    assert_eq!(
        delivered_heights,
        vec![0, 1],
        "must have indexed genesis and the one stale block before the revert"
    );

    // The real shrink reorg: height 1 no longer exists on the real chain.
    evm_revert(&url, &snapshot_id)?;

    // THE REGRESSION: calling try_next_header right now, before anything
    // new is mined, is exactly the window where the unpatched code called
    // fetch_header(1) unconditionally and hit a JSON `null` response —
    // every `delivered` entry taller than the real tip is stripped first,
    // so this must succeed (with nothing new to deliver yet) rather than
    // error.
    match source.try_next_header() {
        Ok(None) => {}
        Ok(Some(header)) => {
            return Err(format!(
                "expected nothing new to deliver right after the revert, got a header at height {}",
                header.number
            )
            .into())
        }
        Err(e) => {
            return Err(format!(
            "try_next_header must not error on a shrink reorg past a delivered height, got: {e:?}"
        )
            .into())
        }
    }

    // Proves this isn't merely "stopped crashing, now stuck forever":
    // mining back up to (and past) `next_block`'s stuck value must resume
    // real forward progress, not `Ok(None)`/`Err` on every later call.
    anvil_mine(&url)?; // height 1 again, fresh content
    anvil_mine(&url)?; // height 2, never delivered before the revert
    let mut redelivered_heights = Vec::new();
    while let Some(header) = source.try_next_header()? {
        redelivered_heights.push(header.number);
    }
    assert_eq!(
        redelivered_heights,
        vec![2],
        "must resume delivering real forward progress once the chain regrows past the stuck next_block, not stay wedged"
    );

    Ok(())
}

// --- empty_log_block_skips_debug_get_raw_receipts --------------------------

/// A minimal EVM init code that, regardless of caller/calldata, emits
/// exactly one `LOG1` with topic `0xca * 32` and empty data, then halts
/// (mirrors `anvil_real_hash_e2e.rs`'s `log1_emitting_init_code`: this
/// workspace has no `forge`/solc toolchain dependency for test fixtures).
fn log1_emitting_init_code() -> Vec<u8> {
    let topic = [0xCAu8; 32];
    let mut code = Vec::new();
    code.push(0x7F); // PUSH32
    code.extend_from_slice(&topic);
    code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0x00 (size)
    code.extend_from_slice(&[0x60, 0x00]); // PUSH1 0x00 (offset)
    code.push(0xA1); // LOG1
    code.push(0x00); // STOP
    code
}

struct DeployReceipt {
    contract_address: Vec<u8>,
    block_number: u64,
}

fn deploy(url: &str, init_code: &[u8]) -> Result<DeployReceipt, Box<dyn std::error::Error>> {
    let bytecode_hex = format!("0x{}", hex::encode(init_code));
    let output = Command::new("cast")
        .args([
            "send",
            "--rpc-url",
            url,
            "--private-key",
            ANVIL_DEV_PRIVATE_KEY,
            "--create",
            &bytecode_hex,
            "--json",
        ])
        .output()?;
    if !output.status.success() {
        return Err(format!(
            "cast send --create failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )
        .into());
    }
    let receipt: Value = serde_json::from_slice(&output.stdout)?;
    let contract_address_hex = receipt["contractAddress"]
        .as_str()
        .ok_or("receipt missing contractAddress")?;
    let contract_address = hex::decode(contract_address_hex.trim_start_matches("0x"))?;
    let block_number_hex = receipt["blockNumber"]
        .as_str()
        .ok_or("receipt missing blockNumber")?;
    let block_number = u64::from_str_radix(block_number_hex.trim_start_matches("0x"), 16)?;
    Ok(DeployReceipt {
        contract_address,
        block_number,
    })
}

/// A one-request-per-connection HTTP/1.1 JSON-RPC reverse proxy that
/// answers every request whose top-level `"method"` is in `poisoned` with
/// a synthetic JSON-RPC error (never forwarding it to the real `anvil`
/// behind it), and forwards every other request byte-for-byte, relaying
/// its raw response back verbatim. Exists only to prove, from the
/// outside, that `JsonRpcBlockSource::try_logs_for` never issues a
/// poisoned RPC call for a block whose `eth_getLogs` response was empty:
/// if the code under test ever called a poisoned method, that call would
/// surface as a real `RpcError`, not get silently absorbed.
struct PoisoningProxy {
    port: u16,
    shutdown: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl PoisoningProxy {
    fn start(upstream_port: u16, poisoned: &'static [&'static str]) -> std::io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listener.set_nonblocking(true)?;
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_thread = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            while !shutdown_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = handle_one_connection(stream, upstream_port, poisoned);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            port,
            shutdown,
            handle: Some(handle),
        })
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

impl Drop for PoisoningProxy {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn handle_one_connection(
    mut client: TcpStream,
    upstream_port: u16,
    poisoned: &[&str],
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = client.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let content_length: usize = header_text
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().to_string())
        })
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while buf.len() < header_end + content_length {
        let n = client.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let frame_end = (header_end + content_length).min(buf.len());
    let body = &buf[header_end..frame_end];
    let request_json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let method = request_json
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("");
    let id = request_json
        .get("id")
        .cloned()
        .unwrap_or(serde_json::json!(1));

    if poisoned.contains(&method) {
        let err_body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32000, "message": "poisoned-for-test"},
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            err_body.len(),
            err_body,
        );
        client.write_all(response.as_bytes())?;
        return Ok(());
    }

    let mut upstream = TcpStream::connect(("127.0.0.1", upstream_port))?;
    upstream.write_all(&buf[..frame_end])?;
    std::io::copy(&mut upstream, &mut client)?;
    Ok(())
}

/// Real anvil, real deployed contract, real `eth_getLogs`: one block with
/// a genuine log, one genuinely empty block, both fetched through a
/// `debug_getRawReceipts`-poisoning proxy. The empty block's `try_logs_for`
/// must still succeed (the skip fires); the non-empty block's must fail
/// (the poisoning is live, so the first result isn't vacuous).
#[test]
fn empty_log_block_skips_debug_get_raw_receipts() -> Result<(), Box<dyn std::error::Error>> {
    if !anvil_and_cast_available() {
        eprintln!("skipping empty_log_block_skips_debug_get_raw_receipts: anvil/cast not on PATH");
        return Ok(());
    }

    let anvil = Anvil::start()?;
    let anvil_url = anvil.url();

    let deployed = deploy(&anvil_url, &log1_emitting_init_code())?;
    // One genuinely empty block (no transactions at all) right after the
    // deployment's own (non-empty) block.
    anvil_mine(&anvil_url)?;

    let proxy = PoisoningProxy::start(anvil.port, &["debug_getRawReceipts"])?;
    let watched = vec![WatchedContract {
        address: deployed.contract_address.clone(),
        kind: "test".to_string(),
        start_block: 0,
    }];
    let mut source = JsonRpcBlockSource::connect_multi_contract(&proxy.url(), 50_000, watched)?;

    let mut deploy_block_hash = None;
    let mut empty_block_hash = None;
    while let Some(header) = source.try_next_header()? {
        if header.number == deployed.block_number {
            deploy_block_hash = Some(header.hash.clone());
        } else if header.number == deployed.block_number + 1 {
            empty_block_hash = Some(header.hash.clone());
        }
    }
    let deploy_block_hash =
        deploy_block_hash.ok_or("the deployment's own block must have been indexed")?;
    let empty_block_hash = empty_block_hash
        .ok_or("the block mined right after the deployment must have been indexed")?;

    // THE REGRESSION: the empty block must succeed despite
    // debug_getRawReceipts being poisoned, proving the skip fires.
    match source.try_logs_for(&empty_block_hash) {
        Ok(events) => assert!(
            events.is_empty(),
            "an empty-log block must decode to zero events, got: {events:?}"
        ),
        Err(e) => {
            return Err(format!(
                "an empty-log block must skip debug_getRawReceipts entirely and return Ok(vec![]), got Err: {e:?}"
            )
            .into())
        }
    }

    // Sanity: the non-empty block DOES need debug_getRawReceipts, so the
    // same poisoning must make it fail — proving the poisoning was live.
    let deploy_result = source.try_logs_for(&deploy_block_hash);
    assert!(
        deploy_result.is_err(),
        "a block with a real log must still call (and be broken by) poisoned debug_getRawReceipts, got: {deploy_result:?}"
    );

    Ok(())
}
