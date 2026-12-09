//! Real PoS fixturenet end-to-end integration suite (docs/SPEC.md "Test
//! environment": a laconic-so fixturenet, real geth + lighthouse, brought
//! to its target state by armada-nitro's reconciler) — NEVER Foundry
//! `anvil`, NEVER `tests/mock_rpc`: every live test below drives a real
//! armada-nitro PoS fixturenet over real JSON-RPC
//! (`armada_daemon::hub_custodian_rpc::HubCustodianRpcClient`, the SAME
//! transport `armada-daemon` itself uses in production) and a real spawned
//! `armada-daemon` subprocess over real HTTP/1.1 — zero simulated RPC
//! peer, zero in-process `server::handle` call standing in for the real
//! server.
//!
//! # Gating
//!
//! `ARMADA_FIXTURENET_MANIFEST=/path/to/manifest.json` must name a real
//! armada-nitro deployment manifest (`env/reconciler/modules/
//! armada_nitro.py`'s `armadaNitro` shape: `adjudicator`, `hubCustodian`,
//! `groupKeyX`, `groupKeyY`, plus `env/reconciler/modules/armada.py`'s
//! `armada.usdc` and either `env/reconciler/modules/armada_sol.py`'s
//! `armadaSol.pool` or the legacy `armada.pool`). `ARMADA_FIXTURENET_RPC`
//! optionally overrides the RPC endpoint the manifest's own
//! `network.hostRpcUrl`/`network.rpcUrl` otherwise supplies (HUB_RPC in
//! `scripts/run-fixturenet-e2e.sh`'s terms).
//!
//! Every live test below is `#[ignore]`: plain `cargo test --workspace`
//! never touches the network — this file's non-ignored tests (manifest
//! parsing) are pure-JSON and run offline, every run. Run the live suite
//! with:
//!
//! ```text
//! ARMADA_FIXTURENET_MANIFEST=/path/to/manifest.json \
//! ARMADA_FIXTURENET_RPC=http://host:port \
//! cargo test --test fixturenet_e2e -- --ignored --nocapture
//! ```
//!
//! or `scripts/run-fixturenet-e2e.sh /path/to/manifest.json [http://host:port]`.
//!
//! A live test that cannot reach its env var or its manifest field PANICS
//! with a clear message (`load_live_manifest`/`live_rpc_url` below) —
//! never silently skips and never falls back to a placeholder value
//! standing in for a real on-chain fact.

use std::env;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use armada_crypto::{Address, U256};
use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;
use serde_json::Value;

// ---------------------------------------------------------------------
// Functional core: typed, fail-closed manifest parsing. Parse once, at
// this boundary, into a type every live test below reads from directly —
// never a raw `serde_json::Value` re-walked per test.
// ---------------------------------------------------------------------

/// A parsed armada-nitro PoS fixturenet deployment manifest: every field
/// is a required, already-validated, non-zero value. A manifest missing a
/// field, or naming the zero address/zero group-key coordinate for one,
/// is refused by `parse_manifest` below — never carried through as an
/// `Option`/placeholder a caller could forget to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixturenetManifest {
    pub chain_id: u64,
    /// `network.hostRpcUrl` (falling back to `network.rpcUrl`) — optional
    /// because `ARMADA_FIXTURENET_RPC` may override it; `live_rpc_url`
    /// below is the single place that resolves the two.
    pub rpc_url: Option<String>,
    /// `armadaSol.pool` when present, else the legacy `armada.pool` —
    /// the same real deployed privacy pool under whichever module
    /// (`armada_sol.py` vs. `armada.py`) last reconciled it.
    pub pool: Address,
    pub usdc: Address,
    pub adjudicator: Address,
    pub hub_custodian: Address,
    pub group_key_x: U256,
    pub group_key_y: U256,
    /// `testAccounts[0].address` — used only as the live daemon's
    /// `--relayer-sender` (an address the daemon reads, never signs
    /// with here): a real PoS node need not have any `eth_accounts()`
    /// unlocked, so the daemon's own `eth_accounts()[0]` fallback
    /// (`lib.rs::run`) cannot be relied on against a live fixturenet.
    pub relayer_sender: Address,
}

#[derive(Debug)]
pub struct ManifestError(pub String);

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for ManifestError {}

fn required_field<'a>(v: &'a Value, parent: &str, key: &str) -> Result<&'a Value, ManifestError> {
    v.get(key)
        .filter(|v| !v.is_null())
        .ok_or_else(|| ManifestError(format!("manifest missing required '{parent}.{key}'")))
}

fn required_address(v: &Value, path: &str) -> Result<Address, ManifestError> {
    let s = v.as_str().ok_or_else(|| ManifestError(format!("{path}: expected an address string")))?;
    let addr: Address = s.parse().map_err(|e| ManifestError(format!("{path}: bad address '{s}': {e}")))?;
    if addr == Address::ZERO {
        return Err(ManifestError(format!("{path}: zero address is never a valid deployment target")));
    }
    Ok(addr)
}

fn required_u256_hex(v: &Value, path: &str) -> Result<U256, ManifestError> {
    let s = v.as_str().ok_or_else(|| ManifestError(format!("{path}: expected a hex string")))?;
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.is_empty() {
        return Err(ManifestError(format!("{path}: empty hex string")));
    }
    let n = U256::from_str_radix(digits, 16).map_err(|e| ManifestError(format!("{path}: bad hex '{s}': {e}")))?;
    if n.is_zero() {
        return Err(ManifestError(format!("{path}: zero is never a valid FROST group-key coordinate")));
    }
    Ok(n)
}

/// Parses an armada-nitro deployment manifest.json. Fail-closed: any
/// missing or zero-valued required field is a hard `Err`, never a
/// defaulted/placeholder value silently forwarded downstream.
pub fn parse_manifest(raw: &str) -> Result<FixturenetManifest, ManifestError> {
    let v: Value = serde_json::from_str(raw).map_err(|e| ManifestError(format!("malformed manifest JSON: {e}")))?;

    let network = required_field(&v, "manifest", "network")?;
    let chain_id = network
        .get("chainId")
        .and_then(Value::as_u64)
        .ok_or_else(|| ManifestError("network.chainId missing or not a number".to_string()))?;
    let rpc_url = network
        .get("hostRpcUrl")
        .and_then(Value::as_str)
        .or_else(|| network.get("rpcUrl").and_then(Value::as_str))
        .map(str::to_string);

    let armada = required_field(&v, "manifest", "armada")?;
    let usdc = required_address(required_field(armada, "armada", "usdc")?, "armada.usdc")?;
    let pool = if let Some(sol) = v.get("armadaSol").filter(|v| !v.is_null()) {
        required_address(required_field(sol, "armadaSol", "pool")?, "armadaSol.pool")?
    } else {
        required_address(required_field(armada, "armada", "pool")?, "armada.pool")?
    };

    let nitro = required_field(&v, "manifest", "armadaNitro")?;
    let adjudicator = required_address(required_field(nitro, "armadaNitro", "adjudicator")?, "armadaNitro.adjudicator")?;
    let hub_custodian = required_address(required_field(nitro, "armadaNitro", "hubCustodian")?, "armadaNitro.hubCustodian")?;
    let group_key_x = required_u256_hex(required_field(nitro, "armadaNitro", "groupKeyX")?, "armadaNitro.groupKeyX")?;
    let group_key_y = required_u256_hex(required_field(nitro, "armadaNitro", "groupKeyY")?, "armadaNitro.groupKeyY")?;

    let test_accounts = v
        .get("testAccounts")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| ManifestError("manifest missing non-empty 'testAccounts'".to_string()))?;
    let relayer_sender =
        required_address(required_field(&test_accounts[0], "testAccounts[0]", "address")?, "testAccounts[0].address")?;

    Ok(FixturenetManifest { chain_id, rpc_url, pool, usdc, adjudicator, hub_custodian, group_key_x, group_key_y, relayer_sender })
}

// ---------------------------------------------------------------------
// Pure unit tests — always run under plain `cargo test`, zero network.
// ---------------------------------------------------------------------

#[cfg(test)]
mod manifest_parsing_tests {
    use super::*;

    const FIXTURE: &str = include_str!("fixtures/fixturenet_manifest.json");

    fn edit(mutate: impl FnOnce(&mut Value)) -> String {
        let mut v: Value = serde_json::from_str(FIXTURE).expect("fixture is valid JSON");
        mutate(&mut v);
        v.to_string()
    }

    #[test]
    fn parses_a_realistic_fixturenet_manifest() {
        let manifest = parse_manifest(FIXTURE).expect("fixture parses");
        assert_eq!(manifest.chain_id, 1337);
        assert_eq!(manifest.rpc_url.as_deref(), Some("http://127.0.0.1:8545"));
        assert_eq!(manifest.pool, "0x0000000000000000000000000000000000002001".parse::<Address>().unwrap());
        assert_eq!(manifest.usdc, "0x0000000000000000000000000000000000001002".parse::<Address>().unwrap());
        assert_eq!(manifest.adjudicator, "0x0000000000000000000000000000000000003001".parse::<Address>().unwrap());
        assert_eq!(manifest.hub_custodian, "0x0000000000000000000000000000000000003003".parse::<Address>().unwrap());
        assert_eq!(
            manifest.group_key_x,
            U256::from_str_radix("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179", 16).unwrap()
        );
        assert_eq!(
            manifest.group_key_y,
            U256::from_str_radix("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b", 16).unwrap()
        );
        assert_eq!(manifest.relayer_sender, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".parse::<Address>().unwrap());
    }

    #[test]
    fn prefers_armada_sol_pool_over_legacy_armada_pool() {
        // The fixture's armadaSol.pool (...2001) and armada.pool (...1001)
        // deliberately differ, so this test fails if parse_manifest ever
        // reads the wrong one.
        let manifest = parse_manifest(FIXTURE).expect("fixture parses");
        assert_eq!(manifest.pool, "0x0000000000000000000000000000000000002001".parse::<Address>().unwrap());
    }

    #[test]
    fn falls_back_to_legacy_armada_pool_when_armada_sol_absent() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("armadaSol");
        });
        let manifest = parse_manifest(&raw).expect("manifest without armadaSol still parses via armada.pool");
        assert_eq!(manifest.pool, "0x0000000000000000000000000000000000001001".parse::<Address>().unwrap());
    }

    #[test]
    fn rejects_manifest_missing_armada_nitro() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("armadaNitro");
        });
        let err = parse_manifest(&raw).expect_err("missing armadaNitro must fail closed");
        assert!(err.0.contains("armadaNitro"), "{}", err.0);
    }

    #[test]
    fn rejects_manifest_missing_test_accounts() {
        let raw = edit(|v| {
            v.as_object_mut().unwrap().remove("testAccounts");
        });
        let err = parse_manifest(&raw).expect_err("missing testAccounts must fail closed");
        assert!(err.0.contains("testAccounts"), "{}", err.0);
    }

    #[test]
    fn rejects_zero_address_hub_custodian() {
        let raw = edit(|v| {
            v["armadaNitro"]["hubCustodian"] = Value::String("0x0000000000000000000000000000000000000000".to_string());
        });
        let err = parse_manifest(&raw).expect_err("zero hubCustodian address must fail closed");
        assert!(err.0.contains("zero address"), "{}", err.0);
    }

    #[test]
    fn rejects_zero_group_key_coordinate() {
        let raw = edit(|v| {
            v["armadaNitro"]["groupKeyX"] = Value::String("0x0".to_string());
        });
        let err = parse_manifest(&raw).expect_err("zero groupKeyX must fail closed");
        assert!(err.0.contains("zero"), "{}", err.0);
    }

    #[test]
    fn rejects_malformed_json() {
        let err = parse_manifest("{ not json").expect_err("malformed JSON must fail closed");
        assert!(err.0.contains("malformed manifest JSON"), "{}", err.0);
    }
}

// ---------------------------------------------------------------------
// Live PoS fixturenet suite — every test below is #[ignore]d; run with
// `cargo test --test fixturenet_e2e -- --ignored --nocapture` plus the
// two env vars this module's doc comment names.
// ---------------------------------------------------------------------

fn env_var_or_panic(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| {
        panic!(
            "{name} must be set to run the live fixturenet suite — see this file's module doc \
             comment, or run scripts/run-fixturenet-e2e.sh"
        )
    })
}

fn load_live_manifest() -> FixturenetManifest {
    let path = env_var_or_panic("ARMADA_FIXTURENET_MANIFEST");
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("ARMADA_FIXTURENET_MANIFEST={path}: {e}"));
    parse_manifest(&raw).unwrap_or_else(|e| panic!("ARMADA_FIXTURENET_MANIFEST={path}: {e}"))
}

fn live_rpc_url(manifest: &FixturenetManifest) -> String {
    env::var("ARMADA_FIXTURENET_RPC").ok().or_else(|| manifest.rpc_url.clone()).unwrap_or_else(|| {
        panic!("ARMADA_FIXTURENET_RPC is unset and the manifest has no network.hostRpcUrl/rpcUrl")
    })
}

fn live_client() -> (FixturenetManifest, HubCustodianRpcClient) {
    let manifest = load_live_manifest();
    let rpc_url = live_rpc_url(&manifest);
    let client = HubCustodianRpcClient::new(&rpc_url).unwrap_or_else(|e| panic!("ARMADA_FIXTURENET_RPC '{rpc_url}': {e}"));
    (manifest, client)
}

/// `eth_getCode` at every address the manifest names: a judge never fails
/// open, so an `RpcError` (chain unreachable, say) panics the test
/// instead of being swallowed into "no code" or "has code".
#[test]
#[ignore]
fn every_manifest_address_has_real_deployed_code() {
    let (manifest, client) = live_client();
    for (name, addr) in [
        ("armadaSol.pool/armada.pool", manifest.pool),
        ("armada.usdc", manifest.usdc),
        ("armadaNitro.adjudicator", manifest.adjudicator),
        ("armadaNitro.hubCustodian", manifest.hub_custodian),
    ] {
        let has_code = client.has_code(addr).unwrap_or_else(|e| panic!("eth_getCode({name}={addr}): {e}"));
        assert!(has_code, "{name} ({addr}) has no deployed code on the live fixturenet");
    }
}

/// The real deployed `HubCustodian`'s `groupKeyX()`/`groupKeyY()` must
/// match the FROST group key the manifest itself recorded (the same
/// invariant `armada_nitro.py::verify` checks via `cast call`); `nonce()`
/// must simply be readable without an RPC error — this suite makes no
/// assumption about its exact value on a long-lived shared fixturenet.
#[test]
#[ignore]
fn hub_custodian_group_key_and_nonce_match_the_live_chain() {
    let (manifest, client) = live_client();
    let x = client.group_key_x(manifest.hub_custodian).expect("groupKeyX()");
    let y = client.group_key_y(manifest.hub_custodian).expect("groupKeyY()");
    assert_eq!(x, manifest.group_key_x, "on-chain groupKeyX diverged from the manifest's recorded FROST group key");
    assert_eq!(y, manifest.group_key_y, "on-chain groupKeyY diverged from the manifest's recorded FROST group key");
    client.nonce(manifest.hub_custodian).expect("nonce()");
}

/// Byte-for-byte parity between the real on-chain `operationHash(nonce,
/// target, value, data)` view call and `armada_crypto::
/// hub_custodian_operation_hash` — the one check that actually proves
/// `OPERATION_TYPEHASH` and the digest formula this crate is pinned to
/// still match the REAL deployed bytecode on the live chain's own real
/// `chainId`, not just a `cast` vector recorded once in a unit test.
#[test]
#[ignore]
fn operation_hash_matches_armada_crypto_byte_for_byte_on_the_live_chain() {
    let (manifest, client) = live_client();
    let live_chain_id = client.chain_id().expect("eth_chainId");
    assert_eq!(
        live_chain_id,
        U256::from(manifest.chain_id),
        "manifest network.chainId diverged from the live chain's real eth_chainId"
    );

    let nonce = client.nonce(manifest.hub_custodian).expect("nonce()");
    let target = manifest.adjudicator; // an arbitrary real on-chain address; never executed here
    let value = U256::ZERO;
    let data: &[u8] = b"";
    let onchain = client
        .operation_hash(manifest.hub_custodian, nonce, target, value, data)
        .expect("operationHash() view call");
    let offchain = armada_crypto::hub_custodian_operation_hash(live_chain_id, manifest.hub_custodian, nonce, target, value, data);
    assert_eq!(
        onchain, offchain,
        "FROST-only HubCustodian.operationHash() parity broke: the live contract's OPERATION_TYPEHASH/digest \
         formula diverged from armada_crypto::hub_custodian_operation_hash"
    );
}

/// `eth_getLogs` against the real deployed custodian from genesis to
/// `latest`, decoded via `decode_log` — the exact read path the
/// watchtower/poller uses every poll cycle (`lib.rs::spawn_evm_poller` ->
/// `watcher.rs`). Proves the live chain answers this query without an
/// RPC error and that every log it returns decodes cleanly (a log this
/// module's own `decode_log` cannot classify stays `None`, which is fine;
/// an `Err` here would mean a malformed `eth_getLogs` response).
#[test]
#[ignore]
fn hub_custodian_logs_are_readable_without_rpc_errors() {
    let (manifest, client) = live_client();
    client.get_hub_custodian_logs(manifest.hub_custodian).expect("eth_getLogs(hubCustodian) from genesis to latest");
}

// --- Real spawned `armada-daemon` subprocess, real HTTP/1.1 ---

struct FixturenetDaemon {
    child: Child,
    base_url: String,
}

impl FixturenetDaemon {
    /// Spawns the REAL compiled `armada-daemon` binary (`env!(
    /// "CARGO_BIN_EXE_armada-daemon")` — set by Cargo because this test
    /// binary's own package also builds that `[[bin]]`) wired to the
    /// live fixturenet, reading its real stdout for the `BOUND_ADDR=`
    /// line it prints once bound (same pattern as
    /// `tests/support/mod.rs::Anvil::spawn` and
    /// `scripts/test.mjs::spawnStage0DaemonArgs`) — never a fixed/guessed
    /// port.
    fn spawn(manifest: &FixturenetManifest, rpc_url: &str, db_path: &Path, deploy_block: u64) -> Self {
        let bin = env!("CARGO_BIN_EXE_armada-daemon");
        let mut child = Command::new(bin)
            .args([
                "--listen",
                "127.0.0.1:0",
                "--db",
                db_path.to_str().expect("utf8 scratch db path"),
                "--evm-rpc-url",
                rpc_url,
                "--hub-custodian",
                &manifest.hub_custodian.to_string(),
                "--chain-id",
                &manifest.chain_id.to_string(),
                "--pool",
                &manifest.pool.to_string(),
                "--adjudicator",
                &manifest.adjudicator.to_string(),
                "--usdc-address",
                &manifest.usdc.to_string(),
                "--relayer-sender",
                &manifest.relayer_sender.to_string(),
                "--poll-interval-ms",
                "1000",
                "--deploy-block",
                &deploy_block.to_string(),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {bin}: {e}"));

        let stdout = child.stdout.take().expect("armada-daemon stdout piped");
        let mut reader = BufReader::new(stdout);
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut base_url: Option<String> = None;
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
            panic!("armada-daemon did not print BOUND_ADDR within 15s");
        });
        FixturenetDaemon { child, base_url }
    }
}

impl Drop for FixturenetDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn parse_base_url(base_url: &str) -> (String, u16) {
    let rest = base_url.strip_prefix("http://").expect("BOUND_ADDR always starts with http://");
    let (host, port) = rest.split_once(':').expect("BOUND_ADDR always has a port");
    (host.to_string(), port.parse().expect("BOUND_ADDR port is numeric"))
}

/// One real HTTP/1.1 GET over a fresh `TcpStream` against the real
/// spawned daemon — deliberately NOT routed through any in-process
/// `server::handle` call: this is the real transport a real caller uses.
fn http_get(base_url: &str, path: &str) -> (u16, Value) {
    let (host, port) = parse_base_url(base_url);
    let mut stream = TcpStream::connect((host.as_str(), port)).unwrap_or_else(|e| panic!("connect {host}:{port}: {e}"));
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n")
        .expect("write request head");
    stream.flush().expect("flush request");

    let mut reader = BufReader::new(&stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).expect("read status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {status_line:?}"));

    let mut content_length = 0usize;
    loop {
        let mut header_line = String::new();
        reader.read_line(&mut header_line).expect("read header line");
        let trimmed = header_line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).expect("read response body");
    let json: Value = serde_json::from_slice(&body).unwrap_or_else(|e| panic!("malformed JSON body for GET {path}: {e}"));
    (status, json)
}

fn scratch_db_path(name: &str) -> std::path::PathBuf {
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fixturenet-e2e");
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let path = dir.join(format!("{name}.sqlite3"));
    let _ = std::fs::remove_file(&path);
    remove_stale_rust_watcher_sidecars(&dir, name);
    path
}

/// See `tests/poller_cbc_anvil.rs`'s own doc comment on this same helper.
fn remove_stale_rust_watcher_sidecars(dir: &std::path::Path, name: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let prefix = format!("{name}.rust-watcher.");
    for entry in entries.flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Starts a REAL `armada-daemon` subprocess wired to the live fixturenet,
/// hits `/health`, the "channel" `/state` route, and the real
/// `/hub-custodian/status` route over real HTTP/1.1, and polls `/health`
/// (bounded) until the background watchtower/poller thread
/// (`lib.rs::spawn_evm_poller` -> `watcher.rs`) has advanced
/// `lastProcessedBlock` past its configured starting point — proving it
/// read real live PoS blocks through to completion without ever
/// reporting `lastError`.
#[test]
#[ignore]
fn daemon_serves_health_state_and_hub_custodian_routes_over_real_http_against_the_live_fixturenet() {
    let (manifest, client) = live_client();
    let rpc_url = live_rpc_url(&manifest);
    let chain_head = client.block_number().expect("eth_blockNumber");
    // Start the poller a handful of blocks behind the real tip so it has
    // real (but few) blocks to scan, instead of a multi-minute walk from
    // genesis on a long-lived shared fixturenet.
    let deploy_block = chain_head.saturating_sub(5);

    let daemon = FixturenetDaemon::spawn(&manifest, &rpc_url, &scratch_db_path("daemon"), deploy_block);

    let (status, health) = http_get(&daemon.base_url, "/health");
    assert_eq!(status, 200, "GET /health: {health}");
    assert_ne!(health["status"], Value::String("unhealthy".to_string()), "GET /health reported unhealthy: {health}");
    let hub = &health["chains"][0];
    assert!(hub["chainHead"].as_u64().unwrap_or(0) > 0, "GET /health: hub chainHead was not a real positive block height: {health}");
    assert!(hub["lastError"].is_null(), "GET /health: hub reported a real RPC error: {health}");

    let (status, state) = http_get(&daemon.base_url, "/state");
    assert_eq!(status, 200, "GET /state: {state}");
    assert!(state.get("mode").is_some(), "GET /state missing 'mode': {state}");

    let (status, hub_status) = http_get(&daemon.base_url, "/hub-custodian/status");
    assert_eq!(status, 200, "GET /hub-custodian/status: {hub_status}");
    assert_eq!(hub_status["custodian"], Value::String(manifest.hub_custodian.to_string()));
    let expected_x = format!("0x{:x}", manifest.group_key_x);
    let expected_y = format!("0x{:x}", manifest.group_key_y);
    assert_eq!(hub_status["group_key_x_hex"], Value::String(expected_x), "{hub_status}");
    assert_eq!(hub_status["group_key_y_hex"], Value::String(expected_y), "{hub_status}");

    // Bounded poll for the background poller to actually advance past
    // `deploy_block` — proves it is reading real live blocks end to end,
    // not just that the daemon answered its first request.
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let (status, health) = http_get(&daemon.base_url, "/health");
        assert_eq!(status, 200, "GET /health: {health}");
        let hub = &health["chains"][0];
        assert!(hub["lastError"].is_null(), "GET /health: poller reported a real error mid-scan: {health}");
        let last_processed = hub["lastProcessedBlock"].as_u64().unwrap_or(0);
        if last_processed > deploy_block || last_processed >= chain_head {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "poller never advanced lastProcessedBlock past {deploy_block} within 30s (last health: {health})"
            );
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
