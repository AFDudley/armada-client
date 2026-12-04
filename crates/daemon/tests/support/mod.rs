//! Shared test-only helper: spawns a REAL `anvil` (Foundry 1.1.0) on an
//! OS-assigned loopback port and kills it on `Drop` — used by
//! `tests/adjudicator_matrix.rs` (paths 05-09, 21) and
//! `tests/hub_custodian_evm.rs` to drive the real compiled
//! `HubCustodian.sol` bytecode, never a simulated RPC peer. Lives under
//! `tests/support/` (not `tests/support.rs`) specifically so cargo does
//! NOT treat it as its own top-level integration-test binary — only
//! `tests/*.rs` files one level directly under `tests/` are auto-discovered
//! test targets.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use armada_daemon::hub_custodian_rpc::HubCustodianRpcClient;

pub struct Anvil {
    child: Child,
    // Read only by `tests/hub_custodian_evm.rs`'s HTTP-route tests (to
    // build a second `HubCustodianRpcClient` for a real `AppState`), not
    // by `tests/adjudicator_matrix.rs` — each `tests/*.rs` file is its
    // own compiled binary, so that binary alone sees this field as dead.
    #[allow(dead_code)]
    pub rpc_url: String,
    pub client: HubCustodianRpcClient,
    pub accounts: Vec<armada_crypto::Address>,
}

impl Anvil {
    /// Spawns `anvil --port 0 --silent`, reading its real stdout for the
    /// `Listening on 127.0.0.1:<port>` line `anvil` itself prints once
    /// bound — the same "read the real announcement off the real
    /// process" pattern `scripts/test.mjs::spawnStage0Daemon` uses for
    /// `armada-daemon`'s own `BOUND_ADDR` line, never a fixed/guessed
    /// port.
    pub fn spawn() -> Self {
        let anvil_path = resolve_anvil();
        let mut child = Command::new(&anvil_path)
            .args(["--port", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn anvil at {}: {e}", anvil_path.display()));

        let stdout = child.stdout.take().expect("anvil stdout piped");
        let mut reader = BufReader::new(stdout);
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut port: Option<u16> = None;
        let mut line = String::new();
        while Instant::now() < deadline {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if let Some(rest) = line.trim_end().strip_prefix("Listening on 127.0.0.1:") {
                        port = rest.parse().ok();
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let port = port.unwrap_or_else(|| {
            let _ = child.kill();
            panic!("anvil did not print 'Listening on 127.0.0.1:<port>' within 15s");
        });

        let rpc_url = format!("http://127.0.0.1:{port}");
        let client = HubCustodianRpcClient::new(&rpc_url).expect("valid anvil RPC URL");

        // Bounded readiness wait: the listener is open as soon as the
        // announcement line prints, but give the JSON-RPC server a short
        // grace window in case the two aren't perfectly simultaneous.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if client.chain_id().is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                panic!("anvil RPC at {rpc_url} did not respond within 10s of binding");
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        let accounts = client.accounts().expect("eth_accounts");
        Self { child, rpc_url, client, accounts }
    }
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Resolves `anvil` off `$PATH` first, falling back to a Nix store
/// Foundry package (`/nix/store/*-foundry-*/bin/anvil`) for a gate
/// image where `$PATH` was not set up with it directly.
fn resolve_anvil() -> PathBuf {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join("anvil");
            if candidate.is_file() {
                return candidate;
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir("/nix/store") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.contains("foundry") {
                let candidate = entry.path().join("bin/anvil");
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }
    panic!("could not resolve 'anvil' on $PATH or under /nix/store/*-foundry-*/bin/anvil");
}
