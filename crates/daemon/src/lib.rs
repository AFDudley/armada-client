//! `crates/daemon` — the Stage 0 (S0-2) + Stage 1 (S1-1) imperative shell
//! (docs/process.md Layer 3): a native Linux daemon serving
//! `armada-core-model::step` over plain HTTP/1.1, persisted to SQLite via
//! `rusqlite::Connection` (`store.rs`), plus `routes.rs`'s audited
//! `armada-crypto` backup/`depositBinding` JSON routes, `watcher.rs`'s
//! `/v2/quick-sync/:chainId`, and an optional `--static-dir` SPA shell
//! (`server.rs::serve_static`). `run` below spawns one `std::thread` per
//! accepted connection against a shared `Arc<Mutex<AppState>>` (requirement
//! 2) so a slow client never head-of-line blocks a concurrent one — see
//! `run`'s own doc comment. `#![forbid(unsafe_code)]` lives here, in the
//! crate root, matching `crates/core-model`'s own convention (an inner
//! attribute only takes effect at the crate root, never in a submodule).
#![forbid(unsafe_code)]

pub mod channels;
pub mod dto;
pub mod http;
pub mod hub_custodian_rpc;
pub mod json;
pub mod metalex;
pub mod poseidon;
pub mod relay;
pub mod routes;
pub mod server;
pub mod store;
pub mod transport;
pub mod watcher;

/// Re-exported so sibling `tests/` binaries (which are their own crate,
/// `use armada_daemon::{core_model, dto}`) can reach the pure core's types
/// without a new `[dev-dependencies]` entry — `core-model` is already a
/// normal dependency of this crate (see `Cargo.toml`).
pub use core_model;

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Parsed `armada-daemon` CLI flags — see `main.rs` for the raw `--flag`
/// grammar. Kept as its own type so `run` never re-parses a `&[String]`.
pub struct Config {
    pub listen: String,
    pub db: PathBuf,
    pub enable_relayer: bool,
    /// Optional real Ethereum JSON-RPC endpoint (e.g. a local `anvil`)
    /// backing `crate::hub_custodian_rpc::HubCustodianRpcClient` for the
    /// `/hub-custodian/*` routes AND (pebble arc-28e) the relayer's own
    /// real `eth_sendTransaction`/`eth_getTransactionReceipt` broadcast.
    /// Backward-compatible default: `None` (those routes answer `404`,
    /// the relayer uses synthetic tx hashes — see `server.rs::handle`),
    /// exactly like `--enable-relayer`'s absent-means-disabled
    /// convention.
    pub evm_rpc_url: Option<String>,
    /// Optional deployed `HubCustodian` contract address the
    /// `/hub-custodian/*` routes act against. Required together with
    /// `evm_rpc_url` for those routes to be live.
    pub hub_custodian: Option<String>,
    /// Optional directory to serve as a static SPA (requirement 3):
    /// backward-compatible default `None` (every non-API `GET`/`HEAD`
    /// stays `404` — see `server.rs::handle`'s catch-all).
    pub static_dir: Option<PathBuf>,
    /// Pebble arc-28e: the relayer's configured chain id. `None` falls
    /// back to `relay::CHAIN_ID` (31337), the historical hardcoded value.
    pub chain_id: Option<u64>,
    /// Pebble arc-28e: override for the relayer's allowed pool target.
    /// `None` falls back to `relay::POOL`.
    pub pool: Option<String>,
    /// Pebble arc-28e: override for the relayer's allowed adjudicator
    /// target. `None` falls back to `relay::ADJUDICATOR`.
    pub adjudicator: Option<String>,
    /// Pebble arc-28e: override for `/fees`'
    /// `broadcasterShieldedAddress`/`broadcasterRailgunAddress`/
    /// `broadcaster_railgun_address`. `None` falls back to
    /// `relay::DEFAULT_BROADCASTER_ADDRESS`.
    pub broadcaster_address: Option<String>,
    /// Pebble arc-28e: the EVM sender address for the relayer's real
    /// `eth_sendTransaction` calls when `evm_rpc_url` is configured.
    /// `None` means fetch `eth_accounts()[0]` from the RPC ONCE at
    /// startup (`run` below) instead.
    pub relayer_sender: Option<String>,
    /// Pebble arc-465: background EVM log polling interval in ms.
    /// `None` defaults to `1000` when `--evm-rpc-url` is configured;
    /// `Some(0)` disables background polling.
    pub poll_interval_ms: Option<u64>,
    /// Pebble arc-465: initial block height from which the background
    /// poller starts scanning when `chain_sync` has no prior row.
    pub deploy_block: u64,
    /// Pebble arc-1c5: optional hub `GaslessShieldWrapper` address —
    /// `None` means `gaslessShield` calldata is rejected `INVALID_TARGET`
    /// on every target (no gasless-wrapper target is configured at all).
    pub gasless_wrapper: Option<String>,
    /// Pebble arc-1c5: optional hub `ArmadaYieldAdapter` address —
    /// `None` means `lendAndShield`/`redeemAndShield` calldata is
    /// rejected `INVALID_TARGET` on every target.
    pub yield_adapter: Option<String>,
    /// Pebble arc-1c5: zero or more configured client chains, each with
    /// its own RPC connection, pool target, and
    /// `GaslessShieldWrapperClient` target — see
    /// `relay::ClientChainConfig` for the exact shape and
    /// `main.rs`/`parse_args` for the `--client-chain` CLI grammar.
    pub client_chains: Vec<relay::ClientChainConfig>,
    /// Pebble arc-551: zero or more repeatable `--metalex-target <0xaddr>`
    /// flags. Empty means `run` falls back to
    /// `[relay::DEFAULT_METALEX_TARGET]` (`CyberAgreementRegistry`'s own
    /// mainnet deployment), mirroring every other target override's
    /// absent-means-default convention.
    pub metalex_targets: Vec<String>,
}

#[derive(Debug)]
pub struct CliError(pub String);

/// Parse `armada-daemon`'s CLI flags: `--listen <host:port>`, `--db <path>`,
/// the optional `--enable-relayer` (AC-009: absent means disabled), the
/// optional `--evm-rpc-url <url>` / `--hub-custodian <address>` pair
/// (pebble arc-a67: absent means the `/hub-custodian/*` routes answer
/// `404`), the optional `--static-dir <path>` (requirement 3: absent
/// means every non-API `GET`/`HEAD` stays `404`), and (pebble arc-28e)
/// the optional `--chain-id <u64>` / `--pool <0xaddr>` /
/// `--adjudicator <0xaddr>` / `--broadcaster-address <0zk...>` /
/// `--relayer-sender <0xaddr>` relayer overrides (absent means the
/// historical hardcoded defaults — see `relay::RelayConfig::default`) —
/// every new flag here is backward-compatible with every existing CLI
/// invocation.
pub fn parse_args(args: &[String]) -> Result<Config, CliError> {
    let mut listen: Option<String> = None;
    let mut db: Option<PathBuf> = None;
    let mut enable_relayer = false;
    let mut evm_rpc_url: Option<String> = None;
    let mut hub_custodian: Option<String> = None;
    let mut static_dir: Option<PathBuf> = None;
    let mut chain_id: Option<u64> = None;
    let mut pool: Option<String> = None;
    let mut adjudicator: Option<String> = None;
    let mut broadcaster_address: Option<String> = None;
    let mut relayer_sender: Option<String> = None;
    let mut poll_interval_ms: Option<u64> = None;
    let mut deploy_block: u64 = 0;
    let mut gasless_wrapper: Option<String> = None;
    let mut yield_adapter: Option<String> = None;
    let mut client_chains: Vec<relay::ClientChainConfig> = Vec::new();
    let mut metalex_targets: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--listen requires a value".to_string()))?;
                listen = Some(value.clone());
                i += 2;
            }
            "--db" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--db requires a value".to_string()))?;
                db = Some(PathBuf::from(value));
                i += 2;
            }
            "--enable-relayer" => {
                enable_relayer = true;
                i += 1;
            }
            "--evm-rpc-url" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--evm-rpc-url requires a value".to_string()))?;
                evm_rpc_url = Some(value.clone());
                i += 2;
            }
            "--hub-custodian" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--hub-custodian requires a value".to_string()))?;
                hub_custodian = Some(value.clone());
                i += 2;
            }
            "--static-dir" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--static-dir requires a value".to_string()))?;
                static_dir = Some(PathBuf::from(value));
                i += 2;
            }
            "--chain-id" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--chain-id requires a value".to_string()))?;
                chain_id = Some(value.parse::<u64>().map_err(|e| CliError(format!("--chain-id: invalid u64 '{value}': {e}")))?);
                i += 2;
            }
            "--pool" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--pool requires a value".to_string()))?;
                pool = Some(value.clone());
                i += 2;
            }
            "--adjudicator" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--adjudicator requires a value".to_string()))?;
                adjudicator = Some(value.clone());
                i += 2;
            }
            "--broadcaster-address" => {
                let value =
                    args.get(i + 1).ok_or_else(|| CliError("--broadcaster-address requires a value".to_string()))?;
                broadcaster_address = Some(value.clone());
                i += 2;
            }
            "--relayer-sender" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--relayer-sender requires a value".to_string()))?;
                relayer_sender = Some(value.clone());
                i += 2;
            }
            "--poll-interval-ms" => {
                let value =
                    args.get(i + 1).ok_or_else(|| CliError("--poll-interval-ms requires a value".to_string()))?;
                poll_interval_ms = Some(
                    value
                        .parse::<u64>()
                        .map_err(|e| CliError(format!("--poll-interval-ms: invalid u64 '{value}': {e}")))?,
                );
                i += 2;
            }
            "--deploy-block" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--deploy-block requires a value".to_string()))?;
                deploy_block = value
                    .parse::<u64>()
                    .map_err(|e| CliError(format!("--deploy-block: invalid u64 '{value}': {e}")))?;
                i += 2;
            }
            "--gasless-wrapper" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--gasless-wrapper requires a value".to_string()))?;
                gasless_wrapper = Some(value.clone());
                i += 2;
            }
            "--yield-adapter" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--yield-adapter requires a value".to_string()))?;
                yield_adapter = Some(value.clone());
                i += 2;
            }
            "--client-chain" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--client-chain requires a value".to_string()))?;
                let (chain_id_str, rest) = value.split_once('=').ok_or_else(|| {
                    CliError(format!(
                        "--client-chain: expected '<chainId>=<rpcUrl>|<poolAddr>|<gaslessWrapperClientAddr>', got '{value}'"
                    ))
                })?;
                let client_chain_id = chain_id_str
                    .parse::<u64>()
                    .map_err(|e| CliError(format!("--client-chain: invalid chainId '{chain_id_str}': {e}")))?;
                let parts: Vec<&str> = rest.splitn(3, '|').collect();
                let [rpc_url, pool_addr, gasless_wrapper_client] = parts.as_slice() else {
                    return Err(CliError(format!(
                        "--client-chain: expected 3 '|'-separated fields after '=', got '{rest}'"
                    )));
                };
                client_chains.push(relay::ClientChainConfig {
                    chain_id: client_chain_id,
                    rpc_url: rpc_url.to_string(),
                    pool: pool_addr.to_string(),
                    gasless_wrapper_client: gasless_wrapper_client.to_string(),
                });
                i += 2;
            }
            "--metalex-target" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--metalex-target requires a value".to_string()))?;
                metalex_targets.push(value.clone());
                i += 2;
            }
            other => return Err(CliError(format!("unknown flag '{other}'"))),
        }
    }

    Ok(Config {
        listen: listen.ok_or_else(|| CliError("--listen is required".to_string()))?,
        db: db.ok_or_else(|| CliError("--db is required".to_string()))?,
        enable_relayer,
        evm_rpc_url,
        hub_custodian,
        static_dir,
        chain_id,
        pool,
        adjudicator,
        broadcaster_address,
        relayer_sender,
        poll_interval_ms,
        deploy_block,
        gasless_wrapper,
        yield_adapter,
        client_chains,
        metalex_targets,
    })
}

/// Bind, print `BOUND_ADDR=http://<ip>:<port>` (so a caller that passed
/// port `0` can discover the actual bound port), then serve requests
/// forever. Requirement 2: one `std::thread` per accepted connection
/// against a shared `Arc<Mutex<AppState>>`, so a connection that reads its
/// request slowly (a flaky mobile client, a deliberately slow browser
/// request) never blocks a concurrent connection from being accepted and
/// answered — each thread's only serialized section is the brief
/// `server::handle` call itself (in-memory dispatch + a short-lived SQLite
/// connection per route, same as the prior single-threaded loop), never
/// the socket read/write around it. Each stream gets a generous
/// read/write timeout so one truly wedged client's own thread eventually
/// unwinds instead of leaking forever.
pub fn run(config: Config) -> std::io::Result<()> {
    let db_path = config.db.clone();
    let mut state = server::AppState::open(config.db, config.enable_relayer)
        .map_err(|e| std::io::Error::other(e.0))?;

    if let (Some(rpc_url), Some(custodian_hex)) = (&config.evm_rpc_url, &config.hub_custodian) {
        let client = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
        let custodian: armada_crypto::Address = custodian_hex
            .parse()
            .map_err(|e| std::io::Error::other(format!("--hub-custodian: invalid address '{custodian_hex}': {e}")))?;
        state.set_hub_custodian(server::HubCustodianConfig { client, custodian });
    }

    state.relay.configure(relay::RelayConfig {
        chain_id: config.chain_id.unwrap_or(relay::CHAIN_ID),
        pool: config.pool.clone().unwrap_or_else(|| relay::POOL.to_string()),
        adjudicator: config.adjudicator.clone().unwrap_or_else(|| relay::ADJUDICATOR.to_string()),
        broadcaster_address: config
            .broadcaster_address
            .clone()
            .unwrap_or_else(|| relay::DEFAULT_BROADCASTER_ADDRESS.to_string()),
        gasless_wrapper: config.gasless_wrapper.clone(),
        yield_adapter: config.yield_adapter.clone(),
        client_chains: config.client_chains.clone(),
        metalex_targets: if config.metalex_targets.is_empty() {
            vec![relay::DEFAULT_METALEX_TARGET.to_string()]
        } else {
            config.metalex_targets.clone()
        },
    });

    if let Some(rpc_url) = &config.evm_rpc_url {
        let client = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
        let sender: armada_crypto::Address = match &config.relayer_sender {
            Some(addr) => addr
                .parse()
                .map_err(|e| std::io::Error::other(format!("--relayer-sender: invalid address '{addr}': {e}")))?,
            None => {
                let accounts = client
                    .accounts()
                    .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: eth_accounts: {e}")))?;
                *accounts.first().ok_or_else(|| {
                    std::io::Error::other(
                        "--evm-rpc-url: eth_accounts returned no accounts; pass --relayer-sender explicitly"
                            .to_string(),
                    )
                })?
            }
        };
        state.relay.set_evm_broadcast(relay::EvmBroadcast { client, sender });
    }

    // Pebble arc-1c5: one real RPC connection per configured
    // `--client-chain`, mirroring the hub wiring above — `--relayer-sender`
    // (when given) is the sender on every chain, else each chain's own
    // `eth_accounts()[0]` is resolved ONCE here, never re-fetched per
    // request.
    for client_chain in &config.client_chains {
        let client = hub_custodian_rpc::HubCustodianRpcClient::new(&client_chain.rpc_url)
            .map_err(|e| std::io::Error::other(format!("--client-chain {}: {e}", client_chain.chain_id)))?;
        let sender: armada_crypto::Address = match &config.relayer_sender {
            Some(addr) => addr
                .parse()
                .map_err(|e| std::io::Error::other(format!("--relayer-sender: invalid address '{addr}': {e}")))?,
            None => {
                let accounts = client.accounts().map_err(|e| {
                    std::io::Error::other(format!("--client-chain {}: eth_accounts: {e}", client_chain.chain_id))
                })?;
                *accounts.first().ok_or_else(|| {
                    std::io::Error::other(format!(
                        "--client-chain {}: eth_accounts returned no accounts; pass --relayer-sender explicitly",
                        client_chain.chain_id
                    ))
                })?
            }
        };
        state.relay.set_client_evm_broadcast(client_chain.chain_id, relay::EvmBroadcast { client, sender });
    }

    if let Some(dir) = &config.static_dir {
        state.set_static_dir(dir.clone());
    }

    let listener = TcpListener::bind(&config.listen)?;
    let local_addr = listener.local_addr()?;
    println!("BOUND_ADDR=http://{}:{}", local_addr.ip(), local_addr.port());
    use std::io::Write as _;
    std::io::stdout().flush()?;

    let shared_state = Arc::new(Mutex::new(state));
    let shutdown = Arc::new(AtomicBool::new(false));
    struct ShutdownGuard(Arc<AtomicBool>);
    impl Drop for ShutdownGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let _shutdown_guard = ShutdownGuard(Arc::clone(&shutdown));

    let poll_interval_ms = config.poll_interval_ms.unwrap_or(1000);
    if let (Some(rpc_url), true) = (&config.evm_rpc_url, poll_interval_ms > 0) {
        let poller_client = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
        let pool_addr = config
            .pool
            .as_deref()
            .map(|s| s.parse::<armada_crypto::Address>())
            .transpose()
            .map_err(|e| std::io::Error::other(format!("--pool: invalid address: {e}")))?;
        let adjudicator_addr = config
            .adjudicator
            .as_deref()
            .map(|s| s.parse::<armada_crypto::Address>())
            .transpose()
            .map_err(|e| std::io::Error::other(format!("--adjudicator: invalid address: {e}")))?;
        let poller_cfg = watcher::PollerConfig {
            chain_id: config.chain_id.unwrap_or(relay::CHAIN_ID),
            deploy_block: config.deploy_block,
            pool: pool_addr,
            adjudicator: adjudicator_addr,
        };
        let poller_state = Arc::clone(&shared_state);
        let poller_shutdown = Arc::clone(&shutdown);
        let interval = Duration::from_millis(poll_interval_ms);
        std::thread::spawn(move || {
            while !poller_shutdown.load(Ordering::Relaxed) {
                if let Err(e) = watcher::poll_evm_once(&poller_state, &db_path, &poller_client, &poller_cfg) {
                    eprintln!("armada-daemon: evm poller error: {e}");
                }
                if poller_shutdown.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(interval);
            }
        });
    }

    let socket_timeout = Some(Duration::from_secs(30));

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(stream) => stream,
            Err(_) => continue,
        };
        let _ = stream.set_read_timeout(socket_timeout);
        let _ = stream.set_write_timeout(socket_timeout);
        let state = Arc::clone(&shared_state);
        std::thread::spawn(move || {
            let request = match http::read_request(&stream) {
                Ok(request) => request,
                Err(_) => return,
            };
            let response = {
                let mut guard = match state.lock() {
                    Ok(guard) => guard,
                    // A prior connection's thread panicked mid-`handle` —
                    // the lock is poisoned but `AppState` itself is still
                    // whatever it was left as; serving the next request
                    // off it is strictly better than this (and every
                    // future) connection hanging forever.
                    Err(poisoned) => poisoned.into_inner(),
                };
                server::handle(&mut guard, &request)
            };
            let _ = http::write_response(&stream, &response);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_defaults_enable_relayer_to_false() {
        let config = parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string(), "x.sqlite3".to_string()])
            .expect("parses");
        assert_eq!(config.listen, "127.0.0.1:0");
        assert!(!config.enable_relayer);
    }

    #[test]
    fn parse_args_accepts_enable_relayer_flag() {
        let config = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--enable-relayer".to_string(),
        ])
        .expect("parses");
        assert!(config.enable_relayer);
    }

    #[test]
    fn parse_args_defaults_evm_rpc_and_hub_custodian_to_none() {
        let config = parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string(), "x.sqlite3".to_string()])
            .expect("parses");
        assert!(config.evm_rpc_url.is_none());
        assert!(config.hub_custodian.is_none());
    }

    #[test]
    fn parse_args_accepts_evm_rpc_url_and_hub_custodian_flags() {
        let config = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--evm-rpc-url".to_string(),
            "http://127.0.0.1:8545".to_string(),
            "--hub-custodian".to_string(),
            "0x5FbDB2315678afecb367f032d93F642f64180aa3".to_string(),
        ])
        .expect("parses");
        assert_eq!(config.evm_rpc_url.as_deref(), Some("http://127.0.0.1:8545"));
        assert_eq!(config.hub_custodian.as_deref(), Some("0x5FbDB2315678afecb367f032d93F642f64180aa3"));
    }

    #[test]
    fn parse_args_requires_listen_and_db() {
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string()]).is_err());
    }

    #[test]
    fn parse_args_defaults_relayer_overrides_to_none() {
        let config = parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string(), "x.sqlite3".to_string()])
            .expect("parses");
        assert!(config.chain_id.is_none());
        assert!(config.pool.is_none());
        assert!(config.adjudicator.is_none());
        assert!(config.broadcaster_address.is_none());
        assert!(config.relayer_sender.is_none());
    }

    #[test]
    fn parse_args_accepts_relayer_override_flags() {
        let config = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--chain-id".to_string(),
            "1".to_string(),
            "--pool".to_string(),
            "0x1111111111111111111111111111111111111111".to_string(),
            "--adjudicator".to_string(),
            "0x2222222222222222222222222222222222222222".to_string(),
            "--broadcaster-address".to_string(),
            "0zkbroadcaster".to_string(),
            "--relayer-sender".to_string(),
            "0x3333333333333333333333333333333333333333".to_string(),
        ])
        .expect("parses");
        assert_eq!(config.chain_id, Some(1));
        assert_eq!(config.pool.as_deref(), Some("0x1111111111111111111111111111111111111111"));
        assert_eq!(config.adjudicator.as_deref(), Some("0x2222222222222222222222222222222222222222"));
        assert_eq!(config.broadcaster_address.as_deref(), Some("0zkbroadcaster"));
        assert_eq!(config.relayer_sender.as_deref(), Some("0x3333333333333333333333333333333333333333"));
    }

    #[test]
    fn parse_args_rejects_a_non_numeric_chain_id() {
        assert!(parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--chain-id".to_string(),
            "not-a-number".to_string(),
        ])
        .is_err());
    }

    #[test]
    fn parse_args_accepts_and_validates_poller_flags() {
        let defaults = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
        ])
        .expect("parses defaults");
        assert!(defaults.poll_interval_ms.is_none());
        assert_eq!(defaults.deploy_block, 0);

        let configured = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--poll-interval-ms".to_string(),
            "0".to_string(),
            "--deploy-block".to_string(),
            "42".to_string(),
        ])
        .expect("parses poller flags");
        assert_eq!(configured.poll_interval_ms, Some(0));
        assert_eq!(configured.deploy_block, 42);

        assert!(parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--poll-interval-ms".to_string(),
            "abc".to_string(),
        ])
        .is_err());
        assert!(parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--deploy-block".to_string(),
            "xyz".to_string(),
        ])
        .is_err());
    }
}
