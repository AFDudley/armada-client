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

pub mod cctp;
pub mod channels;
pub mod checkpoint_abi;
pub mod dto;
pub mod executor;
pub mod http;
pub mod hub_custodian_rpc;
pub mod hub_option2;
pub mod hub_vault;
pub mod json;
pub mod metalex;
pub mod metalex_cyberraise;
pub mod metalex_funding;
pub mod metalex_nitro;
pub mod nitro_abi;
pub mod nitro_peer;
pub mod option2_swap;
pub mod pool_wallet;
pub mod poseidon;
pub mod poseidon_t3;
pub mod raw_tx;
pub mod relay;
pub mod routes;
pub mod server;
pub mod store;
pub mod transact_abi;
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

use armada_crypto::{Address, Zeroizing, B256};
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
    /// Backward-compatible default: `None` (those routes answer `404`).
    /// `None` together with `enable_relayer` is a HARD startup error
    /// (`parse_args` below) — pebble arc-994: `--enable-relayer`
    /// unconditionally requires a real `--evm-rpc-url` at CLI startup, no
    /// opt-in bypass. Pebble arc-ccc: a real daemon silently serving
    /// synthetic tx hashes because an operator forgot `--evm-rpc-url` is
    /// the bug this closes.
    pub evm_rpc_url: Option<String>,
    /// Optional deployed `HubCustodian` contract address the
    /// `/hub-custodian/*` routes act against. Required together with
    /// `evm_rpc_url` for those routes to be live.
    pub hub_custodian: Option<Address>,
    /// Optional directory to serve as a static SPA (requirement 3):
    /// backward-compatible default `None` (every non-API `GET`/`HEAD`
    /// stays `404` — see `server.rs::handle`'s catch-all).
    pub static_dir: Option<PathBuf>,
    /// Pebble arc-28e: the relayer's configured chain id. `None` falls
    /// back to `relay::CHAIN_ID` (31337), the historical hardcoded value.
    pub chain_id: Option<u64>,
    /// Pebble arc-28e: override for the relayer's allowed pool target.
    /// `None` falls back to `relay::POOL`. Parsed into `Address` ONCE,
    /// here at the CLI boundary (pebble arc-ccc).
    pub pool: Option<Address>,
    /// Pebble arc-28e: override for the relayer's allowed adjudicator
    /// target. `None` falls back to `relay::ADJUDICATOR`.
    pub adjudicator: Option<Address>,
    /// Pebble arc-28e: override for `/fees`'
    /// `broadcasterShieldedAddress`/`broadcasterRailgunAddress`/
    /// `broadcaster_railgun_address`. `None` falls back to
    /// `relay::DEFAULT_BROADCASTER_ADDRESS`.
    pub broadcaster_address: Option<String>,
    /// Pebble arc-ccc (AC-003/AC-004): override for the USDC fee token
    /// address the relayer's real calldata fee verification matches
    /// against. `None` falls back to `relay::DEFAULT_USDC_ADDRESS`.
    pub usdc_address: Option<Address>,
    /// Pebble arc-ccc (AC-003/AC-004): override for the relayer's own
    /// npk identity the real calldata fee verification matches a
    /// decoded fee output against. `None` falls back to
    /// `RelayConfig::default().relayer_npk`.
    pub relayer_npk: Option<B256>,
    /// Pebble arc-7da (requirement 2): override for the relayer's own
    /// master public key — `relay::verify_gasless_fee_note` derives
    /// `expected_npk = poseidon2(relayer_mpk, feeShieldRandom)` from
    /// this. `None` falls back to `RelayConfig::default().relayer_mpk`.
    pub relayer_mpk: Option<B256>,
    /// Pebble arc-28e: the EVM sender address for the relayer's real
    /// `eth_sendTransaction` calls when `evm_rpc_url` is configured.
    /// `None` means fetch `eth_accounts()[0]` from the RPC ONCE at
    pub relayer_sender: Option<Address>,
    /// Pebble arc-dc6 follow-up: `--checkpoint-signer <0xPRIVATEKEY>` —
    /// a raw secp256k1 private key hex. When configured, the
    /// watchtower signs its own real `checkpoint()` transaction
    /// locally and broadcasts it via `eth_sendRawTransaction`
    /// (`raw_tx.rs`'s own doc comment), the only broadcast path a real
    /// PoS `geth` node with no unlocked accounts accepts. `None`
    /// preserves the historical `eth_sendTransaction` path via
    /// `--relayer-sender`/`eth_accounts()[0]` unchanged (every anvil
    /// test in this crate's `tests/` directory, whose dev accounts are
    /// pre-unlocked, keeps using that path).
    pub checkpoint_signer: Option<String>,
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
    pub gasless_wrapper: Option<Address>,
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
    pub metalex_targets: Vec<Address>,
    /// Pebble arc-dc6 (AC-006/AC-008): zero or more repeatable
    /// `--cctp-message-transmitter <chainId>=<0xaddr>` flags — each
    /// names a real `MessageTransmitter.sol` deployment on an already-
    /// configured chain (the hub, or one of `client_chains`) for
    /// `cctp::poll_cctp_chain_once` to watch. Empty means the CCTP
    /// observer never starts (no behavior change for a daemon that never
    /// passes this flag).
    pub cctp_message_transmitters: Vec<(u64, Address)>,
    /// W7 consolidation: a raw `0x`-prefixed secp256k1 private key hex —
    /// when configured, wires a real `executor::LiveEvmExecutor` (`POST
    /// /action` broadcasts real on-chain transactions instead of staying
    /// in pure state-machine mode) AND a real `nitro_peer::NitroPeerManager`
    /// identity (every `/channels/*` route). `None` (the default) leaves
    /// both disabled.
    pub wallet_signer: Option<String>,
    /// W7 consolidation: an `armada-circuits` release directory — when
    /// configured, wires a real `armada_prover::NativeGroth16Prover`
    /// (`POST /prover/prove`). `None` (the default) leaves it `404`.
    pub circuits_dir: Option<PathBuf>,
    /// W8: optional deployed `ConsensusApp` address — wired into
    /// `executor::DeployedContracts.consensus_app` (`None` falls back to
    /// `Address::ZERO`, matching the historical placeholder: no
    /// `ClientEffect` targets this contract directly today) AND reported
    /// verbatim by `GET /config` regardless of whether `--evm-rpc-url` is
    /// configured at all. Rejected at parse time if it is the zero
    /// address — a real deployment address is never actually zero.
    pub consensus_app: Option<Address>,
    /// H1: optional comma-separated paths to 2+ `frost-signer`-format JSON
    /// share files (`{"key_package":"0x..."}`, e.g. `/env/share-1,/env/share-2`).
    /// Requires `--hub-custodian <address>` (fail-closed CLI error otherwise).
    /// When set, wires `NitroPeerManager::new_hub_custodian_frost` as the
    /// daemon's peer identity (`PeerSigner::HubCustodianFrost`), verifying the
    /// loaded shares' group public key against live on-chain
    /// `HubCustodianSol.groupKeyX()`/`groupKeyY()` at startup when
    /// `--evm-rpc-url` is also configured.
    pub frost_shares: Option<Vec<PathBuf>>,
    /// Wave B1 (ADR-0017 Option 2, AC-040..AC-043): the deployed Aave v3
    /// `StataToken` (`waUSDC`) ERC-4626 vault address. Together with
    /// `--hub-custodian`/`--evm-rpc-url`/`--wallet-signer`/`--frost-shares`,
    /// wires a real `hub_option2::HubVaultRuntime` (`GET /hub/inventory`,
    /// `POST /hub/vault/{wrap,redeem,shield-wausdc}`, `POST /hub/swap/*`).
    /// `None` (the default) leaves `capabilities.hub_vault: false` and every
    /// `/hub/*` route `404`. Rejected at parse time if it is the zero
    /// address — a real deployment address is never actually zero.
    pub wa_usdc: Option<Address>,
    /// Worker W10-2 (hub self-funding): the Hub's own peer daemon HTTP
    /// base URL (e.g. `http://127.0.0.1:8081`) — reported verbatim by
    /// `GET /config`'s own `hub_peer_url` so a browser client auto-
    /// populates its `hubPeerUrl` with zero manual pasting. `None` (the
    /// default) when the flag is absent.
    pub hub_peer_url: Option<String>,
}

#[derive(Debug)]
pub struct CliError(pub String);

fn parse_address_flag(flag: &str, value: &str) -> Result<Address, CliError> {
    value.parse().map_err(|e| CliError(format!("{flag}: invalid address '{value}': {e}")))
}

/// Parse `armada-daemon`'s CLI flags: `--listen <host:port>`, `--db <path>`,
/// the optional `--enable-relayer` (AC-009: absent means disabled), the
/// optional `--evm-rpc-url <url>` / `--hub-custodian <address>` pair
/// (pebble arc-a67: absent means the `/hub-custodian/*` routes answer
/// `404`), the optional `--static-dir <path>` (requirement 3: absent
/// means every non-API `GET`/`HEAD` stays `404`), (pebble arc-28e) the
/// optional `--chain-id <u64>` / `--pool <0xaddr>` / `--adjudicator
/// <0xaddr>` / `--broadcaster-address <0xaddr>` / `--relayer-sender
/// <0xaddr>` relayer overrides (absent means the historical hardcoded
/// defaults — see `relay::RelayConfig::default`), and (pebble arc-ccc)
/// `--usdc-address <0xaddr>` / `--relayer-npk <0x32-byte>` — every new
/// flag here is backward-compatible with every existing CLI invocation.
/// Every address-
/// or npk-shaped flag is parsed into its typed `armada_crypto::Address`/
/// `B256` HERE, once, at the CLI boundary — never re-parsed from a
/// `String` later.
pub fn parse_args(args: &[String]) -> Result<Config, CliError> {
    let mut listen: Option<String> = None;
    let mut db: Option<PathBuf> = None;
    let mut enable_relayer = false;
    let mut evm_rpc_url: Option<String> = None;
    let mut hub_custodian: Option<Address> = None;
    let mut static_dir: Option<PathBuf> = None;
    let mut chain_id: Option<u64> = None;
    let mut pool: Option<Address> = None;
    let mut adjudicator: Option<Address> = None;
    let mut broadcaster_address: Option<String> = None;
    let mut usdc_address: Option<Address> = None;
    let mut relayer_npk: Option<B256> = None;
    let mut relayer_mpk: Option<B256> = None;
    let mut relayer_sender: Option<Address> = None;
    let mut checkpoint_signer: Option<String> = None;
    let mut poll_interval_ms: Option<u64> = None;
    let mut deploy_block: u64 = 0;
    let mut gasless_wrapper: Option<Address> = None;
    let mut client_chains: Vec<relay::ClientChainConfig> = Vec::new();
    let mut metalex_targets: Vec<Address> = Vec::new();
    let mut cctp_message_transmitters: Vec<(u64, Address)> = Vec::new();
    let mut wallet_signer: Option<String> = None;
    let mut circuits_dir: Option<PathBuf> = None;
    let mut consensus_app: Option<Address> = None;
    let mut frost_shares: Option<Vec<PathBuf>> = None;
    let mut wa_usdc: Option<Address> = None;
    let mut hub_peer_url: Option<String> = None;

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
                hub_custodian = Some(parse_address_flag("--hub-custodian", value)?);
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
                pool = Some(parse_address_flag("--pool", value)?);
                i += 2;
            }
            "--adjudicator" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--adjudicator requires a value".to_string()))?;
                adjudicator = Some(parse_address_flag("--adjudicator", value)?);
                i += 2;
            }
            "--broadcaster-address" => {
                let value =
                    args.get(i + 1).ok_or_else(|| CliError("--broadcaster-address requires a value".to_string()))?;
                broadcaster_address = Some(value.clone());
                i += 2;
            }
            "--usdc-address" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--usdc-address requires a value".to_string()))?;
                usdc_address = Some(parse_address_flag("--usdc-address", value)?);
                i += 2;
            }
            "--relayer-npk" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--relayer-npk requires a value".to_string()))?;
                relayer_npk =
                    Some(value.parse().map_err(|e| CliError(format!("--relayer-npk: invalid 32-byte hex '{value}': {e}")))?);
                i += 2;
            }
            "--relayer-mpk" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--relayer-mpk requires a value".to_string()))?;
                relayer_mpk =
                    Some(value.parse().map_err(|e| CliError(format!("--relayer-mpk: invalid 32-byte hex '{value}': {e}")))?);
                i += 2;
            }
            "--relayer-sender" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--relayer-sender requires a value".to_string()))?;
                relayer_sender = Some(parse_address_flag("--relayer-sender", value)?);
                i += 2;
            }
            "--checkpoint-signer" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--checkpoint-signer requires a value".to_string()))?;
                checkpoint_signer = Some(value.clone());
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
                gasless_wrapper = Some(parse_address_flag("--gasless-wrapper", value)?);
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
                    pool: parse_address_flag("--client-chain (pool)", pool_addr)?,
                    gasless_wrapper_client: parse_address_flag("--client-chain (gaslessWrapperClient)", gasless_wrapper_client)?,
                });
                i += 2;
            }
            "--metalex-target" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--metalex-target requires a value".to_string()))?;
                metalex_targets.push(parse_address_flag("--metalex-target", value)?);
                i += 2;
            }
            "--cctp-message-transmitter" => {
                let value =
                    args.get(i + 1).ok_or_else(|| CliError("--cctp-message-transmitter requires a value".to_string()))?;
                let (chain_id_str, addr_str) = value.split_once('=').ok_or_else(|| {
                    CliError(format!("--cctp-message-transmitter: expected '<chainId>=<0xaddr>', got '{value}'"))
                })?;
                let cctp_chain_id = chain_id_str
                    .parse::<u64>()
                    .map_err(|e| CliError(format!("--cctp-message-transmitter: invalid chainId '{chain_id_str}': {e}")))?;
                cctp_message_transmitters.push((cctp_chain_id, parse_address_flag("--cctp-message-transmitter", addr_str)?));
                i += 2;
            }
            "--wallet-signer" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--wallet-signer requires a value".to_string()))?;
                wallet_signer = Some(value.clone());
                i += 2;
            }
            "--circuits-dir" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--circuits-dir requires a value".to_string()))?;
                circuits_dir = Some(PathBuf::from(value));
                i += 2;
            }
            "--consensus-app" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--consensus-app requires a value".to_string()))?;
                let addr = parse_address_flag("--consensus-app", value)?;
                if addr == Address::ZERO {
                    return Err(CliError("--consensus-app: must not be the zero address".to_string()));
                }
                consensus_app = Some(addr);
                i += 2;
            }
            "--frost-shares" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--frost-shares requires a value".to_string()))?;
                let paths: Vec<PathBuf> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                if paths.len() < 2 {
                    return Err(CliError(
                        "--frost-shares requires at least 2 comma-separated share file paths (e.g. share-1,share-2)"
                            .to_string(),
                    ));
                }
                frost_shares = Some(paths);
                i += 2;
            }
            "--wa-usdc" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--wa-usdc requires a value".to_string()))?;
                let addr = parse_address_flag("--wa-usdc", value)?;
                if addr == Address::ZERO {
                    return Err(CliError("--wa-usdc: must not be the zero address".to_string()));
                }
                wa_usdc = Some(addr);
                i += 2;
            }
            "--hub-peer-url" => {
                let value = args.get(i + 1).ok_or_else(|| CliError("--hub-peer-url requires a value".to_string()))?;
                hub_peer_url = Some(value.clone());
                i += 2;
            }
            other => return Err(CliError(format!("unknown flag '{other}'"))),
        }
    }

    // Pebble arc-ccc/arc-994: `--enable-relayer` without a real
    // `--evm-rpc-url` used to silently serve synthetic tx hashes forever
    // — a real production invocation that forgot the flag never found
    // out. Fail fast, before the listener ever binds, unconditionally:
    // there is no opt-in bypass (the deleted `--allow-offline-relayer`)
    // for a real CLI-started daemon.
    if enable_relayer && evm_rpc_url.is_none() {
        return Err(CliError("--enable-relayer requires --evm-rpc-url (a real daemon must broadcast against a real chain)".to_string()));
    }

    if frost_shares.is_some() && hub_custodian.is_none() {
        return Err(CliError(
            "--frost-shares requires --hub-custodian <address> (the deployed HubCustodianSol participant identity)"
                .to_string(),
        ));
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
        usdc_address,
        relayer_npk,
        relayer_mpk,
        relayer_sender,
        checkpoint_signer,
        poll_interval_ms,
        deploy_block,
        gasless_wrapper,
        client_chains,
        metalex_targets,
        cctp_message_transmitters,
        wallet_signer,
        circuits_dir,
        consensus_app,
        frost_shares,
        wa_usdc,
        hub_peer_url,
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

    let hub_custodian_onchain_group_key =
        if let (Some(rpc_url), Some(custodian)) = (&config.evm_rpc_url, config.hub_custodian) {
            let client = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
                .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
            let onchain_key = match (client.group_key_x(custodian), client.group_key_y(custodian)) {
                (Ok(gx), Ok(gy)) => Some((gx, gy)),
                (Err(e), _) | (_, Err(e)) => {
                    if config.frost_shares.is_some() {
                        return Err(std::io::Error::other(format!(
                            "--frost-shares: failed to query live HubCustodian({custodian}) group key: {e}"
                        )));
                    }
                    None
                }
            };
            state.set_hub_custodian(server::HubCustodianConfig { client, custodian });
            onchain_key
        } else {
            None
        };

    let relay_defaults = relay::RelayConfig::default();
    let chain_id = config.chain_id.unwrap_or(relay_defaults.chain_id);
    state.relay.configure(relay::RelayConfig {
        chain_id,
        pool: config.pool.unwrap_or(relay_defaults.pool),
        adjudicator: config.adjudicator.unwrap_or(relay_defaults.adjudicator),
        broadcaster_address: config.broadcaster_address.unwrap_or(relay_defaults.broadcaster_address),
        usdc: config.usdc_address.unwrap_or(relay_defaults.usdc),
        relayer_npk: config.relayer_npk.unwrap_or(relay_defaults.relayer_npk),
        relayer_mpk: config.relayer_mpk.unwrap_or(relay_defaults.relayer_mpk),
        gasless_wrapper: config.gasless_wrapper,
        client_chains: config.client_chains.clone(),
        metalex_targets: if config.metalex_targets.is_empty() { relay_defaults.metalex_targets } else { config.metalex_targets },
    });

    // W8: `GET /config` reports every configured contract address
    // regardless of whether `--evm-rpc-url` is configured at all.
    state.set_config_contracts(server::ConfigContracts {
        chain_id,
        usdc: Some(config.usdc_address.unwrap_or(relay_defaults.usdc)),
        pool: Some(config.pool.unwrap_or(relay_defaults.pool)),
        adjudicator: Some(config.adjudicator.unwrap_or(relay_defaults.adjudicator)),
        hub_custodian: config.hub_custodian,
        consensus_app: config.consensus_app,
        wa_usdc: config.wa_usdc,
        hub_peer_url: config.hub_peer_url.clone(),
        rpc_url: config.evm_rpc_url.clone(),
    });

    if let Some(rpc_url) = &config.evm_rpc_url {
        let client = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
        let sender: armada_crypto::Address = match config.relayer_sender {
            Some(addr) => addr,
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
        state.relay.set_evm_broadcast(chain_id, client, sender);
    }

    // Pebble arc-1c5: one real RPC connection per configured
    // `--client-chain`, mirroring the hub wiring above — `--relayer-sender`
    // (when given) is the sender on every chain, else each chain's own
    // `eth_accounts()[0]` is resolved ONCE here, never re-fetched per
    // request.
    for client_chain in &config.client_chains {
        let client = hub_custodian_rpc::HubCustodianRpcClient::new(&client_chain.rpc_url)
            .map_err(|e| std::io::Error::other(format!("--client-chain {}: {e}", client_chain.chain_id)))?;
        let sender: armada_crypto::Address = match config.relayer_sender {
            Some(addr) => addr,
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
        state.relay.set_evm_broadcast(client_chain.chain_id, client, sender);
    }

    if let Some(dir) = &config.static_dir {
        state.set_static_dir(dir.clone());
    }

    // W7 consolidation: `--wallet-signer <hex-privkey>` wires this node's
    // real on-chain broadcast identity (`executor::LiveEvmExecutor`, only
    // when `--evm-rpc-url` is also configured — `POST /action` otherwise
    // stays in its historical pure state-machine mode) AND its real Nitro
    // P2P co-signing identity (`nitro_peer::NitroPeerManager`, every
    // `/channels/*` route). Both share the same raw key material, parsed
    // independently here: `raw_tx::LocalSigner` never exposes its own key
    // bytes once constructed (see its own doc comment), so this is the
    // one place both consumers are built from the same `--wallet-signer`
    // string.
    if let Some(wallet_signer_hex) = &config.wallet_signer {
        if let Some(rpc_url) = &config.evm_rpc_url {
            let signer = raw_tx::LocalSigner::from_private_key_hex(wallet_signer_hex)
                .map_err(|e| std::io::Error::other(format!("--wallet-signer: {e}")))?;
            let contracts = executor::DeployedContracts {
                usdc: config.usdc_address.unwrap_or(relay_defaults.usdc),
                pool: config.pool.unwrap_or(relay_defaults.pool),
                adjudicator: config.adjudicator.unwrap_or(relay_defaults.adjudicator),
                hub_custodian: config.hub_custodian.unwrap_or(Address::ZERO),
                // Not a target of any of the five `ClientEffect::Submit*`
                // variants `execute_and_commit_action` routes (see
                // `executor.rs`'s own `DeployedContracts` doc comment) —
                // wired from `--consensus-app` when configured (`GET
                // /config`'s own `consensus_app` field, distinct from this
                // executor-internal copy), `Address::ZERO` otherwise.
                consensus_app: config.consensus_app.unwrap_or(Address::ZERO),
            };
            let mut executor = executor::LiveEvmExecutor::new(rpc_url, signer, chain_id, contracts, db_path.clone())
                .map_err(|e| std::io::Error::other(format!("--wallet-signer: {e}")))?;
            // Worker W10-2 (hub self-funding): wires `POST /wallet/
            // redeem-wausdc` when `--wa-usdc` is also configured — the
            // live EOA daemon's own real ERC-4626 `waUSDC.redeem()`,
            // distinct from the Hub's own FROST-signed vault actions.
            if let Some(wa_usdc) = config.wa_usdc {
                executor = executor.with_wa_usdc(wa_usdc);
            }
            state.set_executor(executor);
        }

        let digits = wallet_signer_hex
            .strip_prefix("0x")
            .ok_or_else(|| std::io::Error::other("--wallet-signer: private key must start with 0x".to_string()))?;
        let key_bytes = armada_crypto::hex::decode(digits)
            .map_err(|e| std::io::Error::other(format!("--wallet-signer: private key is not valid hex: {e}")))?;
        let key_material: [u8; 32] = key_bytes.try_into().map_err(|b: Vec<u8>| {
            std::io::Error::other(format!("--wallet-signer: private key must be 32 bytes, got {}", b.len()))
        })?;
        if config.frost_shares.is_none() {
            let mut nitro_peer = nitro_peer::NitroPeerManager::new(db_path.clone(), Zeroizing::new(key_material))
                .map_err(|e| std::io::Error::other(format!("--wallet-signer: {e}")))?;
            if let (Some(custodian), Some((gx, gy))) = (config.hub_custodian, hub_custodian_onchain_group_key) {
                nitro_peer.set_trusted_frost_custodian(custodian, gx, gy);
            }
            state.set_nitro_peer(nitro_peer);
        }
    }

    // H1: `--frost-shares <p1>,<p2>` wires a real 2-of-3 FROST `HubCustodianSol`
    // Nitro peer identity (`PeerSigner::HubCustodianFrost`). Verifies the loaded
    // shares' group key against live on-chain `HubCustodianSol.groupKeyX()` /
    // `groupKeyY()` when `--evm-rpc-url` is configured — fail closed on mismatch.
    // `shared_frost_group` is the SAME `Arc<FrostGroup>` H2 (below) reuses for
    // `hub_option2::HubVaultRuntime` — never a second, independently
    // deserialized copy of the loaded key material.
    let mut shared_frost_group: Option<Arc<armada_crypto::FrostGroup>> = None;
    if let Some(share_paths) = &config.frost_shares {
        let custodian = config.hub_custodian.ok_or_else(|| {
            std::io::Error::other("--frost-shares requires --hub-custodian <address>".to_string())
        })?;
        #[derive(serde::Deserialize)]
        struct FrostShareFile {
            key_package: String,
        }
        let mut packages = Vec::with_capacity(share_paths.len());
        for path in share_paths {
            let raw = std::fs::read_to_string(path).map_err(|e| {
                std::io::Error::other(format!("--frost-shares: failed to read '{}': {e}", path.display()))
            })?;
            let share: FrostShareFile = serde_json::from_str(&raw).map_err(|e| {
                std::io::Error::other(format!("--frost-shares: invalid share JSON '{}': {e}", path.display()))
            })?;
            packages.push(share.key_package);
        }
        let pkg_refs: Vec<&str> = packages.iter().map(String::as_str).collect();
        let frost_group = armada_crypto::FrostGroup::from_serialized_key_packages(&pkg_refs)
            .map_err(|e| std::io::Error::other(format!("--frost-shares: {e}")))?;
        if let Some((onchain_x, onchain_y)) = hub_custodian_onchain_group_key {
            if frost_group.group_key() != (onchain_x, onchain_y) {
                return Err(std::io::Error::other(format!(
                    "--frost-shares: loaded FROST group key (0x{:x}, 0x{:x}) does not match live HubCustodian({custodian}) on-chain group key (0x{:x}, 0x{:x})",
                    frost_group.group_key_x, frost_group.group_key_y, onchain_x, onchain_y
                )));
            }
        }
        let frost_group = Arc::new(frost_group);
        let nitro_peer = nitro_peer::NitroPeerManager::new_hub_custodian_frost(
            db_path.clone(),
            custodian,
            Arc::clone(&frost_group),
        )
        .map_err(|e| std::io::Error::other(format!("--frost-shares: {e}")))?;
        state.set_nitro_peer(nitro_peer);
        shared_frost_group = Some(frost_group);
    }

    // H2 (Wave B1, ADR-0017 Option 2, AC-040..AC-043): `--wa-usdc` together
    // with `--hub-custodian`, `--evm-rpc-url`, `--wallet-signer` (the
    // vault's own real on-chain gas broadcaster), and `--frost-shares`
    // (reusing the SAME `Arc<FrostGroup>` `PeerSigner::HubCustodianFrost`
    // just loaded above) wires a real `hub_option2::HubVaultRuntime` — the
    // sole real on-chain driver of ADR-0017 Option 2's `waUSDC` wrap/
    // redeem/shield vault actions. Any prerequisite absent leaves
    // `capabilities.hub_vault: false` and every `/hub/*` route `404` — the
    // same absent-means-disabled convention every other optional subsystem
    // in this function already follows.
    if let (Some(wa_usdc), Some(custodian), Some(rpc_url), Some(wallet_signer_hex), Some(frost_group)) = (
        config.wa_usdc,
        config.hub_custodian,
        &config.evm_rpc_url,
        &config.wallet_signer,
        &shared_frost_group,
    ) {
        let broadcaster = raw_tx::LocalSigner::from_private_key_hex(wallet_signer_hex)
            .map_err(|e| std::io::Error::other(format!("--wallet-signer (hub vault): {e}")))?;
        let rpc = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url (hub vault): {e}")))?;
        let resolved_usdc = config.usdc_address.unwrap_or(relay_defaults.usdc);
        let vault = hub_vault::HubVaultClient {
            rpc,
            chain_id,
            custodian,
            usdc: resolved_usdc,
            wa_usdc,
            pool: config.pool.unwrap_or(relay_defaults.pool),
        };
        let allow_list =
            option2_swap::Option2AssetAllowList { usdc: resolved_usdc, wa_usdc, weth: None, wst_eth: None };
        state.set_hub_vault(hub_option2::HubVaultRuntime {
            vault,
            broadcaster,
            frost_group: Arc::clone(frost_group),
            allow_list,
            // Worker W10-2 (hub self-funding): the SAME resolved
            // adjudicator address `GET /config`'s own
            // `contracts.adjudicator` reports — `POST /hub/vault/
            // deposit-wausdc`'s one broadcast target.
            adjudicator: config.adjudicator.unwrap_or(relay_defaults.adjudicator),
        });
    }

    // W7 consolidation: `--circuits-dir <path>` wires a real
    // `armada_prover::NativeGroth16Prover` (`POST /prover/prove`).
    if let Some(dir) = &config.circuits_dir {
        let prover = armada_prover::NativeGroth16Prover::from_release_dir(dir)
            .map_err(|e| std::io::Error::other(format!("--circuits-dir: {e}")))?;
        state.set_prover(prover);
    }

    // W7 consolidation: `--pool <0xaddr>` together with `--evm-rpc-url`
    // wires a real `pool_wallet::PoolScanner` (`GET /pool/status`,
    // `POST /pool/sync`) against its own dedicated RPC connection.
    if let (Some(pool_addr), Some(rpc_url)) = (config.pool, &config.evm_rpc_url) {
        let scanner = pool_wallet::PoolScanner::open(&db_path, chain_id, pool_addr)
            .map_err(|e| std::io::Error::other(format!("--pool: {e}")))?;
        let rpc = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
        state.set_pool_wallet(server::PoolWalletState { scanner, rpc, pool: pool_addr });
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
    if poll_interval_ms > 0 {
        let interval = Duration::from_millis(poll_interval_ms);

        // Hub chain poller: pool + adjudicator (ChallengeRegistered ->
        // autonomous watchtower checkpoint).
        if let Some(rpc_url) = &config.evm_rpc_url {
            let poller_client = hub_custodian_rpc::HubCustodianRpcClient::new(rpc_url)
                .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: {e}")))?;
            // Pebble arc-dc6 follow-up: the watchtower's own local
            // secp256k1 checkpoint signer (`--checkpoint-signer`) — see
            // `raw_tx.rs`'s own doc comment and `Config::checkpoint_signer`'s.
            let checkpoint_signer = match &config.checkpoint_signer {
                Some(hex_key) => Some(Arc::new(
                    raw_tx::LocalSigner::from_private_key_hex(hex_key)
                        .map_err(|e| std::io::Error::other(format!("--checkpoint-signer: {e}")))?,
                )),
                None => None,
            };
            // Pebble arc-dc6 (AC-006/AC-008): the watchtower's own
            // checkpoint-broadcast sender — same resolution as the
            // relayer's own sender above (`--relayer-sender` or this
            // chain's own `eth_accounts()[0]`), resolved ONCE here (never
            // re-fetched per `SubmitCheckpoint` effect). Only wired when
            // `--adjudicator` is actually configured: with no adjudicator
            // target there is nothing to scan for `ChallengeRegistered`
            // at all, so a sender with nothing to broadcast to would be
            // dead configuration.
            let checkpoint_sender = match config.adjudicator {
                None => None,
                Some(_) => Some(match config.relayer_sender {
                    Some(addr) => addr,
                    None => {
                        let accounts = poller_client
                            .accounts()
                            .map_err(|e| std::io::Error::other(format!("--evm-rpc-url: eth_accounts: {e}")))?;
                        *accounts.first().ok_or_else(|| {
                            std::io::Error::other(
                                "--evm-rpc-url: eth_accounts returned no accounts; pass --relayer-sender explicitly"
                                    .to_string(),
                            )
                        })?
                    }
                }),
            };
            let poller_cfg = watcher::PollerConfig {
                chain_id,
                deploy_block: config.deploy_block,
                pool: config.pool,
                adjudicator: config.adjudicator,
                checkpoint_sender,
                checkpoint_signer,
            };
            if config.pool.is_some() || config.adjudicator.is_some() {
                spawn_evm_poller(
                    Arc::clone(&shared_state),
                    db_path.clone(),
                    rpc_url.clone(),
                    poller_client,
                    poller_cfg,
                    interval,
                    Arc::clone(&shutdown),
                );
            }
        }

        // Pebble arc-7fe: one poller per configured `--client-chain`,
        // polling that chain's own pool target alongside the hub —
        // ChallengeRegistered/watchtower checkpoints are a hub-only
        // concept, so client-chain pollers carry no `adjudicator` target —
        // and recording its own `chain_sync` height, never conflated with
        // the hub's.
        for client_chain in &config.client_chains {
            let poller_client = hub_custodian_rpc::HubCustodianRpcClient::new(&client_chain.rpc_url)
                .map_err(|e| std::io::Error::other(format!("--client-chain {}: {e}", client_chain.chain_id)))?;
            let poller_cfg = watcher::PollerConfig {
                chain_id: client_chain.chain_id,
                deploy_block: config.deploy_block,
                pool: Some(client_chain.pool),
                adjudicator: None,
                checkpoint_sender: None,
                checkpoint_signer: None,
            };
            spawn_evm_poller(
                Arc::clone(&shared_state),
                db_path.clone(),
                client_chain.rpc_url.clone(),
                poller_client,
                poller_cfg,
                interval,
                Arc::clone(&shutdown),
            );
        }

        // Pebble arc-dc6 (AC-006/AC-008): the real CCTP log observer —
        // one background thread watching every configured
        // `--cctp-message-transmitter`, reusing the ALREADY-WIRED RPC
        // connection for its chain (the hub's `--evm-rpc-url`, or a
        // configured `--client-chain`'s own `rpc_url`) rather than
        // opening a second one. A `--cctp-message-transmitter` naming a
        // chain id that is neither the hub nor a configured
        // `--client-chain` is a hard startup error — fail fast, the same
        // way a misconfigured `--chain-id`/`--client-chain` pairing fails
        // fast elsewhere in this function, never a silently-ignored flag.
        if !config.cctp_message_transmitters.is_empty() {
            let mut cctp_targets = Vec::with_capacity(config.cctp_message_transmitters.len());
            for (cctp_chain_id, transmitter) in &config.cctp_message_transmitters {
                let rpc_url = if *cctp_chain_id == chain_id {
                    config.evm_rpc_url.clone().ok_or_else(|| {
                        std::io::Error::other(format!(
                            "--cctp-message-transmitter {cctp_chain_id}: hub chain has no --evm-rpc-url configured"
                        ))
                    })?
                } else if let Some(cc) = config.client_chains.iter().find(|c| c.chain_id == *cctp_chain_id) {
                    cc.rpc_url.clone()
                } else {
                    return Err(std::io::Error::other(format!(
                        "--cctp-message-transmitter {cctp_chain_id}: chain id is neither the hub nor a configured --client-chain"
                    )));
                };
                let client = hub_custodian_rpc::HubCustodianRpcClient::new(&rpc_url)
                    .map_err(|e| std::io::Error::other(format!("--cctp-message-transmitter {cctp_chain_id}: {e}")))?;
                cctp_targets.push((*cctp_chain_id, *transmitter, client));
            }
            spawn_cctp_observer(Arc::clone(&shared_state), cctp_targets, interval, Arc::clone(&shutdown));
        }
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
            // Pebble arc-ccc (requirement 6): `POST /relay` is the one
            // route that must never hold the shared `Arc<Mutex<AppState>>`
            // across a blocking JSON-RPC round trip — `relay::relay_live`
            // manages its own (brief, twice-acquired) locking instead of
            // going through `server::handle`'s single-lock-for-the-whole-
            // call model. W8 adds two more such routes: `POST /action`
            // (when a real `LiveEvmExecutor` broadcasts) and
            // `POST /prover/prove` (real Circom witness + Groth16 proving)
            // — `executor::execute_action_live_unlocked`/
            // `server::prover_prove_unlocked` apply the exact same
            // brief-lock/unlocked-work/brief-relock pattern. Every other
            // route (including `/relay/metalex`, `/status`, and `/health`)
            // is unaffected: those either never reach a live chain's RPC
            // peer during normal operation or (this daemon's own
            // documented scope) are not the specific contention these
            // routes name. Wave B1 adds the three ADR-0017 Option 2 vault
            // actions that broadcast a real FROST-signed
            // `HubCustodianSol.execute()` and wait for a real mined
            // receipt (`POST /hub/vault/wrap`/`redeem`/`shield-wausdc`) —
            // `hub_option2::vault_*_unlocked` apply the exact same
            // brief-lock/unlocked-work/brief-relock pattern. Worker W10-2
            // (hub self-funding) adds two more: `POST /hub/vault/
            // deposit-wausdc` (the Hub's own plain `depositFromNote()`
            // broadcast) and `POST /wallet/redeem-wausdc` (a live EOA
            // daemon's own real ERC-4626 `waUSDC.redeem()`) —
            // `hub_option2::vault_deposit_wausdc_unlocked`/
            // `executor::wallet_redeem_wausdc_unlocked` apply the same
            // pattern again.
            let response = if request.method == "POST" && request.path == "/relay" {
                relay::relay_live(&state, &request.body)
            } else if request.method == "POST" && request.path == "/prover/prove" {
                server::prover_prove_unlocked(&state, &request.body)
            } else if request.method == "POST" && request.path == "/action" {
                executor::execute_action_live_unlocked(&state, &request.body)
            } else if request.method == "POST" && request.path == "/hub/vault/wrap" {
                hub_option2::vault_wrap_unlocked(&state, &request.body)
            } else if request.method == "POST" && request.path == "/hub/vault/redeem" {
                hub_option2::vault_redeem_unlocked(&state, &request.body)
            } else if request.method == "POST" && request.path == "/hub/vault/shield-wausdc" {
                hub_option2::vault_shield_unlocked(&state, &request.body)
            } else if request.method == "POST" && request.path == "/hub/vault/deposit-wausdc" {
                hub_option2::vault_deposit_wausdc_unlocked(&state, &request.body)
            } else if request.method == "POST" && request.path == "/wallet/redeem-wausdc" {
                executor::wallet_redeem_wausdc_unlocked(&state, &request.body)
            } else {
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

/// One background poller thread for one configured chain (the hub, or
/// one `--client-chain`) — `lib.rs::run` spawns one of these per polled
/// chain, each against its own real RPC connection, each advancing its
/// own `chain_sync` row independently.
fn spawn_evm_poller(
    shared_state: Arc<Mutex<server::AppState>>,
    db_path: PathBuf,
    rpc_url: String,
    client: hub_custodian_rpc::HubCustodianRpcClient,
    cfg: watcher::PollerConfig,
    interval: Duration,
    shutdown: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let mut poller: Option<watcher::EvmPoller> = None;
        while !shutdown.load(Ordering::Relaxed) {
            if poller.is_none() {
                match watcher::EvmPoller::new(&rpc_url, &db_path, cfg.clone()) {
                    Ok(p) => poller = Some(p),
                    Err(e) => eprintln!("armada-daemon: evm poller init error (chain {}): {e}", cfg.chain_id),
                }
            }
            if let Some(p) = poller.as_mut() {
                if let Err(e) = p.poll_once(&shared_state, &db_path, &client) {
                    eprintln!("armada-daemon: evm poller error (chain {}): {e}", cfg.chain_id);
                }
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(interval);
        }
    });
}

/// Pebble arc-dc6 (AC-006/AC-008): one background thread watching every
/// configured `--cctp-message-transmitter`, each against its own
/// already-resolved RPC connection — in-memory per-chain `synced_through`
/// progress lives in this thread's own local scope (never persisted:
/// `RelayShared::cctp_status`/`cctp_pending` are themselves in-memory
/// facts, restated on every process restart exactly like the daemon's
/// historical cctp bookkeeping already was).
fn spawn_cctp_observer(
    shared_state: Arc<Mutex<server::AppState>>,
    targets: Vec<(u64, armada_crypto::Address, hub_custodian_rpc::HubCustodianRpcClient)>,
    interval: Duration,
    shutdown: Arc<AtomicBool>,
) {
    std::thread::spawn(move || {
        let mut synced_through: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
        while !shutdown.load(Ordering::Relaxed) {
            for (chain_id, transmitter, client) in &targets {
                let from_block = synced_through.get(chain_id).copied().unwrap_or(0).saturating_add(1);
                match cctp::poll_cctp_chain_once(&shared_state, client, *transmitter, from_block) {
                    Ok(Some(new_through)) => {
                        synced_through.insert(*chain_id, new_through);
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("armada-daemon: cctp observer error (chain {chain_id}): {e}"),
                }
            }
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(interval);
        }
    });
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

    /// Pebble arc-994: `--allow-offline-relayer` is deleted entirely —
    /// an operator who passes it gets the same `unknown flag` rejection
    /// as any other typo, never a silent no-op.
    #[test]
    fn parse_args_rejects_allow_offline_relayer_as_an_unknown_flag() {
        let result = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--enable-relayer".to_string(),
            "--allow-offline-relayer".to_string(),
        ]);
        let err = result.err().expect("must fail").0;
        assert!(err.contains("unknown flag"), "{err}");
    }

    /// Pebble arc-994: `--enable-relayer` alone, with no real
    /// `--evm-rpc-url`, must fail fast at parse time — never silently
    /// start a daemon that will serve synthetic tx hashes forever, and
    /// (unlike pebble arc-ccc's prior design) with no opt-in bypass at
    /// all.
    #[test]
    fn parse_args_rejects_enable_relayer_without_evm_rpc_url() {
        let result = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--enable-relayer".to_string(),
        ]);
        let err = result.err().expect("must fail").0;
        assert!(err.contains("--evm-rpc-url"), "{err}");
    }

    #[test]
    fn parse_args_accepts_enable_relayer_with_a_real_evm_rpc_url() {
        let config = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--enable-relayer".to_string(),
            "--evm-rpc-url".to_string(),
            "http://127.0.0.1:8545".to_string(),
        ])
        .expect("parses");
        assert!(config.enable_relayer);
        assert_eq!(config.evm_rpc_url.as_deref(), Some("http://127.0.0.1:8545"));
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
        assert_eq!(config.hub_custodian, Some("0x5FbDB2315678afecb367f032d93F642f64180aa3".parse().unwrap()));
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

    /// Worker W10-2 (hub self-funding): `--hub-peer-url` defaults to
    /// `None` and is parsed verbatim when given — `GET /config`'s own
    /// `hub_peer_url` field reads this straight through (`server.rs`'s
    /// own serialization tests cover that half).
    #[test]
    fn parse_args_accepts_hub_peer_url_and_defaults_to_none() {
        let config = parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string(), "x.sqlite3".to_string()])
            .expect("parses");
        assert!(config.hub_peer_url.is_none());

        let config = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--hub-peer-url".to_string(),
            "http://127.0.0.1:8081".to_string(),
        ])
        .expect("parses");
        assert_eq!(config.hub_peer_url.as_deref(), Some("http://127.0.0.1:8081"));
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
        assert_eq!(config.pool, Some("0x1111111111111111111111111111111111111111".parse().unwrap()));
        assert_eq!(config.adjudicator, Some("0x2222222222222222222222222222222222222222".parse().unwrap()));
        assert_eq!(config.broadcaster_address.as_deref(), Some("0zkbroadcaster"));
        assert_eq!(config.relayer_sender, Some("0x3333333333333333333333333333333333333333".parse().unwrap()));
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

    #[test]
    fn parse_args_accepts_consensus_app_and_defaults_it_to_none() {
        let defaults = parse_args(&["--listen".to_string(), "127.0.0.1:0".to_string(), "--db".to_string(), "x.sqlite3".to_string()])
            .expect("parses");
        assert!(defaults.consensus_app.is_none());

        let configured = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--consensus-app".to_string(),
            "0x6666666666666666666666666666666666666666".to_string(),
        ])
        .expect("parses --consensus-app");
        assert_eq!(configured.consensus_app, Some("0x6666666666666666666666666666666666666666".parse().unwrap()));
    }

    #[test]
    fn parse_args_rejects_a_zero_consensus_app_address() {
        let err = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--consensus-app".to_string(),
            "0x0000000000000000000000000000000000000000".to_string(),
        ])
        .err()
        .expect("must fail")
        .0;
        assert!(err.contains("zero address"), "{err}");
    }

    #[test]
    fn parse_args_validates_frost_shares_requires_hub_custodian_and_at_least_two_paths() {
        let missing_hub = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--frost-shares".to_string(),
            "/env/share-1,/env/share-2".to_string(),
        ])
        .err()
        .expect("must require --hub-custodian")
        .0;
        assert!(missing_hub.contains("--hub-custodian"), "{missing_hub}");

        let one_share = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--hub-custodian".to_string(),
            "0x5FbDB2315678afecb367f032d93F642f64180aa3".to_string(),
            "--frost-shares".to_string(),
            "/env/share-1".to_string(),
        ])
        .err()
        .expect("must require at least 2 shares")
        .0;
        assert!(one_share.contains("at least 2"), "{one_share}");

        let ok = parse_args(&[
            "--listen".to_string(),
            "127.0.0.1:0".to_string(),
            "--db".to_string(),
            "x.sqlite3".to_string(),
            "--hub-custodian".to_string(),
            "0x5FbDB2315678afecb367f032d93F642f64180aa3".to_string(),
            "--frost-shares".to_string(),
            "/env/share-1,/env/share-2".to_string(),
        ])
        .expect("parses");
        assert_eq!(ok.frost_shares, Some(vec![PathBuf::from("/env/share-1"), PathBuf::from("/env/share-2")]));
    }
}
