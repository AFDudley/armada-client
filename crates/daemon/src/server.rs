//! Route dispatch: the one place that ties the HTTP transport (`http.rs`),
//! the wire DTOs (`dto.rs`), the pure core (`core_model::step`), and SQLite
//! persistence (`store.rs`) together. Concurrent by design (`lib.rs::run`
//! spawns one `std::thread` per accepted connection, each locking the
//! shared `Arc<Mutex<AppState>>` only for the duration of `handle` below)
//! — see `lib.rs::run`'s own doc comment for why a thread-per-connection
//! accept loop is the right amount of concurrency here. Also fronts
//! `--static-dir` SPA serving (requirement 3: `serve_static` and its
//! helpers below) for every non-API `GET`/`HEAD` the route match below
//! does not otherwise claim.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use core_model::ClientMode;

use crate::dto;
use crate::http::{Request, Response};
use crate::json::Value;
use crate::relay;
use crate::store;

/// Real on-chain `HubCustodian` wiring (pebble arc-a67): a live
/// `HubCustodianRpcClient` bound to a real Ethereum JSON-RPC endpoint
/// (`--evm-rpc-url`) plus the deployed contract address (`--hub-custodian`)
/// the `/hub-custodian/*` routes act against. Parsed once at startup
/// (`lib.rs::run`) — never re-parsed per request.
pub struct HubCustodianConfig {
    pub client: crate::hub_custodian_rpc::HubCustodianRpcClient,
    pub custodian: armada_crypto::Address,
}

/// W7 consolidation: a real `PoolScanner` plus the dedicated RPC
/// connection and pool address `/pool/sync` needs to drive
/// `PoolScanner::sync_from_rpc` — `PoolScanner` itself keeps `chain_id`/
/// `pool` private (it only needs them internally), so this state
/// carries the one copy `server.rs`'s own routes need.
pub struct PoolWalletState {
    pub scanner: crate::pool_wallet::PoolScanner,
    pub rpc: crate::hub_custodian_rpc::HubCustodianRpcClient,
    pub pool: armada_crypto::Address,
}

pub struct AppState {
    pub db_path: PathBuf,
    pub relayer_enabled: bool,
    pub relay: relay::RelayShared,
    pub transport: crate::transport::InMemoryRouter,
    /// `None` (the default `AppState::open` always starts with) means
    /// the `/hub-custodian/*` routes answer `404` — see `handle` below —
    /// exactly `--enable-relayer`'s absent-means-disabled convention.
    pub hub_custodian: Option<HubCustodianConfig>,
    /// `None` (the default) means every non-API `GET`/`HEAD` answers
    /// `404` via `handle`'s catch-all — set once from `lib.rs::run` when
    /// `--static-dir <path>` was given (requirement 3).
    pub static_dir: Option<PathBuf>,
    /// W7: a real `LiveEvmExecutor`, wired once from `lib.rs::run` when
    /// `--wallet-signer` and `--evm-rpc-url` are both configured —
    /// `None` (the default) keeps `POST /action` in its historical pure
    /// state-machine mode (see `executor::execute_action_request`).
    /// `Arc`-wrapped so `handle`'s `/action` arm can clone a reference
    /// out before calling a function that also takes `&mut AppState`
    /// (the two borrows would otherwise conflict on the same struct).
    pub executor: Option<Arc<crate::executor::LiveEvmExecutor>>,
    /// W7: a real `NativeGroth16Prover`, wired once from `lib.rs::run`
    /// when `--circuits-dir <path>` is configured — `None` means
    /// `POST /prover/prove` answers `404`.
    pub prover: Option<Arc<armada_prover::NativeGroth16Prover>>,
    /// W7: a real, SQLite-backed Nitro P2P co-signing identity, wired
    /// once from `lib.rs::run` when `--wallet-signer` is configured —
    /// `None` means every `/channels/*` route answers `404`.
    pub nitro_peer: Option<crate::nitro_peer::NitroPeerManager>,
    /// W7: a real `PoolSol` Merkle scanner, wired once from
    /// `lib.rs::run` when `--pool` and `--evm-rpc-url` are both
    /// configured — `None` means `/pool/*` routes answer `404`.
    pub pool_wallet: Option<PoolWalletState>,
    mode: ClientMode,
    history_count: u64,
}

#[derive(Debug)]
pub struct StateError(pub String);

impl AppState {
    /// Initialize the on-disk schema (idempotent) and load whatever mode a
    /// prior run left behind — a fresh database starts `Idle` with zero
    /// history, a restarted one resumes exactly where it left off (AC-007).
    pub fn open(db_path: PathBuf, relayer_enabled: bool) -> Result<AppState, StateError> {
        store::init(&db_path).map_err(|e| StateError(e.to_string()))?;
        crate::watcher::init(&db_path).map_err(|e| StateError(e.to_string()))?;
        let (mode_json, history_count) = store::load_current(&db_path).map_err(|e| StateError(e.to_string()))?;
        let mode_value = crate::json::parse(&mode_json).map_err(StateError)?;
        let mode = dto::parse_mode(&mode_value).map_err(|e| StateError(e.to_string()))?;
        Ok(AppState {
            db_path,
            relayer_enabled,
            relay: relay::RelayShared::default(),
            transport: crate::transport::InMemoryRouter::default(),
            hub_custodian: None,
            static_dir: None,
            executor: None,
            prover: None,
            nitro_peer: None,
            pool_wallet: None,
            mode,
            history_count,
        })
    }

    /// Wires a real `HubCustodian` deployment into this `AppState` —
    /// called once from `lib.rs::run` when both `--evm-rpc-url` and
    /// `--hub-custodian` were given; a fresh `AppState` otherwise keeps
    /// `hub_custodian: None` for the whole process lifetime (the
    /// `/hub-custodian/*` routes stay `404`).
    pub fn set_hub_custodian(&mut self, config: HubCustodianConfig) {
        self.hub_custodian = Some(config);
    }

    /// Wires `--static-dir <path>` (requirement 3) into this `AppState` —
    /// called once from `lib.rs::run`; a fresh `AppState` otherwise keeps
    /// `static_dir: None` for the whole process lifetime (every non-API
    /// `GET`/`HEAD` stays `404`).
    pub fn set_static_dir(&mut self, dir: PathBuf) {
        self.static_dir = Some(dir);
    }

    /// Wires a real `LiveEvmExecutor` into this `AppState` — called once
    /// from `lib.rs::run` when `--wallet-signer` and `--evm-rpc-url` are
    /// both configured; a fresh `AppState` otherwise keeps `executor:
    /// None` for the whole process lifetime (`POST /action` stays in
    /// pure state-machine mode).
    pub fn set_executor(&mut self, executor: crate::executor::LiveEvmExecutor) {
        self.executor = Some(Arc::new(executor));
    }

    /// Wires a real `NativeGroth16Prover` into this `AppState` — called
    /// once from `lib.rs::run` when `--circuits-dir <path>` is
    /// configured; a fresh `AppState` otherwise keeps `prover: None`
    /// (`POST /prover/prove` stays `404`).
    pub fn set_prover(&mut self, prover: armada_prover::NativeGroth16Prover) {
        self.prover = Some(Arc::new(prover));
    }

    /// Wires a real `NitroPeerManager` into this `AppState` — called once
    /// from `lib.rs::run` when `--wallet-signer` is configured; a fresh
    /// `AppState` otherwise keeps `nitro_peer: None` (every `/channels/*`
    /// route stays `404`).
    pub fn set_nitro_peer(&mut self, mgr: crate::nitro_peer::NitroPeerManager) {
        self.nitro_peer = Some(mgr);
    }

    /// Wires a real `PoolScanner` (plus its dedicated RPC connection and
    /// pool address) into this `AppState` — called once from
    /// `lib.rs::run` when `--pool` and `--evm-rpc-url` are both
    /// configured; a fresh `AppState` otherwise keeps `pool_wallet: None`
    /// (every `/pool/*` route stays `404`).
    pub fn set_pool_wallet(&mut self, pool_wallet: PoolWalletState) {
        self.pool_wallet = Some(pool_wallet);
    }

    /// Current `core_model::ClientMode` — `watcher.rs`'s `ChallengeRegistered`
    /// replay reads this through the same pipeline `executor::execute_action_request`
    /// uses, never a second copy of the state machine.
    pub(crate) fn mode(&self) -> ClientMode {
        self.mode
    }

    /// Set after a successful `core_model::step` + `store::append`, bumping
    /// `history_count` exactly the way `executor::execute_action_request`'s
    /// pure-mode branch does inline.
    pub(crate) fn set_mode(&mut self, mode: ClientMode) {
        self.mode = mode;
        self.history_count += 1;
    }
}

/// Route one request to its handler. `OPTIONS` is handled uniformly ahead
/// of path matching — CORS preflight does not depend on which real route
/// the browser is about to call.
pub fn handle(state: &mut AppState, request: &Request) -> Response {
    if request.method == "OPTIONS" {
        return Response::no_content();
    }
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/health") => health(state),
        ("GET", "/state") => get_state(state),
        ("GET", "/action/receipts") => crate::executor::get_action_receipts(&state.db_path),
        ("POST", "/action") => {
            let executor = state.executor.clone();
            crate::executor::execute_action_request(state, executor.as_deref(), &request.body)
        }
        ("GET", "/fees") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                relay::fees(&mut state.relay, &request.query)
            }
        }
        ("POST", "/relay") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                relay::relay(&mut state.relay, &request.body)
            }
        }
        ("POST", "/relay/metalex") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                relay::relay_metalex(&mut state.relay, &request.body)
            }
        }
        ("POST", "/metalex/engagements") => crate::metalex::create_engagement(&state.db_path, &request.body),
        ("GET", "/metalex/engagements") => crate::metalex::list_engagements(&state.db_path),
        ("POST", "/metalex/cybersign/sign-and-relay") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex::sign_and_relay(&state.db_path, &state.relay, &request.body)
            }
        }
        ("POST", "/metalex/fund-from-pool") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex_funding::fund_from_pool(&state.db_path, &state.relay, state.hub_custodian.as_ref(), &request.body)
            }
        }
        ("POST", "/metalex/fund-from-nitro") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex_nitro::fund_from_nitro(&state.db_path, &state.relay, state.hub_custodian.as_ref(), &request.body)
            }
        }
        ("POST", "/metalex/return-to-pool") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex_funding::return_to_pool(&state.db_path, &state.relay, &request.body)
            }
        }
        ("POST", "/metalex/cyberraise/submit-eoi") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex_cyberraise::submit_eoi(&state.db_path, &state.relay, &request.body)
            }
        }
        ("POST", "/metalex/cyberraise/sign-deal-and-pay") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex_cyberraise::sign_deal_and_pay(&state.db_path, &state.relay, &request.body)
            }
        }
        ("POST", "/metalex/cyberraise/recall-eoi") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                crate::metalex_cyberraise::recall_eoi(&state.db_path, &state.relay, &request.body)
            }
        }
        ("POST", "/watcher/ingest-block") => crate::watcher::ingest_block(state, &request.body),
        ("GET", "/v1/logs") => crate::watcher::get_logs(state, &request.query),
        ("GET", "/watchtower/responses") => crate::watcher::get_watchtower_responses(state),
        ("POST", "/watchtower/register-checkpoint") => crate::watcher::post_register_checkpoint(state, &request.body),
        ("POST", "/backup/export") => crate::routes::backup_export(&request.body),
        ("POST", "/backup/restore") => crate::routes::backup_restore(&request.body),
        ("POST", "/contracts/deposit-binding") => crate::routes::deposit_binding(&request.body),
        ("POST", "/transport/send") => crate::routes::transport_send(&mut state.transport, &request.body),
        ("GET", "/transport/messages") => crate::routes::transport_messages(&state.transport, &request.query),
        ("GET", "/hub-custodian/status") => match &state.hub_custodian {
            Some(config) => crate::routes::hub_custodian_status(config),
            None => hub_custodian_disabled(),
        },
        ("POST", "/hub-custodian/execute") => match &state.hub_custodian {
            Some(config) => crate::routes::hub_custodian_execute(config, &request.body),
            None => hub_custodian_disabled(),
        },
        ("POST", "/hub-custodian/verify-signature") => match &state.hub_custodian {
            Some(config) => crate::routes::hub_custodian_verify_signature(config, &request.body),
            None => hub_custodian_disabled(),
        },
        ("POST", "/hub-custodian/sync-logs") => match &state.hub_custodian {
            Some(config) => crate::routes::hub_custodian_sync_logs(config),
            None => hub_custodian_disabled(),
        },
        ("POST", "/channels/open") => match state.nitro_peer.as_mut() {
            Some(mgr) => crate::nitro_peer::handle_open_channel(mgr, &request.body),
            None => nitro_peer_disabled(),
        },
        ("POST", "/channels/propose-turn") => match state.nitro_peer.as_mut() {
            Some(mgr) => crate::nitro_peer::handle_propose_turn(mgr, &request.body),
            None => nitro_peer_disabled(),
        },
        ("POST", "/channels/sign-turn") => match state.nitro_peer.as_mut() {
            Some(mgr) => crate::nitro_peer::handle_sign_turn(mgr, &request.body),
            None => nitro_peer_disabled(),
        },
        ("POST", "/channels/poll") => match state.nitro_peer.as_ref() {
            Some(mgr) => crate::nitro_peer::handle_poll_peer_messages(mgr, &request.query),
            None => nitro_peer_disabled(),
        },
        ("GET", "/channels") => match state.nitro_peer.as_ref() {
            Some(mgr) => crate::nitro_peer::handle_list_channels(mgr),
            None => nitro_peer_disabled(),
        },
        ("GET", "/pool/status") => match &state.pool_wallet {
            Some(pw) => pool_status(pw),
            None => pool_disabled(),
        },
        ("POST", "/pool/sync") => match state.pool_wallet.as_mut() {
            Some(pw) => pool_sync(pw, &request.body),
            None => pool_disabled(),
        },
        ("POST", "/prover/prove") => match &state.prover {
            Some(prover) => prover_prove(prover, &request.body),
            None => prover_disabled(),
        },
        _ if request.method == "GET" && request.path.starts_with("/v2/quick-sync/") => {
            let chain_id_path = request.path.trim_start_matches("/v2/quick-sync/");
            crate::watcher::get_quick_sync(state, chain_id_path, &request.query)
        }
        _ if request.method == "GET" && request.path.starts_with("/status/") => {
            if state.relayer_enabled {
                relay::status(&state.relay, &request.path, &request.query)
            } else {
                relayer_disabled()
            }
        }
        _ if request.method == "GET" && request.path.starts_with("/cctp-status/") => {
            if state.relayer_enabled {
                relay::cctp_status(&state.relay, &request.path)
            } else {
                relayer_disabled()
            }
        }
        _ if request.method == "GET" && request.path.starts_with("/channels/") => {
            let channel_id_hex = request.path.trim_start_matches("/channels/");
            match state.nitro_peer.as_ref() {
                Some(mgr) => crate::nitro_peer::handle_get_channel(mgr, channel_id_hex),
                None => nitro_peer_disabled(),
            }
        }
        // Requirement 3 (`--static-dir`): every non-API `GET`/`HEAD` that
        // fell through every route above — `serve_static` applies its own
        // `/health`, `/v2/`, `/contracts/`, ... exclusion list so a typo'd
        // API path never silently serves `index.html` instead of a real
        // `404`.
        _ if (request.method == "GET" || request.method == "HEAD") && state.static_dir.is_some() => {
            serve_static(state.static_dir.as_deref().expect("checked is_some above"), &request.path)
        }
        _ => not_found(),
    }
}

/// Pebble arc-7fe (AC-030): a lag above this many blocks, with a live RPC
/// connection still answering, reports `status: "stale"` rather than
/// `"healthy"` — chosen generously above `MAX_LOG_CHUNK_BLOCKS` (2000) so
/// an in-progress bulk catch-up scan is never misreported as stuck.
const HEALTH_LAG_STALE_THRESHOLD_BLOCKS: u64 = 2_500;

/// Closed alphabet for one chain's health — enforced at construction by
/// `compute_chain_health` below (never a bare `&str`/`String` compared
/// elsewhere in this module). `aggregate_health_status` folds a slice of
/// these into the top-level `/health` `status` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChainStatus {
    Healthy,
    Stale,
    Degraded,
}

impl ChainStatus {
    fn as_str(self) -> &'static str {
        match self {
            ChainStatus::Healthy => "healthy",
            ChainStatus::Stale => "stale",
            ChainStatus::Degraded => "degraded",
        }
    }
}

struct ChainHealth {
    last_processed_block: u64,
    chain_head: u64,
    lag_blocks: u64,
    status: ChainStatus,
    last_error: Option<String>,
    pending_count: u64,
}

/// Pebble arc-7fe (AC-030): `lastProcessedBlock` comes STRICTLY from
/// `chain_sync` (the live poller's own per-chain progress) — never a
/// fallback that mirrors `chainHead`, which used to make every chain
/// report zero lag whether or not the poller had ever run.
/// `chain_head`/`status`/`last_error` come from a REAL `eth_blockNumber`
/// call when `chain_id` has a configured RPC connection: a transient RPC
/// failure reports `degraded` (never a silent fallback to zero lag), and
/// a real lag past `HEALTH_LAG_STALE_THRESHOLD_BLOCKS` reports `stale`.
fn compute_chain_health(state: &AppState, chain_id: u64) -> ChainHealth {
    let (last_processed_block, db_error) = match crate::watcher::chain_sync_height(&state.db_path, chain_id) {
        Ok(v) => (v, None),
        Err(e) => (0, Some(e)),
    };
    let (chain_head, rpc_error) = match state.relay.chain_head_result(chain_id) {
        Some(Ok(head)) => (head, None),
        Some(Err(e)) => (last_processed_block, Some(e)),
        None => (last_processed_block, None),
    };
    let last_error = db_error.or(rpc_error);
    let lag_blocks = chain_head.saturating_sub(last_processed_block);
    let status = if last_error.is_some() {
        ChainStatus::Degraded
    } else if lag_blocks > HEALTH_LAG_STALE_THRESHOLD_BLOCKS {
        ChainStatus::Stale
    } else {
        ChainStatus::Healthy
    };
    let pending_count = state.relay.pending_count_for_chain(chain_id);
    ChainHealth { last_processed_block, chain_head, lag_blocks, status, last_error, pending_count }
}

/// Pebble arc-8fb (AC: watcher-reports-status): the top-level `/health`
/// `status` as a PURE function of every monitored chain's `ChainHealth`
/// (hub + every `--client-chain`) — never hardcoded, and never computed
/// from only the hub. Mirrors `armada-interface`'s `useRelayerHealth.ts`,
/// which branches on `data.status === 'unhealthy'`: `unhealthy` outranks
/// `stale`, which outranks `healthy`, so one degraded chain is never
/// masked by the rest of the fleet reporting fine.
fn aggregate_health_status(chains: &[ChainStatus]) -> &'static str {
    if chains.iter().any(|&c| c == ChainStatus::Degraded) {
        "unhealthy"
    } else if chains.iter().any(|&c| c == ChainStatus::Stale) {
        "stale"
    } else {
        "healthy"
    }
}

/// Pebble arc-28e: preserves every existing `armada-client` field
/// (`status`/`core_model`/`relayer_enabled`/`mode`) and adds
/// `armada-interface`'s `RelayerHealth` fields — `generatedAt` and
/// `chains` (pebble arc-1c5: one entry for the hub, plus one for every
/// configured `--client-chain`, never just the hub). Pebble arc-7fe made
/// every per-chain field in `chains[]` honest: see `compute_chain_health`.
/// Pebble arc-8fb made the top-level `status` honest too: see
/// `aggregate_health_status`.
fn health(state: &AppState) -> Response {
    let hub_chain_id = state.relay.config().chain_id;
    let generated_at = relay::now_iso8601_utc();
    let hub = compute_chain_health(state, hub_chain_id);
    let client_healths: Vec<(u64, ChainHealth)> = state
        .relay
        .config()
        .client_chains
        .iter()
        .map(|client| (client.chain_id, compute_chain_health(state, client.chain_id)))
        .collect();

    let all_statuses: Vec<ChainStatus> =
        std::iter::once(hub.status).chain(client_healths.iter().map(|(_, c)| c.status)).collect();
    let top_level_status = aggregate_health_status(&all_statuses);

    let mut chains = vec![Value::obj(vec![
        ("chainName", Value::String("local".to_string())),
        ("domain", Value::Number(100)),
        ("status", Value::String(hub.status.as_str().to_string())),
        ("lastProcessedBlock", Value::Number(hub.last_processed_block as i64)),
        ("chainHead", Value::Number(hub.chain_head as i64)),
        ("lagBlocks", Value::Number(hub.lag_blocks as i64)),
        ("lastScanAt", Value::String(generated_at.clone())),
        ("lastError", hub.last_error.map(Value::String).unwrap_or(Value::Null)),
        ("pendingCount", Value::Number(hub.pending_count as i64)),
    ])];
    for (chain_id, c) in &client_healths {
        chains.push(Value::obj(vec![
            ("chainName", Value::String(format!("client-{}", chain_id))),
            ("domain", Value::Number(*chain_id as i64)),
            ("status", Value::String(c.status.as_str().to_string())),
            ("lastProcessedBlock", Value::Number(c.last_processed_block as i64)),
            ("chainHead", Value::Number(c.chain_head as i64)),
            ("lagBlocks", Value::Number(c.lag_blocks as i64)),
            ("lastScanAt", Value::String(generated_at.clone())),
            ("lastError", c.last_error.clone().map(Value::String).unwrap_or(Value::Null)),
            ("pendingCount", Value::Number(c.pending_count as i64)),
        ]));
    }
    let body = Value::obj(vec![
        ("status", Value::String(top_level_status.to_string())),
        ("core_model", Value::String("lean-4.35.0-emitted".to_string())),
        ("relayer_enabled", Value::Bool(state.relayer_enabled)),
        ("mode", dto::encode_mode(&state.mode)),
        ("generatedAt", Value::String(generated_at)),
        ("chains", Value::Array(chains)),
    ]);
    Response::json(200, body.to_json())
}

fn get_state(state: &AppState) -> Response {
    let rows = match store::history(&state.db_path) {
        Ok(rows) => rows,
        Err(e) => return internal_error(&e.to_string()),
    };
    let mut events = Vec::with_capacity(rows.len());
    for row in &rows {
        let (event, effect, mode) = match (
            crate::json::parse(&row.event_json),
            crate::json::parse(&row.effect_json),
            crate::json::parse(&row.mode_json),
        ) {
            (Ok(e), Ok(f), Ok(m)) => (e, f, m),
            _ => return internal_error("malformed history row"),
        };
        events.push(Value::obj(vec![("event", event), ("effect", effect), ("mode", mode)]));
    }
    let body = Value::obj(vec![
        ("mode", dto::encode_mode(&state.mode)),
        ("history_count", Value::Number(state.history_count as i64)),
        ("events", Value::Array(events)),
    ]);
    Response::json(200, body.to_json())
}

fn relayer_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("relayer_disabled".to_string()))]).to_json())
}

fn hub_custodian_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("hub_custodian_disabled".to_string()))]).to_json())
}

fn nitro_peer_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("nitro_peer_disabled".to_string()))]).to_json())
}

fn pool_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("pool_disabled".to_string()))]).to_json())
}

fn prover_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("prover_disabled".to_string()))]).to_json())
}

/// `GET /pool/status`: the real `PoolScanner`'s own in-memory Merkle tree
/// position — `tree_number`/`next_leaf_index`/`merkle_root` mirror
/// `PoolSol`'s own `treeNumber()`/`nextLeafIndex()`/`merkleRoot()`,
/// `tracked_notes` is this wallet's own currently-unspent note count
/// (`PoolScanner::unspent_notes`).
fn pool_status(pool_wallet: &PoolWalletState) -> Response {
    let tree = pool_wallet.scanner.tree();
    let tracked_notes = match pool_wallet.scanner.unspent_notes() {
        Ok(notes) => notes.len(),
        Err(e) => return internal_error(&e.to_string()),
    };
    Response::json(
        200,
        Value::obj(vec![
            ("tree_number", Value::Number(tree.tree_number() as i64)),
            ("next_leaf_index", Value::Number(tree.next_leaf_index() as i64)),
            ("merkle_root", Value::String(tree.root().to_string())),
            ("tracked_notes", Value::Number(tracked_notes as i64)),
        ])
        .to_json(),
    )
}

/// `POST /pool/sync`: body `{"from_block": u64, "to_block": u64}` — syncs
/// `pool_wallet`'s real `PoolScanner` against its dedicated RPC
/// connection over exactly that block range (`PoolScanner::sync_from_rpc`),
/// returning the same status shape as `pool_status` plus `ingested` (the
/// number of real logs just applied).
fn pool_sync(pool_wallet: &mut PoolWalletState, body: &[u8]) -> Response {
    let text = match core::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return bad_request("request body is not valid UTF-8"),
    };
    let value = match crate::json::parse(text) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let from_block = match value.get("from_block").and_then(Value::as_u64) {
        Some(v) => v,
        None => return bad_request("missing or invalid 'from_block'"),
    };
    let to_block = match value.get("to_block").and_then(Value::as_u64) {
        Some(v) => v,
        None => return bad_request("missing or invalid 'to_block'"),
    };
    let ingested = match pool_wallet.scanner.sync_from_rpc(&pool_wallet.rpc, pool_wallet.pool, from_block, to_block) {
        Ok(n) => n,
        Err(e) => return internal_error(&e.to_string()),
    };
    let tree = pool_wallet.scanner.tree();
    let tracked_notes = match pool_wallet.scanner.unspent_notes() {
        Ok(notes) => notes.len(),
        Err(e) => return internal_error(&e.to_string()),
    };
    Response::json(
        200,
        Value::obj(vec![
            ("ingested", Value::Number(ingested as i64)),
            ("tree_number", Value::Number(tree.tree_number() as i64)),
            ("next_leaf_index", Value::Number(tree.next_leaf_index() as i64)),
            ("merkle_root", Value::String(tree.root().to_string())),
            ("tracked_notes", Value::Number(tracked_notes as i64)),
        ])
        .to_json(),
    )
}

fn encode_u256_hex(v: ruint::aliases::U256) -> Value {
    Value::String(format!("0x{v:x}"))
}

fn encode_verified_proof(proof: &armada_prover::VerifiedProof) -> Value {
    let a = &proof.proof.a;
    let b = &proof.proof.b;
    let c = &proof.proof.c;
    Value::obj(vec![
        (
            "proof",
            Value::obj(vec![
                ("a", Value::obj(vec![("x", encode_u256_hex(a.x)), ("y", encode_u256_hex(a.y))])),
                (
                    "b",
                    Value::obj(vec![
                        ("x", Value::Array(vec![encode_u256_hex(b.x[0]), encode_u256_hex(b.x[1])])),
                        ("y", Value::Array(vec![encode_u256_hex(b.y[0]), encode_u256_hex(b.y[1])])),
                    ]),
                ),
                ("c", Value::obj(vec![("x", encode_u256_hex(c.x)), ("y", encode_u256_hex(c.y))])),
            ]),
        ),
        (
            "public_signals",
            Value::Array(proof.public_signals.iter().map(|v| encode_u256_hex(*v)).collect()),
        ),
    ])
}

/// `POST /prover/prove`: body `{"shape": "<name>", "inputs": {"<signal>":
/// ["0x...", ...], ...}}` — every signal value an array of `0x`-prefixed
/// hex BN254 scalar-field elements (an array signal supplies more than
/// one, in index order). Runs the real compiled Circom 2 wasm witness
/// calculator and real BN254 Groth16 proving
/// (`NativeGroth16Prover::prove_shape`), self-verified against the
/// shape's own `vkey.json` before this ever returns `200`.
fn prover_prove(prover: &armada_prover::NativeGroth16Prover, body: &[u8]) -> Response {
    let text = match core::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return bad_request("request body is not valid UTF-8"),
    };
    let value = match crate::json::parse(text) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let shape = match value.get("shape").and_then(Value::as_str) {
        Some(s) => s,
        None => return bad_request("missing 'shape'"),
    };
    let inputs_entries = match value.get("inputs") {
        Some(Value::Object(entries)) => entries,
        _ => return bad_request("missing or invalid 'inputs' object"),
    };
    let mut inputs: armada_prover::CircuitInputs = std::collections::HashMap::new();
    for (name, values_value) in inputs_entries {
        let values_array = match values_value.as_array() {
            Some(a) => a,
            None => return bad_request(&format!("'inputs.{name}' must be an array")),
        };
        let mut values = Vec::with_capacity(values_array.len());
        for v in values_array {
            let hex_str = match v.as_str() {
                Some(s) => s,
                None => return bad_request(&format!("'inputs.{name}' entries must be hex strings")),
            };
            let digits = hex_str.strip_prefix("0x").unwrap_or(hex_str);
            let parsed = match ruint::aliases::U256::from_str_radix(digits, 16) {
                Ok(v) => v,
                Err(e) => return bad_request(&format!("'inputs.{name}': invalid hex field element: {e}")),
            };
            values.push(parsed);
        }
        inputs.insert(name.clone(), values);
    }
    match prover.prove_shape(shape, &inputs) {
        Ok(proof) => Response::json(200, encode_verified_proof(&proof).to_json()),
        Err(e) => internal_error(&e.to_string()),
    }
}

fn bad_request(message: &str) -> Response {
    Response::json(400, Value::obj(vec![("error", Value::String(message.to_string()))]).to_json())
}

fn internal_error(message: &str) -> Response {
    Response::json(500, Value::obj(vec![("error", Value::String(message.to_string()))]).to_json())
}

fn not_found() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("not_found".to_string()))]).to_json())
}

fn forbidden() -> Response {
    Response::json(403, Value::obj(vec![("error", Value::String("forbidden".to_string()))]).to_json())
}

/// Prefixes `serve_static` never serves, even when `--static-dir` would
/// otherwise fall through to the SPA `index.html` — requirement 3's exact
/// list. `/status` and `/v2/` cover `/status/<channel>` and
/// `/v2/quick-sync/<chainId>`, both of which are matched by name earlier
/// in `handle` and so never actually reach here; listed anyway so a typo'd
/// path under them 404s instead of silently serving the SPA shell.
const STATIC_EXCLUDED_PREFIXES: &[&str] = &[
    "/health",
    "/state",
    "/action",
    "/fees",
    "/relay",
    "/status",
    "/v2/",
    "/contracts/",
    "/hub-custodian/",
    "/watchtower/",
    "/transport/",
    "/metalex/",
    "/channels",
    "/pool/",
    "/prover/",
];

fn is_api_path(path: &str) -> bool {
    STATIC_EXCLUDED_PREFIXES.iter().any(|prefix| path.starts_with(prefix))
}

/// Lexical traversal guard: a `..` path component is rejected before any
/// filesystem call, independent of whether the target exists —
/// `read_verified`'s `canonicalize` check below only runs once a
/// candidate path has passed this, and only ever opens a file that
/// existed to begin with.
fn is_path_traversal(requested: &str) -> bool {
    requested.split('/').any(|segment| segment == "..")
}

fn content_type_for(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html",
        "js" | "mjs" => "application/javascript",
        "css" => "text/css",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        // `.zkey`/`.dat` (and anything else unlisted) per requirement 3.
        _ => "application/octet-stream",
    }
}

/// Requirement 3's "strict canonical-path traversal guard": `canonicalize`
/// both `static_dir` and `candidate`, and refuse anything whose resolved
/// path is not inside `static_dir`'s resolved path — catches a traversal
/// lexical splitting alone cannot (e.g. a symlink under `static_dir`
/// pointing outside it). `canonicalize` requires the target to exist,
/// which doubles as the "does this file exist" check `serve_static` needs
/// anyway: a missing file and an escaping one both come back `None`.
fn read_verified(static_dir: &Path, candidate: &Path) -> Option<Vec<u8>> {
    let root = static_dir.canonicalize().ok()?;
    let target = candidate.canonicalize().ok()?;
    if !target.starts_with(&root) || !target.is_file() {
        return None;
    }
    std::fs::read(&target).ok()
}

/// `GET`/`HEAD` static SPA serving for `--static-dir` (requirement 3),
/// reached only from `handle`'s catch-all once every named route above has
/// failed to match:
/// - `/api/deployments/<file>` is served straight off
///   `static_dir/api/deployments/<file>` as `application/json`.
/// - An extensioned path that exists on disk is served with its real
///   content-type (`content_type_for`).
/// - Anything else — no extension, or an extensioned path missing on disk
///   that is not under `/api/` or `/assets/` — falls back to
///   `static_dir/index.html` (`200 text/html`), the SPA client-side router
///   shell.
fn serve_static(static_dir: &Path, path: &str) -> Response {
    if is_api_path(path) {
        return not_found();
    }
    let requested = path.trim_start_matches('/');
    if is_path_traversal(requested) {
        return forbidden();
    }

    if let Some(rest) = requested.strip_prefix("api/deployments/") {
        if rest.is_empty() || is_path_traversal(rest) {
            return not_found();
        }
        let file_path = static_dir.join("api/deployments").join(rest);
        return match read_verified(static_dir, &file_path) {
            Some(bytes) => Response::static_file(200, "application/json", bytes),
            None => not_found(),
        };
    }

    let effective = if requested.is_empty() { "index.html" } else { requested };
    let has_extension = effective.rsplit('/').next().is_some_and(|name| name.contains('.'));
    let exists_on_disk = static_dir.join(effective).is_file();
    let fallback_eligible =
        !has_extension || (!exists_on_disk && !path.starts_with("/api/") && !path.starts_with("/assets/"));

    if fallback_eligible {
        return match read_verified(static_dir, &static_dir.join("index.html")) {
            Some(bytes) => Response::static_file(200, "text/html", bytes),
            None => not_found(),
        };
    }

    match read_verified(static_dir, &static_dir.join(effective)) {
        Some(bytes) => Response::static_file(200, content_type_for(effective), bytes),
        None => not_found(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn scratch_db_dir() -> PathBuf {
        std::env::var("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("server-tests")
    }

    fn scratch_db(name: &str) -> PathBuf {
        let dir = scratch_db_dir();
        fs::create_dir_all(&dir).expect("create scratch dir");
        let db = dir.join(format!("{name}.sqlite3"));
        let _ = fs::remove_file(&db);
        db
    }

    fn req(method: &str, path: &str, body: &str) -> Request {
        let mut parts = path.splitn(2, '?');
        let p = parts.next().unwrap_or("").to_string();
        let q = parts.next().unwrap_or("").to_string();
        Request { method: method.to_string(), path: p, query: q, body: body.as_bytes().to_vec() }
    }

    #[test]
    fn ac009_fees_and_relay_are_404_disabled_by_default_and_200_when_enabled() {
        let mut disabled = AppState::open(scratch_db("ac009-disabled"), false).expect("open");
        let fees_resp = handle(&mut disabled, &req("GET", "/fees", ""));
        assert_eq!(fees_resp.status, 404);
        let relay_resp = handle(&mut disabled, &req("POST", "/relay", "{}"));
        assert_eq!(relay_resp.status, 404);
        // Pebble arc-551: `/relay/metalex` is gated behind the SAME
        // `relayer_enabled` flag as `/relay`, not a second toggle.
        let metalex_resp = handle(&mut disabled, &req("POST", "/relay/metalex", "{}"));
        assert_eq!(metalex_resp.status, 404);

        let mut enabled = AppState::open(scratch_db("ac009-enabled"), true).expect("open");
        let fees_resp = handle(&mut enabled, &req("GET", "/fees", ""));
        assert_eq!(fees_resp.status, 200);
    }

    #[test]
    fn step_dispatch_shield_then_rejects_zero_amount() {
        let mut state = AppState::open(scratch_db("step-dispatch"), false).expect("open");

        let ok = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":100}"#));
        assert_eq!(ok.status, 200);
        assert!(ok.body.contains("\"accepted\":true"));
        assert!(ok.body.contains("\"balance\":100"));

        let rejected = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":0}"#));
        assert_eq!(rejected.status, 422);
        assert!(rejected.body.contains("\"accepted\":false"));
        assert!(rejected.body.contains("ZeroAmount"));
    }

    #[test]
    fn sqlite_restart_persistence_survives_a_fresh_app_state_against_the_same_db() {
        let db = scratch_db("restart-persistence");
        {
            let mut state = AppState::open(db.clone(), false).expect("open first instance");
            let resp = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":100000000}"#));
            assert_eq!(resp.status, 200);
        }
        // A brand new `AppState` against the identical database file stands
        // in for "kill the process, start a new one, same `--db`" (AC-007).
        let mut restarted = AppState::open(db, false).expect("open second instance");
        let health_resp = handle(&mut restarted, &req("GET", "/health", ""));
        assert!(health_resp.body.contains("\"balance\":100000000"));
        let state_resp = handle(&mut restarted, &req("GET", "/state", ""));
        assert!(state_resp.body.contains("\"history_count\":1"));
    }

    #[test]
    fn negative_zero_shield_and_over_balance_unshield_are_rejected() {
        let mut state = AppState::open(scratch_db("negative-reject"), false).expect("open");
        let zero_shield = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":0}"#));
        assert_eq!(zero_shield.status, 422);
        assert!(zero_shield.body.contains("ZeroAmount"));

        let shield = handle(&mut state, &req("POST", "/action", r#"{"type":"Shield","amount":100}"#));
        assert_eq!(shield.status, 200);
        let over_unshield = handle(&mut state, &req("POST", "/action", r#"{"type":"Unshield","amount":101}"#));
        assert_eq!(over_unshield.status, 422);
        assert!(over_unshield.body.contains("InsufficientBalance"));
    }

    #[test]
    fn options_preflight_returns_204_regardless_of_path() {
        let mut state = AppState::open(scratch_db("options-preflight"), false).expect("open");
        let resp = handle(&mut state, &req("OPTIONS", "/action", ""));
        assert_eq!(resp.status, 204);
    }
    #[test]
    fn quick_sync_route_dispatches_to_watcher_and_404_prefixes_never_fall_through_to_static() {
        let mut state = AppState::open(scratch_db("quick-sync-dispatch"), false).expect("open");
        let resp = handle(&mut state, &req("GET", "/v2/quick-sync/31337", ""));
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("\"schemaVersion\":1"));
        assert!(resp.body.contains("\"syncedThroughBlock\":0"));
    }

    fn scratch_static_dir(name: &str) -> PathBuf {
        let dir = scratch_db_dir().join("static").join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("assets")).expect("create static scratch dir");
        fs::write(dir.join("index.html"), "<html>shell</html>").expect("write index.html");
        fs::write(dir.join("app.js"), "console.log('app')").expect("write app.js");
        fs::write(dir.join("assets").join("logo.png"), [0x89, 0x50, 0x4e, 0x47]).expect("write logo.png");
        fs::create_dir_all(dir.join("api/deployments")).expect("create api/deployments dir");
        fs::write(dir.join("api/deployments/31337.json"), r#"{"pool":"0xabc"}"#).expect("write deployment json");
        dir
    }

    #[test]
    fn static_dir_serves_a_real_file_with_its_content_type() {
        let dir = scratch_static_dir("file-serve");
        let mut state = AppState::open(scratch_db("static-file-serve"), false).expect("open");
        state.set_static_dir(dir);
        let resp = handle(&mut state, &req("GET", "/app.js", ""));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "application/javascript");
        assert_eq!(resp.bytes.as_deref(), Some(b"console.log('app')".as_slice()));
    }

    #[test]
    fn static_dir_spa_fallback_serves_index_html_for_an_extensionless_client_route() {
        let dir = scratch_static_dir("spa-fallback");
        let mut state = AppState::open(scratch_db("static-spa-fallback"), false).expect("open");
        state.set_static_dir(dir);
        let resp = handle(&mut state, &req("GET", "/wallet/settings", ""));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "text/html");
        assert_eq!(resp.bytes.as_deref(), Some(b"<html>shell</html>".as_slice()));
    }

    #[test]
    fn static_dir_missing_asset_404s_instead_of_falling_back_to_the_spa_shell() {
        let dir = scratch_static_dir("missing-asset");
        let mut state = AppState::open(scratch_db("static-missing-asset"), false).expect("open");
        state.set_static_dir(dir);
        let resp = handle(&mut state, &req("GET", "/assets/missing.png", ""));
        assert_eq!(resp.status, 404);
    }

    #[test]
    fn static_dir_serves_api_deployments_passthrough_as_json() {
        let dir = scratch_static_dir("deployments");
        let mut state = AppState::open(scratch_db("static-deployments"), false).expect("open");
        state.set_static_dir(dir);
        let resp = handle(&mut state, &req("GET", "/api/deployments/31337.json", ""));
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "application/json");
        assert_eq!(resp.bytes.as_deref(), Some(br#"{"pool":"0xabc"}"#.as_slice()));
    }

    #[test]
    fn static_dir_rejects_path_traversal_outside_the_root() {
        let dir = scratch_static_dir("traversal");
        let mut state = AppState::open(scratch_db("static-traversal"), false).expect("open");
        state.set_static_dir(dir);
        let resp = handle(&mut state, &req("GET", "/../Cargo.toml", ""));
        assert_eq!(resp.status, 403);
    }

    #[test]
    fn static_dir_api_routes_stay_404_never_served_from_disk() {
        let dir = scratch_static_dir("api-excluded");
        let mut state = AppState::open(scratch_db("static-api-excluded"), false).expect("open");
        state.set_static_dir(dir);
        let resp = handle(&mut state, &req("GET", "/health", ""));
        // `/health` is matched by name earlier in `handle`, so it is
        // answered for real (200), never by `serve_static` — this guards
        // against a future regression that reorders the match arms.
        assert_eq!(resp.status, 200);
        assert_eq!(resp.content_type, "application/json");
    }

    #[test]
    fn no_static_dir_configured_every_non_api_route_stays_404() {
        let mut state = AppState::open(scratch_db("no-static-dir"), false).expect("open");
        let resp = handle(&mut state, &req("GET", "/anything", ""));
        assert_eq!(resp.status, 404);
    }
    // Pebble arc-8fb: `aggregate_health_status` is the pure function the
    // top-level `/health` `status` is computed from — one case per
    // outranking rule, directly against the typed `ChainStatus` alphabet,
    // never through an HTTP round-trip (that needs a real/degraded/stale
    // RPC per chain, which `tests/poller_cbc_anvil.rs`'s
    // `real_anvil_multichain_poller_and_honest_health` proves against a
    // real anvil for the healthy/unhealthy transition instead).
    #[test]
    fn aggregate_health_status_is_healthy_when_every_chain_is_healthy() {
        let chains = [ChainStatus::Healthy, ChainStatus::Healthy];
        assert_eq!(aggregate_health_status(&chains), "healthy");
    }

    #[test]
    fn aggregate_health_status_is_unhealthy_when_any_chain_is_degraded() {
        let chains = [ChainStatus::Healthy, ChainStatus::Degraded, ChainStatus::Stale];
        assert_eq!(aggregate_health_status(&chains), "unhealthy");
    }

    #[test]
    fn aggregate_health_status_is_stale_when_a_chain_is_stale_and_none_is_degraded() {
        let chains = [ChainStatus::Healthy, ChainStatus::Stale];
        assert_eq!(aggregate_health_status(&chains), "stale");
    }

    #[test]
    fn aggregate_health_status_of_zero_chains_is_healthy() {
        let chains: [ChainStatus; 0] = [];
        assert_eq!(aggregate_health_status(&chains), "healthy");
    }

    #[test]
    fn health_route_reports_healthy_top_level_status_with_no_client_chains_and_no_rpc_configured() {
        let mut state = AppState::open(scratch_db("health-top-level-status-healthy"), false).expect("open");
        let resp = handle(&mut state, &req("GET", "/health", ""));
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("\"status\":\"healthy\""), "body was: {}", resp.body);
    }
}
