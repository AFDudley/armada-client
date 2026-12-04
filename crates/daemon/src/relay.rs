//! Native 9-step relayer (Stage 1, section 2 of the S1-2 wire contract):
//! `GET /fees`, `POST /relay`, `GET /status/:txHash`. Gated behind
//! `AppState.relayer_enabled` exactly like the Stage 0 stub it replaces
//! (AC-009) — the gate itself still lives in `server.rs`, this module only
//! ever runs once the caller has already checked `relayer_enabled`.
//!
//! Pebble arc-28e upgraded this module so a real `armada-interface`
//! frontend (which speaks camelCase and never sends `declaredValue`) can
//! run directly against this daemon as its relayer, while every existing
//! `armada-client` integration (snake_case, explicit `declared_value`)
//! keeps working byte-for-byte: every wire field accepts both spellings
//! (`RelayRequest`'s `#[serde(alias = ...)]`s), and every error response
//! carries BOTH the legacy `error` string existing tests assert on and the
//! new `code` token `armada-interface` branches on.
//!
//! `RelayShared` is a plain field on `AppState`, no `Arc`/`Mutex`: the
//! daemon is still single-threaded/one-connection-at-a-time
//! (`server.rs`'s documented concurrency model), so in-process interior
//! mutability is unnecessary. Fee quotes/dedup/idempotency/submissions are
//! in-memory only — a daemon restart starts the relayer fresh, independent
//! of the persisted `core_model` state in `store.rs`.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

use armada_crypto::{hex, Address, B256};
use serde::Deserialize;

use crate::http::Response;
use crate::hub_custodian_rpc::HubCustodianRpcClient;

/// Default chain id / target allowlist — `pub(crate)` so `lib.rs::run` can
/// fall back to them when `--chain-id`/`--pool`/`--adjudicator` are
/// absent, and so every embedded unit test below keeps using the exact
/// values it always has (`RelayConfig::default()` is built from these).
pub(crate) const CHAIN_ID: u64 = 31337;
pub(crate) const POOL: &str = "0x0000000000000000000000000000000000000001";
pub(crate) const ADJUDICATOR: &str = "0x0000000000000000000000000000000000000003";
pub(crate) const DEFAULT_BROADCASTER_ADDRESS: &str = "0x000000000000000000000000000000000000000b";
const TRANSACT_SELECTOR: &str = "0x407ae1b2";
const DEPOSIT_FROM_NOTE_SELECTOR: &str = "0x10a87540";
const TRANSFER_FEE: u64 = 5000;
const UNSHIELD_FEE: u64 = 5000;
const FEE_TTL_MS: i64 = 30_000;
const FEE_BUFFER_BPS: i64 = 500;

fn advertised_fee() -> u64 {
    TRANSFER_FEE.min(UNSHIELD_FEE)
}

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock before UNIX_EPOCH").as_millis() as i64
}

fn hash_data(data: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    data.hash(&mut hasher);
    hasher.finish()
}

/// `YYYY-MM-DDTHH:MM:SSZ` — a pure-`std`, dependency-free UTC ISO-8601
/// formatter (Howard Hinnant's `civil_from_days`:
/// <http://howardhinnant.github.io/date_algorithms.html#civil_from_days>)
/// so `/health`'s `generatedAt`/`lastScanAt` never pull in `chrono`/`time`
/// for a single timestamp string (docs/process.md hermetic-dependency
/// rule — `nix/gate.nix` vendors zero new crates for this pebble).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

fn format_iso8601_utc(unix_ms: i64) -> String {
    let total_seconds = unix_ms.div_euclid(1000);
    let days = total_seconds.div_euclid(86_400);
    let secs_of_day = total_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// `/health`'s `generatedAt`/`lastScanAt` — "now," formatted.
pub fn now_iso8601_utc() -> String {
    format_iso8601_utc(now_ms())
}

/// Daemon-wide relayer wire configuration (pebble arc-28e CLI flags
/// `--chain-id`/`--pool`/`--adjudicator`/`--broadcaster-address`).
/// `Default` reproduces the historical hardcoded constants exactly, so a
/// daemon invoked with none of these flags behaves byte-for-byte like
/// before this pebble.
#[derive(Clone, Debug)]
pub struct RelayConfig {
    pub chain_id: u64,
    pub pool: String,
    pub adjudicator: String,
    pub broadcaster_address: String,
}

impl Default for RelayConfig {
    fn default() -> Self {
        RelayConfig {
            chain_id: CHAIN_ID,
            pool: POOL.to_string(),
            adjudicator: ADJUDICATOR.to_string(),
            broadcaster_address: DEFAULT_BROADCASTER_ADDRESS.to_string(),
        }
    }
}

/// Real on-chain broadcast wiring (pebble arc-28e): present exactly when
/// `--evm-rpc-url` was given at startup. `sender` is either
/// `--relayer-sender` or (absent that flag) the RPC peer's own
/// `eth_accounts()[0]`, resolved ONCE at startup by `lib.rs::run` — never
/// re-fetched per request.
pub struct EvmBroadcast {
    pub client: HubCustodianRpcClient,
    pub sender: Address,
}

/// In-memory relayer state: fee-quote retention (one-deep: `current` and
/// `previous`), the per-chain submit lock (AC-012 step 6), the dedup
/// cache keyed `(chain_id, to_lower, hash(data))` -> tx hash (AC-012 step
/// 8, mirrors `packages/relay/src/dedup-cache.ts`), the `idempotencyKey`
/// -> tx hash replay map (pebble arc-28e, a DIFFERENT key from the dedup
/// cache above: the dedup cache catches the SAME calldata resubmitted
/// under a DIFFERENT idempotency key; this map catches the SAME
/// idempotency key resubmitted, answering the original result without
/// re-running the pipeline), and submitted transaction hashes for
/// `GET /status/:txHash`'s offline (no `--evm-rpc-url`) fallback.
#[derive(Default)]
pub struct RelayShared {
    counter: u64,
    current: Option<FeeQuote>,
    previous: Option<FeeQuote>,
    busy: bool,
    dedup: HashMap<(u64, String, u64), String>,
    idempotency: HashMap<String, String>,
    tx_counter: u64,
    submissions: HashSet<String>,
    config: RelayConfig,
    evm: Option<EvmBroadcast>,
}

impl RelayShared {
    /// Wires `--chain-id`/`--pool`/`--adjudicator`/`--broadcaster-address`
    /// (or their defaults) into this `RelayShared` — called once from
    /// `lib.rs::run`.
    pub fn configure(&mut self, config: RelayConfig) {
        self.config = config;
    }

    /// Wires a real `--evm-rpc-url` broadcast target into this
    /// `RelayShared` — called once from `lib.rs::run` when the flag was
    /// given. A fresh `RelayShared` otherwise keeps `evm: None` for the
    /// whole process lifetime (synthetic offline tx hashes, local
    /// submitted-tx-map status lookups).
    pub fn set_evm_broadcast(&mut self, evm: EvmBroadcast) {
        self.evm = Some(evm);
    }

    /// Real on-chain block height when `--evm-rpc-url` is configured,
    /// else `fallback` (the watcher's own last-processed block — the best
    /// local stand-in for "chain head" this daemon has without a live RPC
    /// peer). A transient RPC failure here also falls back rather than
    /// failing `/health` itself — `/health` reporting its own dependency
    /// is down is strictly worse than a slightly-stale `chainHead`.
    pub fn chain_head(&self, fallback: u64) -> u64 {
        match &self.evm {
            Some(evm) => evm.client.block_number().unwrap_or(fallback),
            None => fallback,
        }
    }

    /// Count of distinct transactions this process has relayed since
    /// boot — `/health`'s `chains[0].pendingCount`. This daemon does not
    /// run a background poller reconciling relayed transactions against
    /// their real on-chain outcome (`GET /status/:txHash` is the
    /// authoritative, on-demand check for any ONE transaction), so
    /// "pending" here means "relayed this boot," not "confirmed not yet
    /// observed" — documented rather than silently approximated.
    pub fn pending_count(&self) -> u64 {
        self.dedup.len() as u64
    }
}

pub struct FeeQuote {
    pub cache_id: String,
    pub expires_at_ms: i64,
    pub issued_at_ms: i64,
}

fn json_response(status: u16, body: &serde_json::Value) -> Response {
    Response::json(status, body.to_string())
}

/// Every pipeline failure response carries BOTH the legacy `error` string
/// pre-existing `armada-client` tests assert on verbatim, and the `code`
/// token `armada-interface` branches on — intentionally the SAME value for
/// every step except step 5 (`FEE_INSUFFICIENT` legacy / `FEE_TOO_LOW`
/// armada-interface), which has its own `error_response` call below rather
/// than going through this shared helper.
fn error_response(status: u16, error: &str, code: &str) -> Response {
    json_response(status, &serde_json::json!({ "error": error, "code": code }))
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

/// `GET /fees`: issues a fresh `FeeQuote`, shifting the previous `current`
/// into `previous` (one-deep retention — AC-005's grace window checks
/// both). `query` is the raw (un-decoded) query string off `?chainId=...`
/// — present and mismatching the configured `chain_id` is a `400`, never a
/// silent ignore (a client asking this daemon to quote a chain it is not
/// configured for must not get back a quote for the WRONG chain).
pub fn fees(relay: &mut RelayShared, query: &str) -> Response {
    let params = crate::watcher::parse_query(query);
    if let Some(raw) = params.get("chainId") {
        let matches = raw.parse::<u64>().map(|requested| requested == relay.config.chain_id).unwrap_or(false);
        if !matches {
            return error_response(400, "unsupported chainId", "INVALID_CHAIN");
        }
    }

    let issued_at_ms = now_ms();
    let expires_at_ms = issued_at_ms + FEE_TTL_MS;
    let cache_id = format!("fee-{}-{issued_at_ms}-{}", relay.config.chain_id, relay.counter);
    relay.counter += 1;
    relay.previous = relay.current.take();
    relay.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms, issued_at_ms });

    json_response(
        200,
        &serde_json::json!({
            // armada-interface (camelCase, `src/lib/relayer.ts`'s `FeeQuote` shape).
            "cacheId": cache_id,
            "expiresAt": expires_at_ms,
            "chainId": relay.config.chain_id,
            "broadcasterShieldedAddress": relay.config.broadcaster_address,
            "broadcasterRailgunAddress": relay.config.broadcaster_address,
            // legacy armada-client (snake_case).
            "cache_id": cache_id,
            "expires_at_ms": expires_at_ms,
            "chain_id": relay.config.chain_id,
            "broadcaster_railgun_address": relay.config.broadcaster_address,
            "fees": {
                // armada-interface's per-operation fee categories. Only
                // transfer/unshield are priced (mirroring the pipeline's
                // own `advertised_fee()`); the rest are free (`"0"`) —
                // this daemon has no distinct pricing tier for them yet.
                "transfer": TRANSFER_FEE.to_string(),
                "unshield": UNSHIELD_FEE.to_string(),
                "crossContract": "0",
                "crossChainShield": "0",
                "crossChainUnshield": "0",
                "shield": "0",
                "shieldXchain": "0",
                // legacy armada-client fee fields.
                "yield": "0",
                "gas": "0",
                "gasless": "0",
                "cross_chain": "0",
            },
        }),
    )
}

#[derive(Deserialize)]
struct RelayRequest {
    #[serde(alias = "chainId")]
    chain_id: u64,
    to: String,
    data: String,
    #[serde(alias = "feesCacheId", alias = "fees_cache_id")]
    cache_id: String,
    /// CRITICAL: `armada-interface` never sends `declaredValue` /
    /// `declared_value` — `None` is treated as satisfying the quoted fee
    /// (step 5 below), never rejected. Only an EXPLICIT value below the
    /// advertised fee (or unparseable) fails closed.
    #[serde(default, alias = "declaredValue")]
    declared_value: Option<String>,
    /// Re-submitting the same `idempotencyKey` replays the original
    /// result (step 0 below) instead of re-running the pipeline.
    #[serde(default, alias = "idempotencyKey")]
    idempotency_key: Option<String>,
    // `feeShieldRandom` (armada-interface) carries no meaning for this
    // daemon's pipeline and is accepted-but-ignored by `serde`'s default
    // "unknown fields are ignored" behavior — no field needed here.
}

/// Decode a `0x`-prefixed hex calldata string into raw bytes for a real
/// `eth_sendTransaction` broadcast — `Err` on malformed hex (never
/// silently truncated/zero-filled).
fn decode_hex_data(data: &str) -> Result<Vec<u8>, ()> {
    let stripped = data.strip_prefix("0x").unwrap_or(data);
    hex::decode(stripped).map_err(|_| ())
}

/// Step 9 (submit): a real `eth_sendTransaction` broadcast when
/// `--evm-rpc-url` is configured, else a deterministic synthetic tx hash
/// (offline tests' historical behavior, preserved byte-for-byte).
fn submit(relay: &mut RelayShared, to_lower: &str, data_hex: &str) -> Result<String, ()> {
    if let Some(evm) = &relay.evm {
        let to: Address = to_lower.parse().map_err(|_| ())?;
        let data_bytes = decode_hex_data(data_hex)?;
        return evm.client.send_transaction(evm.sender, to, &data_bytes).map(|hash| hash.to_string()).map_err(|_| ());
    }
    let hash = format!("0x{:064x}", relay.tx_counter);
    relay.tx_counter += 1;
    Ok(hash)
}

/// `POST /relay`: the 9-step pipeline (AC-004, AC-005, AC-012), preceded
/// by step 0's idempotency-key replay — exact order, first failure wins,
/// never evaluating a later step once an earlier one has failed.
pub fn relay(relay: &mut RelayShared, body: &[u8]) -> Response {
    let request: RelayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    // 0. idempotency replay — a client resending the EXACT SAME
    // `idempotencyKey` gets back the ORIGINAL submission's txHash,
    // skipping the pipeline entirely (never a second submit). Step 8's
    // dedup-by-calldata below only ever fires for a DIFFERENT
    // idempotencyKey over the SAME calldata.
    if let Some(key) = request.idempotency_key.as_deref() {
        if let Some(prior_tx_hash) = relay.idempotency.get(key).cloned() {
            return json_response(
                200,
                &serde_json::json!({
                    "txHash": prior_tx_hash,
                    "tx_hash": prior_tx_hash,
                    "status": "pending",
                    "declared_value": request.declared_value,
                }),
            );
        }
    }

    // 1. chain
    if request.chain_id != relay.config.chain_id {
        return error_response(400, "INVALID_CHAIN", "INVALID_CHAIN");
    }

    // 2. target allowlist
    let to_lower = request.to.to_lowercase();
    if to_lower != relay.config.pool.to_lowercase() && to_lower != relay.config.adjudicator.to_lowercase() {
        return error_response(400, "INVALID_TARGET", "INVALID_TARGET");
    }

    // 3. fee cache / grace window
    let quote = relay
        .current
        .as_ref()
        .filter(|q| q.cache_id == request.cache_id)
        .or_else(|| relay.previous.as_ref().filter(|q| q.cache_id == request.cache_id));
    let quote = match quote {
        Some(q) => q,
        None => return error_response(402, "FEE_EXPIRED", "FEE_EXPIRED"),
    };
    let grace_ms = FEE_TTL_MS * FEE_BUFFER_BPS / 10_000;
    if now_ms() > quote.expires_at_ms + grace_ms {
        return error_response(402, "FEE_EXPIRED", "FEE_EXPIRED");
    }

    // 4. selector allowlist
    let selector_ok = request
        .data
        .get(0..10)
        .map(|s| s == TRANSACT_SELECTOR || s == DEPOSIT_FROM_NOTE_SELECTOR)
        .unwrap_or(false);
    if !selector_ok {
        return error_response(400, "INVALID_DATA", "INVALID_DATA");
    }

    // 5. fail-closed fee verification — CRITICAL: an OMITTED
    // declared_value/declaredValue (armada-interface never sends it) is
    // treated as satisfying the quoted fee; only an EXPLICIT value below
    // the advertised fee, or an explicit value that fails to parse,
    // fails closed.
    if let Some(raw) = &request.declared_value {
        let satisfies = raw.parse::<u64>().map(|v| v >= advertised_fee()).unwrap_or(false);
        if !satisfies {
            return error_response(402, "FEE_INSUFFICIENT", "FEE_TOO_LOW");
        }
    }

    // 6. lock
    if relay.busy {
        return error_response(503, "RELAYER_BUSY", "RELAYER_BUSY");
    }
    relay.busy = true;

    // From here on every remaining path (steps 7-9, success or failure)
    // MUST reset `relay.busy = false` before returning — a leaked `true`
    // would wedge the relayer forever.

    // 7. gas estimate: deterministic stand-in in offline mode (no real
    // chain); a real `--evm-rpc-url` broadcast at step 9 submits with its
    // own fixed gas limit, never re-estimated here.

    // 8. dedup — the SAME calldata relayed under a DIFFERENT
    // idempotencyKey (or no idempotencyKey at all) than its original
    // submission is a conflicting resubmission, not a replay.
    let hash = hash_data(request.data.as_bytes());
    let key = (request.chain_id, to_lower.clone(), hash);
    if let Some(prior_tx_hash) = relay.dedup.get(&key).cloned() {
        relay.busy = false;
        return json_response(
            409,
            &serde_json::json!({
                "error": "DUPLICATE_TX",
                "code": "DUPLICATE_TX",
                "prior_tx_hash": prior_tx_hash,
                "message": format!("duplicate transaction, original txHash {prior_tx_hash}"),
            }),
        );
    }

    // 9. submit
    let tx_hash = match submit(relay, &to_lower, &request.data) {
        Ok(hash) => hash,
        Err(()) => {
            relay.busy = false;
            return error_response(502, "SUBMISSION_FAILED", "SUBMISSION_FAILED");
        }
    };
    relay.dedup.insert(key, tx_hash.clone());
    relay.submissions.insert(tx_hash.clone());
    if let Some(k) = request.idempotency_key.clone() {
        relay.idempotency.insert(k, tx_hash.clone());
    }
    relay.busy = false;
    json_response(
        200,
        &serde_json::json!({
            "txHash": tx_hash,
            "tx_hash": tx_hash,
            "status": "pending",
            "declared_value": request.declared_value,
        }),
    )
}

/// `GET /status/:txHash`: a real `eth_getTransactionReceipt` poll when
/// `--evm-rpc-url` is configured (never-mined -> `pending`, `status: 0x1`
/// -> `confirmed`, `status: 0x0` -> `failed`), else a local lookup against
/// this process's own submitted-tx set (known -> `confirmed` at the
/// synthetic `blockNumber: 1` every offline submission shares, unknown ->
/// `404`).
pub fn status(relay: &RelayShared, path: &str) -> Response {
    let tx_hash = path.strip_prefix("/status/").unwrap_or("");

    if let Some(evm) = &relay.evm {
        return status_onchain(evm, tx_hash);
    }

    if relay.submissions.contains(tx_hash) {
        json_response(200, &serde_json::json!({ "status": "confirmed", "blockNumber": 1, "txHash": tx_hash }))
    } else {
        error_response(404, "unknown txHash", "NOT_FOUND")
    }
}

fn status_onchain(evm: &EvmBroadcast, tx_hash: &str) -> Response {
    let hash: B256 = match tx_hash.parse() {
        Ok(h) => h,
        Err(_) => return error_response(404, "unknown txHash", "NOT_FOUND"),
    };
    match evm.client.get_transaction_receipt_status(hash) {
        Ok(None) => json_response(200, &serde_json::json!({ "status": "pending", "txHash": tx_hash })),
        Ok(Some(r)) if r.confirmed => {
            json_response(200, &serde_json::json!({ "status": "confirmed", "blockNumber": r.block_number, "txHash": tx_hash }))
        }
        Ok(Some(r)) => json_response(
            200,
            &serde_json::json!({
                "status": "failed",
                "blockNumber": r.block_number,
                "error": "Transaction reverted",
                "txHash": tx_hash,
            }),
        ),
        Err(_) => error_response(502, "status lookup failed", "STATUS_UNAVAILABLE"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_request_json(cache_id: &str, declared_value: &str) -> String {
        serde_json::json!({
            "chain_id": CHAIN_ID,
            "to": POOL,
            "data": TRANSACT_SELECTOR,
            "cache_id": cache_id,
            "declared_value": declared_value,
        })
        .to_string()
    }

    fn seed_quote(relay: &mut RelayShared) -> String {
        let issued_at_ms = now_ms();
        let cache_id = "fee-test-0".to_string();
        relay.current =
            Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
        cache_id
    }

    /// The single-threaded HTTP server can never exhibit genuine
    /// concurrent contention over live HTTP (every request runs to
    /// completion before the next connection is even accepted), so
    /// `RELAYER_BUSY` (AC-012 step 6) is proven here as a whitebox unit
    /// test instead: construct `RelayShared { busy: true, .. }` directly,
    /// assert the pipeline short-circuits with `RELAYER_BUSY` without
    /// touching the lock, then prove an ordinary call afterward still
    /// succeeds and leaves `busy` reset to `false` (no leaked lock).
    #[test]
    fn relayer_busy_short_circuits_and_a_later_call_still_succeeds_with_the_lock_reset() {
        let mut relay = RelayShared { busy: true, ..Default::default() };
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");

        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 503);
        assert!(resp.body.contains("RELAYER_BUSY"));
        assert!(relay.busy, "busy must remain true: step 6 never flips it off on the busy path itself");

        relay.busy = false;
        let ok = super::relay(&mut relay, body.as_bytes());
        assert_eq!(ok.status, 200);
        assert!(!relay.busy, "busy must be reset to false after a successful submit");
    }

    #[test]
    fn step1_invalid_chain() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({"chain_id": 1, "to": POOL, "data": TRANSACT_SELECTOR, "cache_id": "x", "declared_value": "5000"}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_CHAIN"));
    }

    #[test]
    fn step2_invalid_target() {
        let mut relay = RelayShared::default();
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": "0x00000000000000000000000000000000000099", "data": TRANSACT_SELECTOR, "cache_id": "x", "declared_value": "5000"}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_TARGET"));
    }

    #[test]
    fn step3_fee_expired_unknown_cache_id() {
        let mut relay = RelayShared::default();
        let body = valid_request_json("unknown-cache-id", "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_EXPIRED"));
    }

    #[test]
    fn step3_fee_expired_past_grace_window() {
        let mut relay = RelayShared::default();
        let issued_at_ms = now_ms() - FEE_TTL_MS * 10;
        let cache_id = "fee-old".to_string();
        relay.current =
            Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms: issued_at_ms + FEE_TTL_MS, issued_at_ms });
        let body = valid_request_json(&cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_EXPIRED"));
    }

    #[test]
    fn step4_invalid_data_selector() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": POOL, "data": "0xdeadbeef", "cache_id": cache_id, "declared_value": "5000"}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_DATA"));
    }

    /// CRITICAL (pebble arc-28e): `armada-interface` never sends
    /// `declared_value`/`declaredValue` — an OMITTED field now satisfies
    /// the quoted fee (200), the inverse of this test's pre-arc-28e name
    /// and assertion.
    #[test]
    fn step5_omitted_declared_value_satisfies_the_quoted_fee() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": POOL, "data": TRANSACT_SELECTOR, "cache_id": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(parsed["status"], "pending");
        assert!(parsed["declared_value"].is_null());
    }

    #[test]
    fn step5_fee_insufficient_declared_value_non_numeric() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "not-a-number");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    #[test]
    fn step5_fee_insufficient_declared_value_below_advertised_fee() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "1");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
        assert!(resp.body.contains("FEE_TOO_LOW"));
    }

    #[test]
    fn step8_duplicate_tx() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");
        let first = super::relay(&mut relay, body.as_bytes());
        assert_eq!(first.status, 200);
        let second = super::relay(&mut relay, body.as_bytes());
        assert_eq!(second.status, 409);
        assert!(second.body.contains("DUPLICATE_TX"));
        assert!(second.body.contains("prior_tx_hash"));
    }

    /// A resubmission carrying the SAME `idempotencyKey` (and the same
    /// calldata, exactly a client retry) replays the ORIGINAL txHash with
    /// `200`, never the `409 DUPLICATE_TX` a different-idempotencyKey
    /// resubmission of the same calldata gets (`step8_duplicate_tx`
    /// above).
    #[test]
    fn idempotency_key_replay_returns_the_original_tx_hash() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({
            "chainId": CHAIN_ID,
            "to": POOL,
            "data": TRANSACT_SELECTOR,
            "feesCacheId": cache_id,
            "idempotencyKey": "key-1",
        })
        .to_string();
        let first = super::relay(&mut relay, body.as_bytes());
        assert_eq!(first.status, 200);
        let first_json: serde_json::Value = serde_json::from_str(&first.body).expect("valid json");

        let replay = super::relay(&mut relay, body.as_bytes());
        assert_eq!(replay.status, 200);
        let replay_json: serde_json::Value = serde_json::from_str(&replay.body).expect("valid json");
        assert_eq!(replay_json["txHash"], first_json["txHash"]);
        assert_eq!(replay_json["tx_hash"], first_json["tx_hash"]);
    }

    /// `GET /fees` must carry both the camelCase fields `armada-interface`
    /// reads and the legacy snake_case fields existing `armada-client`
    /// integrations read, off the SAME response.
    #[test]
    fn fees_response_carries_both_camel_and_snake_case_fields() {
        let mut relay = RelayShared::default();
        let resp = super::fees(&mut relay, "");
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert!(parsed["cacheId"].as_str().is_some());
        assert!(parsed["cache_id"].as_str().is_some());
        assert_eq!(parsed["chainId"], CHAIN_ID);
        assert_eq!(parsed["chain_id"], CHAIN_ID);
        assert!(parsed["broadcasterShieldedAddress"].as_str().is_some());
        assert!(parsed["fees"]["crossContract"].as_str().is_some());
    }

    #[test]
    fn fees_rejects_a_mismatched_chain_id_query_param() {
        let mut relay = RelayShared::default();
        let resp = super::fees(&mut relay, "chainId=999");
        assert_eq!(resp.status, 400);
        assert!(resp.body.contains("INVALID_CHAIN"));
    }

    #[test]
    fn full_success_path_then_status_lookup() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "5000");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 200);
        let parsed: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        let tx_hash = parsed["tx_hash"].as_str().expect("tx_hash present").to_string();
        assert_eq!(parsed["status"], "pending");

        // Offline (no `--evm-rpc-url`): a known submission reports
        // `confirmed` immediately — this daemon never tracked a separate
        // "still pending" state for its own synthetic tx hashes.
        let status_resp = super::status(&relay, &format!("/status/{tx_hash}"));
        assert_eq!(status_resp.status, 200);
        assert!(status_resp.body.contains("confirmed"));

        let unknown_resp = super::status(&relay, "/status/0xdoesnotexist");
        assert_eq!(unknown_resp.status, 404);
        assert!(unknown_resp.body.contains("NOT_FOUND"));
    }
}
