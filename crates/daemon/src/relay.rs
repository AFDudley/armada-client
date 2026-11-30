//! Native 9-step relayer (Stage 1, section 2 of the S1-2 wire contract):
//! `GET /fees`, `POST /relay`, `GET /status/:txHash`. Gated behind
//! `AppState.relayer_enabled` exactly like the Stage 0 stub it replaces
//! (AC-009) — the gate itself still lives in `server.rs`, this module only
//! ever runs once the caller has already checked `relayer_enabled`.
//!
//! `RelayShared` is a plain field on `AppState`, no `Arc`/`Mutex`: the
//! daemon is still single-threaded/one-connection-at-a-time
//! (`server.rs`'s documented concurrency model), so in-process interior
//! mutability is unnecessary. Fee quotes/dedup/submissions are in-memory
//! only — a daemon restart starts the relayer fresh, independent of the
//! persisted `core_model` state in `store.rs`.

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;

use crate::http::Response;

const CHAIN_ID: u64 = 31337;
const POOL: &str = "0x0000000000000000000000000000000000000001";
const ADJUDICATOR: &str = "0x0000000000000000000000000000000000000003";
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

pub struct FeeQuote {
    pub cache_id: String,
    pub expires_at_ms: i64,
    pub issued_at_ms: i64,
}

/// In-memory relayer state: fee-quote retention (one-deep: `current` and
/// `previous`), the per-chain submit lock (AC-012 step 6), the dedup
/// cache keyed `(chain_id, to_lower, hash(data))` -> tx hash (AC-012 step
/// 8, mirrors `packages/relay/src/dedup-cache.ts`), and submitted
/// transaction statuses for `GET /status/:txHash`.
#[derive(Default)]
pub struct RelayShared {
    counter: u64,
    current: Option<FeeQuote>,
    previous: Option<FeeQuote>,
    busy: bool,
    dedup: HashMap<(u64, String, u64), String>,
    tx_counter: u64,
    submissions: HashMap<String, String>,
}

fn json_response(status: u16, body: &serde_json::Value) -> Response {
    Response::json(status, body.to_string())
}

fn error_response(status: u16, code: &str) -> Response {
    json_response(status, &serde_json::json!({ "error": code }))
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

/// `GET /fees`: issues a fresh `FeeQuote`, shifting the previous `current`
/// into `previous` (one-deep retention — AC-005's grace window checks
/// both).
pub fn fees(relay: &mut RelayShared) -> Response {
    let issued_at_ms = now_ms();
    let expires_at_ms = issued_at_ms + FEE_TTL_MS;
    let cache_id = format!("fee-{CHAIN_ID}-{issued_at_ms}-{}", relay.counter);
    relay.counter += 1;
    relay.previous = relay.current.take();
    relay.current = Some(FeeQuote { cache_id: cache_id.clone(), expires_at_ms, issued_at_ms });

    json_response(
        200,
        &serde_json::json!({
            "cache_id": cache_id,
            "expires_at_ms": expires_at_ms,
            "chain_id": CHAIN_ID,
            "broadcaster_railgun_address": "0x000000000000000000000000000000000000000b",
            "fees": {
                "transfer": TRANSFER_FEE.to_string(),
                "unshield": UNSHIELD_FEE.to_string(),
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
    chain_id: u64,
    to: String,
    data: String,
    cache_id: String,
    #[serde(default)]
    declared_value: Option<String>,
}

/// `POST /relay`: the 9-step pipeline (AC-004, AC-005, AC-012) — exact
/// order, first failure wins, never evaluating a later step once an
/// earlier one has failed.
pub fn relay(relay: &mut RelayShared, body: &[u8]) -> Response {
    let request: RelayRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    // 1. chain
    if request.chain_id != CHAIN_ID {
        return error_response(400, "INVALID_CHAIN");
    }

    // 2. target allowlist
    let to_lower = request.to.to_lowercase();
    if to_lower != POOL && to_lower != ADJUDICATOR {
        return error_response(400, "INVALID_TARGET");
    }

    // 3. fee cache / grace window
    let quote = relay
        .current
        .as_ref()
        .filter(|q| q.cache_id == request.cache_id)
        .or_else(|| relay.previous.as_ref().filter(|q| q.cache_id == request.cache_id));
    let quote = match quote {
        Some(q) => q,
        None => return error_response(402, "FEE_EXPIRED"),
    };
    let grace_ms = FEE_TTL_MS * FEE_BUFFER_BPS / 10_000;
    if now_ms() > quote.expires_at_ms + grace_ms {
        return error_response(402, "FEE_EXPIRED");
    }

    // 4. selector allowlist
    let selector_ok = request
        .data
        .get(0..10)
        .map(|s| s == TRANSACT_SELECTOR || s == DEPOSIT_FROM_NOTE_SELECTOR)
        .unwrap_or(false);
    if !selector_ok {
        return error_response(400, "INVALID_DATA");
    }

    // 5. fail-closed fee verification
    let declared_value: Option<u64> = request.declared_value.as_deref().and_then(|s| s.parse::<u64>().ok());
    let declared_value = match declared_value {
        Some(v) => v,
        None => return error_response(402, "FEE_INSUFFICIENT"),
    };
    if declared_value < advertised_fee() {
        return error_response(402, "FEE_INSUFFICIENT");
    }

    // 6. lock
    if relay.busy {
        return error_response(503, "RELAYER_BUSY");
    }
    relay.busy = true;

    // From here on every remaining path (steps 7-9, success or failure)
    // MUST reset `relay.busy = false` before returning — a leaked `true`
    // would wedge the relayer forever.

    // 7. gas estimate: deterministic stand-in, always succeeds (no real
    // chain in this environment).

    // 8. dedup
    let hash = hash_data(request.data.as_bytes());
    let key = (request.chain_id, to_lower, hash);
    if let Some(prior_tx_hash) = relay.dedup.get(&key).cloned() {
        relay.busy = false;
        return json_response(409, &serde_json::json!({ "error": "DUPLICATE_TX", "prior_tx_hash": prior_tx_hash }));
    }

    // 9. submit
    let tx_hash = format!("0x{:064x}", relay.tx_counter);
    relay.tx_counter += 1;
    relay.dedup.insert(key, tx_hash.clone());
    relay.submissions.insert(tx_hash.clone(), "pending".to_string());
    relay.busy = false;
    json_response(200, &serde_json::json!({ "tx_hash": tx_hash, "status": "pending" }))
}

/// `GET /status/:txHash`.
pub fn status(relay: &RelayShared, path: &str) -> Response {
    let tx_hash = path.strip_prefix("/status/").unwrap_or("");
    match relay.submissions.get(tx_hash) {
        Some(status) => json_response(200, &serde_json::json!({ "tx_hash": tx_hash, "status": status })),
        None => error_response(404, "unknown_tx_hash"),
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

    #[test]
    fn step5_fee_insufficient_missing_declared_value_fails_closed() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = serde_json::json!({"chain_id": CHAIN_ID, "to": POOL, "data": TRANSACT_SELECTOR, "cache_id": cache_id}).to_string();
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
    }

    #[test]
    fn step5_fee_insufficient_declared_value_non_numeric() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "not-a-number");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
    }

    #[test]
    fn step5_fee_insufficient_declared_value_below_advertised_fee() {
        let mut relay = RelayShared::default();
        let cache_id = seed_quote(&mut relay);
        let body = valid_request_json(&cache_id, "1");
        let resp = super::relay(&mut relay, body.as_bytes());
        assert_eq!(resp.status, 402);
        assert!(resp.body.contains("FEE_INSUFFICIENT"));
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

        let status_resp = super::status(&relay, &format!("/status/{tx_hash}"));
        assert_eq!(status_resp.status, 200);
        assert!(status_resp.body.contains("pending"));

        let unknown_resp = super::status(&relay, "/status/0xdoesnotexist");
        assert_eq!(unknown_resp.status, 404);
        assert!(unknown_resp.body.contains("unknown_tx_hash"));
    }
}
