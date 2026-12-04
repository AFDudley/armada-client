//! Route dispatch: the one place that ties the HTTP transport (`http.rs`),
//! the wire DTOs (`dto.rs`), the pure core (`core_model::step`), and SQLite
//! persistence (`store.rs`) together. Single-threaded by design — Stage 0's
//! founding rule is "shallow and running first" (docs/process.md); a
//! connection pool / async executor is depth, a later pass, not part of
//! getting the shield -> yield -> watchtower -> settle -> unshield loop
//! running end to end.

use std::path::PathBuf;

use core_model::{step, ClientMode};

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

pub struct AppState {
    pub db_path: PathBuf,
    pub relayer_enabled: bool,
    pub relay: relay::RelayShared,
    pub transport: crate::transport::InMemoryRouter,
    /// `None` (the default `AppState::open` always starts with) means
    /// the `/hub-custodian/*` routes answer `404` — see `handle` below —
    /// exactly `--enable-relayer`'s absent-means-disabled convention.
    pub hub_custodian: Option<HubCustodianConfig>,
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

    /// Current `core_model::ClientMode` — `watcher.rs`'s `ChallengeRegistered`
    /// replay reads this through the same pipeline `post_action` uses,
    /// never a second copy of the state machine.
    pub(crate) fn mode(&self) -> ClientMode {
        self.mode
    }

    /// Set after a successful `core_model::step` + `store::append`, bumping
    /// `history_count` exactly the way `post_action` does inline.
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
        ("POST", "/action") => post_action(state, &request.body),
        ("GET", "/fees") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                relay::fees(&mut state.relay)
            }
        }
        ("POST", "/relay") => {
            if !state.relayer_enabled {
                relayer_disabled()
            } else {
                relay::relay(&mut state.relay, &request.body)
            }
        }
        ("POST", "/watcher/ingest-block") => crate::watcher::ingest_block(state, &request.body),
        ("GET", "/v1/logs") => crate::watcher::get_logs(state, &request.query),
        ("GET", "/watchtower/responses") => crate::watcher::get_watchtower_responses(state),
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
        ("POST", "/hub-custodian/verify-delegate") => match &state.hub_custodian {
            Some(config) => crate::routes::hub_custodian_verify_delegate(config, &request.body),
            None => hub_custodian_disabled(),
        },
        ("POST", "/hub-custodian/sync-logs") => match &state.hub_custodian {
            Some(config) => crate::routes::hub_custodian_sync_logs(config),
            None => hub_custodian_disabled(),
        },
        _ if request.method == "GET" && request.path.starts_with("/status/") => {
            if state.relayer_enabled {
                relay::status(&state.relay, &request.path)
            } else {
                relayer_disabled()
            }
        }
        _ => Response::json(404, Value::obj(vec![("error", Value::String("not_found".to_string()))]).to_json()),
    }
}

fn health(state: &AppState) -> Response {
    let body = Value::obj(vec![
        ("status", Value::String("healthy".to_string())),
        ("core_model", Value::String("lean-4.35.0-emitted".to_string())),
        ("relayer_enabled", Value::Bool(state.relayer_enabled)),
        ("mode", dto::encode_mode(&state.mode)),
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

fn post_action(state: &mut AppState, body: &[u8]) -> Response {
    let text = match core::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return bad_request("request body is not valid UTF-8"),
    };
    let value = match crate::json::parse(text) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let event = match dto::parse_event(&value) {
        Ok(e) => e,
        Err(e) => return bad_request(&e.to_string()),
    };

    let (next_mode, effect) = step(state.mode, event);
    let accepted = !core_model::effect_is_reject(&effect);

    let event_json = dto::encode_event(&event).to_json();
    let effect_json = dto::encode_effect(&effect).to_json();
    let mode_json = dto::encode_mode(&next_mode).to_json();
    if let Err(e) = store::append(&state.db_path, &event_json, &effect_json, &mode_json) {
        return internal_error(&e.to_string());
    }

    state.mode = next_mode;
    state.history_count += 1;

    let status = if accepted { 200 } else { 422 };
    let body = Value::obj(vec![
        ("accepted", Value::Bool(accepted)),
        ("mode", dto::encode_mode(&next_mode)),
        ("effect", dto::encode_effect(&effect)),
    ]);
    Response::json(status, body.to_json())
}


fn relayer_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("relayer_disabled".to_string()))]).to_json())
}

fn hub_custodian_disabled() -> Response {
    Response::json(404, Value::obj(vec![("error", Value::String("hub_custodian_disabled".to_string()))]).to_json())
}

fn bad_request(message: &str) -> Response {
    Response::json(400, Value::obj(vec![("error", Value::String(message.to_string()))]).to_json())
}

fn internal_error(message: &str) -> Response {
    Response::json(500, Value::obj(vec![("error", Value::String(message.to_string()))]).to_json())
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
}
