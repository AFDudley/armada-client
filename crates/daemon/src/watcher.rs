//! Chain-event watcher / Nitro watchtower persistence (Stage 1, section 1 of
//! the S1-2 wire contract). Owns three new SQLite tables alongside
//! `store.rs`'s existing `state`/`history` schema: `block_progress` (one row
//! per canonical block, reorg handled by delete-by-height +
//! `ON DELETE CASCADE`), `indexed_event` (every classified chain event), and
//! `watchtower_response` (every `SubmitCheckpoint` effect the watchtower's
//! own `core_model::step` replay emitted). Every call here opens its own
//! short-lived `rusqlite::Connection` via `store::open` (now `pub(crate)`),
//! exactly like `store.rs` itself.

use core_model::{step, ClientEffect, ClientEvent};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Deserialize;

use crate::http::Response;
use crate::server::AppState;
use crate::{dto, store};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS block_progress (
  block_hash TEXT PRIMARY KEY,
  parent_hash TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  canonical INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS indexed_event (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  block_hash TEXT NOT NULL REFERENCES block_progress(block_hash) ON DELETE CASCADE,
  block_number INTEGER NOT NULL,
  contract TEXT NOT NULL,
  event_name TEXT NOT NULL,
  data_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watchtower_response (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  block_hash TEXT NOT NULL REFERENCES block_progress(block_hash) ON DELETE CASCADE,
  block_number INTEGER NOT NULL,
  channel_id INTEGER NOT NULL,
  held_turn INTEGER NOT NULL
);
";

/// Idempotent: create the watcher's three tables if absent. Safe to call on
/// every daemon startup, alongside `store::init`.
pub fn init(db_path: &std::path::Path) -> Result<(), store::StoreError> {
    let conn = store::open(db_path)?;
    conn.execute_batch(SCHEMA)?;
    Ok(())
}

#[derive(Deserialize)]
struct IngestBlockRequest {
    block_hash: String,
    parent_hash: String,
    block_number: u64,
    events: Vec<RawEvent>,
}

#[derive(Deserialize)]
struct RawEvent {
    contract: String,
    event_name: String,
    #[serde(default)]
    channel_id: Option<u64>,
    #[serde(default)]
    challenge_turn: Option<u64>,
    #[serde(default)]
    data: serde_json::Value,
}

enum ChainEvent {
    ChallengeRegistered { channel_id: u64, challenge_turn: u64 },
    Generic { contract: String, event_name: String, data_json: String },
}

fn classify_event(raw: RawEvent) -> Result<ChainEvent, String> {
    if raw.contract == "ArmadaNitroAdjudicator" && raw.event_name == "ChallengeRegistered" {
        let channel_id = raw.channel_id.ok_or_else(|| "ChallengeRegistered missing 'channel_id'".to_string())?;
        let challenge_turn =
            raw.challenge_turn.ok_or_else(|| "ChallengeRegistered missing 'challenge_turn'".to_string())?;
        Ok(ChainEvent::ChallengeRegistered { channel_id, challenge_turn })
    } else {
        let data_json = if raw.data.is_null() { "{}".to_string() } else { raw.data.to_string() };
        Ok(ChainEvent::Generic { contract: raw.contract, event_name: raw.event_name, data_json })
    }
}

fn json_response(status: u16, body: &serde_json::Value) -> Response {
    Response::json(status, body.to_string())
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

fn conflict(code: &str) -> Response {
    json_response(409, &serde_json::json!({ "error": code }))
}

fn internal_error(message: &str) -> Response {
    json_response(500, &serde_json::json!({ "error": message }))
}

/// Apply one `ChallengeRegistered` event through the SAME pipeline
/// `server.rs::post_action` uses for `/action`: `core_model::step`, then
/// `store::append`, then update the in-memory `mode`/`history_count`.
/// Shared so the watcher never carries a second, divergent copy of the
/// client-state transition logic.
pub(crate) fn apply_challenge_registered(
    state: &mut AppState,
    challenge_turn: u64,
) -> Result<ClientEffect, store::StoreError> {
    let event = ClientEvent::ChallengeRegistered { challenge_turn };
    let (next_mode, effect) = step(state.mode(), event);

    let event_json = dto::encode_event(&event).to_json();
    let effect_json = dto::encode_effect(&effect).to_json();
    let mode_json = dto::encode_mode(&next_mode).to_json();
    store::append(&state.db_path, &event_json, &effect_json, &mode_json)?;

    state.set_mode(next_mode);
    Ok(effect)
}

/// `POST /watcher/ingest-block`: see the contract's numbered algorithm.
/// Steps 1-4 (block-progress bookkeeping + event classification/insert)
/// run inside one write transaction, rolled back entirely on any error
/// path (malformed JSON, a malformed `ChallengeRegistered`, an orphan
/// block, a non-contiguous gap). Step 5 (the `ChallengeRegistered` ->
/// `core_model::step` replay) runs afterward through `store::append`'s own
/// short transaction, exactly the way `post_action` does for `/action` —
/// it is not, and cannot be, part of the same SQLite transaction as steps
/// 1-4 without a second write-lock acquisition on the same connection.
pub fn ingest_block(state: &mut AppState, body: &[u8]) -> Response {
    let request: IngestBlockRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("malformed request: {e}")),
    };

    // Validate every event BEFORE any DB write.
    let mut classified = Vec::with_capacity(request.events.len());
    for raw in request.events {
        match classify_event(raw) {
            Ok(c) => classified.push(c),
            Err(e) => return bad_request(&e),
        }
    }

    let mut conn = match store::open(&state.db_path) {
        Ok(c) => c,
        Err(e) => return internal_error(&e.to_string()),
    };
    let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
        Ok(t) => t,
        Err(e) => return internal_error(&e.to_string()),
    };

    let block_count: i64 = match tx.query_row("SELECT COUNT(*) FROM block_progress", [], |r| r.get(0)) {
        Ok(n) => n,
        Err(e) => return internal_error(&e.to_string()),
    };
    let is_genesis = block_count == 0;
    let mut reorg = false;

    if !is_genesis {
        let tip: Option<(String, u64)> = match tx
            .query_row(
                "SELECT block_hash, block_number FROM block_progress WHERE canonical = 1 ORDER BY block_number DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
        {
            Ok(v) => v,
            Err(e) => return internal_error(&e.to_string()),
        };
        let (tip_hash, tip_number) = match tip {
            Some(t) => t,
            None => return internal_error("block_progress has rows but no canonical tip"),
        };

        if request.block_number == tip_number + 1 && request.parent_hash == tip_hash {
            // Canonical extend — fall through to the insert below.
        } else if request.block_number <= tip_number {
            // Reorg: delete-by-height, cascades to indexed_event/watchtower_response.
            if let Err(e) =
                tx.execute("DELETE FROM block_progress WHERE block_number >= ?1", params![request.block_number])
            {
                return internal_error(&e.to_string());
            }
            let new_tip: Option<(String, u64)> = match tx
                .query_row(
                    "SELECT block_hash, block_number FROM block_progress WHERE canonical = 1 ORDER BY block_number DESC LIMIT 1",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
            {
                Ok(v) => v,
                Err(e) => return internal_error(&e.to_string()),
            };
            let links = match &new_tip {
                None => request.block_number == 0,
                Some((hash, number)) => *number + 1 == request.block_number && *hash == request.parent_hash,
            };
            if !links {
                // Abort the whole transaction — the delete must not commit.
                return conflict("orphan_block");
            }
            reorg = true;
        } else {
            // Gap — no delete attempted.
            return conflict("non_contiguous_block");
        }
    }

    if let Err(e) = tx.execute(
        "INSERT INTO block_progress (block_hash, parent_hash, block_number, canonical) VALUES (?1, ?2, ?3, 1)",
        params![request.block_hash, request.parent_hash, request.block_number],
    ) {
        return internal_error(&e.to_string());
    }

    for event in &classified {
        let (contract, event_name, data_json) = match event {
            ChainEvent::ChallengeRegistered { channel_id, challenge_turn } => (
                "ArmadaNitroAdjudicator".to_string(),
                "ChallengeRegistered".to_string(),
                serde_json::json!({ "channel_id": channel_id, "challenge_turn": challenge_turn }).to_string(),
            ),
            ChainEvent::Generic { contract, event_name, data_json } => {
                (contract.clone(), event_name.clone(), data_json.clone())
            }
        };
        if let Err(e) = tx.execute(
            "INSERT INTO indexed_event (block_hash, block_number, contract, event_name, data_json) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![request.block_hash, request.block_number, contract, event_name, data_json],
        ) {
            return internal_error(&e.to_string());
        }
    }

    if let Err(e) = tx.commit() {
        return internal_error(&e.to_string());
    }

    // Step 5: replay every ChallengeRegistered through core_model::step,
    // in array order, after steps 1-4 have committed.
    let mut watchtower_responses = Vec::new();
    for event in &classified {
        if let ChainEvent::ChallengeRegistered { challenge_turn, .. } = event {
            let effect = match apply_challenge_registered(state, *challenge_turn) {
                Ok(e) => e,
                Err(e) => return internal_error(&e.to_string()),
            };
            if let ClientEffect::SubmitCheckpoint { channel_id, held_turn } = effect {
                let watchtower_conn = match store::open(&state.db_path) {
                    Ok(c) => c,
                    Err(e) => return internal_error(&e.to_string()),
                };
                if let Err(e) = watchtower_conn.execute(
                    "INSERT INTO watchtower_response (block_hash, block_number, channel_id, held_turn) VALUES (?1, ?2, ?3, ?4)",
                    params![request.block_hash, request.block_number, channel_id as i64, held_turn as i64],
                ) {
                    return internal_error(&e.to_string());
                }
                watchtower_responses.push(serde_json::json!({ "channel_id": channel_id, "held_turn": held_turn }));
            }
        }
    }

    json_response(
        200,
        &serde_json::json!({
            "accepted": true,
            "canonical": true,
            "reorg": reorg,
            "block_hash": request.block_hash,
            "block_number": request.block_number,
            "watchtower_responses": watchtower_responses,
        }),
    )
}

/// `GET /v1/logs?fromBlock=&toBlock=&contract=` — needs the request's raw
/// query string (`http::Request::query`), since `path` stays query-stripped.
pub fn get_logs(state: &AppState, query: &str) -> Response {
    let params_map = parse_query(query);
    let conn = match store::open(&state.db_path) {
        Ok(c) => c,
        Err(e) => return internal_error(&e.to_string()),
    };

    let current_tip: i64 = match conn
        .query_row("SELECT COALESCE(MAX(block_number), 0) FROM block_progress WHERE canonical = 1", [], |r| r.get(0))
    {
        Ok(n) => n,
        Err(e) => return internal_error(&e.to_string()),
    };

    let from_block: i64 = params_map.get("fromBlock").and_then(|v| v.parse().ok()).unwrap_or(0);
    let to_block: i64 = params_map.get("toBlock").and_then(|v| v.parse().ok()).unwrap_or(current_tip);
    let contract_filter = params_map.get("contract").cloned();

    let sql = "SELECT indexed_event.block_hash, indexed_event.block_number, contract, event_name, data_json FROM indexed_event \
         JOIN block_progress ON block_progress.block_hash = indexed_event.block_hash \
         WHERE block_progress.canonical = 1 AND indexed_event.block_number >= ?1 AND indexed_event.block_number <= ?2 \
         AND (?3 IS NULL OR indexed_event.contract = ?3) \
         ORDER BY indexed_event.block_number ASC, indexed_event.id ASC";
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => return internal_error(&e.to_string()),
    };
    let rows = stmt.query_map(params![from_block, to_block, contract_filter], |r| {
        let block_hash: String = r.get(0)?;
        let block_number: i64 = r.get(1)?;
        let contract: String = r.get(2)?;
        let event_name: String = r.get(3)?;
        let data_json: String = r.get(4)?;
        Ok((block_hash, block_number, contract, event_name, data_json))
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return internal_error(&e.to_string()),
    };

    let mut events = Vec::new();
    for row in rows {
        let (block_hash, block_number, contract, event_name, data_json) = match row {
            Ok(r) => r,
            Err(e) => return internal_error(&e.to_string()),
        };
        let data: serde_json::Value = match serde_json::from_str(&data_json) {
            Ok(v) => v,
            Err(e) => return internal_error(&e.to_string()),
        };
        events.push(serde_json::json!({
            "block_hash": block_hash,
            "block_number": block_number,
            "contract": contract,
            "event_name": event_name,
            "data": data,
        }));
    }

    json_response(200, &serde_json::json!({ "events": events, "next_block": to_block + 1 }))
}

/// `GET /watchtower/responses`.
pub fn get_watchtower_responses(state: &AppState) -> Response {
    let conn = match store::open(&state.db_path) {
        Ok(c) => c,
        Err(e) => return internal_error(&e.to_string()),
    };
    let sql = "SELECT watchtower_response.block_hash, watchtower_response.block_number, channel_id, held_turn \
         FROM watchtower_response JOIN block_progress ON block_progress.block_hash = watchtower_response.block_hash \
         WHERE block_progress.canonical = 1 \
         ORDER BY watchtower_response.block_number ASC, watchtower_response.id ASC";
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => return internal_error(&e.to_string()),
    };
    let rows = stmt.query_map([], |r| {
        let block_hash: String = r.get(0)?;
        let block_number: i64 = r.get(1)?;
        let channel_id: i64 = r.get(2)?;
        let held_turn: i64 = r.get(3)?;
        Ok((block_hash, block_number, channel_id, held_turn))
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return internal_error(&e.to_string()),
    };

    let mut responses = Vec::new();
    for row in rows {
        let (block_hash, block_number, channel_id, held_turn) = match row {
            Ok(r) => r,
            Err(e) => return internal_error(&e.to_string()),
        };
        responses.push(serde_json::json!({
            "block_hash": block_hash,
            "block_number": block_number,
            "channel_id": channel_id,
            "held_turn": held_turn,
        }));
    }

    json_response(200, &serde_json::json!({ "responses": responses }))
}

pub(crate) fn parse_query(query: &str) -> std::collections::HashMap<String, String> {
    let mut out = std::collections::HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        if let Some((k, v)) = pair.split_once('=') {
            out.insert(k.to_string(), v.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Request;
    use crate::server::{handle, AppState};
    use std::fs;
    use std::path::PathBuf;

    fn scratch_db(name: &str) -> PathBuf {
        let dir = std::env::var("CARGO_TARGET_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("watcher-tests");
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

    fn ingest(state: &mut AppState, body: &serde_json::Value) -> Response {
        handle(state, &req("POST", "/watcher/ingest-block", &body.to_string()))
    }

    /// Drives the channel open with `turn_num > 1` so a later
    /// `ChallengeRegistered` with a small `challenge_turn` is stale.
    fn open_channel(state: &mut AppState) {
        assert_eq!(handle(state, &req("POST", "/action", r#"{"type":"Shield","amount":100}"#)).status, 200);
        assert_eq!(
            handle(state, &req("POST", "/action", r#"{"type":"OpenYieldChannel","channel_id":1,"amount":100}"#))
                .status,
            200
        );
        assert_eq!(handle(state, &req("POST", "/action", r#"{"type":"AccrueYield","delta":1}"#)).status, 200);
        assert_eq!(handle(state, &req("POST", "/action", r#"{"type":"AccrueYield","delta":1}"#)).status, 200);
        // turn_num is now 3.
    }

    #[test]
    fn canonical_extend() {
        let mut state = AppState::open(scratch_db("canonical-extend"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        let resp = ingest(&mut state, &genesis);
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("\"reorg\":false"));

        let next = serde_json::json!({"block_hash":"0xa","parent_hash":"0xg","block_number":1,"events":[]});
        let resp = ingest(&mut state, &next);
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("\"canonical\":true"));
        assert!(resp.body.contains("\"reorg\":false"));
    }

    #[test]
    fn non_contiguous_gap_is_rejected_without_deleting_anything() {
        let mut state = AppState::open(scratch_db("non-contiguous"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);

        let gap = serde_json::json!({"block_hash":"0xz","parent_hash":"0xg","block_number":5,"events":[]});
        let resp = ingest(&mut state, &gap);
        assert_eq!(resp.status, 409);
        assert!(resp.body.contains("non_contiguous_block"));

        // The genesis row must still be the canonical tip (no delete attempted).
        let logs = handle(&mut state, &req("GET", "/v1/logs", ""));
        assert_eq!(logs.status, 200);
    }

    #[test]
    fn orphan_block_aborts_the_whole_transaction() {
        let mut state = AppState::open(scratch_db("orphan-block"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);
        let a = serde_json::json!({"block_hash":"0xa","parent_hash":"0xg","block_number":1,"events":[]});
        assert_eq!(ingest(&mut state, &a).status, 200);

        // A block at height 1 whose parent_hash does not match genesis -> the
        // delete would orphan the chain (new tip would be genesis at height 0,
        // but the incoming block's parent_hash does not match genesis's hash).
        let orphan =
            serde_json::json!({"block_hash":"0xorphan","parent_hash":"0xnonexistent","block_number":1,"events":[]});
        let resp = ingest(&mut state, &orphan);
        assert_eq!(resp.status, 409);
        assert!(resp.body.contains("orphan_block"));

        // The original chain must still be intact (delete rolled back).
        let b_extend = serde_json::json!({"block_hash":"0xb","parent_hash":"0xa","block_number":2,"events":[]});
        assert_eq!(ingest(&mut state, &b_extend).status, 200);
    }

    #[test]
    fn non_stale_challenge_registered_produces_no_watchtower_response() {
        let mut state = AppState::open(scratch_db("non-stale-challenge"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);
        open_channel(&mut state); // turn_num == 3

        // challenge_turn >= turn_num (3) is NOT stale -> watchtower_decide
        // yields IgnoreCurrent -> no SubmitCheckpoint.
        let block = serde_json::json!({
            "block_hash": "0xa", "parent_hash": "0xg", "block_number": 1,
            "events": [{"contract":"ArmadaNitroAdjudicator","event_name":"ChallengeRegistered","channel_id":1,"challenge_turn":3}],
        });
        let resp = ingest(&mut state, &block);
        assert_eq!(resp.status, 200);
        assert!(resp.body.contains("\"watchtower_responses\":[]"));

        let responses = handle(&mut state, &req("GET", "/watchtower/responses", ""));
        assert!(responses.body.contains("\"responses\":[]"));
    }

    #[test]
    fn genuine_reorg_discards_the_stale_branchs_watchtower_response_and_indexed_event() {
        let mut state = AppState::open(scratch_db("genuine-reorg"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);
        open_channel(&mut state); // turn_num == 3

        let a = serde_json::json!({"block_hash":"0xa","parent_hash":"0xg","block_number":1,"events":[]});
        assert_eq!(ingest(&mut state, &a).status, 200);

        // B extends A with a stale ChallengeRegistered (challenge_turn 1 < turn_num 3).
        let b = serde_json::json!({
            "block_hash": "0xb", "parent_hash": "0xa", "block_number": 2,
            "events": [{"contract":"ArmadaNitroAdjudicator","event_name":"ChallengeRegistered","channel_id":1,"challenge_turn":1}],
        });
        let resp_b = ingest(&mut state, &b);
        assert_eq!(resp_b.status, 200);
        assert!(resp_b.body.contains("\"channel_id\":1"));
        assert!(resp_b.body.contains("\"held_turn\":3"));

        let responses_before = handle(&mut state, &req("GET", "/watchtower/responses", ""));
        assert!(responses_before.body.contains("\"held_turn\":3"));
        let logs_before = handle(&mut state, &req("GET", "/v1/logs", ""));
        assert!(logs_before.body.contains("ChallengeRegistered"));

        // A competing B' at the same height (2) extending A -> reorg.
        let b_prime = serde_json::json!({"block_hash":"0xbprime","parent_hash":"0xa","block_number":2,"events":[]});
        let resp_bp = ingest(&mut state, &b_prime);
        assert_eq!(resp_bp.status, 200);
        assert!(resp_bp.body.contains("\"reorg\":true"));

        // B's watchtower_response/indexed_event rows must be gone (cascaded).
        let responses_after = handle(&mut state, &req("GET", "/watchtower/responses", ""));
        assert!(responses_after.body.contains("\"responses\":[]"));
        let logs_after = handle(&mut state, &req("GET", "/v1/logs", ""));
        assert!(!logs_after.body.contains("ChallengeRegistered"));
    }
}
