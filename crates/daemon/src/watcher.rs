//! Chain-event watcher / Nitro watchtower persistence (Stage 1, section 1 of
//! the S1-2 wire contract). Owns `block_progress` (one row per canonical
//! block, reorg handled by delete-by-height + `ON DELETE CASCADE`),
//! `indexed_event` (every classified chain event), and `watchtower_response`
//! (every `SubmitCheckpoint` effect the watchtower's own `core_model::step`
//! replay emitted) alongside `store.rs`'s existing `state`/`history` schema.
//! Also owns the `/v2/quick-sync/:chainId` read path (requirement 1):
//! `pool_event` (one row per `(chain_id, block_number, log_index)` —
//! `Shield`/`Transact`/`Nullifier`/`Unshield`, classified the same way
//! `ingest_block` classifies `ChallengeRegistered`) and `chain_sync` (one
//! row per `chain_id` tracking `synced_through_block`). Every call here
//! opens its own short-lived `rusqlite::Connection` via `store::open` (now
//! `pub(crate)`), exactly like `store.rs` itself.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use armada_crypto::{hex, keccak256, Address, B256, U256};
use core_model::{step, ClientEffect, ClientEvent};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::Deserialize;

use crate::http::Response;
use crate::hub_custodian_rpc::{HubCustodianRpcClient, Log};
use crate::poseidon::{poseidon3, SNARK_SCALAR_FIELD};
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
CREATE TABLE IF NOT EXISTS pool_event (
  chain_id INTEGER NOT NULL,
  block_number INTEGER NOT NULL,
  log_index INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  data_json TEXT NOT NULL,
  PRIMARY KEY (chain_id, block_number, log_index)
);
CREATE TABLE IF NOT EXISTS chain_sync (
  chain_id INTEGER PRIMARY KEY,
  synced_through_block INTEGER NOT NULL
);
";

/// Idempotent: create the watcher's tables if absent. Safe to call on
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
    /// Required for a `Shield`/`Transact`/`Nullifier`/`Unshield` pool
    /// event (requirement 1) — which chain the deployed pool this event
    /// came from lives on.
    #[serde(default)]
    chain_id: Option<u64>,
    /// Required alongside `chain_id` — the pool event's position within
    /// its block, completing `pool_event`'s `(chain_id, block_number,
    /// log_index)` primary key.
    #[serde(default)]
    log_index: Option<u64>,
    #[serde(default)]
    data: serde_json::Value,
}

/// `@armada/sdk` `QuickSyncResponse`'s four pool event kinds (requirement
/// 1) — a typed alphabet, not a bare `event_name` string, so an unknown
/// `event_name` on a non-`ChallengeRegistered` event still falls through
/// to `ChainEvent::Generic` (logged for `/v1/logs`, not quick-sync) rather
/// than being silently coerced into one of these four.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolEventKind {
    Shield,
    Transact,
    Nullifier,
    Unshield,
}

impl PoolEventKind {
    fn as_str(self) -> &'static str {
        match self {
            PoolEventKind::Shield => "Shield",
            PoolEventKind::Transact => "Transact",
            PoolEventKind::Nullifier => "Nullifier",
            PoolEventKind::Unshield => "Unshield",
        }
    }

    fn parse(event_name: &str) -> Option<PoolEventKind> {
        match event_name {
            "Shield" => Some(PoolEventKind::Shield),
            "Transact" => Some(PoolEventKind::Transact),
            "Nullifier" => Some(PoolEventKind::Nullifier),
            "Unshield" => Some(PoolEventKind::Unshield),
            _ => None,
        }
    }
}

enum ChainEvent {
    ChallengeRegistered { channel_id: u64, challenge_turn: u64 },
    Pool { contract: String, chain_id: u64, log_index: u64, kind: PoolEventKind, data_json: String },
    Generic { contract: String, event_name: String, data_json: String },
}

fn classify_event(raw: RawEvent) -> Result<ChainEvent, String> {
    if raw.contract == "ArmadaNitroAdjudicator" && raw.event_name == "ChallengeRegistered" {
        let channel_id = raw.channel_id.ok_or_else(|| "ChallengeRegistered missing 'channel_id'".to_string())?;
        let challenge_turn =
            raw.challenge_turn.ok_or_else(|| "ChallengeRegistered missing 'challenge_turn'".to_string())?;
        Ok(ChainEvent::ChallengeRegistered { channel_id, challenge_turn })
    } else if let Some(kind) = PoolEventKind::parse(&raw.event_name) {
        let chain_id = raw.chain_id.ok_or_else(|| format!("{} missing 'chain_id'", raw.event_name))?;
        let log_index = raw.log_index.ok_or_else(|| format!("{} missing 'log_index'", raw.event_name))?;
        let data_json = if raw.data.is_null() { "{}".to_string() } else { raw.data.to_string() };
        Ok(ChainEvent::Pool { contract: raw.contract, chain_id, log_index, kind, data_json })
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
            // `pool_event` carries no `block_hash` FK to cascade through
            // (it is keyed by `(chain_id, block_number, log_index)`, a
            // different dimension than this watcher's single canonical
            // chain of Ethereum blocks), so it is deleted by height here
            // explicitly — a deliberate simplification: in a deployment
            // watching more than one `chain_id` whose block numbers
            // coincide, a reorg on one chain also discards pool events at
            // the same height on every other watched chain, to be
            // re-ingested on the next `ingest-block` call for that chain.
            if let Err(e) =
                tx.execute("DELETE FROM block_progress WHERE block_number >= ?1", params![request.block_number])
            {
                return internal_error(&e.to_string());
            }
            if let Err(e) =
                tx.execute("DELETE FROM pool_event WHERE block_number >= ?1", params![request.block_number])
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
            ChainEvent::Pool { contract, kind, data_json, .. } => {
                (contract.clone(), kind.as_str().to_string(), data_json.clone())
            }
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

        // Requirement 1: a pool event also lands in `pool_event`
        // (`/v2/quick-sync/:chainId`'s own read path, keyed by
        // `(chain_id, block_number, log_index)` rather than `block_hash`)
        // and bumps `chain_sync.synced_through_block` for that chain —
        // `INSERT OR REPLACE`/`ON CONFLICT` so re-ingesting the same
        // `(chain_id, block_number, log_index)` (a watcher restart
        // replaying from an earlier checkpoint) is idempotent rather than
        // a primary-key violation.
        if let ChainEvent::Pool { chain_id, log_index, kind, data_json, .. } = event {
            if let Err(e) = tx.execute(
                "INSERT OR REPLACE INTO pool_event (chain_id, block_number, log_index, event_type, data_json) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![*chain_id as i64, request.block_number, *log_index as i64, kind.as_str(), data_json],
            ) {
                return internal_error(&e.to_string());
            }
            if let Err(e) = tx.execute(
                "INSERT INTO chain_sync (chain_id, synced_through_block) VALUES (?1, ?2) \
                 ON CONFLICT(chain_id) DO UPDATE SET synced_through_block = MAX(synced_through_block, excluded.synced_through_block)",
                params![*chain_id as i64, request.block_number],
            ) {
                return internal_error(&e.to_string());
            }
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

/// `GET /v2/quick-sync/:chainId?fromBlock=&toBlock=` (requirement 1):
/// serves `@armada/sdk`'s `QuickSyncResponse` (`schemaVersion: 1`) off
/// `pool_event`/`chain_sync` — every `Shield`/`Transact`/`Nullifier`/
/// `Unshield` row for `chainId` with `fromBlock <= blockNumber <= toBlock`
/// (`fromBlock` default `0`, `toBlock` default `u64::MAX`), split by
/// `event_type` into the response's four arrays and ordered
/// deterministically by `(blockNumber, logIndex)` — the same ordering
/// `get_logs` uses for `indexed_event`. A `chainId` nothing has been
/// ingested for yet is a valid, empty response (`syncedThroughBlock: 0`),
/// never a `404` — only a non-numeric `:chainId` path segment is a `400`.
pub fn get_quick_sync(state: &AppState, chain_id_path: &str, query: &str) -> Response {
    let chain_id: u64 = match chain_id_path.parse() {
        Ok(v) => v,
        Err(_) => return bad_request(&format!("invalid chainId '{chain_id_path}'")),
    };
    let params_map = parse_query(query);
    // `i64`, not `u64::MAX`, mirrors `get_logs`'s own default-range
    // convention below — SQLite's `INTEGER` is a signed 64-bit value, so a
    // `u64` bound above `i64::MAX` fails to bind as a parameter at all
    // (`rusqlite`'s `ToSql` for `u64` errors on overflow) rather than
    // silently truncating.
    let from_block: i64 = params_map.get("fromBlock").and_then(|v| v.parse().ok()).unwrap_or(0);
    let to_block: i64 = params_map.get("toBlock").and_then(|v| v.parse().ok()).unwrap_or(i64::MAX);
    let chain_id = chain_id as i64;

    let conn = match store::open(&state.db_path) {
        Ok(c) => c,
        Err(e) => return internal_error(&e.to_string()),
    };

    let synced_through_block: i64 = match conn
        .query_row(
            "SELECT synced_through_block FROM chain_sync WHERE chain_id = ?1",
            params![chain_id],
            |r| r.get(0),
        )
        .optional()
    {
        Ok(v) => v.unwrap_or(0),
        Err(e) => return internal_error(&e.to_string()),
    };

    let sql = "SELECT block_number, log_index, event_type, data_json FROM pool_event \
         WHERE chain_id = ?1 AND block_number >= ?2 AND block_number <= ?3 \
         ORDER BY block_number ASC, log_index ASC";
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => return internal_error(&e.to_string()),
    };
    let rows = stmt.query_map(params![chain_id, from_block, to_block], |r| {
        let block_number: i64 = r.get(0)?;
        let log_index: i64 = r.get(1)?;
        let event_type: String = r.get(2)?;
        let data_json: String = r.get(3)?;
        Ok((block_number, log_index, event_type, data_json))
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return internal_error(&e.to_string()),
    };

    let mut shields = Vec::new();
    let mut transacts = Vec::new();
    let mut nullifiers = Vec::new();
    let mut unshields = Vec::new();

    for row in rows {
        let (block_number, log_index, event_type, data_json) = match row {
            Ok(r) => r,
            Err(e) => return internal_error(&e.to_string()),
        };
        let data: serde_json::Value = match serde_json::from_str(&data_json) {
            Ok(v) => v,
            Err(e) => return internal_error(&e.to_string()),
        };
        let push_item = |item: serde_json::Value,
                         shields: &mut Vec<serde_json::Value>,
                         transacts: &mut Vec<serde_json::Value>,
                         nullifiers: &mut Vec<serde_json::Value>,
                         unshields: &mut Vec<serde_json::Value>| {
            match event_type.as_str() {
                "Shield" => shields.push(item),
                "Transact" => transacts.push(item),
                "Nullifier" => nullifiers.push(item),
                "Unshield" => unshields.push(item),
                // `pool_event.event_type` is only ever written by `ingest_block`
                // or the EVM poller from a `PoolEventKind`, so this is
                // unreachable in practice — dropped rather than widening the
                // response with a 5th, unnamed bucket `@armada/sdk`'s schema
                // does not define.
                _ => {}
            }
        };
        match data {
            serde_json::Value::Array(items) => {
                for item in items {
                    let normalized = match item {
                        serde_json::Value::Object(mut map) => {
                            map.entry("blockNumber".to_string()).or_insert_with(|| serde_json::json!(block_number));
                            serde_json::Value::Object(map)
                        }
                        other => serde_json::json!({ "blockNumber": block_number, "logIndex": log_index, "data": other }),
                    };
                    push_item(normalized, &mut shields, &mut transacts, &mut nullifiers, &mut unshields);
                }
            }
            serde_json::Value::Object(mut map) => {
                map.insert("blockNumber".to_string(), serde_json::json!(block_number));
                map.insert("logIndex".to_string(), serde_json::json!(log_index));
                push_item(
                    serde_json::Value::Object(map),
                    &mut shields,
                    &mut transacts,
                    &mut nullifiers,
                    &mut unshields,
                );
            }
            other => {
                push_item(
                    serde_json::json!({ "blockNumber": block_number, "logIndex": log_index, "data": other }),
                    &mut shields,
                    &mut transacts,
                    &mut nullifiers,
                    &mut unshields,
                );
            }
        }
    }

    json_response(
        200,
        &serde_json::json!({
            "schemaVersion": 1,
            "syncedThroughBlock": synced_through_block,
            "shields": shields,
            "transacts": transacts,
            "nullifiers": nullifiers,
            "unshields": unshields,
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

/// Latest canonical block height this daemon has ingested via
/// `POST /watcher/ingest-block` — `0` for a fresh database, exactly
/// `get_logs`'s own tip query above. `server.rs::health`'s
/// `chains[0].lastProcessedBlock` reuses this so there is one query for
/// "how far has the watcher gotten," not two.
pub(crate) fn latest_canonical_block(db_path: &std::path::Path) -> Result<u64, store::StoreError> {
    let conn = store::open(db_path)?;
    let tip: i64 = conn.query_row(
        "SELECT COALESCE(MAX(block_number), 0) FROM block_progress WHERE canonical = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(tip as u64)
}

/// `Shield(uint256,uint256,(bytes32,(uint8,address,uint256),uint120)[],(bytes32[3],bytes32)[],uint256[])`
pub const SHIELD_TOPIC0: [u8; 32] = [
    0x3a, 0x5b, 0x9d, 0xc2, 0x60, 0x75, 0xa3, 0x80, 0x1a, 0x6d, 0xdc, 0xcf, 0x95, 0xfe, 0xc4, 0x85, 0xbb, 0x75, 0x00,
    0xa9, 0x1b, 0x44, 0xce, 0xc1, 0xad, 0xd9, 0x84, 0xc2, 0x1e, 0xe6, 0xdb, 0x3b,
];
/// `Transact(uint256,uint256,bytes32[],(bytes32[4],bytes32,bytes32,bytes,bytes)[])`
pub const TRANSACT_TOPIC0: [u8; 32] = [
    0x56, 0xa6, 0x18, 0xcd, 0xa1, 0xe3, 0x40, 0x57, 0xb7, 0xf8, 0x49, 0xa5, 0x79, 0x2f, 0x6c, 0x85, 0x87, 0xa2, 0xdb,
    0xe1, 0x1c, 0x83, 0xd0, 0x25, 0x4e, 0x72, 0xcb, 0x3d, 0xaf, 0xfd, 0xa7, 0xd1,
];
/// `Nullified(uint16,bytes32[])`
pub const NULLIFIED_TOPIC0: [u8; 32] = [
    0x78, 0x17, 0x45, 0xc5, 0x79, 0x06, 0xdc, 0x2f, 0x17, 0x5f, 0xec, 0x80, 0xa9, 0xc6, 0x91, 0x74, 0x4c, 0x91, 0xc4,
    0x8a, 0x34, 0xa8, 0x36, 0x72, 0xc4, 0x1c, 0x26, 0x04, 0x77, 0x4e, 0xb1, 0x1f,
];
/// `Unshield(address,(uint8,address,uint256),uint256,uint256)`
pub const UNSHIELD_TOPIC0: [u8; 32] = [
    0xd9, 0x3c, 0xf8, 0x95, 0xc7, 0xd5, 0xb2, 0xcd, 0x7d, 0xc7, 0xa0, 0x98, 0xb6, 0x78, 0xb3, 0x08, 0x9f, 0x37, 0xd9,
    0x1f, 0x48, 0xd9, 0xb8, 0x3a, 0x08, 0x00, 0xa9, 0x1c, 0xbd, 0xf0, 0x52, 0x84,
];
/// `ChallengeRegistered(bytes32,uint48,(...),((...)))`
pub const CHALLENGE_REGISTERED_TOPIC0: [u8; 32] = [
    0x0a, 0xa1, 0x24, 0x61, 0xee, 0x6c, 0x13, 0x73, 0x32, 0x98, 0x9a, 0xa1, 0x2c, 0xec, 0x79, 0xf4, 0x77, 0x2a, 0xb2,
    0xc1, 0xa8, 0x73, 0x2a, 0x38, 0x2a, 0xad, 0xa7, 0xe9, 0xf3, 0xec, 0x9d, 0x34,
];

const MAX_LOG_CHUNK_BLOCKS: u64 = 2000;

#[derive(Debug, Clone, PartialEq)]
pub enum DecodedPoolLog {
    Shield(Vec<serde_json::Value>),
    Transact(Vec<serde_json::Value>),
    Nullifier(Vec<serde_json::Value>),
    Unshield(serde_json::Value),
}

impl DecodedPoolLog {
    pub fn kind(&self) -> PoolEventKind {
        match self {
            DecodedPoolLog::Shield(_) => PoolEventKind::Shield,
            DecodedPoolLog::Transact(_) => PoolEventKind::Transact,
            DecodedPoolLog::Nullifier(_) => PoolEventKind::Nullifier,
            DecodedPoolLog::Unshield(_) => PoolEventKind::Unshield,
        }
    }

    pub fn into_data_json(self) -> String {
        match self {
            DecodedPoolLog::Shield(items) | DecodedPoolLog::Transact(items) | DecodedPoolLog::Nullifier(items) => {
                serde_json::Value::Array(items).to_string()
            }
            DecodedPoolLog::Unshield(item) => item.to_string(),
        }
    }
}

fn read_word(data: &[u8], offset: usize) -> Result<[u8; 32], String> {
    let end = offset.checked_add(32).ok_or_else(|| "ABI offset overflow".to_string())?;
    let slice = data.get(offset..end).ok_or_else(|| format!("ABI short read at {offset}..{end}"))?;
    let mut word = [0u8; 32];
    word.copy_from_slice(slice);
    Ok(word)
}

fn read_u256(data: &[u8], offset: usize) -> Result<U256, String> {
    Ok(U256::from_be_bytes(read_word(data, offset)?))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    let v = read_u256(data, offset)?;
    u64::try_from(v).map_err(|_| format!("ABI u64 overflow: {v}"))
}

fn read_usize(data: &[u8], offset: usize) -> Result<usize, String> {
    let v = read_u64(data, offset)?;
    usize::try_from(v).map_err(|_| format!("ABI usize overflow: {v}"))
}

fn read_u8(data: &[u8], offset: usize) -> Result<u8, String> {
    let v = read_u64(data, offset)?;
    u8::try_from(v).map_err(|_| format!("ABI u8 overflow: {v}"))
}

fn read_address(data: &[u8], offset: usize) -> Result<Address, String> {
    let word = read_word(data, offset)?;
    Ok(Address::from_slice(&word[12..32]))
}

fn read_bytes(data: &[u8], offset: usize) -> Result<&[u8], String> {
    let len = read_usize(data, offset)?;
    let start = offset.checked_add(32).ok_or_else(|| "ABI bytes offset overflow".to_string())?;
    let end = start.checked_add(len).ok_or_else(|| "ABI bytes length overflow".to_string())?;
    data.get(start..end).ok_or_else(|| format!("ABI bytes out of bounds: {start}..{end}"))
}

fn lower_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

fn lower_addr(addr: Address) -> String {
    format!("0x{}", hex::encode(addr.as_slice()))
}

fn lower_b256(h: B256) -> String {
    format!("0x{}", hex::encode(h.as_slice()))
}

fn compute_shield_hash(npk: [u8; 32], token_type: u8, token_addr: Address, token_sub_id: U256, value: U256) -> U256 {
    let token_hash = if token_type == 0 {
        U256::from_be_slice(token_addr.as_slice())
    } else {
        let mut encoded = [0u8; 96];
        encoded[31] = token_type;
        encoded[44..64].copy_from_slice(token_addr.as_slice());
        encoded[64..96].copy_from_slice(&token_sub_id.to_be_bytes::<32>());
        U256::from_be_bytes(keccak256(encoded).0) % SNARK_SCALAR_FIELD
    };
    poseidon3(U256::from_be_bytes(npk), token_hash, value)
}

fn decode_shield_log(log: &Log) -> Result<DecodedPoolLog, String> {
    let data = &log.data;
    let tree = read_u64(data, 0)?;
    let start_pos = read_u64(data, 32)?;
    let commitments_off = read_usize(data, 64)?;
    let cipher_off = read_usize(data, 96)?;
    let fees_off = read_usize(data, 128)?;

    let commitments_len = read_usize(data, commitments_off)?;
    let cipher_len = read_usize(data, cipher_off)?;
    if commitments_len != cipher_len {
        return Err(format!("Shield length mismatch: commitments={commitments_len}, ciphertexts={cipher_len}"));
    }
    let fees_len = read_usize(data, fees_off)?;
    let mut fees = Vec::with_capacity(fees_len);
    for i in 0..fees_len {
        let off = fees_off
            .checked_add(32 + i * 32)
            .ok_or_else(|| "Shield fees offset overflow".to_string())?;
        fees.push(read_u256(data, off)?);
    }

    let txid = lower_b256(log.transaction_hash);
    let mut items = Vec::with_capacity(commitments_len);
    for i in 0..commitments_len {
        let c_base = commitments_off
            .checked_add(32 + i * 160)
            .ok_or_else(|| "Shield commitment offset overflow".to_string())?;
        let ct_base = cipher_off
            .checked_add(32 + i * 128)
            .ok_or_else(|| "Shield ciphertext offset overflow".to_string())?;

        let npk = read_word(data, c_base)?;
        let token_type = read_u8(data, c_base + 32)?;
        let token_addr = read_address(data, c_base + 64)?;
        let token_sub_id = read_u256(data, c_base + 96)?;
        let value = read_u256(data, c_base + 128)?;

        let eb0 = read_word(data, ct_base)?;
        let eb1 = read_word(data, ct_base + 32)?;
        let eb2 = read_word(data, ct_base + 64)?;
        let shield_key = read_word(data, ct_base + 96)?;

        let leaf_hash = compute_shield_hash(npk, token_type, token_addr, token_sub_id, value);
        let mut obj = serde_json::Map::new();
        obj.insert("tree".to_string(), serde_json::json!(tree));
        obj.insert("position".to_string(), serde_json::json!(start_pos + i as u64));
        obj.insert("blockNumber".to_string(), serde_json::json!(log.block_number));
        obj.insert("txid".to_string(), serde_json::json!(txid));
        obj.insert("hash".to_string(), serde_json::json!(format!("{leaf_hash:064x}")));
        obj.insert("npk".to_string(), serde_json::json!(lower_hex(&npk)));
        obj.insert(
            "tokenData".to_string(),
            serde_json::json!({
                "tokenType": token_type,
                "tokenAddress": lower_addr(token_addr),
                "tokenSubID": token_sub_id.to_string(),
            }),
        );
        obj.insert("value".to_string(), serde_json::json!(value.to_string()));
        obj.insert(
            "encryptedBundle".to_string(),
            serde_json::json!([lower_hex(&eb0), lower_hex(&eb1), lower_hex(&eb2)]),
        );
        obj.insert("shieldKey".to_string(), serde_json::json!(lower_hex(&shield_key)));
        if let Some(fee) = fees.get(i) {
            obj.insert("fee".to_string(), serde_json::json!(fee.to_string()));
        }
        items.push(serde_json::Value::Object(obj));
    }

    Ok(DecodedPoolLog::Shield(items))
}

fn decode_transact_log(log: &Log) -> Result<DecodedPoolLog, String> {
    let data = &log.data;
    let tree = read_u64(data, 0)?;
    let start_pos = read_u64(data, 32)?;
    let hashes_off = read_usize(data, 64)?;
    let ct_off = read_usize(data, 96)?;

    let hashes_len = read_usize(data, hashes_off)?;
    let ct_len = read_usize(data, ct_off)?;
    if hashes_len != ct_len {
        return Err(format!("Transact length mismatch: hashes={hashes_len}, ciphertexts={ct_len}"));
    }

    let ct_arr_base = ct_off.checked_add(32).ok_or_else(|| "Transact ct base overflow".to_string())?;
    let txid = lower_b256(log.transaction_hash);
    let mut items = Vec::with_capacity(hashes_len);
    for i in 0..hashes_len {
        let h = read_word(
            data,
            hashes_off.checked_add(32 + i * 32).ok_or_else(|| "Transact hash offset overflow".to_string())?,
        )?;
        let elem_rel = read_usize(
            data,
            ct_arr_base.checked_add(i * 32).ok_or_else(|| "Transact elem offset overflow".to_string())?,
        )?;
        let elem_base = ct_arr_base.checked_add(elem_rel).ok_or_else(|| "Transact elem base overflow".to_string())?;

        let ct0 = read_word(data, elem_base)?;
        let ct1 = read_word(data, elem_base + 32)?;
        let ct2 = read_word(data, elem_base + 64)?;
        let ct3 = read_word(data, elem_base + 96)?;
        let bsvk = read_word(data, elem_base + 128)?;
        let brvk = read_word(data, elem_base + 160)?;
        let ann_rel = read_usize(data, elem_base + 192)?;
        let memo_rel = read_usize(data, elem_base + 224)?;
        let ann = read_bytes(
            data,
            elem_base.checked_add(ann_rel).ok_or_else(|| "Transact annotationData overflow".to_string())?,
        )?;
        let memo = read_bytes(
            data,
            elem_base.checked_add(memo_rel).ok_or_else(|| "Transact memo overflow".to_string())?,
        )?;

        items.push(serde_json::json!({
            "tree": tree,
            "position": start_pos + i as u64,
            "blockNumber": log.block_number,
            "txid": txid,
            "hash": lower_hex(&h),
            "ciphertext": {
                "ciphertext": [lower_hex(&ct0), lower_hex(&ct1), lower_hex(&ct2), lower_hex(&ct3)],
                "blindedSenderViewingKey": lower_hex(&bsvk),
                "blindedReceiverViewingKey": lower_hex(&brvk),
                "memo": lower_hex(memo),
                "annotationData": lower_hex(ann),
            },
        }));
    }

    Ok(DecodedPoolLog::Transact(items))
}

fn decode_nullified_log(log: &Log) -> Result<DecodedPoolLog, String> {
    let data = &log.data;
    let tree = read_u64(data, 0)?;
    let arr_off = read_usize(data, 32)?;
    let len = read_usize(data, arr_off)?;
    let txid = lower_b256(log.transaction_hash);
    let mut items = Vec::with_capacity(len);
    for i in 0..len {
        let off = arr_off.checked_add(32 + i * 32).ok_or_else(|| "Nullified offset overflow".to_string())?;
        let n = read_u256(data, off)?;
        items.push(serde_json::json!({
            "tree": tree,
            "nullifier": n.to_string(),
            "blockNumber": log.block_number,
            "txid": txid,
        }));
    }
    Ok(DecodedPoolLog::Nullifier(items))
}

fn decode_unshield_log(log: &Log) -> Result<DecodedPoolLog, String> {
    let data = &log.data;
    let to = read_address(data, 0)?;
    let token_type = read_u8(data, 32)?;
    let token_addr = read_address(data, 64)?;
    let token_sub_id = read_u256(data, 96)?;
    let amount = read_u256(data, 128)?;
    let fee = read_u256(data, 160)?;
    Ok(DecodedPoolLog::Unshield(serde_json::json!({
        "to": lower_addr(to),
        "tokenData": {
            "tokenType": token_type,
            "tokenAddress": lower_addr(token_addr),
            "tokenSubID": token_sub_id.to_string(),
        },
        "amount": amount.to_string(),
        "fee": fee.to_string(),
        "blockNumber": log.block_number,
        "txid": lower_b256(log.transaction_hash),
    })))
}

/// Decodes one raw pool contract `Log` into its expanded `@armada/sdk` wire
/// representation. Returns `Ok(None)` when `topic0` is not one of the four
/// pool events, and `Err(...)` when a recognized `topic0` has malformed ABI.
pub fn decode_pool_log(log: &Log) -> Result<Option<DecodedPoolLog>, String> {
    let Some(topic0) = log.topics.first() else {
        return Ok(None);
    };
    if topic0.0 == SHIELD_TOPIC0 {
        decode_shield_log(log).map(Some)
    } else if topic0.0 == TRANSACT_TOPIC0 {
        decode_transact_log(log).map(Some)
    } else if topic0.0 == NULLIFIED_TOPIC0 {
        decode_nullified_log(log).map(Some)
    } else if topic0.0 == UNSHIELD_TOPIC0 {
        decode_unshield_log(log).map(Some)
    } else {
        Ok(None)
    }
}

/// Decodes `ChallengeRegistered`'s `candidate.variablePart.turnNum` from a raw
/// adjudicator `Log`. Returns `Ok(None)` for unrelated logs and `Err(...)` on
/// malformed `ChallengeRegistered` ABI data.
pub fn decode_challenge_registered_turn(log: &Log) -> Result<Option<u64>, String> {
    let Some(topic0) = log.topics.first() else {
        return Ok(None);
    };
    if topic0.0 != CHALLENGE_REGISTERED_TOPIC0 {
        return Ok(None);
    }
    let cand_off = read_usize(&log.data, 64)?;
    let vp_rel = read_usize(&log.data, cand_off)?;
    let vp_off = cand_off
        .checked_add(vp_rel)
        .ok_or_else(|| "ChallengeRegistered variablePart offset overflow".to_string())?;
    let turn_num_off = vp_off
        .checked_add(64)
        .ok_or_else(|| "ChallengeRegistered turnNum offset overflow".to_string())?;
    read_u64(&log.data, turn_num_off).map(Some)
}

#[derive(Clone, Debug)]
pub struct PollerConfig {
    pub chain_id: u64,
    pub deploy_block: u64,
    pub pool: Option<Address>,
    pub adjudicator: Option<Address>,
}

struct PendingPoolRow {
    block_number: u64,
    log_index: u64,
    kind: PoolEventKind,
    data_json: String,
}

struct PendingChallenge {
    block_number: u64,
    log_index: u64,
    block_hash: String,
    parent_hash: String,
    challenge_turn: u64,
}

fn read_synced_through_block(db_path: &Path, chain_id: u64) -> Result<Option<u64>, String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    let synced: Option<i64> = conn
        .query_row(
            "SELECT synced_through_block FROM chain_sync WHERE chain_id = ?1",
            params![chain_id as i64],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    Ok(synced.map(|v| v as u64))
}

/// Polls one pass from `max(deploy_block, synced_through_block + 1)` up to
/// `eth_blockNumber()` in chunks of at most `MAX_LOG_CHUNK_BLOCKS` blocks,
/// decoding pool and adjudicator logs outside `shared_state`'s mutex and
/// persisting decoded rows + autonomous watchtower checkpoints atomically.
pub fn poll_evm_once(
    shared_state: &Arc<Mutex<AppState>>,
    db_path: &Path,
    client: &HubCustodianRpcClient,
    cfg: &PollerConfig,
) -> Result<u64, String> {
    let prior = read_synced_through_block(db_path, cfg.chain_id)?;
    let from_block = match prior {
        None => cfg.deploy_block,
        Some(s) => cfg.deploy_block.max(s.saturating_add(1)),
    };
    let head = client.block_number().map_err(|e| format!("eth_blockNumber: {e}"))?;
    if head < from_block {
        return Ok(0);
    }

    let pool_topics = [
        B256::from(SHIELD_TOPIC0),
        B256::from(TRANSACT_TOPIC0),
        B256::from(NULLIFIED_TOPIC0),
        B256::from(UNSHIELD_TOPIC0),
    ];
    let adj_topics = [B256::from(CHALLENGE_REGISTERED_TOPIC0)];

    let mut total_chunks = 0u64;
    let mut chunk_start = from_block;
    while chunk_start <= head {
        let chunk_end = head.min(chunk_start.saturating_add(MAX_LOG_CHUNK_BLOCKS - 1));

        let mut pool_rows = Vec::new();
        if let Some(pool_addr) = cfg.pool {
            let logs = client
                .get_logs(pool_addr, chunk_start, chunk_end, Some(&pool_topics))
                .map_err(|e| format!("pool eth_getLogs({chunk_start}..={chunk_end}): {e}"))?;
            for log in logs {
                if let Some(decoded) = decode_pool_log(&log)? {
                    pool_rows.push(PendingPoolRow {
                        block_number: log.block_number,
                        log_index: log.log_index,
                        kind: decoded.kind(),
                        data_json: decoded.into_data_json(),
                    });
                }
            }
        }

        let mut raw_challenges = Vec::new();
        if let Some(adj_addr) = cfg.adjudicator {
            let logs = client
                .get_logs(adj_addr, chunk_start, chunk_end, Some(&adj_topics))
                .map_err(|e| format!("adjudicator eth_getLogs({chunk_start}..={chunk_end}): {e}"))?;
            for log in logs {
                if let Some(challenge_turn) = decode_challenge_registered_turn(&log)? {
                    raw_challenges.push((log.block_number, log.log_index, log.block_hash, challenge_turn));
                }
            }
        }

        let mut parent_hashes: HashMap<u64, String> = HashMap::new();
        for (block_number, _, _, _) in &raw_challenges {
            if !parent_hashes.contains_key(block_number) {
                let parent = match client
                    .get_block_by_number(*block_number)
                    .map_err(|e| format!("eth_getBlockByNumber({block_number}): {e}"))?
                {
                    Some(hdr) => lower_b256(hdr.parent_hash),
                    None => lower_b256(B256::ZERO),
                };
                parent_hashes.insert(*block_number, parent);
            }
        }

        let mut challenges: Vec<PendingChallenge> = raw_challenges
            .into_iter()
            .map(|(block_number, log_index, block_hash, challenge_turn)| PendingChallenge {
                block_number,
                log_index,
                block_hash: lower_b256(block_hash),
                parent_hash: parent_hashes
                    .get(&block_number)
                    .cloned()
                    .unwrap_or_else(|| lower_b256(B256::ZERO)),
                challenge_turn,
            })
            .collect();
        challenges.sort_by_key(|c| (c.block_number, c.log_index));

        persist_polled_chunk(shared_state, db_path, cfg.chain_id, chunk_end, &pool_rows, &challenges)?;

        total_chunks += 1;
        if chunk_end == u64::MAX {
            break;
        }
        chunk_start = chunk_end + 1;
    }

    Ok(total_chunks)
}

fn persist_polled_chunk(
    shared_state: &Arc<Mutex<AppState>>,
    db_path: &Path,
    chain_id: u64,
    chunk_end: u64,
    pool_rows: &[PendingPoolRow],
    challenges: &[PendingChallenge],
) -> Result<(), String> {
    let mut state_guard = match shared_state.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };

    {
        let mut conn = store::open(db_path).map_err(|e| e.to_string())?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
        for row in pool_rows {
            tx.execute(
                "INSERT OR REPLACE INTO pool_event (chain_id, block_number, log_index, event_type, data_json) \
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![chain_id as i64, row.block_number as i64, row.log_index as i64, row.kind.as_str(), row.data_json],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.execute(
            "INSERT INTO chain_sync (chain_id, synced_through_block) VALUES (?1, ?2) \
             ON CONFLICT(chain_id) DO UPDATE SET synced_through_block = MAX(synced_through_block, excluded.synced_through_block)",
            params![chain_id as i64, chunk_end as i64],
        )
        .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
    }

    for ch in challenges {
        let conn = store::open(db_path).map_err(|e| e.to_string())?;
        let already_recorded: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM watchtower_response WHERE block_hash = ?1 AND block_number = ?2) \
                 OR EXISTS(SELECT 1 FROM indexed_event WHERE block_hash = ?1 AND block_number = ?2 AND event_name = 'ChallengeRegistered')",
                params![ch.block_hash, ch.block_number as i64],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if already_recorded {
            continue;
        }
        conn.execute(
            "INSERT OR IGNORE INTO block_progress (block_hash, parent_hash, block_number, canonical) VALUES (?1, ?2, ?3, 1)",
            params![ch.block_hash, ch.parent_hash, ch.block_number as i64],
        )
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO indexed_event (block_hash, block_number, contract, event_name, data_json) \
             VALUES (?1, ?2, 'ArmadaNitroAdjudicator', 'ChallengeRegistered', ?3)",
            params![
                ch.block_hash,
                ch.block_number as i64,
                serde_json::json!({ "challenge_turn": ch.challenge_turn }).to_string(),
            ],
        )
        .map_err(|e| e.to_string())?;
        drop(conn);

        let effect = apply_challenge_registered(&mut state_guard, ch.challenge_turn).map_err(|e| e.to_string())?;
        if let ClientEffect::SubmitCheckpoint { channel_id, held_turn } = effect {
            let wt_conn = store::open(db_path).map_err(|e| e.to_string())?;
            let exists_wt: bool = wt_conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM watchtower_response WHERE block_hash = ?1 AND block_number = ?2)",
                    params![ch.block_hash, ch.block_number as i64],
                    |r| r.get(0),
                )
                .map_err(|e| e.to_string())?;
            if !exists_wt {
                wt_conn
                    .execute(
                        "INSERT INTO watchtower_response (block_hash, block_number, channel_id, held_turn) VALUES (?1, ?2, ?3, ?4)",
                        params![ch.block_hash, ch.block_number as i64, channel_id as i64, held_turn as i64],
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    Ok(())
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

    #[test]
    fn quick_sync_is_empty_but_valid_for_a_chain_with_no_pool_events() {
        let mut state = AppState::open(scratch_db("quick-sync-empty"), false).expect("open");
        let resp = handle(&mut state, &req("GET", "/v2/quick-sync/31337", ""));
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(body["schemaVersion"], 1);
        assert_eq!(body["syncedThroughBlock"], 0);
        assert_eq!(body["shields"].as_array().expect("array").len(), 0);
        assert_eq!(body["transacts"].as_array().expect("array").len(), 0);
        assert_eq!(body["nullifiers"].as_array().expect("array").len(), 0);
        assert_eq!(body["unshields"].as_array().expect("array").len(), 0);
    }

    #[test]
    fn quick_sync_rejects_a_non_numeric_chain_id_with_400() {
        let mut state = AppState::open(scratch_db("quick-sync-bad-chain-id"), false).expect("open");
        let resp = handle(&mut state, &req("GET", "/v2/quick-sync/not-a-number", ""));
        assert_eq!(resp.status, 400);
    }

    #[test]
    fn quick_sync_filters_by_chain_id_splits_event_types_and_tracks_synced_through_block() {
        let mut state = AppState::open(scratch_db("quick-sync-filter-split"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);

        // Block 1: one of each pool event kind for chain_id 31337, plus a
        // Shield for chain_id 1 (must never appear in 31337's response).
        let block1 = serde_json::json!({
            "block_hash": "0xa", "parent_hash": "0xg", "block_number": 1,
            "events": [
                {"contract":"ArmadaPool","event_name":"Shield","chain_id":31337,"log_index":0,"data":{"commitment":"0xaa"}},
                {"contract":"ArmadaPool","event_name":"Transact","chain_id":31337,"log_index":1,"data":{"merkleRoot":"0xbb"}},
                {"contract":"ArmadaPool","event_name":"Nullifier","chain_id":31337,"log_index":2,"data":{"nullifier":"0xcc"}},
                {"contract":"ArmadaPool","event_name":"Unshield","chain_id":31337,"log_index":3,"data":{"to":"0xdd"}},
                {"contract":"ArmadaPool","event_name":"Shield","chain_id":1,"log_index":0,"data":{"commitment":"0xff"}},
            ],
        });
        assert_eq!(ingest(&mut state, &block1).status, 200);

        let resp = handle(&mut state, &req("GET", "/v2/quick-sync/31337", ""));
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        assert_eq!(body["schemaVersion"], 1);
        assert_eq!(body["syncedThroughBlock"], 1);
        assert_eq!(body["shields"].as_array().expect("array").len(), 1);
        assert_eq!(body["shields"][0]["commitment"], "0xaa");
        assert_eq!(body["shields"][0]["blockNumber"], 1);
        assert_eq!(body["shields"][0]["logIndex"], 0);
        assert_eq!(body["transacts"].as_array().expect("array").len(), 1);
        assert_eq!(body["transacts"][0]["merkleRoot"], "0xbb");
        assert_eq!(body["nullifiers"].as_array().expect("array").len(), 1);
        assert_eq!(body["nullifiers"][0]["nullifier"], "0xcc");
        assert_eq!(body["unshields"].as_array().expect("array").len(), 1);
        assert_eq!(body["unshields"][0]["to"], "0xdd");

        // chain_id 1's lone Shield must not leak into chain_id 31337's response.
        let resp_chain1 = handle(&mut state, &req("GET", "/v2/quick-sync/1", ""));
        let body_chain1: serde_json::Value = serde_json::from_str(&resp_chain1.body).expect("valid json");
        assert_eq!(body_chain1["shields"].as_array().expect("array").len(), 1);
        assert_eq!(body_chain1["shields"][0]["commitment"], "0xff");
    }

    #[test]
    fn quick_sync_filters_by_from_and_to_block_and_orders_by_block_then_log_index() {
        let mut state = AppState::open(scratch_db("quick-sync-range"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);

        let block1 = serde_json::json!({
            "block_hash": "0xa", "parent_hash": "0xg", "block_number": 1,
            "events": [{"contract":"ArmadaPool","event_name":"Shield","chain_id":7,"log_index":1,"data":{"commitment":"0x01"}},
                       {"contract":"ArmadaPool","event_name":"Shield","chain_id":7,"log_index":0,"data":{"commitment":"0x00"}}],
        });
        assert_eq!(ingest(&mut state, &block1).status, 200);
        let block2 = serde_json::json!({
            "block_hash": "0xb", "parent_hash": "0xa", "block_number": 2,
            "events": [{"contract":"ArmadaPool","event_name":"Shield","chain_id":7,"log_index":0,"data":{"commitment":"0x02"}}],
        });
        assert_eq!(ingest(&mut state, &block2).status, 200);

        // Full range: block 1's two Shields ordered by log_index (0 then 1),
        // then block 2's.
        let full = handle(&mut state, &req("GET", "/v2/quick-sync/7", ""));
        let full_body: serde_json::Value = serde_json::from_str(&full.body).expect("valid json");
        let commitments: Vec<&str> =
            full_body["shields"].as_array().expect("array").iter().map(|s| s["commitment"].as_str().unwrap()).collect();
        assert_eq!(commitments, vec!["0x00", "0x01", "0x02"]);

        // fromBlock=2 excludes block 1 entirely.
        let ranged = handle(&mut state, &req("GET", "/v2/quick-sync/7?fromBlock=2&toBlock=2", ""));
        let ranged_body: serde_json::Value = serde_json::from_str(&ranged.body).expect("valid json");
        let ranged_commitments: Vec<&str> =
            ranged_body["shields"].as_array().expect("array").iter().map(|s| s["commitment"].as_str().unwrap()).collect();
        assert_eq!(ranged_commitments, vec!["0x02"]);
    }

    #[test]
    fn quick_sync_flattens_array_pool_events_while_preserving_single_objects() {
        let mut state = AppState::open(scratch_db("quick-sync-arrays"), false).expect("open");
        let genesis = serde_json::json!({"block_hash":"0xg","parent_hash":"0x0","block_number":0,"events":[]});
        assert_eq!(ingest(&mut state, &genesis).status, 200);

        let block1 = serde_json::json!({
            "block_hash": "0xa", "parent_hash": "0xg", "block_number": 1,
            "events": [
                {
                    "contract":"ArmadaPool","event_name":"Shield","chain_id":31337,"log_index":0,
                    "data":[{"position":0,"hash":"01"},{"position":1,"hash":"02"}]
                },
                {
                    "contract":"ArmadaPool","event_name":"Unshield","chain_id":31337,"log_index":1,
                    "data":{"to":"0xdd"}
                }
            ],
        });
        assert_eq!(ingest(&mut state, &block1).status, 200);

        let resp = handle(&mut state, &req("GET", "/v2/quick-sync/31337", ""));
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_str(&resp.body).expect("valid json");
        let shields = body["shields"].as_array().expect("shields array");
        assert_eq!(shields.len(), 2);
        assert_eq!(shields[0]["hash"], "01");
        assert_eq!(shields[0]["blockNumber"], 1);
        assert_eq!(shields[1]["hash"], "02");
        assert_eq!(shields[1]["blockNumber"], 1);
        assert_eq!(body["unshields"][0]["to"], "0xdd");
        assert_eq!(body["unshields"][0]["logIndex"], 1);
    }

    #[test]
    fn decoders_return_none_on_unknown_topic_and_error_on_truncated_known_abi() {
        let addr: Address = "0x1111111111111111111111111111111111111111".parse().unwrap();
        let unknown = Log {
            address: addr,
            topics: vec![B256::ZERO],
            data: vec![],
            block_number: 1,
            block_hash: B256::ZERO,
            transaction_hash: B256::ZERO,
            log_index: 0,
        };
        assert!(decode_pool_log(&unknown).expect("ok none").is_none());
        assert!(decode_challenge_registered_turn(&unknown).expect("ok none").is_none());

        for topic in [SHIELD_TOPIC0, TRANSACT_TOPIC0, NULLIFIED_TOPIC0, UNSHIELD_TOPIC0] {
            let bad = Log {
                address: addr,
                topics: vec![B256::from(topic)],
                data: vec![0u8; 4],
                block_number: 1,
                block_hash: B256::ZERO,
                transaction_hash: B256::ZERO,
                log_index: 0,
            };
            assert!(decode_pool_log(&bad).is_err(), "truncated ABI must not fail open");
        }

        let bad_challenge = Log {
            address: addr,
            topics: vec![B256::from(CHALLENGE_REGISTERED_TOPIC0)],
            data: vec![0u8; 32],
            block_number: 1,
            block_hash: B256::ZERO,
            transaction_hash: B256::ZERO,
            log_index: 0,
        };
        assert!(decode_challenge_registered_turn(&bad_challenge).is_err());
    }
}
