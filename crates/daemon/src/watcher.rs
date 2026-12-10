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

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};

use armada_crypto::{hex, keccak256, Address, B256, U256};
use core_model::{step, ClientEffect, ClientEvent, ClientMode};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::checkpoint_abi;
use crate::http::Response;
use crate::hub_custodian_rpc::{HubCustodianRpcClient, Log};
use crate::nitro_abi;
use crate::poseidon::{poseidon3, SNARK_SCALAR_FIELD};
use crate::raw_tx;
use crate::server::AppState;
use crate::{dto, store};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS block_progress (
  block_hash TEXT PRIMARY KEY,
  parent_hash TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  canonical INTEGER NOT NULL DEFAULT 1,
  chain_id INTEGER NOT NULL DEFAULT 0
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
  held_turn INTEGER NOT NULL,
  tx_hash TEXT
);
CREATE TABLE IF NOT EXISTS pool_event (
  chain_id INTEGER NOT NULL,
  block_number INTEGER NOT NULL,
  log_index INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  data_json TEXT NOT NULL,
  block_hash TEXT NOT NULL REFERENCES block_progress(block_hash) ON DELETE CASCADE,
  PRIMARY KEY (chain_id, block_number, log_index)
);
CREATE TABLE IF NOT EXISTS chain_sync (
  chain_id INTEGER PRIMARY KEY,
  synced_through_block INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS watchtower_checkpoint_payload (
  channel_id INTEGER PRIMARY KEY,
  held_turn INTEGER NOT NULL,
  calldata_hex TEXT NOT NULL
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

/// Every recognized Charter `PoolSol` pool event kind — a typed alphabet,
/// not a bare `event_name` string, so an unknown `event_name` on a
/// non-`ChallengeRegistered` event still falls through to
/// `ChainEvent::Generic` (logged for `/v1/logs`, not quick-sync) rather
/// than being silently coerced into one of these. `@armada/sdk`'s
/// `QuickSyncResponse` wire contract (requirement 1) only ever surfaces
/// `Shield`/`Transact`/`Nullifier`/`Unshield` as its own four fixed JSON
/// fields (`get_quick_sync` below) — `TransactOwned`/`PreimageRecorded`
/// are real Charter `PoolSol` events this module now recognizes/persists
/// into `pool_event`/`/v1/logs` exactly like the other four, but are NOT
/// (yet) part of that versioned four-field quick-sync response shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolEventKind {
    Shield,
    Transact,
    Nullifier,
    Unshield,
    TransactOwned,
    PreimageRecorded,
}

impl PoolEventKind {
    fn as_str(self) -> &'static str {
        match self {
            PoolEventKind::Shield => "Shield",
            PoolEventKind::Transact => "Transact",
            PoolEventKind::Nullifier => "Nullifier",
            PoolEventKind::Unshield => "Unshield",
            PoolEventKind::TransactOwned => "TransactOwned",
            PoolEventKind::PreimageRecorded => "PreimageRecorded",
        }
    }

    fn parse(event_name: &str) -> Option<PoolEventKind> {
        match event_name {
            "Shield" => Some(PoolEventKind::Shield),
            "Transact" => Some(PoolEventKind::Transact),
            "Nullifier" => Some(PoolEventKind::Nullifier),
            "Unshield" => Some(PoolEventKind::Unshield),
            "TransactOwned" => Some(PoolEventKind::TransactOwned),
            "PreimageRecorded" => Some(PoolEventKind::PreimageRecorded),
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
            // Reorg: delete-by-height, cascades to indexed_event/
            // watchtower_response/pool_event (AC-007: `pool_event` now
            // carries its own `block_hash` FK to `block_progress`, so the
            // same cascade that used to need a second, explicit
            // `DELETE FROM pool_event` here now removes exactly the same
            // rows on its own).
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
                "INSERT OR REPLACE INTO pool_event (chain_id, block_number, log_index, event_type, data_json, block_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![*chain_id as i64, request.block_number, *log_index as i64, kind.as_str(), data_json, request.block_hash],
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

/// `GET /watchtower/responses` — `tx_hash` (pebble arc-dc6, AC-006/AC-008)
/// is the real broadcast `ArmadaNitroAdjudicator.checkpoint()` transaction
/// hash, `null` until that broadcast lands (no `adjudicator`/
/// `checkpoint_sender` configured, or the broadcast has not yet run for
/// this row).
pub fn get_watchtower_responses(state: &AppState) -> Response {
    let conn = match store::open(&state.db_path) {
        Ok(c) => c,
        Err(e) => return internal_error(&e.to_string()),
    };
    let sql = "SELECT watchtower_response.block_hash, watchtower_response.block_number, channel_id, held_turn, tx_hash \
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
        let tx_hash: Option<String> = r.get(4)?;
        Ok((block_hash, block_number, channel_id, held_turn, tx_hash))
    });
    let rows = match rows {
        Ok(r) => r,
        Err(e) => return internal_error(&e.to_string()),
    };

    let mut responses = Vec::new();
    for row in rows {
        let (block_hash, block_number, channel_id, held_turn, tx_hash) = match row {
            Ok(r) => r,
            Err(e) => return internal_error(&e.to_string()),
        };
        responses.push(serde_json::json!({
            "block_hash": block_hash,
            "block_number": block_number,
            "channel_id": channel_id,
            "held_turn": held_turn,
            "tx_hash": tx_hash,
        }));
    }

    json_response(200, &serde_json::json!({ "responses": responses }))
}

#[derive(Deserialize)]
struct RegisterCheckpointRequest {
    channel_id: u64,
    held_turn: u64,
    calldata_hex: String,
}

/// `POST /watchtower/register-checkpoint` (pebble arc-e1a): persists a
/// caller-supplied, real co-signed `checkpoint()` calldata payload for
/// `channel_id` so a later stale `ChallengeRegistered` broadcasts this
/// EXACT registered calldata (`persist_polled_chunk`'s own doc comment)
/// instead of `checkpoint_abi::encode_checkpoint_calldata`'s empty-
/// participants stand-in. Fails closed (400) at the HTTP boundary on
/// malformed JSON or a `calldata_hex` `checkpoint_abi::
/// RegisteredCheckpointCalldata::parse_hex` rejects (invalid hex or wrong
/// selector) — a bad payload is never written to
/// `watchtower_checkpoint_payload`.
pub fn post_register_checkpoint(state: &AppState, body: &[u8]) -> Response {
    let req: RegisterCheckpointRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid JSON body: {e}")),
    };
    let calldata = match checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(&req.calldata_hex) {
        Ok(c) => c,
        Err(e) => return bad_request(&e),
    };
    match register_checkpoint_payload(&state.db_path, req.channel_id, req.held_turn, &calldata) {
        Ok(()) => json_response(200, &serde_json::json!({ "ok": true })),
        Err(e) => internal_error(&e),
    }
}

/// Upserts `channel_id`'s registered checkpoint payload — a later
/// registration for the same `channel_id` REPLACES the prior one (a
/// watchtower only ever holds one current signed checkpoint per channel),
/// never leaving two rows to disagree about which is current.
fn register_checkpoint_payload(
    db_path: &Path,
    channel_id: u64,
    held_turn: u64,
    calldata: &checkpoint_abi::RegisteredCheckpointCalldata,
) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO watchtower_checkpoint_payload (channel_id, held_turn, calldata_hex) VALUES (?1, ?2, ?3) \
         ON CONFLICT(channel_id) DO UPDATE SET held_turn = excluded.held_turn, calldata_hex = excluded.calldata_hex",
        params![channel_id as i64, held_turn as i64, format!("0x{}", hex::encode(calldata.as_bytes()))],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Looks up the registered signed checkpoint payload for `channel_id`
/// whose stored `held_turn` is at least `challenge_turn` — the watchtower
/// never broadcasts a registered payload staler than the challenge it is
/// responding to. `None` when no such row exists (never registered, or
/// registered with a `held_turn` below `challenge_turn`), the exact
/// fallback trigger `persist_polled_chunk` uses to fall back to
/// `checkpoint_abi::encode_checkpoint_calldata`.
pub(crate) fn lookup_registered_checkpoint(
    conn: &rusqlite::Connection,
    channel_id: u64,
    challenge_turn: u64,
) -> Result<Option<Vec<u8>>, String> {
    let calldata_hex: Option<String> = conn
        .query_row(
            "SELECT calldata_hex FROM watchtower_checkpoint_payload WHERE channel_id = ?1 AND held_turn >= ?2",
            params![channel_id as i64, challenge_turn as i64],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    match calldata_hex {
        Some(hex_str) => {
            let hex_body = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
            hex::decode(hex_body).map(Some).map_err(|e| e.to_string())
        }
        None => Ok(None),
    }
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

/// Generated, ABI-derived `keccak256` topic0 constants for every real
/// Charter `PoolSol` event (`crates/armada-crypto/src/generated/
/// charter_abi.rs::pool_sol`, produced by `scripts/sync-charter-abi.mjs`
/// directly from the compiled `packages/contracts/abi/PoolSol.json` —
/// Ruling 2: zero hand-transcribed selectors or layouts). This module's
/// own `#[cfg(test)]` suite cross-checks every value below against the
/// exact bytes this refactor originally pinned as a hand-pasted `[u8; 32]`
/// table.
pub fn shield_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::pool_sol::SHIELD_TOPIC0)
}
pub fn transact_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::pool_sol::TRANSACT_TOPIC0)
}
pub fn nullified_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::pool_sol::NULLIFIED_TOPIC0)
}
pub fn unshield_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::pool_sol::UNSHIELD_TOPIC0)
}
/// `PoolSol.transactOwned`'s own event — a real Charter pool event this
/// module now recognizes (see `PoolEventKind`'s own doc comment for the
/// quick-sync wire-contract scoping note).
pub fn transact_owned_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::pool_sol::TRANSACT_OWNED_TOPIC0)
}
/// `PoolSol.PreimageRecorded`'s own event — see `transact_owned_topic0`'s
/// own doc comment.
pub fn preimage_recorded_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::pool_sol::PREIMAGE_RECORDED_TOPIC0)
}

/// Generated, ABI-derived `keccak256` topic0 constants for every real
/// Charter `AdjudicatorSol` event (`crates/armada-crypto/src/generated/
/// charter_abi.rs::armada_nitro_adjudicator`, produced by
/// `scripts/sync-charter-abi.mjs` directly from the compiled
/// `packages/contracts/abi/ArmadaNitroAdjudicator.json` — labbook
/// `2026-12-09-charter-full-dsl-and-nitro-scope.md` Ruling 2: zero
/// hand-transcribed selectors or layouts). Full-Nitro parity means ALL
/// SEVEN of `AdjudicatorSol`'s real events get a getter here, not just
/// `ChallengeRegistered` — `decode_adjudicator_log` below dispatches on
/// every one of them.
pub fn allocation_updated_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::ALLOCATION_UPDATED_TOPIC0)
}
pub fn challenge_cleared_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHALLENGE_CLEARED_TOPIC0)
}
pub fn challenge_registered_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHALLENGE_REGISTERED_TOPIC0)
}
pub fn checkpointed_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CHECKPOINTED_TOPIC0)
}
pub fn concluded_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDED_TOPIC0)
}
pub fn deposited_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::DEPOSITED_TOPIC0)
}
pub fn reclaimed_topic0() -> B256 {
    B256::new(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::RECLAIMED_TOPIC0)
}

const MAX_LOG_CHUNK_BLOCKS: u64 = 2000;

/// `Shield`'s `tokenData` tuple — shared by `ShieldEvent`/`UnshieldEvent`,
/// never a sibling-discriminator `tokenType` field whose meaning depends
/// on context: every consumer gets the same three typed fields.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TokenDataEvent {
    #[serde(rename = "tokenType")]
    pub token_type: u8,
    #[serde(rename = "tokenAddress")]
    pub token_address: String,
    #[serde(rename = "tokenSubID")]
    pub token_sub_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShieldEvent {
    pub tree: u64,
    pub position: u64,
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    pub txid: String,
    pub hash: String,
    pub npk: String,
    #[serde(rename = "tokenData")]
    pub token_data: TokenDataEvent,
    pub value: String,
    #[serde(rename = "encryptedBundle")]
    pub encrypted_bundle: [String; 3],
    #[serde(rename = "shieldKey")]
    pub shield_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fee: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TransactCiphertextEvent {
    pub ciphertext: [String; 4],
    #[serde(rename = "blindedSenderViewingKey")]
    pub blinded_sender_viewing_key: String,
    #[serde(rename = "blindedReceiverViewingKey")]
    pub blinded_receiver_viewing_key: String,
    pub memo: String,
    #[serde(rename = "annotationData")]
    pub annotation_data: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TransactEvent {
    pub tree: u64,
    pub position: u64,
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    pub txid: String,
    pub hash: String,
    pub ciphertext: TransactCiphertextEvent,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct NullifierEvent {
    pub tree: u64,
    pub nullifier: String,
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    pub txid: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UnshieldEvent {
    pub to: String,
    #[serde(rename = "tokenData")]
    pub token_data: TokenDataEvent,
    pub amount: String,
    pub fee: String,
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    pub txid: String,
}

/// `PoolSol.TransactOwned(uint256 treeNumber, uint256 startPosition,
/// bytes32[] hash)` — `Transact`'s owned-output sibling, identical shape
/// minus the `CommitmentCiphertext[]` (owned outputs carry no shared
/// ciphertext; the owner already holds the plaintext).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TransactOwnedEvent {
    pub tree: u64,
    pub position: u64,
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    pub txid: String,
    pub hash: String,
}

/// `PoolSol.PreimageRecorded(bytes32 commitment)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PreimageRecordedEvent {
    pub commitment: String,
    #[serde(rename = "blockNumber")]
    pub block_number: u64,
    pub txid: String,
}

/// One decoded pool-contract log — a closed, typed alphabet (never a
/// `serde_json::Value` blob a consumer re-interprets by convention).
/// `into_data_json` is the ONE place this typed data crosses back into
/// `pool_event.data_json`'s stored TEXT column; `get_quick_sync` re-parses
/// that TEXT into a generic `serde_json::Value` at read time (it serves
/// every `chainId`'s mixed event types from one SQL query), so the field
/// names/casing produced here are this module's wire contract with its
/// own read path, not merely with `@armada/sdk`. `TransactOwned`/
/// `PreimageRecorded` persist into the SAME generic `pool_event` table
/// (visible via `/v1/logs`), never `get_quick_sync`'s own fixed four-field
/// `@armada/sdk` response shape — see `PoolEventKind`'s own doc comment.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedPoolLog {
    Shield(Vec<ShieldEvent>),
    Transact(Vec<TransactEvent>),
    Nullifier(Vec<NullifierEvent>),
    Unshield(UnshieldEvent),
    TransactOwned(Vec<TransactOwnedEvent>),
    PreimageRecorded(PreimageRecordedEvent),
}

impl DecodedPoolLog {
    pub fn kind(&self) -> PoolEventKind {
        match self {
            DecodedPoolLog::Shield(_) => PoolEventKind::Shield,
            DecodedPoolLog::Transact(_) => PoolEventKind::Transact,
            DecodedPoolLog::Nullifier(_) => PoolEventKind::Nullifier,
            DecodedPoolLog::Unshield(_) => PoolEventKind::Unshield,
            DecodedPoolLog::TransactOwned(_) => PoolEventKind::TransactOwned,
            DecodedPoolLog::PreimageRecorded(_) => PoolEventKind::PreimageRecorded,
        }
    }

    pub fn into_data_json(self) -> String {
        match self {
            DecodedPoolLog::Shield(items) => serde_json::to_string(&items).expect("serialize ShieldEvent list"),
            DecodedPoolLog::Transact(items) => serde_json::to_string(&items).expect("serialize TransactEvent list"),
            DecodedPoolLog::Nullifier(items) => serde_json::to_string(&items).expect("serialize NullifierEvent list"),
            DecodedPoolLog::Unshield(item) => serde_json::to_string(&item).expect("serialize UnshieldEvent"),
            DecodedPoolLog::TransactOwned(items) => {
                serde_json::to_string(&items).expect("serialize TransactOwnedEvent list")
            }
            DecodedPoolLog::PreimageRecorded(item) => {
                serde_json::to_string(&item).expect("serialize PreimageRecordedEvent")
            }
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
        items.push(ShieldEvent {
            tree,
            position: start_pos + i as u64,
            block_number: log.block_number,
            txid: txid.clone(),
            hash: format!("{leaf_hash:064x}"),
            npk: lower_hex(&npk),
            token_data: TokenDataEvent {
                token_type,
                token_address: lower_addr(token_addr),
                token_sub_id: token_sub_id.to_string(),
            },
            value: value.to_string(),
            encrypted_bundle: [lower_hex(&eb0), lower_hex(&eb1), lower_hex(&eb2)],
            shield_key: lower_hex(&shield_key),
            fee: fees.get(i).map(|f| f.to_string()),
        });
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

        items.push(TransactEvent {
            tree,
            position: start_pos + i as u64,
            block_number: log.block_number,
            txid: txid.clone(),
            hash: lower_hex(&h),
            ciphertext: TransactCiphertextEvent {
                ciphertext: [lower_hex(&ct0), lower_hex(&ct1), lower_hex(&ct2), lower_hex(&ct3)],
                blinded_sender_viewing_key: lower_hex(&bsvk),
                blinded_receiver_viewing_key: lower_hex(&brvk),
                memo: lower_hex(memo),
                annotation_data: lower_hex(ann),
            },
        });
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
        items.push(NullifierEvent {
            tree,
            nullifier: n.to_string(),
            block_number: log.block_number,
            txid: txid.clone(),
        });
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
    Ok(DecodedPoolLog::Unshield(UnshieldEvent {
        to: lower_addr(to),
        token_data: TokenDataEvent {
            token_type,
            token_address: lower_addr(token_addr),
            token_sub_id: token_sub_id.to_string(),
        },
        amount: amount.to_string(),
        fee: fee.to_string(),
        block_number: log.block_number,
        txid: lower_b256(log.transaction_hash),
    }))
}

/// Decodes `PoolSol.TransactOwned(uint256 treeNumber, uint256
/// startPosition, bytes32[] hash)` — the same `tree`/`startPosition`/
/// `hash[]` layout as `decode_transact_log`, minus the `ciphertext`
/// array `Transact` carries (owned outputs need no shared ciphertext).
fn decode_transact_owned_log(log: &Log) -> Result<DecodedPoolLog, String> {
    let data = &log.data;
    let tree = read_u64(data, 0)?;
    let start_pos = read_u64(data, 32)?;
    let hashes_off = read_usize(data, 64)?;
    let hashes_len = read_usize(data, hashes_off)?;
    let txid = lower_b256(log.transaction_hash);
    let mut items = Vec::with_capacity(hashes_len);
    for i in 0..hashes_len {
        let off = hashes_off.checked_add(32 + i * 32).ok_or_else(|| "TransactOwned hash offset overflow".to_string())?;
        let h = read_word(data, off)?;
        items.push(TransactOwnedEvent {
            tree,
            position: start_pos + i as u64,
            block_number: log.block_number,
            txid: txid.clone(),
            hash: lower_hex(&h),
        });
    }
    Ok(DecodedPoolLog::TransactOwned(items))
}

/// Decodes `PoolSol.PreimageRecorded(bytes32 commitment)` — a single
/// non-indexed static word, no offsets to resolve.
fn decode_preimage_recorded_log(log: &Log) -> Result<DecodedPoolLog, String> {
    let commitment = read_word(&log.data, 0)?;
    Ok(DecodedPoolLog::PreimageRecorded(PreimageRecordedEvent {
        commitment: lower_hex(&commitment),
        block_number: log.block_number,
        txid: lower_b256(log.transaction_hash),
    }))
}

/// Decodes one raw pool contract `Log` into its expanded wire
/// representation. Returns `Ok(None)` when `topic0` is not one of the six
/// recognized `PoolSol` events, and `Err(...)` when a recognized `topic0`
/// has malformed ABI.
pub fn decode_pool_log(log: &Log) -> Result<Option<DecodedPoolLog>, String> {
    let Some(topic0) = log.topics.first() else {
        return Ok(None);
    };
    if *topic0 == shield_topic0() {
        decode_shield_log(log).map(Some)
    } else if *topic0 == transact_topic0() {
        decode_transact_log(log).map(Some)
    } else if *topic0 == nullified_topic0() {
        decode_nullified_log(log).map(Some)
    } else if *topic0 == unshield_topic0() {
        decode_unshield_log(log).map(Some)
    } else if *topic0 == transact_owned_topic0() {
        decode_transact_owned_log(log).map(Some)
    } else if *topic0 == preimage_recorded_topic0() {
        decode_preimage_recorded_log(log).map(Some)
    } else {
        Ok(None)
    }
}

/// JSON mirror of `nitro_abi::Allocation` — real typed `Address`/`B256`/
/// `U256` fields stringified (the SAME hex/decimal convention every
/// pool-log JSON struct above already uses), never the primitive types
/// directly (this module's one JSON wire-shape boundary).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AllocationEvent {
    pub destination: String,
    pub amount: String,
    #[serde(rename = "allocationType")]
    pub allocation_type: u8,
    pub metadata: String,
}

impl From<&nitro_abi::Allocation> for AllocationEvent {
    fn from(a: &nitro_abi::Allocation) -> Self {
        AllocationEvent {
            destination: lower_b256(a.destination),
            amount: a.amount.to_string(),
            allocation_type: a.allocation_type,
            metadata: format!("0x{}", lower_hex(&a.metadata)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AssetMetadataEvent {
    #[serde(rename = "assetType")]
    pub asset_type: u8,
    pub metadata: String,
}

impl From<&nitro_abi::AssetMetadata> for AssetMetadataEvent {
    fn from(m: &nitro_abi::AssetMetadata) -> Self {
        AssetMetadataEvent { asset_type: m.asset_type, metadata: format!("0x{}", lower_hex(&m.metadata)) }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SingleAssetExitEvent {
    pub asset: String,
    #[serde(rename = "assetMetadata")]
    pub asset_metadata: AssetMetadataEvent,
    pub allocations: Vec<AllocationEvent>,
}

impl From<&nitro_abi::SingleAssetExit> for SingleAssetExitEvent {
    fn from(e: &nitro_abi::SingleAssetExit) -> Self {
        SingleAssetExitEvent {
            asset: lower_addr(e.asset),
            asset_metadata: AssetMetadataEvent::from(&e.asset_metadata),
            allocations: e.allocations.iter().map(AllocationEvent::from).collect(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VariablePartEvent {
    pub outcome: Vec<SingleAssetExitEvent>,
    #[serde(rename = "appData")]
    pub app_data: String,
    #[serde(rename = "turnNum")]
    pub turn_num: u64,
    #[serde(rename = "isFinal")]
    pub is_final: bool,
}

impl From<&nitro_abi::VariablePart> for VariablePartEvent {
    fn from(vp: &nitro_abi::VariablePart) -> Self {
        VariablePartEvent {
            outcome: vp.outcome.iter().map(SingleAssetExitEvent::from).collect(),
            app_data: format!("0x{}", lower_hex(&vp.app_data)),
            turn_num: vp.turn_num,
            is_final: vp.is_final,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChannelSignatureEvent {
    pub v: u8,
    pub r: String,
    pub s: String,
    pub raw: String,
}

impl From<&nitro_abi::ChannelSignature> for ChannelSignatureEvent {
    fn from(sig: &nitro_abi::ChannelSignature) -> Self {
        ChannelSignatureEvent {
            v: sig.v,
            r: lower_b256(sig.r),
            s: lower_b256(sig.s),
            raw: format!("0x{}", lower_hex(&sig.raw)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SignedVariablePartEvent {
    #[serde(rename = "variablePart")]
    pub variable_part: VariablePartEvent,
    pub sigs: Vec<ChannelSignatureEvent>,
}

impl From<&nitro_abi::SignedVariablePart> for SignedVariablePartEvent {
    fn from(svp: &nitro_abi::SignedVariablePart) -> Self {
        SignedVariablePartEvent {
            variable_part: VariablePartEvent::from(&svp.variable_part),
            sigs: svp.sigs.iter().map(ChannelSignatureEvent::from).collect(),
        }
    }
}

/// `AdjudicatorSol.AllocationUpdated(bytes32 indexed channelId, address
/// asset, uint256 initialHoldings, uint256 finalHoldings)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AllocationUpdatedEvent {
    pub asset: String,
    #[serde(rename = "initialHoldings")]
    pub initial_holdings: String,
    #[serde(rename = "finalHoldings")]
    pub final_holdings: String,
}

/// `AdjudicatorSol.ChallengeCleared(bytes32 indexed channelId, uint48
/// newTurnNumRecord)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChallengeClearedEvent {
    #[serde(rename = "newTurnNumRecord")]
    pub new_turn_num_record: u64,
}

/// `AdjudicatorSol.ChallengeRegistered(bytes32 indexed channelId, uint256
/// finalizesAt, SignedVariablePart[] proof, SignedVariablePart
/// candidate)` — full Nitro parity: `candidate.variablePart.turnNum` is
/// the disputed state's turn number `decode_challenge_registered_turn`
/// extracts for `core_model::step`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChallengeRegisteredEvent {
    #[serde(rename = "finalizesAt")]
    pub finalizes_at: String,
    pub proof: Vec<SignedVariablePartEvent>,
    pub candidate: SignedVariablePartEvent,
}

/// `AdjudicatorSol.Checkpointed(bytes32 indexed channelId, uint48
/// newTurnNumRecord)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckpointedEvent {
    #[serde(rename = "newTurnNumRecord")]
    pub new_turn_num_record: u64,
}

/// `AdjudicatorSol.Concluded(bytes32 indexed channelId, uint256
/// finalizesAt)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConcludedEvent {
    #[serde(rename = "finalizesAt")]
    pub finalizes_at: String,
}

/// `AdjudicatorSol.Deposited(bytes32 indexed channelId, address asset,
/// uint256 amountHeld)`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DepositedEvent {
    pub asset: String,
    #[serde(rename = "amountHeld")]
    pub amount_held: String,
}

/// `AdjudicatorSol.Reclaimed(bytes32 indexed sourceChannelId)` — every
/// field is `indexed`, so `log.data` is empty; this event carries no
/// decoded payload at all.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReclaimedEvent {}

/// Every recognized Charter `AdjudicatorSol` event kind — mirrors
/// `PoolEventKind`'s own doc comment: a typed alphabet, not a bare
/// `event_name` string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdjudicatorEventKind {
    AllocationUpdated,
    ChallengeCleared,
    ChallengeRegistered,
    Checkpointed,
    Concluded,
    Deposited,
    Reclaimed,
}

impl AdjudicatorEventKind {
    fn as_str(self) -> &'static str {
        match self {
            AdjudicatorEventKind::AllocationUpdated => "AllocationUpdated",
            AdjudicatorEventKind::ChallengeCleared => "ChallengeCleared",
            AdjudicatorEventKind::ChallengeRegistered => "ChallengeRegistered",
            AdjudicatorEventKind::Checkpointed => "Checkpointed",
            AdjudicatorEventKind::Concluded => "Concluded",
            AdjudicatorEventKind::Deposited => "Deposited",
            AdjudicatorEventKind::Reclaimed => "Reclaimed",
        }
    }
}

/// One decoded adjudicator-contract log — a closed, typed alphabet
/// mirroring `DecodedPoolLog`'s own doc comment: `into_data_json` is the
/// ONE place this typed data crosses back into `indexed_event.data_json`.
#[derive(Debug, Clone, PartialEq)]
pub enum DecodedAdjudicatorLog {
    AllocationUpdated(AllocationUpdatedEvent),
    ChallengeCleared(ChallengeClearedEvent),
    ChallengeRegistered(ChallengeRegisteredEvent),
    Checkpointed(CheckpointedEvent),
    Concluded(ConcludedEvent),
    Deposited(DepositedEvent),
    Reclaimed(ReclaimedEvent),
}

impl DecodedAdjudicatorLog {
    pub fn kind(&self) -> AdjudicatorEventKind {
        match self {
            DecodedAdjudicatorLog::AllocationUpdated(_) => AdjudicatorEventKind::AllocationUpdated,
            DecodedAdjudicatorLog::ChallengeCleared(_) => AdjudicatorEventKind::ChallengeCleared,
            DecodedAdjudicatorLog::ChallengeRegistered(_) => AdjudicatorEventKind::ChallengeRegistered,
            DecodedAdjudicatorLog::Checkpointed(_) => AdjudicatorEventKind::Checkpointed,
            DecodedAdjudicatorLog::Concluded(_) => AdjudicatorEventKind::Concluded,
            DecodedAdjudicatorLog::Deposited(_) => AdjudicatorEventKind::Deposited,
            DecodedAdjudicatorLog::Reclaimed(_) => AdjudicatorEventKind::Reclaimed,
        }
    }

    pub fn into_data_json(self) -> String {
        match self {
            DecodedAdjudicatorLog::AllocationUpdated(e) => serde_json::to_string(&e).expect("serialize AllocationUpdatedEvent"),
            DecodedAdjudicatorLog::ChallengeCleared(e) => serde_json::to_string(&e).expect("serialize ChallengeClearedEvent"),
            DecodedAdjudicatorLog::ChallengeRegistered(e) => {
                serde_json::to_string(&e).expect("serialize ChallengeRegisteredEvent")
            }
            DecodedAdjudicatorLog::Checkpointed(e) => serde_json::to_string(&e).expect("serialize CheckpointedEvent"),
            DecodedAdjudicatorLog::Concluded(e) => serde_json::to_string(&e).expect("serialize ConcludedEvent"),
            DecodedAdjudicatorLog::Deposited(e) => serde_json::to_string(&e).expect("serialize DepositedEvent"),
            DecodedAdjudicatorLog::Reclaimed(e) => serde_json::to_string(&e).expect("serialize ReclaimedEvent"),
        }
    }
}

/// Decodes one raw `AdjudicatorSol` log into its expanded wire
/// representation, dispatching on the generated topic0 constants above
/// (zero hand-pasted hex — labbook Ruling 2). Returns `Ok(None)` when
/// `topic0` is not one of the seven recognized `AdjudicatorSol` events,
/// and `Err(...)` when a recognized `topic0` has malformed ABI data.
/// `channelId`/`sourceChannelId` are `indexed` on every one of these
/// events, so none of them ever appear in `log.data` — see this module's
/// own `rust_watcher::IndexedEvent` doc comment for why the live poller
/// path never has indexed topics to decode in the first place.
pub fn decode_adjudicator_log(log: &Log) -> Result<Option<DecodedAdjudicatorLog>, String> {
    let Some(topic0) = log.topics.first() else {
        return Ok(None);
    };
    let data = &log.data;
    if *topic0 == allocation_updated_topic0() {
        let asset = read_address(data, 0)?;
        let initial_holdings = read_u256(data, 32)?;
        let final_holdings = read_u256(data, 64)?;
        Ok(Some(DecodedAdjudicatorLog::AllocationUpdated(AllocationUpdatedEvent {
            asset: lower_addr(asset),
            initial_holdings: initial_holdings.to_string(),
            final_holdings: final_holdings.to_string(),
        })))
    } else if *topic0 == challenge_cleared_topic0() {
        let new_turn_num_record = read_u64(data, 0)?;
        Ok(Some(DecodedAdjudicatorLog::ChallengeCleared(ChallengeClearedEvent { new_turn_num_record })))
    } else if *topic0 == challenge_registered_topic0() {
        let finalizes_at = read_u256(data, 0)?;
        let proof_offset = read_usize(data, 32)?;
        let candidate_offset = read_usize(data, 64)?;
        let proof = nitro_abi::decode_signed_variable_part_array(data, proof_offset)?;
        let candidate = nitro_abi::decode_signed_variable_part(data, candidate_offset)?;
        Ok(Some(DecodedAdjudicatorLog::ChallengeRegistered(ChallengeRegisteredEvent {
            finalizes_at: finalizes_at.to_string(),
            proof: proof.iter().map(SignedVariablePartEvent::from).collect(),
            candidate: SignedVariablePartEvent::from(&candidate),
        })))
    } else if *topic0 == checkpointed_topic0() {
        let new_turn_num_record = read_u64(data, 0)?;
        Ok(Some(DecodedAdjudicatorLog::Checkpointed(CheckpointedEvent { new_turn_num_record })))
    } else if *topic0 == concluded_topic0() {
        let finalizes_at = read_u256(data, 0)?;
        Ok(Some(DecodedAdjudicatorLog::Concluded(ConcludedEvent { finalizes_at: finalizes_at.to_string() })))
    } else if *topic0 == deposited_topic0() {
        let asset = read_address(data, 0)?;
        let amount_held = read_u256(data, 32)?;
        Ok(Some(DecodedAdjudicatorLog::Deposited(DepositedEvent { asset: lower_addr(asset), amount_held: amount_held.to_string() })))
    } else if *topic0 == reclaimed_topic0() {
        Ok(Some(DecodedAdjudicatorLog::Reclaimed(ReclaimedEvent {})))
    } else {
        Ok(None)
    }
}

/// Extracts `ChallengeRegistered`'s `candidate.variablePart.turnNum` —
/// the disputed state's turn number `EvmPoller::poll_once` feeds into
/// `core_model::step` as `ClientEvent::ChallengeRegistered { challenge_turn }`.
/// Returns `Ok(None)` for every other (non-`ChallengeRegistered`) log,
/// including the other six real `AdjudicatorSol` events
/// `decode_adjudicator_log` also recognizes.
pub fn decode_challenge_registered_turn(log: &Log) -> Result<Option<u64>, String> {
    match decode_adjudicator_log(log)? {
        Some(DecodedAdjudicatorLog::ChallengeRegistered(event)) => Ok(Some(event.candidate.variable_part.turn_num)),
        _ => Ok(None),
    }
}

#[derive(Clone, Debug)]
pub struct PollerConfig {
    pub chain_id: u64,
    pub deploy_block: u64,
    pub pool: Option<Address>,
    pub adjudicator: Option<Address>,
    /// Pebble arc-dc6 (AC-006/AC-008): the EOA the watchtower broadcasts
    /// its real `checkpoint()` transaction from, resolved once at startup
    /// (`lib.rs::run`, the same `--relayer-sender`-or-`eth_accounts()[0]`
    /// resolution the relayer's own broadcast wiring uses) — `None` means
    /// no real broadcast is attempted (`adjudicator` absent, or an
    /// offline/test harness that never wired a sender), in which case a
    /// `SubmitCheckpoint` effect still persists its `watchtower_response`
    /// row (`tx_hash: NULL`) but never calls out to the chain.
    pub checkpoint_sender: Option<Address>,
    /// Pebble arc-dc6 follow-up: when configured (`--checkpoint-signer`),
    /// the watchtower signs its own `checkpoint()` transaction locally
    /// with this real secp256k1 key and broadcasts it via
    /// `eth_sendRawTransaction` (`raw_tx.rs`'s own doc comment) — the
    /// only broadcast path a real PoS `geth` node with no unlocked
    /// accounts accepts. `None` preserves the historical
    /// `eth_sendTransaction` path through `checkpoint_sender` above
    /// unchanged (every anvil test in this crate's `tests/` directory,
    /// whose dev accounts are pre-unlocked, keeps using that path).
    /// Takes priority over `checkpoint_sender` when both are configured.
    pub checkpoint_signer: Option<Arc<raw_tx::LocalSigner>>,
}

struct PendingPoolRow {
    block_number: u64,
    log_index: u64,
    kind: PoolEventKind,
    data_json: String,
}

#[derive(Clone)]
struct PendingChallenge {
    block_number: u64,
    challenge_turn: u64,
}

/// One decoded (non-`ChallengeRegistered`-specific) adjudicator event
/// this tick, persisted generically into `indexed_event` exactly like
/// `PendingPoolRow` — covers ALL SEVEN real `AdjudicatorSol` events
/// (`ChallengeRegistered` included), never only the one
/// `core_model`-consumed turn number `PendingChallenge` tracks.
struct PendingAdjudicatorRow {
    block_number: u64,
    event_name: &'static str,
    data_json: String,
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

/// Real per-chain poller progress (AC-030): `chain_sync`'s own
/// `synced_through_block` for `chain_id`, `Ok(0)` when nothing has been
/// polled for it yet — `server.rs::health`'s ONLY source for
/// `lastProcessedBlock`, hub included, so a block the live poller has
/// not actually persisted can never be reported as "processed." A real
/// DB read failure is `Err`, propagated to the caller (`compute_chain_health`
/// reports it as `degraded`), never silently coerced to `0` as if the
/// chain were simply unprocessed.
pub fn chain_sync_height(db_path: &Path, chain_id: u64) -> Result<u64, String> {
    read_synced_through_block(db_path, chain_id).map(|v| v.unwrap_or(0))
}

/// `rust_watcher`'s own `ContractWatcher` seam (see
/// `crates/rust-watcher/CLAUDE.md`): Armada's `PoolSol`/`AdjudicatorSol`
/// event decoding stays entirely in THIS module, reusing
/// `decode_pool_log`/`decode_challenge_registered_turn` unchanged (Wave 2
/// rebuilds `AdjudicatorSol`'s decoders, never this Wave-1 wiring) —
/// `EvmPoller::poll_once` below decodes every newly-canonical block's
/// events AFTER `rust_watcher::engine::WatcherEngine` has already
/// header-synced, reorg-cursored, and MPT-proof-verified them (via
/// `WatcherStore::list_events`), so this trait impl itself has nothing to
/// do: rust-watcher's generic `StateEntry`/`ActionIntent` shape has no
/// room for this module's own `pool_event`/`chain_sync`/
/// `watchtower_response` wire contract or `core_model::step`'s stateful
/// watchtower-checkpoint side effect.
struct ArmadaContractWatcher;

impl rust_watcher::ContractWatcher for ArmadaContractWatcher {
    fn handle_event(&self, _event: &rust_watcher::IndexedEvent) -> rust_watcher::ContractWatcherOutput {
        rust_watcher::ContractWatcherOutput::default()
    }
}

type Engine = rust_watcher::WatcherEngine<rust_watcher::rpc::JsonRpcBlockSource, ArmadaContractWatcher, rust_watcher::SqliteWatcherStore>;

fn watcher_db_path(db_path: &Path, chain_id: u64) -> std::path::PathBuf {
    let stem = db_path.file_stem().and_then(|s| s.to_str()).unwrap_or("armada-daemon");
    let dir = db_path.parent().unwrap_or_else(|| Path::new("."));
    dir.join(format!("{stem}.rust-watcher.{chain_id}.sqlite3"))
}

fn log_from_indexed_event(event: &rust_watcher::IndexedEvent) -> Result<Log, String> {
    Ok(Log {
        address: Address::try_from(event.contract.as_slice()).map_err(|e| format!("indexed event contract: {e}"))?,
        topics: vec![B256::try_from(event.topic0.as_slice()).map_err(|e| format!("indexed event topic0: {e}"))?],
        data: event.data.clone(),
        block_number: event.block_number,
        block_hash: B256::from(event.block_hash.val),
        transaction_hash: B256::try_from(event.tx_hash.as_slice()).map_err(|e| format!("indexed event tx_hash: {e}"))?,
        log_index: event.log_index,
    })
}

fn block_hash_hex(hash: &rust_watcher::BlockHash) -> String {
    lower_b256(B256::from(hash.val))
}

/// One newly-canonical block this tick, already decoded into this
/// module's own typed pool/challenge rows — collected BEFORE opening
/// `db_path`'s write transaction (pure data, mirrors `persist_polled_chunk`'s
/// own historical split between "decode" and "persist").
struct AddedBlock {
    hash_hex: String,
    parent_hash_hex: String,
    number: u64,
    pool_rows: Vec<PendingPoolRow>,
    challenges: Vec<PendingChallenge>,
    adjudicator_rows: Vec<PendingAdjudicatorRow>,
}

/// The live chain watcher for one configured chain (the hub, or one
/// `--client-chain`): owns a real `rust_watcher::engine::WatcherEngine`
/// against its own dedicated SQLite store (`watcher_db_path`), persisted
/// across every `poll_once` tick for this poller thread's whole lifetime —
/// `rust_watcher::rpc::JsonRpcBlockSource`'s own in-memory live-reorg
/// tracking and `rust_watcher_core_model::step`'s reorg-cursor both need a
/// continuous source/store pair to mean anything, not a fresh one built
/// per tick. Header sync, the reorg-cursor, and real Ethereum
/// receipt-trie MPT proof verification are now ENTIRELY owned by
/// `rust_watcher` (zero parallel duplicate watcher core in this crate);
/// this struct's own `poll_once` only projects whatever
/// `rust_watcher`-verified blocks became newly canonical (or got rolled
/// back) into this module's `pool_event`/`indexed_event`/`chain_sync`/
/// `watchtower_response` wire contract.
pub struct EvmPoller {
    engine: Engine,
    cfg: PollerConfig,
}

impl EvmPoller {
    /// Opens (or creates) this chain's dedicated rust-watcher SQLite store
    /// and resumes `JsonRpcBlockSource` from its stored tip height —
    /// re-delivering that EXACT height first (never height+1): the first
    /// `index_block` this engine runs then compares a FRESH
    /// `eth_getBlockByNumber` at that height against the stored chain's own
    /// tip row via `rust_watcher_core_model::step`'s ancestor search, which
    /// is what lets a chain that reorged while this process was down be
    /// noticed and rolled back on the very first tick after restart —
    /// the same claim the deleted `reconcile_reorg` existed for, now
    /// entirely rust-watcher's own decision.
    pub fn new(rpc_url: &str, db_path: &Path, cfg: PollerConfig) -> Result<Self, String> {
        let watcher_db = watcher_db_path(db_path, cfg.chain_id);
        let store = rust_watcher::SqliteWatcherStore::open(watcher_db).map_err(|e| e.to_string())?;
        let start_block = {
            use rust_watcher::WatcherStore;
            store.load_chain().map_err(|e| e.to_string())?.first().map(|bp| bp.number).unwrap_or(cfg.deploy_block)
        };

        let mut watched = Vec::new();
        if let Some(pool) = cfg.pool {
            watched.push(rust_watcher::WatchedContract {
                address: pool.as_slice().to_vec(),
                kind: "pool".to_string(),
                start_block,
            });
        }
        if let Some(adjudicator) = cfg.adjudicator {
            watched.push(rust_watcher::WatchedContract {
                address: adjudicator.as_slice().to_vec(),
                kind: "adjudicator".to_string(),
                start_block,
            });
        }
        if watched.is_empty() {
            return Err("EvmPoller::new: neither --pool nor --adjudicator configured".to_string());
        }

        let source = rust_watcher::rpc::JsonRpcBlockSource::connect_multi_contract(rpc_url, MAX_LOG_CHUNK_BLOCKS, watched)
            .map_err(|e| format!("{e:?}"))?;
        let engine = rust_watcher::WatcherEngine::new(source, ArmadaContractWatcher, store);
        Ok(Self { engine, cfg })
    }

    /// One polling tick (AC-007): advances the real engine to the chain's
    /// current tip, then projects every block that became newly canonical
    /// this tick (and un-projects every block that got rolled back) into
    /// this module's own wire-contract tables, exactly like the deleted
    /// `persist_polled_chunk` used to. Returns how many blocks were newly
    /// canonical this tick.
    pub fn poll_once(
        &mut self,
        shared_state: &Arc<Mutex<AppState>>,
        db_path: &Path,
        client: &HubCustodianRpcClient,
    ) -> Result<u64, String> {
        use rust_watcher::WatcherStore;

        let before = self.engine.store().load_chain().map_err(|e| e.to_string())?;
        let actions = self.engine.run_to_tip().map_err(|e| e.to_string())?;
        if actions.is_empty() {
            return Ok(0);
        }
        let after = self.engine.store().load_chain().map_err(|e| e.to_string())?;

        let before_hashes: HashSet<[u8; 32]> = before.iter().map(|bp| bp.hash.val).collect();
        let after_hashes: HashSet<[u8; 32]> = after.iter().map(|bp| bp.hash.val).collect();
        let removed_hex: Vec<String> =
            before.iter().filter(|bp| !after_hashes.contains(&bp.hash.val)).map(|bp| block_hash_hex(&bp.hash)).collect();
        let mut added: Vec<&rust_watcher::BlockProgress> =
            after.iter().filter(|bp| !before_hashes.contains(&bp.hash.val)).collect();
        added.sort_by_key(|bp| bp.number);

        if removed_hex.is_empty() && added.is_empty() {
            return Ok(0);
        }

        let mut blocks = Vec::with_capacity(added.len());
        for bp in &added {
            let events = self.engine.store().list_events(&bp.hash).map_err(|e| e.to_string())?;
            let mut pool_rows = Vec::new();
            let mut challenges = Vec::new();
            let mut adjudicator_rows = Vec::new();
            for event in &events {
                let log = log_from_indexed_event(event)?;
                let is_pool = self.cfg.pool.is_some_and(|p| p.as_slice() == event.contract.as_slice());
                let is_adjudicator = self.cfg.adjudicator.is_some_and(|a| a.as_slice() == event.contract.as_slice());
                // A decode failure for ONE event is reported and skipped,
                // never fatal for the whole tick: this module's own
                // `decode_pool_log`/`decode_adjudicator_log` already fail
                // closed (an `Err` here never becomes a silently-accepted
                // value), so the ONLY question left is whether one
                // malformed/unexpected log should also block every
                // OTHER, legitimate event this same tick found — it must
                // not (a real `AdjudicatorSol`/`PoolSol` would never emit
                // malformed ABI data under these topics in the first
                // place; this guards against a non-conforming or
                // adversarial contract at the watched address, not a
                // defect in the decoders themselves).
                if is_pool {
                    match decode_pool_log(&log) {
                        Ok(Some(decoded)) => pool_rows.push(PendingPoolRow {
                            block_number: event.block_number,
                            log_index: event.log_index,
                            kind: decoded.kind(),
                            data_json: decoded.into_data_json(),
                        }),
                        Ok(None) => {}
                        Err(e) => eprintln!(
                            "armada-daemon: evm poller: skipping unparseable pool log at block {} log {}: {e}",
                            event.block_number, event.log_index
                        ),
                    }
                } else if is_adjudicator {
                    match decode_adjudicator_log(&log) {
                        Ok(Some(decoded)) => {
                            if let DecodedAdjudicatorLog::ChallengeRegistered(ev) = &decoded {
                                challenges.push(PendingChallenge {
                                    block_number: event.block_number,
                                    challenge_turn: ev.candidate.variable_part.turn_num,
                                });
                            }
                            adjudicator_rows.push(PendingAdjudicatorRow {
                                block_number: event.block_number,
                                event_name: decoded.kind().as_str(),
                                data_json: decoded.into_data_json(),
                            });
                        }
                        Ok(None) => {}
                        Err(e) => eprintln!(
                            "armada-daemon: evm poller: skipping unparseable adjudicator log at block {} log {}: {e}",
                            event.block_number, event.log_index
                        ),
                    }
                }
            }
            blocks.push(AddedBlock {
                hash_hex: block_hash_hex(&bp.hash),
                parent_hash_hex: block_hash_hex(&bp.parent_hash),
                number: bp.number,
                pool_rows,
                challenges,
                adjudicator_rows,
            });
        }

        let top_added = blocks.last().map(|b| b.number);
        let new_tip_after_rollback = after.first().map(|bp| bp.number);

        let mut state_guard = match shared_state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let mut mode = state_guard.mode();
        let mut outcomes: Vec<(String, PendingChallenge, ClientMode, ClientEffect)> = Vec::new();
        for block in &blocks {
            for ch in &block.challenges {
                let (next_mode, effect) = step(mode, ClientEvent::ChallengeRegistered { challenge_turn: ch.challenge_turn });
                outcomes.push((block.hash_hex.clone(), ch.clone(), next_mode, effect));
                mode = next_mode;
            }
        }

        let mut conn = store::open(db_path).map_err(|e| e.to_string())?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;

        for hash_hex in &removed_hex {
            tx.execute("DELETE FROM block_progress WHERE block_hash = ?1", params![hash_hex]).map_err(|e| e.to_string())?;
        }

        for block in &blocks {
            tx.execute(
                "INSERT OR IGNORE INTO block_progress (block_hash, parent_hash, block_number, canonical, chain_id) \
                 VALUES (?1, ?2, ?3, 1, ?4)",
                params![block.hash_hex, block.parent_hash_hex, block.number as i64, self.cfg.chain_id as i64],
            )
            .map_err(|e| e.to_string())?;

            for row in &block.pool_rows {
                tx.execute(
                    "INSERT OR REPLACE INTO pool_event (chain_id, block_number, log_index, event_type, data_json, block_hash) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        self.cfg.chain_id as i64,
                        row.block_number as i64,
                        row.log_index as i64,
                        row.kind.as_str(),
                        row.data_json,
                        block.hash_hex
                    ],
                )
                .map_err(|e| e.to_string())?;
                tx.execute(
                    "INSERT INTO indexed_event (block_hash, block_number, contract, event_name, data_json) \
                     VALUES (?1, ?2, 'Pool', ?3, ?4)",
                    params![block.hash_hex, row.block_number as i64, row.kind.as_str(), row.data_json],
                )
                .map_err(|e| e.to_string())?;
            }
            for row in &block.adjudicator_rows {
                tx.execute(
                    "INSERT INTO indexed_event (block_hash, block_number, contract, event_name, data_json) \
                     VALUES (?1, ?2, 'ArmadaNitroAdjudicator', ?3, ?4)",
                    params![block.hash_hex, row.block_number as i64, row.event_name, row.data_json],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        let mut checkpoint_rowids: Vec<(i64, u64, u64, u64)> = Vec::new();
        for (hash_hex, ch, _next_mode, effect) in &outcomes {
            if let ClientEffect::SubmitCheckpoint { channel_id, held_turn } = effect {
                tx.execute(
                    "INSERT INTO watchtower_response (block_hash, block_number, channel_id, held_turn) VALUES (?1, ?2, ?3, ?4)",
                    params![hash_hex, ch.block_number as i64, *channel_id as i64, *held_turn as i64],
                )
                .map_err(|e| e.to_string())?;
                checkpoint_rowids.push((tx.last_insert_rowid(), *channel_id, *held_turn, ch.challenge_turn));
            }
        }

        // `chain_sync` tracks the real engine's own canonical tip height —
        // advanced on a fresh extend, dropped back on a pure rollback (no
        // new tip landed this tick), never left claiming a now-orphaned
        // height as synced.
        match top_added.or(new_tip_after_rollback) {
            Some(height) => {
                tx.execute(
                    "INSERT INTO chain_sync (chain_id, synced_through_block) VALUES (?1, ?2) \
                     ON CONFLICT(chain_id) DO UPDATE SET synced_through_block = ?2",
                    params![self.cfg.chain_id as i64, height as i64],
                )
                .map_err(|e| e.to_string())?;
            }
            None => {
                tx.execute("DELETE FROM chain_sync WHERE chain_id = ?1", params![self.cfg.chain_id as i64])
                    .map_err(|e| e.to_string())?;
            }
        }

        tx.commit().map_err(|e| e.to_string())?;

        // Outside the atomic transaction above — mirroring the deleted
        // `persist_polled_chunk`'s own documented split (`state`/`history`
        // writes go through `store::append`'s own connection/transaction).
        for (_, ch, next_mode, effect) in outcomes {
            let event_json = dto::encode_event(&ClientEvent::ChallengeRegistered { challenge_turn: ch.challenge_turn }).to_json();
            let effect_json = dto::encode_effect(&effect).to_json();
            let mode_json = dto::encode_mode(&next_mode).to_json();
            store::append(db_path, &event_json, &effect_json, &mode_json).map_err(|e| e.to_string())?;
            state_guard.set_mode(next_mode);
        }
        drop(state_guard);

        if let Some(adjudicator) = self.cfg.adjudicator {
            if self.cfg.checkpoint_signer.is_some() || self.cfg.checkpoint_sender.is_some() {
                for (rowid, channel_id, held_turn, challenge_turn) in checkpoint_rowids {
                    let registered = lookup_registered_checkpoint(&conn, channel_id, challenge_turn)?;
                    let calldata = registered
                        .unwrap_or_else(|| checkpoint_abi::encode_checkpoint_calldata(channel_id, held_turn));
                    let tx_hash = match &self.cfg.checkpoint_signer {
                        Some(signer) => signer
                            .sign_and_send(
                                client,
                                self.cfg.chain_id,
                                adjudicator,
                                &calldata,
                                checkpoint_abi::CHECKPOINT_GAS_LIMIT,
                            )
                            .map_err(|e| format!("checkpoint() broadcast failed for channel {channel_id}: {e}"))?,
                        None => {
                            let sender = self.cfg.checkpoint_sender.expect("checked by the outer `if`");
                            client
                                .send_transaction(sender, adjudicator, &calldata, checkpoint_abi::CHECKPOINT_GAS_LIMIT)
                                .map_err(|e| format!("checkpoint() broadcast failed for channel {channel_id}: {e}"))?
                        }
                    };
                    conn.execute(
                        "UPDATE watchtower_response SET tx_hash = ?1 WHERE id = ?2",
                        params![format!("0x{}", hex::encode(tx_hash.as_slice())), rowid],
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
        }

        Ok(blocks.len() as u64)
    }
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

        for topic in [
            shield_topic0(),
            transact_topic0(),
            nullified_topic0(),
            unshield_topic0(),
            transact_owned_topic0(),
            preimage_recorded_topic0(),
        ] {
            let bad = Log {
                address: addr,
                topics: vec![topic],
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
            topics: vec![challenge_registered_topic0()],
            data: vec![0u8; 16],
            block_number: 1,
            block_hash: B256::ZERO,
            transaction_hash: B256::ZERO,
            log_index: 0,
        };
        assert!(decode_challenge_registered_turn(&bad_challenge).is_err());
    }

    /// Known-answer cross-check (per this module's own doc comments on
    /// `shield_topic0`/etc.): every `keccak256(signature)` computed above
    /// still lands on the exact byte values this refactor removed from
    /// production code as a hand-pasted `[u8; 32]` table — a regression
    /// anchor, not a second hand-pasted table in the production path.
    #[test]
    fn computed_topic0_values_match_the_previously_hand_verified_bytes() {
        assert_eq!(
            shield_topic0().0,
            [
                0x3a, 0x5b, 0x9d, 0xc2, 0x60, 0x75, 0xa3, 0x80, 0x1a, 0x6d, 0xdc, 0xcf, 0x95, 0xfe, 0xc4, 0x85, 0xbb,
                0x75, 0x00, 0xa9, 0x1b, 0x44, 0xce, 0xc1, 0xad, 0xd9, 0x84, 0xc2, 0x1e, 0xe6, 0xdb, 0x3b,
            ]
        );
        assert_eq!(
            transact_topic0().0,
            [
                0x56, 0xa6, 0x18, 0xcd, 0xa1, 0xe3, 0x40, 0x57, 0xb7, 0xf8, 0x49, 0xa5, 0x79, 0x2f, 0x6c, 0x85, 0x87,
                0xa2, 0xdb, 0xe1, 0x1c, 0x83, 0xd0, 0x25, 0x4e, 0x72, 0xcb, 0x3d, 0xaf, 0xfd, 0xa7, 0xd1,
            ]
        );
        assert_eq!(
            nullified_topic0().0,
            [
                0x78, 0x17, 0x45, 0xc5, 0x79, 0x06, 0xdc, 0x2f, 0x17, 0x5f, 0xec, 0x80, 0xa9, 0xc6, 0x91, 0x74, 0x4c,
                0x91, 0xc4, 0x8a, 0x34, 0xa8, 0x36, 0x72, 0xc4, 0x1c, 0x26, 0x04, 0x77, 0x4e, 0xb1, 0x1f,
            ]
        );
        assert_eq!(
            unshield_topic0().0,
            [
                0xd9, 0x3c, 0xf8, 0x95, 0xc7, 0xd5, 0xb2, 0xcd, 0x7d, 0xc7, 0xa0, 0x98, 0xb6, 0x78, 0xb3, 0x08, 0x9f,
                0x37, 0xd9, 0x1f, 0x48, 0xd9, 0xb8, 0x3a, 0x08, 0x00, 0xa9, 0x1c, 0xbd, 0xf0, 0x52, 0x84,
            ]
        );
        assert_eq!(
            challenge_registered_topic0().0,
            [
                0xef, 0xc5, 0xc5, 0xe2, 0x8c, 0x68, 0x99, 0xe3, 0x4a, 0x1b, 0x55, 0x2d, 0xa2, 0xf5, 0xc4, 0xfd, 0xec,
                0xca, 0x65, 0x30, 0x03, 0x56, 0xbc, 0x2a, 0xbd, 0xe6, 0x30, 0x12, 0x46, 0x27, 0x2e, 0x08,
            ]
        );
        assert_eq!(
            allocation_updated_topic0().0,
            [
                0x0e, 0x70, 0x4f, 0xf9, 0x9c, 0xaf, 0x81, 0x49, 0xa2, 0x7b, 0xcf, 0x6e, 0xfe, 0xfe, 0x38, 0xc2, 0xd4,
                0x76, 0x85, 0x4d, 0x60, 0xa7, 0x30, 0xde, 0x56, 0x40, 0x66, 0x94, 0x7e, 0xbc, 0x9b, 0x99,
            ]
        );
        assert_eq!(
            challenge_cleared_topic0().0,
            [
                0x07, 0xda, 0x0a, 0x06, 0x74, 0xfb, 0x92, 0x1e, 0x48, 0x40, 0x18, 0xc8, 0xb8, 0x1d, 0x80, 0xe2, 0x92,
                0x74, 0x5e, 0x5d, 0x8e, 0xd1, 0x34, 0xb5, 0x80, 0xc8, 0xb9, 0xc6, 0x31, 0xc5, 0xe9, 0xe0,
            ]
        );
        assert_eq!(
            checkpointed_topic0().0,
            [
                0xf3, 0xf2, 0xd5, 0x57, 0x4c, 0x50, 0xe5, 0x81, 0xf1, 0xa2, 0x37, 0x1f, 0xac, 0x7d, 0xee, 0x87, 0xf7,
                0xc6, 0xd5, 0x99, 0xa4, 0x96, 0x76, 0x5f, 0xbf, 0xa2, 0x54, 0x7c, 0xe7, 0xfd, 0x5f, 0x1a,
            ]
        );
        assert_eq!(
            concluded_topic0().0,
            [
                0xa7, 0x05, 0xf9, 0xe4, 0x12, 0x53, 0xd7, 0xda, 0xeb, 0x0b, 0x59, 0x07, 0x86, 0xff, 0xd8, 0x27, 0x9e,
                0x33, 0x6e, 0x33, 0x14, 0x84, 0x63, 0xca, 0x6c, 0xac, 0x18, 0x52, 0xff, 0x6c, 0xf5, 0x78,
            ]
        );
        assert_eq!(
            deposited_topic0().0,
            [
                0x87, 0xd4, 0xc0, 0xb5, 0xe3, 0x0d, 0x68, 0x08, 0xbc, 0x8a, 0x94, 0xba, 0x1c, 0x4d, 0x83, 0x9b, 0x29,
                0xd6, 0x64, 0x15, 0x15, 0x51, 0xa3, 0x17, 0x53, 0x38, 0x7e, 0xe9, 0xef, 0x48, 0x42, 0x9b,
            ]
        );
        assert_eq!(
            reclaimed_topic0().0,
            [
                0xbe, 0x9e, 0x48, 0x5e, 0x7f, 0x7a, 0xce, 0x1e, 0xaf, 0x28, 0x97, 0xca, 0x54, 0x83, 0xcd, 0xb8, 0xbf,
                0x05, 0xd6, 0x5d, 0x8b, 0x66, 0x0c, 0x18, 0x07, 0x0a, 0xcc, 0x75, 0x96, 0x52, 0x94, 0x46,
            ]
        );
        assert_eq!(
            transact_owned_topic0().0,
            [
                0xf0, 0x19, 0xf7, 0x2e, 0xd8, 0x4b, 0x88, 0x0c, 0x62, 0x63, 0xca, 0x00, 0xff, 0xc0, 0x32, 0xc2, 0xa2,
                0xff, 0x3c, 0x8a, 0xf7, 0xb1, 0x20, 0x65, 0xf2, 0x70, 0xca, 0xce, 0x12, 0x89, 0x01, 0x1c,
            ]
        );
        assert_eq!(
            preimage_recorded_topic0().0,
            [
                0x88, 0xf8, 0x27, 0x8d, 0xe1, 0x39, 0xda, 0xd8, 0xc5, 0x7a, 0x9a, 0x75, 0x97, 0x1e, 0xca, 0xa4, 0x28,
                0x8d, 0x0f, 0x3c, 0x92, 0x18, 0xe5, 0x93, 0x3e, 0x63, 0x7d, 0x0e, 0xfc, 0x27, 0x81, 0xd6,
            ]
        );
    }

    /// `TransactOwned`/`PreimageRecorded` decode real ABI data the same
    /// way `Transact`/`Shield` already do — the "new Charter pool events
    /// this module now recognizes" half of this module's own doc comment
    /// on `PoolEventKind`.
    #[test]
    fn decode_pool_log_recognizes_transact_owned_and_preimage_recorded() {
        let addr: Address = "0x1111111111111111111111111111111111111111".parse().unwrap();
        let tx_hash = B256::from([0x42; 32]);

        // TransactOwned(treeNumber=1, startPosition=5, hash=[0xaa..32])
        let mut data = Vec::new();
        data.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>());
        data.extend_from_slice(&U256::from(5u64).to_be_bytes::<32>());
        data.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>()); // hash[] offset
        data.extend_from_slice(&U256::from(1u64).to_be_bytes::<32>()); // hash.length
        data.extend_from_slice(&[0xaa; 32]);
        let transact_owned_log = Log {
            address: addr,
            topics: vec![transact_owned_topic0()],
            data,
            block_number: 9,
            block_hash: B256::ZERO,
            transaction_hash: tx_hash,
            log_index: 0,
        };
        let decoded = decode_pool_log(&transact_owned_log).expect("decode").expect("some");
        assert_eq!(decoded.kind(), PoolEventKind::TransactOwned);
        let DecodedPoolLog::TransactOwned(items) = decoded else { panic!("wrong variant") };
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].tree, 1);
        assert_eq!(items[0].position, 5);
        assert_eq!(items[0].hash, "aa".repeat(32));

        // PreimageRecorded(commitment=0xbb..32)
        let preimage_log = Log {
            address: addr,
            topics: vec![preimage_recorded_topic0()],
            data: vec![0xbb; 32],
            block_number: 10,
            block_hash: B256::ZERO,
            transaction_hash: tx_hash,
            log_index: 1,
        };
        let decoded = decode_pool_log(&preimage_log).expect("decode").expect("some");
        assert_eq!(decoded.kind(), PoolEventKind::PreimageRecorded);
        let DecodedPoolLog::PreimageRecorded(event) = decoded else { panic!("wrong variant") };
        assert_eq!(event.commitment, "bb".repeat(32));
    }
}
