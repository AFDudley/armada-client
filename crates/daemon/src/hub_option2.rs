//! ADR-0017 Option 2 (AC-040..AC-043, Wave B1): wires the already-proved
//! `core_model::hub_swap_step` + `crate::hub_vault::HubVaultClient` +
//! `crate::option2_swap` into `armada-daemon` as the SOLE gate for Option 2
//! Hub FROST signing (AC-041) — every per-channel `core_model::
//! HubSwapState` + active `option2_swap::SwapQuote` this module manages
//! lives in the `hub_option2_channels` SQLite table (so it survives a real
//! process restart, matching every other persisted table in this crate),
//! and every balance change a counterparty proposes is validated by
//! `core_model::hub_swap_step` BEFORE this daemon's own `PeerSigner::
//! HubCustodianFrost` identity (`crate::nitro_peer::NitroPeerManager::
//! receive_proposed_turn`) ever emits a real 2-of-3 FROST signature over
//! it — never a second, divergent balance check.
//!
//! `HubVaultRuntime` is this module's own imperative-shell bundle: a real
//! `hub_vault::HubVaultClient` (the chain reader/writer), the real
//! on-chain gas broadcaster (`raw_tx::LocalSigner`, `--wallet-signer`),
//! and the SAME `Arc<FrostGroup>` `crate::nitro_peer::PeerSigner::
//! HubCustodianFrost` loads from `--frost-shares` (`lib.rs::run` builds
//! one `Arc` and shares it with both — never a second, independently
//! deserialized copy of the FROST key material).
//!
//! AC-041's anti-bypass enforcement itself (refusing `POST
//! /channels/propose-turn` for a channel this module has registered)
//! lives in `server.rs`'s own route dispatch — `propose_turn_targets_option2_channel`/
//! `option2_propose_turn_gate_rejected` below are the two small pieces
//! that route needs from this module.

use std::path::Path;
use std::sync::{Arc, Mutex};

use armada_crypto::{Address, B256, U256};
use core_model::{
    hub_swap_step, HubSwapEffect, HubSwapEvent, HubSwapState, InventoryCheck, QuoteWindow, SignerOrder, SlippageCheck,
    VaultOpKind,
};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::hub_vault::HubVaultClient;
use crate::http::Response;
use crate::nitro_peer::{self, NitroPeerManager, WireChannelSignature, WireVariablePart};
use crate::option2_swap::{self, DualAssetBalances, Option2AssetAllowList, SwapDirection, SwapQuote};
use crate::raw_tx::LocalSigner;
use crate::store;

/// `max_slippage_bps` applied to `/hub/vault/wrap`/`/hub/vault/redeem`
/// when the request omits it — 1%, a conservative default for a real
/// Aave v3 `waUSDC` deposit/redeem against a freshly-read live preview.
const DEFAULT_MAX_SLIPPAGE_BPS: u16 = 100;

/// Default `/hub/swap/quote` quote lifetime (seconds) when the request
/// omits `ttl_secs`.
const DEFAULT_QUOTE_TTL_SECS: u64 = 300;

// =====================================================================
// HubVaultRuntime — the real imperative shell this module drives
// =====================================================================

/// A real ADR-0017 Option 2 Hub vault runtime: the real chain
/// reader/writer (`vault`), the real on-chain gas broadcaster
/// (`broadcaster`), and the real 2-of-3 FROST signing group
/// (`frost_group`, shared `Arc` with `nitro_peer::PeerSigner::
/// HubCustodianFrost`) every `/hub/vault/*` route's `HubCustodianSol.
/// execute()` call signs with.
pub struct HubVaultRuntime {
    pub vault: HubVaultClient,
    pub broadcaster: LocalSigner,
    pub frost_group: Arc<armada_crypto::FrostGroup>,
    pub allow_list: Option2AssetAllowList,
    /// Worker W10-2 (hub self-funding): the deployed
    /// `ArmadaNitroAdjudicator` address (`--adjudicator`, the SAME
    /// resolved address `GET /config`'s own `contracts.adjudicator`
    /// reports) — `POST /hub/vault/deposit-wausdc`'s one broadcast
    /// target, a plain `rt.broadcaster.sign_and_send(...)` call (never a
    /// FROST-signed `HubCustodian.execute()`: the Hub's own gas
    /// broadcaster EOA calls `depositFromNote()` directly, exactly as any
    /// other depositor would).
    pub adjudicator: Address,
}

// =====================================================================
// SQLite persistence: one row per Option 2 swap channel
// =====================================================================

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hub_option2_channels (
  channel_id TEXT PRIMARY KEY,
  state_json TEXT NOT NULL,
  quote_json TEXT
);
";

/// Worker W10-2 (hub self-funding): the Hub's own publicly-held note
/// metadata for `POST /hub/vault/deposit-wausdc` — one row per Option 2
/// swap channel, recording exactly what `GET /hub/swap/channel/<id>`
/// needs to let a browser recover the held note's identity (never its
/// secret opening — `deposit_random_hex` here is the Hub's OWN random,
/// not a user secret) after a page reload or daemon restart.
const HELD_NOTE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS hub_option2_held_notes (
  channel_id TEXT PRIMARY KEY,
  deposit_random_hex TEXT NOT NULL,
  deposit_commitment_hex TEXT NOT NULL,
  value_u64 INTEGER NOT NULL,
  deposit_tx_hash TEXT NOT NULL
);
";

/// Idempotent: create this module's tables if absent. Safe to call on
/// every daemon startup, alongside `store::init`/`watcher::init`/
/// `nitro_peer::init`.
pub fn init(db_path: &Path) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
    conn.execute_batch(HELD_NOTE_SCHEMA).map_err(|e| e.to_string())?;
    Ok(())
}

fn db_load(db_path: &Path, channel_id: B256) -> Result<Option<(HubSwapState, Option<SwapQuote>)>, String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
    let row: Option<(String, Option<String>)> = conn
        .query_row(
            "SELECT state_json, quote_json FROM hub_option2_channels WHERE channel_id = ?1",
            params![channel_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((state_json, quote_json)) = row else {
        return Ok(None);
    };
    let state_value: serde_json::Value = serde_json::from_str(&state_json).map_err(|e| e.to_string())?;
    let state = parse_state(&state_value)?;
    let quote = match quote_json {
        Some(raw) => {
            let quote_value: serde_json::Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
            Some(parse_quote(&quote_value)?)
        }
        None => None,
    };
    Ok(Some((state, quote)))
}

/// Upserts `channel_id`'s persisted `(state, quote)` — `quote: None`
/// clears any prior quote (every state transition except `/hub/swap/quote`
/// itself either consumes or invalidates the previously recorded quote).
fn db_upsert(db_path: &Path, channel_id: B256, state: &HubSwapState, quote: Option<&SwapQuote>) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
    let state_json = encode_state(state).to_string();
    let quote_json = quote.map(|q| encode_quote(q).to_string());
    conn.execute(
        "INSERT INTO hub_option2_channels (channel_id, state_json, quote_json) VALUES (?1, ?2, ?3) \
         ON CONFLICT(channel_id) DO UPDATE SET state_json = excluded.state_json, quote_json = excluded.quote_json",
        params![channel_id.to_string(), state_json, quote_json],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn db_save_state(db_path: &Path, channel_id: B256, state: &HubSwapState) -> Result<(), String> {
    db_upsert(db_path, channel_id, state, None)
}

fn db_save_state_and_quote(db_path: &Path, channel_id: B256, state: &HubSwapState, quote: &SwapQuote) -> Result<(), String> {
    db_upsert(db_path, channel_id, state, Some(quote))
}

// =====================================================================
// SQLite persistence: the Hub's own held `waUSDC`-backing note, one row
// per Option 2 swap channel (worker W10-2, hub self-funding)
// =====================================================================

/// The Hub's own public held-note metadata for one Option 2 swap channel
/// — `deposit_random_hex`/`deposit_commitment_hex` are the note's own
/// public identity (never a secret the Hub itself does not already hold;
/// this IS the Hub's own deposit), `value` the deposited USDC amount, and
/// `deposit_tx_hash` the real `depositFromNote()` broadcast that created
/// it. `GET /hub/swap/channel/<id>` reports this verbatim so a browser
/// client recovers it after a reload or daemon restart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldNote {
    pub deposit_random_hex: String,
    pub deposit_commitment_hex: String,
    pub value: u64,
    pub deposit_tx_hash: B256,
}

fn held_note_db_load(db_path: &Path, channel_id: B256) -> Result<Option<HeldNote>, String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(HELD_NOTE_SCHEMA).map_err(|e| e.to_string())?;
    let row: Option<(String, String, i64, String)> = conn
        .query_row(
            "SELECT deposit_random_hex, deposit_commitment_hex, value_u64, deposit_tx_hash \
             FROM hub_option2_held_notes WHERE channel_id = ?1",
            params![channel_id.to_string()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((deposit_random_hex, deposit_commitment_hex, value_u64, deposit_tx_hash_str)) = row else {
        return Ok(None);
    };
    let deposit_tx_hash: B256 =
        deposit_tx_hash_str.parse().map_err(|e| format!("malformed persisted deposit_tx_hash: {e}"))?;
    let value = u64::try_from(value_u64).map_err(|_| "negative persisted held-note value_u64".to_string())?;
    Ok(Some(HeldNote { deposit_random_hex, deposit_commitment_hex, value, deposit_tx_hash }))
}

fn held_note_db_upsert(db_path: &Path, channel_id: B256, note: &HeldNote) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(HELD_NOTE_SCHEMA).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO hub_option2_held_notes \
         (channel_id, deposit_random_hex, deposit_commitment_hex, value_u64, deposit_tx_hash) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(channel_id) DO UPDATE SET \
           deposit_random_hex = excluded.deposit_random_hex, \
           deposit_commitment_hex = excluded.deposit_commitment_hex, \
           value_u64 = excluded.value_u64, \
           deposit_tx_hash = excluded.deposit_tx_hash",
        params![
            channel_id.to_string(),
            note.deposit_random_hex,
            note.deposit_commitment_hex,
            note.value as i64,
            note.deposit_tx_hash.to_string(),
        ],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn encode_held_note(note: &HeldNote) -> serde_json::Value {
    serde_json::json!({
        "deposit_random_hex": note.deposit_random_hex,
        "deposit_commitment_hex": note.deposit_commitment_hex,
        "value": note.value.to_string(),
        "deposit_tx_hash": note.deposit_tx_hash.to_string(),
    })
}

/// `true` iff `channel_id` is a registered Option 2 swap channel —
/// `server.rs`'s AC-041 anti-bypass gate on `POST /channels/propose-turn`
/// is the one caller outside this module's own routes.
pub fn is_registered(db_path: &Path, channel_id: B256) -> Result<bool, String> {
    Ok(db_load(db_path, channel_id)?.is_some())
}

// =====================================================================
// core_model::HubSwapState / option2_swap::SwapQuote <-> JSON
// =====================================================================

fn req_u64(v: &serde_json::Value, field: &str) -> Result<u64, String> {
    v.get(field).and_then(serde_json::Value::as_u64).ok_or_else(|| format!("missing or invalid '{field}'"))
}

/// Exhaustive match over every `HubSwapState` variant — no wildcard arm,
/// mirroring `dto.rs`'s own discipline for `core_model::ClientMode`.
fn encode_state(state: &HubSwapState) -> serde_json::Value {
    match *state {
        HubSwapState::SwapIdle => serde_json::json!({ "type": "SwapIdle" }),
        HubSwapState::SwapFunded { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num } => {
            serde_json::json!({
                "type": "SwapFunded", "channel_id": channel_id, "user_usdc": user_usdc, "hub_usdc": hub_usdc,
                "user_wa_usdc": user_wa_usdc, "hub_wa_usdc": hub_wa_usdc, "turn_num": turn_num,
            })
        }
        HubSwapState::EntryQuoted {
            channel_id,
            user_usdc,
            hub_usdc,
            user_wa_usdc,
            hub_wa_usdc,
            quoted_usdc_in,
            quoted_wa_usdc_out,
            turn_num,
        } => serde_json::json!({
            "type": "EntryQuoted", "channel_id": channel_id, "user_usdc": user_usdc, "hub_usdc": hub_usdc,
            "user_wa_usdc": user_wa_usdc, "hub_wa_usdc": hub_wa_usdc,
            "quoted_usdc_in": quoted_usdc_in, "quoted_wa_usdc_out": quoted_wa_usdc_out, "turn_num": turn_num,
        }),
        HubSwapState::HoldingYieldAsset { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num } => {
            serde_json::json!({
                "type": "HoldingYieldAsset", "channel_id": channel_id, "user_usdc": user_usdc, "hub_usdc": hub_usdc,
                "user_wa_usdc": user_wa_usdc, "hub_wa_usdc": hub_wa_usdc, "turn_num": turn_num,
            })
        }
        HubSwapState::ExitQuoted {
            channel_id,
            user_usdc,
            hub_usdc,
            user_wa_usdc,
            hub_wa_usdc,
            quoted_wa_usdc_in,
            quoted_usdc_out,
            turn_num,
        } => serde_json::json!({
            "type": "ExitQuoted", "channel_id": channel_id, "user_usdc": user_usdc, "hub_usdc": hub_usdc,
            "user_wa_usdc": user_wa_usdc, "hub_wa_usdc": hub_wa_usdc,
            "quoted_wa_usdc_in": quoted_wa_usdc_in, "quoted_usdc_out": quoted_usdc_out, "turn_num": turn_num,
        }),
        HubSwapState::Settled { channel_id, user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, turn_num } => {
            serde_json::json!({
                "type": "Settled", "channel_id": channel_id, "user_usdc": user_usdc, "hub_usdc": hub_usdc,
                "user_wa_usdc": user_wa_usdc, "hub_wa_usdc": hub_wa_usdc, "turn_num": turn_num,
            })
        }
    }
}

fn parse_state(v: &serde_json::Value) -> Result<HubSwapState, String> {
    let t = v.get("type").and_then(|x| x.as_str()).ok_or_else(|| "missing persisted state 'type'".to_string())?;
    match t {
        "SwapIdle" => Ok(HubSwapState::SwapIdle),
        "SwapFunded" => Ok(HubSwapState::SwapFunded {
            channel_id: req_u64(v, "channel_id")?,
            user_usdc: req_u64(v, "user_usdc")?,
            hub_usdc: req_u64(v, "hub_usdc")?,
            user_wa_usdc: req_u64(v, "user_wa_usdc")?,
            hub_wa_usdc: req_u64(v, "hub_wa_usdc")?,
            turn_num: req_u64(v, "turn_num")?,
        }),
        "EntryQuoted" => Ok(HubSwapState::EntryQuoted {
            channel_id: req_u64(v, "channel_id")?,
            user_usdc: req_u64(v, "user_usdc")?,
            hub_usdc: req_u64(v, "hub_usdc")?,
            user_wa_usdc: req_u64(v, "user_wa_usdc")?,
            hub_wa_usdc: req_u64(v, "hub_wa_usdc")?,
            quoted_usdc_in: req_u64(v, "quoted_usdc_in")?,
            quoted_wa_usdc_out: req_u64(v, "quoted_wa_usdc_out")?,
            turn_num: req_u64(v, "turn_num")?,
        }),
        "HoldingYieldAsset" => Ok(HubSwapState::HoldingYieldAsset {
            channel_id: req_u64(v, "channel_id")?,
            user_usdc: req_u64(v, "user_usdc")?,
            hub_usdc: req_u64(v, "hub_usdc")?,
            user_wa_usdc: req_u64(v, "user_wa_usdc")?,
            hub_wa_usdc: req_u64(v, "hub_wa_usdc")?,
            turn_num: req_u64(v, "turn_num")?,
        }),
        "ExitQuoted" => Ok(HubSwapState::ExitQuoted {
            channel_id: req_u64(v, "channel_id")?,
            user_usdc: req_u64(v, "user_usdc")?,
            hub_usdc: req_u64(v, "hub_usdc")?,
            user_wa_usdc: req_u64(v, "user_wa_usdc")?,
            hub_wa_usdc: req_u64(v, "hub_wa_usdc")?,
            quoted_wa_usdc_in: req_u64(v, "quoted_wa_usdc_in")?,
            quoted_usdc_out: req_u64(v, "quoted_usdc_out")?,
            turn_num: req_u64(v, "turn_num")?,
        }),
        "Settled" => Ok(HubSwapState::Settled {
            channel_id: req_u64(v, "channel_id")?,
            user_usdc: req_u64(v, "user_usdc")?,
            hub_usdc: req_u64(v, "hub_usdc")?,
            user_wa_usdc: req_u64(v, "user_wa_usdc")?,
            hub_wa_usdc: req_u64(v, "hub_wa_usdc")?,
            turn_num: req_u64(v, "turn_num")?,
        }),
        other => Err(format!("unknown persisted HubSwapState type '{other}'")),
    }
}

fn state_label(state: &HubSwapState) -> &'static str {
    match state {
        HubSwapState::SwapIdle => "SwapIdle",
        HubSwapState::SwapFunded { .. } => "SwapFunded",
        HubSwapState::EntryQuoted { .. } => "EntryQuoted",
        HubSwapState::HoldingYieldAsset { .. } => "HoldingYieldAsset",
        HubSwapState::ExitQuoted { .. } => "ExitQuoted",
        HubSwapState::Settled { .. } => "Settled",
    }
}

/// The `DualAssetBalances` every non-`SwapIdle` `HubSwapState` carries —
/// `SwapIdle` itself (no channel funded yet) is all zero.
fn balances_of(state: &HubSwapState) -> DualAssetBalances {
    match *state {
        HubSwapState::SwapIdle => DualAssetBalances::default(),
        HubSwapState::SwapFunded { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. }
        | HubSwapState::EntryQuoted { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. }
        | HubSwapState::HoldingYieldAsset { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. }
        | HubSwapState::ExitQuoted { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. }
        | HubSwapState::Settled { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. } => {
            DualAssetBalances { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc }
        }
    }
}

/// `HubSwapState`'s own internal `channel_id` field (a per-channel turn
/// NONCE, distinct from the B256 Nitro channel identifier every
/// `hub_option2_channels`/`hub_option2_held_notes` row is keyed by) — `GET
/// /hub/swap/channel/<id>` reports this as `channel_nonce` to avoid ever
/// confusing the two. `SwapIdle` (no channel funded yet) is `0`.
fn channel_nonce_of(state: &HubSwapState) -> u64 {
    match *state {
        HubSwapState::SwapIdle => 0,
        HubSwapState::SwapFunded { channel_id, .. }
        | HubSwapState::EntryQuoted { channel_id, .. }
        | HubSwapState::HoldingYieldAsset { channel_id, .. }
        | HubSwapState::ExitQuoted { channel_id, .. }
        | HubSwapState::Settled { channel_id, .. } => channel_id,
    }
}

/// `HubSwapState`'s own `turn_num` — `SwapIdle` (no channel funded yet) is
/// `0`.
fn turn_num_of(state: &HubSwapState) -> u64 {
    match *state {
        HubSwapState::SwapIdle => 0,
        HubSwapState::SwapFunded { turn_num, .. }
        | HubSwapState::EntryQuoted { turn_num, .. }
        | HubSwapState::HoldingYieldAsset { turn_num, .. }
        | HubSwapState::ExitQuoted { turn_num, .. }
        | HubSwapState::Settled { turn_num, .. } => turn_num,
    }
}

fn direction_label(d: SwapDirection) -> &'static str {
    match d {
        SwapDirection::UsdcToWaUsdc => "usdc_to_wausdc",
        SwapDirection::WaUsdcToUsdc => "wausdc_to_usdc",
    }
}

fn parse_direction(s: &str) -> Result<SwapDirection, String> {
    match s {
        "usdc_to_wausdc" => Ok(SwapDirection::UsdcToWaUsdc),
        "wausdc_to_usdc" => Ok(SwapDirection::WaUsdcToUsdc),
        other => Err(format!("unknown 'direction' '{other}' (expected 'usdc_to_wausdc' or 'wausdc_to_usdc')")),
    }
}

fn encode_quote(q: &SwapQuote) -> serde_json::Value {
    serde_json::json!({
        "channel_id": q.channel_id.to_string(),
        "direction": direction_label(q.direction),
        "amount_in": q.amount_in,
        "amount_out": q.amount_out,
        "expires_at_unix_secs": q.expires_at_unix_secs,
    })
}

fn parse_quote(v: &serde_json::Value) -> Result<SwapQuote, String> {
    let channel_id: B256 = v
        .get("channel_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| "missing persisted quote channel_id".to_string())?
        .parse()
        .map_err(|e| format!("malformed persisted quote channel_id: {e}"))?;
    let direction = parse_direction(
        v.get("direction").and_then(|x| x.as_str()).ok_or_else(|| "missing persisted quote direction".to_string())?,
    )?;
    Ok(SwapQuote {
        channel_id,
        direction,
        amount_in: req_u64(v, "amount_in")?,
        amount_out: req_u64(v, "amount_out")?,
        expires_at_unix_secs: req_u64(v, "expires_at_unix_secs")?,
    })
}

// =====================================================================
// Small boundary helpers
// =====================================================================

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// `abi.encode(address)` left-padded into a Nitro `Allocation.destination`
/// `bytes32` — the convention `option2_swap`'s own tests
/// (`user_dest`/`hub_dest`) and every Nitro destination field in this
/// crate already assume. `pub`: `crates/daemon/tests/fixturenet_e2e.rs`'s
/// live Option 2 test reuses this directly to build the same dual-asset
/// outcome shape this module parses, rather than a second, divergent
/// address-padding helper.
pub fn destination_of(addr: Address) -> B256 {
    let mut bytes = [0u8; 32];
    bytes[12..].copy_from_slice(addr.as_slice());
    B256::from(bytes)
}

fn parse_decimal_u256(field: &str, s: &str) -> Result<U256, String> {
    s.parse::<U256>().map_err(|e| format!("malformed '{field}' ('{s}'): {e}"))
}

fn u256_to_u64(field: &str, v: U256) -> Result<u64, String> {
    u64::try_from(v).map_err(|_| format!("'{field}' ({v}) overflows u64 (I4)"))
}

fn parse_amount_u64(field: &str, s: &str) -> Result<u64, String> {
    u256_to_u64(field, parse_decimal_u256(field, s)?)
}

/// Parses `hub_settle_random_hex` as a real 16-byte or 32-byte hex-encoded
/// `U256` field element — the exact random a `1x2_owned` final SHIELD
/// settlement's Hub output note's `npk = PoseidonT3(addressWord(custodian),
/// random)` (`crate::poseidon_t3::owned_npk`) is keyed on, so it must be
/// non-zero (a zero random collides with every other zero-random owned
/// note for the same owner) and strictly less than the BN254 scalar field
/// modulus (`crate::poseidon::SNARK_SCALAR_FIELD`) — the SAME range every
/// other field element this crate feeds into Poseidon must satisfy.
fn parse_hub_settle_random(field: &str, raw: &str) -> Result<U256, String> {
    let digits = raw.strip_prefix("0x").unwrap_or(raw);
    if digits.len() != 32 && digits.len() != 64 {
        return Err(format!("'{field}' must be 16 or 32 bytes of hex, got {} bytes", digits.len().div_ceil(2)));
    }
    let value = U256::from_str_radix(digits, 16).map_err(|e| format!("malformed '{field}': {e}"))?;
    if value == U256::ZERO {
        return Err(format!("'{field}' must be non-zero"));
    }
    if value >= crate::poseidon::SNARK_SCALAR_FIELD {
        return Err(format!("'{field}' must be less than the BN254 scalar field modulus"));
    }
    Ok(value)
}

/// Decodes `calldata_hex` (`0x`-prefixed), failing closed (`Err`, never a
/// best-effort partial parse) unless it is at least 4 bytes and starts
/// with the real compiled `ArmadaNitroAdjudicator.depositFromNote()`
/// selector — mirrors `executor.rs::decode_validated_calldata`'s own
/// discipline (that helper is private to `executor.rs`; this is the one
/// place this module needs the identical check against the SAME real
/// constant, `crate::transact_abi::DEPOSIT_FROM_NOTE_SELECTOR`).
fn validate_deposit_from_note_calldata(calldata_hex: &str) -> Result<Vec<u8>, String> {
    let hex_body = calldata_hex.strip_prefix("0x").ok_or_else(|| "'deposit_calldata' must start with 0x".to_string())?;
    let bytes = armada_crypto::hex::decode(hex_body).map_err(|e| format!("'deposit_calldata' is not valid hex: {e}"))?;
    if bytes.len() < 4 || bytes[0..4] != crate::transact_abi::DEPOSIT_FROM_NOTE_SELECTOR {
        return Err(
            "'deposit_calldata' must start with the real ArmadaNitroAdjudicator.depositFromNote() selector".to_string()
        );
    }
    Ok(bytes)
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    serde_json::from_slice(body).map_err(|e| format!("malformed request body: {e}"))
}

fn json_response(status: u16, body: &impl Serialize) -> Response {
    Response::json(status, serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string()))
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

fn internal_error(message: &str) -> Response {
    json_response(500, &serde_json::json!({ "error": message }))
}

fn hub_vault_disabled() -> Response {
    json_response(404, &serde_json::json!({ "error": "hub_vault_disabled" }))
}

fn not_found_channel() -> Response {
    json_response(404, &serde_json::json!({ "error": "unknown option2 swap channel" }))
}

/// Runs `core_model::hub_swap_step`'s own `ExecuteVaultOp` arm (deliberately
/// uniform across every `HubSwapState` — see `generated.rs`'s own doc
/// comment) as the SOLE gate (AC-041) before `/hub/vault/wrap`/`/hub/vault/
/// redeem` ever FROST-sign a real `HubCustodianSol.execute()` — `None` iff
/// the gate passes (`HubSwapEffect::ExecuteVault`); the real I7 slippage
/// bound against the CHAIN's own observed delta is still enforced
/// separately and unconditionally by `HubVaultClient::wrap_usdc_to_wausdc`/
/// `redeem_wausdc_to_usdc` themselves (`slippage: SlippageCheck::
/// MeetsMinimum` here only lets a non-zero amount pass this gate at all).
fn gate_execute_vault_op(op: VaultOpKind, amount: u64) -> Option<Response> {
    let (_, effect) =
        hub_swap_step(HubSwapState::SwapIdle, HubSwapEvent::ExecuteVaultOp { op, amount, slippage: SlippageCheck::MeetsMinimum });
    match effect {
        HubSwapEffect::ExecuteVault { .. } => None,
        HubSwapEffect::SwapReject { reason } => Some(bad_request(&format!("{reason:?}"))),
        _ => Some(internal_error("unexpected hub_swap_step effect for ExecuteVaultOp")),
    }
}

// =====================================================================
// GET /hub/inventory
// =====================================================================

pub fn handle_inventory(rt: &HubVaultRuntime) -> Response {
    let usdc_balance = match rt.vault.read_balance(rt.vault.usdc, rt.vault.custodian) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    let wa_usdc_balance = match rt.vault.read_balance(rt.vault.wa_usdc, rt.vault.custodian) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    let max_redeem = match rt.vault.read_max_redeem() {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    let assets_per_1e18_shares = match rt.vault.read_convert_to_assets(one_e18()) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    json_response(
        200,
        &serde_json::json!({
            "custodian": rt.vault.custodian.to_string(),
            "usdc": rt.vault.usdc.to_string(),
            "wa_usdc": rt.vault.wa_usdc.to_string(),
            "usdc_balance": usdc_balance.to_string(),
            "wa_usdc_balance": wa_usdc_balance.to_string(),
            "max_redeem": max_redeem.to_string(),
            "assets_per_1e18_shares": assets_per_1e18_shares.to_string(),
        }),
    )
}

fn one_e18() -> U256 {
    U256::from(10u128.pow(18))
}

// =====================================================================
// POST /hub/vault/wrap | /hub/vault/redeem | /hub/vault/shield-wausdc
// (lock-free: see `vault_*_unlocked` below)
// =====================================================================

#[derive(Deserialize)]
struct VaultWrapRequest {
    assets: String,
    #[serde(default)]
    max_slippage_bps: Option<u16>,
}

pub fn handle_vault_wrap(rt: &HubVaultRuntime, body: &[u8]) -> Response {
    let req: VaultWrapRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let assets = match parse_decimal_u256("assets", &req.assets) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let amount_u64 = match u256_to_u64("assets", assets) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    if let Some(resp) = gate_execute_vault_op(VaultOpKind::DepositUsdcToWaUsdc, amount_u64) {
        return resp;
    }
    let max_slippage_bps = req.max_slippage_bps.unwrap_or(DEFAULT_MAX_SLIPPAGE_BPS);
    match rt.vault.wrap_usdc_to_wausdc(&rt.broadcaster, &rt.frost_group, assets, max_slippage_bps) {
        Ok(receipt) => json_response(
            200,
            &serde_json::json!({
                "tx_hashes": receipt.tx_hashes.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "assets_in": receipt.assets_in.to_string(),
                "shares_minted": receipt.shares_minted.to_string(),
                "preview_shares": receipt.preview_shares.to_string(),
            }),
        ),
        Err(e) => internal_error(&e),
    }
}

#[derive(Deserialize)]
struct VaultRedeemRequest {
    shares: String,
    #[serde(default)]
    max_slippage_bps: Option<u16>,
}

pub fn handle_vault_redeem(rt: &HubVaultRuntime, body: &[u8]) -> Response {
    let req: VaultRedeemRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let shares = match parse_decimal_u256("shares", &req.shares) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let amount_u64 = match u256_to_u64("shares", shares) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    if let Some(resp) = gate_execute_vault_op(VaultOpKind::RedeemWaUsdcToUsdc, amount_u64) {
        return resp;
    }
    let max_slippage_bps = req.max_slippage_bps.unwrap_or(DEFAULT_MAX_SLIPPAGE_BPS);
    match rt.vault.redeem_wausdc_to_usdc(&rt.broadcaster, &rt.frost_group, shares, max_slippage_bps) {
        Ok(receipt) => json_response(
            200,
            &serde_json::json!({
                "tx_hashes": receipt.tx_hashes.iter().map(ToString::to_string).collect::<Vec<_>>(),
                "shares_in": receipt.shares_in.to_string(),
                "assets_received": receipt.assets_redeemed.to_string(),
                "preview_assets": receipt.preview_assets.to_string(),
            }),
        ),
        Err(e) => internal_error(&e),
    }
}

#[derive(Deserialize)]
struct VaultShieldRequest {
    shares: String,
    shield_calldata: String,
}

pub fn handle_vault_shield(rt: &HubVaultRuntime, body: &[u8]) -> Response {
    let req: VaultShieldRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let shares = match parse_decimal_u256("shares", &req.shares) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let hex_body = req.shield_calldata.strip_prefix("0x").unwrap_or(&req.shield_calldata);
    let calldata = match armada_crypto::hex::decode(hex_body) {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'shield_calldata': {e}")),
    };
    match rt.vault.shield_wausdc_from_custodian(&rt.broadcaster, &rt.frost_group, shares, calldata) {
        Ok(tx_hashes) => json_response(
            200,
            &serde_json::json!({ "tx_hashes": tx_hashes.iter().map(ToString::to_string).collect::<Vec<_>>() }),
        ),
        Err(e) => internal_error(&e),
    }
}

fn clone_hub_vault(state: &Arc<Mutex<crate::server::AppState>>) -> Option<Arc<HubVaultRuntime>> {
    let guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.hub_vault.clone()
}

/// `POST /hub/vault/wrap`'s non-blocking live-HTTP-server entrypoint:
/// called directly from `lib.rs::run`'s accept loop, BEFORE `server::
/// handle` — mirrors `executor::execute_action_live_unlocked`'s own doc
/// comment: a real FROST-signed `HubCustodianSol.execute()` broadcast must
/// never hold the shared `Arc<Mutex<AppState>>`.
pub fn vault_wrap_unlocked(state: &Arc<Mutex<crate::server::AppState>>, body: &[u8]) -> Response {
    match clone_hub_vault(state) {
        Some(rt) => handle_vault_wrap(&rt, body),
        None => hub_vault_disabled(),
    }
}

/// `POST /hub/vault/redeem`'s non-blocking live-HTTP-server entrypoint —
/// see `vault_wrap_unlocked`'s own doc comment.
pub fn vault_redeem_unlocked(state: &Arc<Mutex<crate::server::AppState>>, body: &[u8]) -> Response {
    match clone_hub_vault(state) {
        Some(rt) => handle_vault_redeem(&rt, body),
        None => hub_vault_disabled(),
    }
}

/// `POST /hub/vault/shield-wausdc`'s non-blocking live-HTTP-server
/// entrypoint — see `vault_wrap_unlocked`'s own doc comment.
pub fn vault_shield_unlocked(state: &Arc<Mutex<crate::server::AppState>>, body: &[u8]) -> Response {
    match clone_hub_vault(state) {
        Some(rt) => handle_vault_shield(&rt, body),
        None => hub_vault_disabled(),
    }
}

// =====================================================================
// POST /hub/vault/deposit-wausdc (lock-free: see
// `vault_deposit_wausdc_unlocked` below) — worker W10-2, hub self-funding
// =====================================================================

#[derive(Deserialize)]
struct VaultDepositWaUsdcRequest {
    channel_id: String,
    deposit_calldata: String,
    deposit_random_hex: String,
    deposit_commitment_hex: String,
    value: String,
}

/// `POST /hub/vault/deposit-wausdc` — the Hub funds its OWN side of an
/// Option 2 swap channel directly: validates `deposit_calldata` starts
/// with the real `ArmadaNitroAdjudicator.depositFromNote()` selector
/// (fail-closed `400` on mismatch), broadcasts it to `rt.adjudicator` via
/// `rt.broadcaster.sign_and_send` (a plain Hub-originated call, NOT a
/// FROST-signed `HubCustodian.execute()`), polls for a real mined receipt
/// (fail-closed on revert/timeout), and persists the Hub's own public
/// held-note identity in `hub_option2_held_notes` so `GET /hub/swap/
/// channel/<id>` can report it back after a reload/restart.
pub fn handle_vault_deposit_wausdc(rt: &HubVaultRuntime, db_path: &Path, body: &[u8]) -> Response {
    let req: VaultDepositWaUsdcRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let channel_id: B256 = match req.channel_id.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'channel_id': {e}")),
    };
    let value = match parse_amount_u64("value", &req.value) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let calldata = match validate_deposit_from_note_calldata(&req.deposit_calldata) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };

    let gas_limit = match rt.vault.rpc.estimate_gas(rt.broadcaster.address, rt.adjudicator, &calldata) {
        Ok(estimate) => estimate.saturating_mul(6) / 5,
        Err(e) => return internal_error(&e.to_string()),
    };
    let (tx_hash, block_number) = match rt.vault.broadcast_and_wait(&rt.broadcaster, rt.adjudicator, &calldata, gas_limit) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };

    let note = HeldNote {
        deposit_random_hex: req.deposit_random_hex,
        deposit_commitment_hex: req.deposit_commitment_hex,
        value,
        deposit_tx_hash: tx_hash,
    };
    if let Err(e) = held_note_db_upsert(db_path, channel_id, &note) {
        return internal_error(&e);
    }
    json_response(
        200,
        &serde_json::json!({
            "tx_hash": tx_hash.to_string(),
            "block_number": block_number,
            "channel_id": channel_id.to_string(),
            "deposit_random_hex": note.deposit_random_hex,
            "deposit_commitment_hex": note.deposit_commitment_hex,
            "value": value.to_string(),
        }),
    )
}

fn clone_hub_vault_and_db_path(state: &Arc<Mutex<crate::server::AppState>>) -> (Option<Arc<HubVaultRuntime>>, std::path::PathBuf) {
    let guard = match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    (guard.hub_vault.clone(), guard.db_path.clone())
}

/// `POST /hub/vault/deposit-wausdc`'s non-blocking live-HTTP-server
/// entrypoint — see `vault_wrap_unlocked`'s own doc comment: the real
/// `depositFromNote()` broadcast + receipt poll must never hold the
/// shared `Arc<Mutex<AppState>>`.
pub fn vault_deposit_wausdc_unlocked(state: &Arc<Mutex<crate::server::AppState>>, body: &[u8]) -> Response {
    let (hub_vault, db_path) = clone_hub_vault_and_db_path(state);
    match hub_vault {
        Some(rt) => handle_vault_deposit_wausdc(&rt, &db_path, body),
        None => hub_vault_disabled(),
    }
}

// =====================================================================
// GET /hub/swap/channel/<channel_id> — worker W10-2, hub self-funding
// =====================================================================

/// `GET /hub/swap/channel/<channel_id>` — the persisted Option 2 swap
/// state (`state`/`channel_nonce`/the four `DualAssetBalances` fields/
/// `turn_num`) AND any persisted `hub_wa_usdc_held_note` (`null` when the
/// Hub has never self-funded this channel via `POST /hub/vault/
/// deposit-wausdc`) — lets a browser client recover everything cleanly
/// after a page reload or daemon restart. `404` on a channel never
/// registered via `POST /hub/swap/fund`.
pub fn handle_swap_get_channel(db_path: &Path, channel_id: B256) -> Response {
    let state = match db_load(db_path, channel_id) {
        Ok(Some((state, _))) => state,
        Ok(None) => return not_found_channel(),
        Err(e) => return internal_error(&e),
    };
    let held_note = match held_note_db_load(db_path, channel_id) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    let balances = balances_of(&state);
    json_response(
        200,
        &serde_json::json!({
            "channel_id": channel_id.to_string(),
            "state": state_label(&state),
            "channel_nonce": channel_nonce_of(&state),
            "user_usdc": balances.user_usdc.to_string(),
            "hub_usdc": balances.hub_usdc.to_string(),
            "user_wa_usdc": balances.user_wa_usdc.to_string(),
            "hub_wa_usdc": balances.hub_wa_usdc.to_string(),
            "turn_num": turn_num_of(&state),
            "hub_wa_usdc_held_note": held_note.as_ref().map(encode_held_note),
        }),
    )
}

/// `server.rs`'s own `GET /hub/swap/channel/<id>` route dispatch parses
/// the path's trailing `channel_id_hex` segment and hands it to
/// `handle_swap_get_channel` — `400` on malformed hex, never a panic.
pub fn handle_swap_get_channel_route(db_path: &Path, channel_id_hex: &str) -> Response {
    let channel_id: B256 = match channel_id_hex.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed channel_id: {e}")),
    };
    handle_swap_get_channel(db_path, channel_id)
}

// =====================================================================
// POST /hub/swap/fund | /hub/swap/fund-hub-usdc | /hub/swap/quote |
// /hub/swap/countersign
// =====================================================================

#[derive(Deserialize)]
struct SwapFundRequest {
    channel_id: String,
    channel_nonce: u64,
    user_usdc: String,
    hub_wa_usdc: String,
}

/// `POST /hub/swap/fund` — advances `hub_swap_step(SwapIdle, FundChannel {
/// .. })` (or re-attempts it idempotently against whatever this channel's
/// persisted state already is, which `hub_swap_step` itself rejects unless
/// it is genuinely still `SwapIdle`) and persists the resulting
/// `SwapFunded` state.
pub fn handle_swap_fund(db_path: &Path, body: &[u8]) -> Response {
    let req: SwapFundRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let channel_id: B256 = match req.channel_id.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'channel_id': {e}")),
    };
    let user_usdc = match parse_amount_u64("user_usdc", &req.user_usdc) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let hub_wa_usdc = match parse_amount_u64("hub_wa_usdc", &req.hub_wa_usdc) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };

    let current_state = match db_load(db_path, channel_id) {
        Ok(Some((s, _))) => s,
        Ok(None) => HubSwapState::SwapIdle,
        Err(e) => return internal_error(&e),
    };
    let (next_state, effect) = hub_swap_step(
        current_state,
        HubSwapEvent::FundChannel { channel_id: req.channel_nonce, user_usdc, hub_wa_usdc },
    );
    match effect {
        HubSwapEffect::CountersignSwap { .. } => {
            if let Err(e) = db_save_state(db_path, channel_id, &next_state) {
                return internal_error(&e);
            }
            json_response(
                200,
                &serde_json::json!({
                    "channel_id": channel_id.to_string(),
                    "state": state_label(&next_state),
                    "user_usdc": user_usdc.to_string(),
                    "hub_wa_usdc": hub_wa_usdc.to_string(),
                }),
            )
        }
        HubSwapEffect::SwapReject { reason } => bad_request(&format!("{reason:?}")),
        _ => internal_error("unexpected hub_swap_step effect for FundChannel"),
    }
}

#[derive(Deserialize)]
struct SwapFundHubUsdcRequest {
    channel_id: String,
    extra_usdc: String,
}

/// `POST /hub/swap/fund-hub-usdc` — advances `hub_swap_step(state,
/// FundHubUsdc { .. })`, valid only from `HoldingYieldAsset`.
pub fn handle_swap_fund_hub_usdc(db_path: &Path, body: &[u8]) -> Response {
    let req: SwapFundHubUsdcRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let channel_id: B256 = match req.channel_id.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'channel_id': {e}")),
    };
    let extra_usdc = match parse_amount_u64("extra_usdc", &req.extra_usdc) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let current_state = match db_load(db_path, channel_id) {
        Ok(Some((s, _))) => s,
        Ok(None) => return bad_request("unknown option2 swap channel (POST /hub/swap/fund first)"),
        Err(e) => return internal_error(&e),
    };
    let (next_state, effect) = hub_swap_step(current_state, HubSwapEvent::FundHubUsdc { extra_usdc });
    match effect {
        HubSwapEffect::CountersignSwap { hub_usdc, .. } => {
            if let Err(e) = db_save_state(db_path, channel_id, &next_state) {
                return internal_error(&e);
            }
            json_response(200, &serde_json::json!({ "channel_id": channel_id.to_string(), "hub_usdc": hub_usdc.to_string() }))
        }
        HubSwapEffect::SwapReject { reason } => bad_request(&format!("{reason:?}")),
        _ => internal_error("unexpected hub_swap_step effect for FundHubUsdc"),
    }
}

#[derive(Deserialize)]
struct SwapQuoteRequest {
    channel_id: String,
    direction: String,
    amount_in: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

/// `POST /hub/swap/quote` — reads the live off-chain `waUSDC` rate
/// (`previewDeposit`/`previewRedeem` plus `convertToAssets(1e18)`, I4),
/// advances `hub_swap_step` (`IssueEntryQuote`/`IssueExitQuote`), and
/// persists the resulting `SwapQuote` alongside the new `HubSwapState`.
pub fn handle_swap_quote(rt: &HubVaultRuntime, db_path: &Path, body: &[u8]) -> Response {
    let req: SwapQuoteRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let channel_id: B256 = match req.channel_id.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'channel_id': {e}")),
    };
    let direction = match parse_direction(&req.direction) {
        Ok(d) => d,
        Err(e) => return bad_request(&e),
    };
    let amount_in_u256 = match parse_decimal_u256("amount_in", &req.amount_in) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let amount_in = match u256_to_u64("amount_in", amount_in_u256) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };

    let current_state = match db_load(db_path, channel_id) {
        Ok(Some((s, _))) => s,
        Ok(None) => return bad_request("unknown option2 swap channel (POST /hub/swap/fund first)"),
        Err(e) => return internal_error(&e),
    };

    let amount_out_u256 = match direction {
        SwapDirection::UsdcToWaUsdc => rt.vault.read_preview_deposit(amount_in_u256),
        SwapDirection::WaUsdcToUsdc => rt.vault.read_preview_redeem(amount_in_u256),
    };
    let amount_out_u256 = match amount_out_u256 {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    let amount_out = match u256_to_u64("amount_out", amount_out_u256) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };
    let rate = match rt.vault.read_convert_to_assets(one_e18()) {
        Ok(v) => v,
        Err(e) => return internal_error(&e),
    };

    let event = match direction {
        SwapDirection::UsdcToWaUsdc => HubSwapEvent::IssueEntryQuote { usdc_in: amount_in, wa_usdc_out: amount_out },
        SwapDirection::WaUsdcToUsdc => {
            let inventory = match current_state {
                HubSwapState::HoldingYieldAsset { hub_usdc, .. } if hub_usdc >= amount_out => InventoryCheck::Sufficient,
                _ => InventoryCheck::Insufficient,
            };
            HubSwapEvent::IssueExitQuote { wa_usdc_in: amount_in, usdc_out: amount_out, inventory }
        }
    };

    let (next_state, effect) = hub_swap_step(current_state, event);
    match effect {
        HubSwapEffect::RecordQuote { amount_in, amount_out } => {
            let ttl = req.ttl_secs.unwrap_or(DEFAULT_QUOTE_TTL_SECS);
            let expires_at_unix_secs = now_unix_secs().saturating_add(ttl);
            let quote = SwapQuote { channel_id, direction, amount_in, amount_out, expires_at_unix_secs };
            if let Err(e) = db_save_state_and_quote(db_path, channel_id, &next_state, &quote) {
                return internal_error(&e);
            }
            json_response(
                200,
                &serde_json::json!({
                    "channel_id": channel_id.to_string(),
                    "direction": direction_label(direction),
                    "amount_in": amount_in.to_string(),
                    "amount_out": amount_out.to_string(),
                    "rate_assets_per_1e18_shares": rate.to_string(),
                    "expires_at_unix_secs": expires_at_unix_secs,
                }),
            )
        }
        HubSwapEffect::SwapReject { reason } => bad_request(&format!("{reason:?}")),
        _ => internal_error("unexpected hub_swap_step effect for IssueEntryQuote/IssueExitQuote"),
    }
}

#[derive(Deserialize)]
struct SwapCountersignRequest {
    channel_id: String,
    variable_part: WireVariablePart,
    proposer: String,
    proposer_sig: WireChannelSignature,
    /// Optional 32-byte user settlement destination (e.g. a shielded `npk`
    /// for `AllocationType.SHIELD`). Permitted ONLY on final close turns
    /// (`variable_part.is_final == true`), after `verify_user_signed_first`
    /// proves the user signed that exact outcome; must be non-zero and
    /// distinct from the Hub custodian's own destination.
    #[serde(default)]
    user_dest: Option<String>,
    /// Optional 16-byte/32-byte hex `U256` random for a 2-output
    /// `1x2_owned` final SHIELD settlement's Hub output note. Permitted
    /// ONLY on final close turns (`variable_part.is_final == true`); when
    /// present, `hub_dest = poseidon_t3::owned_npk(custodian, random)`
    /// instead of the plain `destination_of(custodian)` ForceMove
    /// destination — guaranteeing the Hub's leftover balance on a 2-output
    /// close settles into a REAL `HubCustodianSol`-owned note in
    /// `PoolSol`, never a bare ForceMove address allocation.
    #[serde(default)]
    hub_settle_random_hex: Option<String>,
}

/// `POST /hub/swap/countersign` — the SOLE gate (AC-041) for Option 2 Hub
/// FROST signing:
///
/// 1. Verifies `proposer != custodian` and `option2_swap::
///    verify_user_signed_first` (I3) — rejects Hub-first or forged sigs.
/// 2. Parses `variable_part.outcome` via `option2_swap::
///    parse_dual_asset_outcome` against this runtime's own allow-list
///    (I1/I4).
/// 3. Not final: validates `option2_swap::validate_atomic_swap` (I2) and
///    `option2_swap::verify_quote_match` (I3) against the channel's
///    persisted quote, then `core_model::hub_swap_step` — ONLY on
///    `HubSwapEffect::CountersignSwap` whose balances match the proposed
///    outcome does this co-sign via `NitroPeerManager::
///    receive_proposed_turn`.
/// 4. Final: checks the proposed balances exactly match the channel's
///    CURRENT balances (a close changes nothing — I5/I7), then
///    `core_model::hub_swap_step` — ONLY on `HubSwapEffect::
///    CountersignClose` does this co-sign.
pub fn handle_swap_countersign(rt: &HubVaultRuntime, mgr: &mut NitroPeerManager, db_path: &Path, body: &[u8]) -> Response {
    let req: SwapCountersignRequest = match parse_body(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&e),
    };
    let channel_id: B256 = match req.channel_id.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'channel_id': {e}")),
    };
    let proposer: Address = match req.proposer.parse() {
        Ok(v) => v,
        Err(e) => return bad_request(&format!("malformed 'proposer': {e}")),
    };
    let vp = match nitro_peer::variable_part_from_wire(&req.variable_part) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let proposer_sig = match nitro_peer::channel_signature_from_wire(&req.proposer_sig) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };

    let custodian = mgr.address;
    if proposer == custodian {
        return bad_request("proposer must not be the Hub custodian (I3: the user signs first)");
    }
    if let Err(e) = option2_swap::verify_user_signed_first(channel_id, &vp, proposer, &proposer_sig) {
        return bad_request(&e.to_string());
    }

    if !vp.is_final && req.hub_settle_random_hex.is_some() {
        return bad_request("'hub_settle_random_hex' is only permitted on final close turns (is_final=true)");
    }
    let hub_dest = match &req.hub_settle_random_hex {
        Some(raw) => {
            let random = match parse_hub_settle_random("hub_settle_random_hex", raw) {
                Ok(v) => v,
                Err(e) => return bad_request(&e),
            };
            crate::poseidon_t3::owned_npk(custodian, random)
        }
        None => destination_of(custodian),
    };
    let user_dest = match &req.user_dest {
        None => destination_of(proposer),
        Some(raw) => {
            if !vp.is_final {
                return bad_request("custom 'user_dest' is only permitted on final close turns (is_final=true)");
            }
            let parsed: B256 = match raw.parse() {
                Ok(v) => v,
                Err(e) => return bad_request(&format!("malformed 'user_dest': {e}")),
            };
            if parsed == B256::ZERO || parsed == hub_dest {
                return bad_request("'user_dest' must be non-zero and distinct from hub_dest");
            }
            parsed
        }
    };
    let after = match option2_swap::parse_dual_asset_outcome(&rt.allow_list, user_dest, hub_dest, &vp.outcome) {
        Ok(b) => b,
        Err(e) => return bad_request(&e.to_string()),
    };

    let (current_state, existing_quote) = match db_load(db_path, channel_id) {
        Ok(Some(v)) => v,
        Ok(None) => return bad_request("unknown option2 swap channel (POST /hub/swap/fund first)"),
        Err(e) => return internal_error(&e),
    };
    let before = balances_of(&current_state);
    let now = now_unix_secs();

    let next_state = if !vp.is_final {
        let delta = match option2_swap::validate_atomic_swap(before, after) {
            Ok(d) => d,
            Err(e) => return bad_request(&e.to_string()),
        };
        let quote = match existing_quote {
            Some(q) => q,
            None => return bad_request("no active swap quote for this channel (POST /hub/swap/quote first)"),
        };
        if let Err(e) = option2_swap::verify_quote_match(&quote, &delta, now) {
            return bad_request(&e.to_string());
        }
        let window = if now <= quote.expires_at_unix_secs { QuoteWindow::Active } else { QuoteWindow::Expired };
        let event = match delta.direction {
            SwapDirection::UsdcToWaUsdc => HubSwapEvent::AcceptEntrySwap {
                signer_order: SignerOrder::UserSignedFirst,
                window,
                usdc_in: delta.amount_in,
                wa_usdc_out: delta.amount_out,
            },
            SwapDirection::WaUsdcToUsdc => HubSwapEvent::AcceptExitSwap {
                signer_order: SignerOrder::UserSignedFirst,
                window,
                wa_usdc_in: delta.amount_in,
                usdc_out: delta.amount_out,
            },
        };
        let (next_state, effect) = hub_swap_step(current_state, event);
        match effect {
            HubSwapEffect::CountersignSwap { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. } => {
                if (user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc)
                    != (after.user_usdc, after.hub_usdc, after.user_wa_usdc, after.hub_wa_usdc)
                {
                    return bad_request("hub_swap_step's resulting balances do not match the proposed turn's outcome");
                }
                next_state
            }
            HubSwapEffect::SwapReject { reason } => return bad_request(&format!("{reason:?}")),
            _ => return internal_error("unexpected hub_swap_step effect for AcceptEntrySwap/AcceptExitSwap"),
        }
    } else {
        if before != after {
            return bad_request("a final turn must settle the channel's EXISTING balances unchanged (close-only)");
        }
        let event = if before.user_wa_usdc > 0 { HubSwapEvent::SettleDirectWaUsdc } else { HubSwapEvent::SettleUsdc };
        let (next_state, effect) = hub_swap_step(current_state, event);
        match effect {
            HubSwapEffect::CountersignClose { user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc, .. } => {
                if (user_usdc, hub_usdc, user_wa_usdc, hub_wa_usdc)
                    != (after.user_usdc, after.hub_usdc, after.user_wa_usdc, after.hub_wa_usdc)
                {
                    return bad_request("hub_swap_step's resulting balances do not match the proposed close outcome");
                }
                next_state
            }
            HubSwapEffect::SwapReject { reason } => return bad_request(&format!("{reason:?}")),
            _ => return internal_error("unexpected hub_swap_step effect for SettleDirectWaUsdc/SettleUsdc"),
        }
    };

    let (own_sig, outcome) = match mgr.receive_proposed_turn(channel_id, vp, proposer, proposer_sig) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };

    if let Err(e) = db_save_state(db_path, channel_id, &next_state) {
        return internal_error(&e);
    }

    json_response(
        200,
        &serde_json::json!({
            "sig": nitro_peer::wire_channel_signature(&own_sig),
            "outcome": nitro_peer::turn_outcome_to_json(&outcome),
            "hub_swap_state": state_label(&next_state),
        }),
    )
}

// =====================================================================
// AC-041 anti-bypass helpers for `server.rs`'s `POST /channels/propose-turn`
// =====================================================================

/// `true` iff `body` (a `POST /channels/propose-turn` request body) names
/// a `channel_id` already registered as an Option 2 swap channel —
/// malformed JSON or a malformed/absent `channel_id` is `false` (not this
/// gate's job to validate the request; `nitro_peer::handle_propose_turn`
/// does that, and a request this malformed is never a valid Option 2
/// channel anyway).
pub fn propose_turn_targets_option2_channel(db_path: &Path, body: &[u8]) -> bool {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let Some(channel_id_str) = value.get("channel_id").and_then(|v| v.as_str()) else {
        return false;
    };
    let Ok(channel_id) = channel_id_str.parse::<B256>() else {
        return false;
    };
    is_registered(db_path, channel_id).unwrap_or(false)
}

/// AC-041's fail-closed `400` for a `HubCustodianFrost` peer asked to
/// blind-sign a registered Option 2 swap channel's turn directly.
pub fn option2_propose_turn_gate_rejected() -> Response {
    bad_request("option2 swap channels must countersign via /hub/swap/countersign")
}

#[cfg(test)]
mod tests {
    use super::*;
    use armada_crypto::rand_chacha::rand_core::SeedableRng as _;
    use armada_crypto::rand_chacha::ChaCha20Rng;
    use armada_crypto::FrostGroup;
    use core::str::FromStr;

    fn scratch_db_dir() -> std::path::PathBuf {
        std::env::var("CARGO_TARGET_TMPDIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir())
            .join("hub-option2-tests")
    }

    fn scratch_db(name: &str) -> std::path::PathBuf {
        let dir = scratch_db_dir();
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let db = dir.join(format!("{name}.sqlite3"));
        let _ = std::fs::remove_file(&db);
        db
    }

    fn addr(hex_str: &str) -> Address {
        Address::from_str(hex_str).expect("valid address")
    }

    /// A `HubVaultRuntime` whose `rpc` is never actually dialed by any
    /// test that uses it — every test below only exercises paths that
    /// fail validation BEFORE any real network call.
    fn runtime_with_undialed_rpc() -> HubVaultRuntime {
        let usdc = addr("0x1111111111111111111111111111111111111111");
        let wa_usdc = addr("0x2222222222222222222222222222222222222222");
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        HubVaultRuntime {
            vault: HubVaultClient {
                rpc: crate::hub_custodian_rpc::HubCustodianRpcClient::new("http://127.0.0.1:1").expect("parses"),
                chain_id: 31337,
                custodian: addr("0x3333333333333333333333333333333333333333"),
                usdc,
                wa_usdc,
                pool: addr("0x4444444444444444444444444444444444444444"),
            },
            broadcaster: LocalSigner::from_private_key_hex(
                "0x0000000000000000000000000000000000000000000000000000000000000001",
            )
            .expect("valid private key"),
            frost_group: Arc::new(FrostGroup::keygen_2_of_3(&mut rng).expect("keygen")),
            allow_list: Option2AssetAllowList { usdc, wa_usdc, weth: None, wst_eth: None },
            adjudicator: addr("0x5555555555555555555555555555555555555555"),
        }
    }

    #[test]
    fn vault_deposit_wausdc_rejects_a_wrong_selector_without_ever_dialing_the_chain() {
        let rt = runtime_with_undialed_rpc();
        let db_path = scratch_db("deposit-wausdc-wrong-selector");
        let body = serde_json::json!({
            "channel_id": format!("0x{:064x}", 1),
            "deposit_calldata": "0xdeadbeef",
            "deposit_random_hex": "0xaa",
            "deposit_commitment_hex": format!("0x{:064x}", 2),
            "value": "19900000",
        })
        .to_string();
        let resp = handle_vault_deposit_wausdc(&rt, &db_path, body.as_bytes());
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
        assert!(resp.body.contains("depositFromNote"), "body was: {}", resp.body);
    }

    #[test]
    fn vault_deposit_wausdc_rejects_malformed_hex_calldata() {
        let rt = runtime_with_undialed_rpc();
        let db_path = scratch_db("deposit-wausdc-malformed-hex");
        let body = serde_json::json!({
            "channel_id": format!("0x{:064x}", 1),
            "deposit_calldata": "not-hex",
            "deposit_random_hex": "0xaa",
            "deposit_commitment_hex": format!("0x{:064x}", 2),
            "value": "19900000",
        })
        .to_string();
        let resp = handle_vault_deposit_wausdc(&rt, &db_path, body.as_bytes());
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
    }

    #[test]
    fn held_note_db_round_trip_persists_and_reloads_exactly() {
        let db_path = scratch_db("held-note-round-trip");
        let channel_id = B256::from_str(&format!("0x{:064x}", 7)).expect("valid B256");
        assert_eq!(held_note_db_load(&db_path, channel_id).expect("load"), None);

        let note = HeldNote {
            deposit_random_hex: "0xabc123".to_string(),
            deposit_commitment_hex: format!("0x{:064x}", 99),
            value: 19_900_000,
            deposit_tx_hash: B256::from_str(&format!("0x{:064x}", 42)).expect("valid B256"),
        };
        held_note_db_upsert(&db_path, channel_id, &note).expect("upsert");
        let loaded = held_note_db_load(&db_path, channel_id).expect("load").expect("row present");
        assert_eq!(loaded, note);

        // Upsert again with a different value — overwrites, never a
        // second row (the real self-funding flow may legitimately retry).
        let updated = HeldNote { value: 1, ..note.clone() };
        held_note_db_upsert(&db_path, channel_id, &updated).expect("re-upsert");
        assert_eq!(held_note_db_load(&db_path, channel_id).expect("load"), Some(updated));
    }

    #[test]
    fn swap_get_channel_404s_on_an_unregistered_channel() {
        let db_path = scratch_db("get-channel-unregistered");
        let channel_id = B256::from_str(&format!("0x{:064x}", 123)).expect("valid B256");
        let resp = handle_swap_get_channel(&db_path, channel_id);
        assert_eq!(resp.status, 404, "body was: {}", resp.body);
    }

    #[test]
    fn swap_get_channel_round_trips_state_and_null_held_note_when_never_self_funded() {
        let db_path = scratch_db("get-channel-no-held-note");
        let channel_id = B256::from_str(&format!("0x{:064x}", 5)).expect("valid B256");
        let state = HubSwapState::SwapFunded {
            channel_id: 1,
            user_usdc: 1_000_000,
            hub_usdc: 0,
            user_wa_usdc: 0,
            hub_wa_usdc: 19_900_000,
            turn_num: 1,
        };
        db_save_state(&db_path, channel_id, &state).expect("save state");

        let resp = handle_swap_get_channel(&db_path, channel_id);
        assert_eq!(resp.status, 200, "body was: {}", resp.body);
        assert!(resp.body.contains("\"state\":\"SwapFunded\""), "body was: {}", resp.body);
        assert!(resp.body.contains("\"channel_nonce\":1"), "body was: {}", resp.body);
        assert!(resp.body.contains("\"user_usdc\":\"1000000\""), "body was: {}", resp.body);
        assert!(resp.body.contains("\"hub_wa_usdc\":\"19900000\""), "body was: {}", resp.body);
        assert!(resp.body.contains("\"turn_num\":1"), "body was: {}", resp.body);
        assert!(resp.body.contains("\"hub_wa_usdc_held_note\":null"), "body was: {}", resp.body);
    }

    #[test]
    fn swap_get_channel_round_trips_the_persisted_held_note_after_self_funding() {
        let db_path = scratch_db("get-channel-with-held-note");
        let channel_id = B256::from_str(&format!("0x{:064x}", 6)).expect("valid B256");
        let state = HubSwapState::SwapFunded {
            channel_id: 1,
            user_usdc: 1_000_000,
            hub_usdc: 0,
            user_wa_usdc: 0,
            hub_wa_usdc: 19_900_000,
            turn_num: 1,
        };
        db_save_state(&db_path, channel_id, &state).expect("save state");
        let note = HeldNote {
            deposit_random_hex: "0xabc123".to_string(),
            deposit_commitment_hex: format!("0x{:064x}", 99),
            value: 19_900_000,
            deposit_tx_hash: B256::from_str(&format!("0x{:064x}", 42)).expect("valid B256"),
        };
        held_note_db_upsert(&db_path, channel_id, &note).expect("upsert held note");

        let resp = handle_swap_get_channel(&db_path, channel_id);
        assert_eq!(resp.status, 200, "body was: {}", resp.body);
        assert!(resp.body.contains("\"deposit_random_hex\":\"0xabc123\""), "body was: {}", resp.body);
        assert!(resp.body.contains(&format!("\"deposit_commitment_hex\":\"0x{:064x}\"", 99)), "body was: {}", resp.body);
        assert!(resp.body.contains("\"value\":\"19900000\""), "body was: {}", resp.body);
    }

    #[test]
    fn swap_get_channel_route_rejects_malformed_channel_id_hex() {
        let db_path = scratch_db("get-channel-malformed-id");
        let resp = handle_swap_get_channel_route(&db_path, "not-hex");
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
    }

    #[test]
    fn parse_hub_settle_random_accepts_16_and_32_byte_hex_and_rejects_out_of_range() {
        assert_eq!(parse_hub_settle_random("f", "0x01").is_err(), true, "1-byte hex must be rejected");
        assert!(parse_hub_settle_random("f", &format!("0x{:032x}", 7)).is_ok(), "16-byte hex must parse");
        assert!(parse_hub_settle_random("f", &format!("0x{:064x}", 7)).is_ok(), "32-byte hex must parse");
        assert!(parse_hub_settle_random("f", &format!("0x{:064x}", 0)).is_err(), "zero must be rejected");
        let modulus_hex = format!("0x{:064x}", crate::poseidon::SNARK_SCALAR_FIELD);
        assert!(parse_hub_settle_random("f", &modulus_hex).is_err(), "the modulus itself must be rejected (>= check)");
    }

    #[test]
    fn countersign_rejects_hub_settle_random_hex_on_a_non_final_turn() {
        use armada_crypto::{PersonaSigningKey, Zeroizing};
        use crate::nitro_abi::VariablePart;

        let rt = runtime_with_undialed_rpc();
        let mgr_db_path = scratch_db("countersign-hub-settle-non-final-mgr");
        let mut mgr = NitroPeerManager::new(mgr_db_path, Zeroizing::new([0x44u8; 32])).expect("new mgr");
        let user_key = [0x11u8; 32];
        let user_address = PersonaSigningKey::from_key_material(Zeroizing::new(user_key)).expect("valid key").address;
        let vp = VariablePart { outcome: Vec::new(), app_data: vec![9, 9, 9], turn_num: 1, is_final: false };
        let channel_id = B256::from([0x22; 32]);
        let sig = nitro_peer::sign_variable_part(&user_key, channel_id, &vp).expect("signs");
        let body = serde_json::json!({
            "channel_id": channel_id.to_string(),
            "variable_part": nitro_peer::wire_variable_part(&vp),
            "proposer": user_address.to_string(),
            "proposer_sig": nitro_peer::wire_channel_signature(&sig),
            "hub_settle_random_hex": format!("0x{:032x}", 7),
        })
        .to_string();

        let db_path = scratch_db("countersign-hub-settle-non-final");
        let resp = handle_swap_countersign(&rt, &mut mgr, &db_path, body.as_bytes());
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
        assert!(resp.body.contains("hub_settle_random_hex"), "body was: {}", resp.body);
    }
}
