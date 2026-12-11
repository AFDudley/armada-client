//! Real Nitro ledger/virtual-channel P2P co-signing protocol (W7): a
//! typed, SQLite-backed `NitroPeerManager` that proposes, co-signs, and
//! persists Nitro `ConsensusApp`-style channel turns over
//! `crate::transport::MessageTransport` (`InMemoryRouter` in-process,
//! `HttpPeerTransport` over real TCP for a genuine multi-process peer),
//! real `k256` ECDSA signing/recovery over the exact
//! `crate::nitro_abi::state_hash_of` digest the real Charter
//! `AdjudicatorSol` enforces, and real on-chain calldata encoders for
//! `conclude`/`transfer`/`reclaim`/`depositFromNote` matching the real
//! compiled `packages/contracts/abi/ArmadaNitroAdjudicator.json` (every
//! selector below is independently cross-checked against a real `cast
//! sig`/`cast calldata` derivation in `#[cfg(test)]`, never hand-pasted —
//! see each encoder's own doc comment).
//!
//! This module owns ONLY two new files
//! (`crates/daemon/src/nitro_peer.rs`, `crates/daemon/tests/
//! nitro_peer_tests.rs`) plus the one-line `pub mod nitro_peer;` in
//! `lib.rs` — it never edits `nitro_abi.rs`/`checkpoint_abi.rs`/
//! `watcher.rs`/`server.rs`, so every low-level ABI word/array encoder
//! below (the `calldata` submodule) is a deliberate, small, from-scratch
//! re-implementation of the identical encoding `nitro_abi.rs` already
//! uses internally for its own private helpers — those are not `pub` (or
//! `pub(crate)`) there, so they cannot be imported, only mirrored. Every
//! type this module DOES already expose publicly (`FixedPart`,
//! `VariablePart`, `SingleAssetExit`, `Allocation`, `AssetMetadata`,
//! `ChannelSignature`, `SignedVariablePart`, `channel_id_of`,
//! `state_hash_of`, `encode_checkpoint_args`, `encode_signed_variable_part`)
//! is reused directly, never duplicated.
//!
//! # SQLite schema
//!
//! `nitro_channels` (one row per channel, current pointers only) +
//! `nitro_turns` (append-only history of every unanimously co-signed
//! turn) — both created idempotently by `init` via `crate::store::open`,
//! which already asserts `PRAGMA foreign_keys = ON; PRAGMA journal_mode =
//! WAL;` on every connection (never re-asserted here, matching every
//! other module in this crate). `persist_watchtower_checkpoint` writes
//! directly into `crate::watcher`'s own `watchtower_checkpoint_payload`
//! table (calling `crate::watcher::init` first, idempotent) keyed by
//! `FixedPart.channelNonce` — the one real `u64` field a full Nitro
//! `FixedPart` carries for exactly this per-channel disambiguation
//! purpose, standing in for `core_model`'s own simplified integer
//! `channel_id` that `checkpoint_abi.rs`'s doc comment describes.
//!
//! # Turn protocol
//!
//! Every channel is `ConsensusApp`-governed (`docs/.../fixturenet_e2e.rs`:
//! "the zero-arg, unanimous-only `ConsensusAppSol`"): a turn is accepted
//! only once EVERY participant in `FixedPart.participants` has produced a
//! real, verified signature over `state_hash_of(channel_id, variable_part)`
//! — `receive_turn_signature` is the one place that promotes a pending
//! turn to the channel's `latest_turn` (and only there), strictly
//! monotonic on `turn_num`, fail-closed on a forged or stale signature.
//! The moment a turn becomes unanimous, `build_watchtower_registration`
//! produces a real `checkpoint()` calldata (full real `FixedPart` +
//! candidate, via `nitro_abi::encode_checkpoint_args`) so a live
//! watchtower can immediately arm itself via `persist_watchtower_checkpoint`.
#![allow(clippy::too_many_arguments)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use armada_crypto::rand_chacha::rand_core::SeedableRng as _;
use armada_crypto::rand_chacha::ChaCha20Rng;
use armada_crypto::{Address, FrostGroup, GroupSignature, PersonaSigningKey, Zeroizing, B256, U256};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

use crate::checkpoint_abi;
use crate::http::Response;
use crate::nitro_abi::{
    self, channel_id_of, state_hash_of, Allocation, AssetMetadata, ChannelSignature, FixedPart, SignedVariablePart,
    SingleAssetExit, VariablePart,
};
use crate::store;
use crate::transport::{InMemoryRouter, MessageTransport};

// =====================================================================
// SQLite schema
// =====================================================================

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS nitro_channels (
  channel_id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('ledger','virtual')),
  ledger_channel_id TEXT,
  fixed_part_json TEXT NOT NULL,
  latest_turn_num INTEGER,
  latest_variable_part_json TEXT,
  latest_sigs_json TEXT,
  held_collateral_commitment TEXT,
  pending_turn_num INTEGER,
  pending_variable_part_json TEXT,
  pending_sigs_json TEXT
);
CREATE TABLE IF NOT EXISTS nitro_turns (
  channel_id TEXT NOT NULL REFERENCES nitro_channels(channel_id) ON DELETE CASCADE,
  turn_num INTEGER NOT NULL,
  variable_part_json TEXT NOT NULL,
  sigs_json TEXT NOT NULL,
  PRIMARY KEY (channel_id, turn_num)
);
";

/// Idempotent: create this module's tables if absent. Safe to call on
/// every daemon startup, alongside `store::init`/`watcher::init`.
pub fn init(db_path: &Path) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(SCHEMA).map_err(|e| e.to_string())
}

// =====================================================================
// Domain types
// =====================================================================

/// A Nitro channel's own kind — a plain ledger channel funded directly,
/// or a virtual channel anchored to a ledger channel's `Guarantee`
/// allocation (`ForceMoveAllocationType::Guarantee`/`GuaranteeMetadata`
/// below).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    Ledger,
    Virtual { ledger_channel_id: B256 },
}

/// Real ForceMove `AllocationType` enum ordinals (`nitro-protocol`'s own
/// `Simple`/`Withdraw`/`Guarantee`) — deliberately distinct from
/// `crate::channels::AllocationType` (that enum is
/// `Unset`/`PartialUnshield`/`FullUnshield`/`Shield`, HubCustodian's own
/// settlement-path ordinals over the SAME `uint8` wire slot; the two are
/// never interchangeable, so this module owns its own local enum rather
/// than importing a value with the wrong meaning at the same ordinal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ForceMoveAllocationType {
    Simple = 0,
    Withdraw = 1,
    Guarantee = 2,
}

impl ForceMoveAllocationType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Simple),
            1 => Some(Self::Withdraw),
            2 => Some(Self::Guarantee),
            _ => None,
        }
    }
}

/// `abi.encode(bytes32 left, bytes32 right)` — a virtual channel's
/// `Guarantee` allocation `metadata`: the two ledger-channel outcome
/// "slots" (by convention, the virtual channel's two ledger-anchored
/// endpoints) this guarantee backs. Both fields are static `bytes32`
/// words, so the encoding is just their 64 raw bytes concatenated — no
/// dynamic head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuaranteeMetadata {
    pub left: B256,
    pub right: B256,
}

impl GuaranteeMetadata {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(self.left.as_slice());
        out.extend_from_slice(self.right.as_slice());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != 64 {
            return Err(format!("GuaranteeMetadata must be exactly 64 bytes, got {}", bytes.len()));
        }
        Ok(Self { left: B256::from_slice(&bytes[0..32]), right: B256::from_slice(&bytes[32..64]) })
    }
}

/// One persisted Nitro channel: its immutable `FixedPart`/kind, the
/// latest unanimously co-signed turn (`None` until turn 0 co-signs), a
/// pending proposed turn awaiting more signatures (`None` once nothing is
/// outstanding), and an optional collateral commitment digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NitroChannelRecord {
    pub channel_id: B256,
    pub fixed_part: FixedPart,
    pub kind: ChannelKind,
    pub latest_turn: Option<(VariablePart, Vec<(Address, ChannelSignature)>)>,
    pub pending_turn: Option<(VariablePart, Vec<(Address, ChannelSignature)>)>,
    pub held_collateral_commitment: Option<B256>,
}

// =====================================================================
// Real cryptographic turn signing & verification
// =====================================================================

fn sign_variable_part_with_key(signing_key: &PersonaSigningKey, channel_id: B256, vp: &VariablePart) -> ChannelSignature {
    let digest = state_hash_of(channel_id, vp);
    let sig65 = signing_key.sign_raw_digest(digest.0);
    ChannelSignature { v: sig65[64], r: B256::from_slice(&sig65[0..32]), s: B256::from_slice(&sig65[32..64]), raw: Vec::new() }
}

/// Real `k256` recoverable ECDSA over `state_hash_of(channel_id, vp)` —
/// the exact digest `AdjudicatorSol.isAuthorizedBy`/`ConsensusAppSol.
/// stateIsSupported` authorize against. `signer_key` is 32 bytes of raw
/// secp256k1 scalar material (consumed once into a throwaway
/// `PersonaSigningKey`, zeroized on drop either way — mirrors
/// `raw_tx::LocalSigner::from_private_key_hex`'s own "a literal raw
/// private key works unchanged" note).
pub fn sign_variable_part(signer_key: &[u8; 32], channel_id: B256, vp: &VariablePart) -> Result<ChannelSignature, String> {
    let signing_key =
        PersonaSigningKey::from_key_material(Zeroizing::new(*signer_key)).map_err(|e| e.to_string())?;
    Ok(sign_variable_part_with_key(&signing_key, channel_id, vp))
}

/// `sig.raw.len() == 96` is the real 96-byte ABI-encoded FROST
/// `GroupSignature(uint256 x, uint256 y, uint256 z)` shape
/// `HubCustodianSol.isValidSignature` decodes (see
/// `crate::metalex_nitro::decode_frost_signature_96`'s own doc comment)
/// — structurally recognized here (so a HubCustodian participant's
/// `ChannelSignature.raw` round-trips through this module unmodified)
/// without claiming to cryptographically verify it: that verification is
/// a real on-chain `HubCustodianRpcClient::verify_custodian_signature`
/// call this module deliberately does not hold the JSON-RPC connection
/// for (`crate::channels::HubCustodianChannel`'s own doc comment: "this
/// module has no reason to hold [an RPC connection]" — the identical
/// justification applies here).
pub fn is_frost_hub_signature_well_formed(sig: &ChannelSignature) -> bool {
    sig.raw.len() == 96
}

/// Real `k256` pubkey recovery — fails closed (`false`) on a 96-byte
/// FROST-shaped `raw` (not ECDSA-recoverable; see
/// `is_frost_hub_signature_well_formed`), an out-of-range `v`, a
/// malformed `(r, s)`, or a recovered address that is not
/// `expected_participant`.
pub fn verify_ecdsa_turn_sig(channel_id: B256, vp: &VariablePart, sig: &ChannelSignature, expected_participant: Address) -> bool {
    if is_frost_hub_signature_well_formed(sig) {
        return false;
    }
    if sig.v != 27 && sig.v != 28 {
        return false;
    }
    let digest = state_hash_of(channel_id, vp);
    let mut sig65 = [0u8; 65];
    sig65[0..32].copy_from_slice(sig.r.as_slice());
    sig65[32..64].copy_from_slice(sig.s.as_slice());
    sig65[64] = sig.v;
    match armada_crypto::metalex::ecrecover_address(digest.0, &sig65) {
        Ok(recovered) => recovered == expected_participant,
        Err(_) => false,
    }
}

fn participant_set(fp: &FixedPart) -> HashSet<Address> {
    fp.participants.iter().copied().collect()
}

fn is_unanimous(fp: &FixedPart, sigs: &[(Address, ChannelSignature)]) -> bool {
    let participants = participant_set(fp);
    if participants.is_empty() {
        return false;
    }
    let signer_set: HashSet<Address> = sigs.iter().map(|(a, _)| *a).collect();
    participants == signer_set
}

// =====================================================================
// Wire DTOs (hex-stringed JSON — the P2P wire shape, distinct from the
// binary ABI calldata the `calldata` submodule below produces)
// =====================================================================

fn bytes_hex(data: &[u8]) -> String {
    format!("0x{}", armada_crypto::hex::encode(data))
}

fn decode_bytes_hex(field: &str, s: &str) -> Result<Vec<u8>, String> {
    let body = s.strip_prefix("0x").ok_or_else(|| format!("{field} must start with 0x"))?;
    armada_crypto::hex::decode(body).map_err(|e| format!("{field} is not valid hex: {e}"))
}

fn u256_hex(v: U256) -> String {
    format!("0x{v:x}")
}

fn parse_u256(field: &str, s: &str) -> Result<U256, String> {
    s.parse::<U256>().map_err(|e| format!("malformed {field}: {e}"))
}

fn parse_b256(field: &str, s: &str) -> Result<B256, String> {
    s.parse::<B256>().map_err(|e| format!("malformed {field}: {e}"))
}

fn parse_address(field: &str, s: &str) -> Result<Address, String> {
    s.parse::<Address>().map_err(|e| format!("malformed {field}: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireAllocation {
    pub destination: String,
    pub amount: String,
    pub allocation_type: u8,
    pub metadata_hex: String,
}

fn wire_allocation(a: &Allocation) -> WireAllocation {
    WireAllocation {
        destination: a.destination.to_string(),
        amount: u256_hex(a.amount),
        allocation_type: a.allocation_type,
        metadata_hex: bytes_hex(&a.metadata),
    }
}

fn allocation_from_wire(w: &WireAllocation) -> Result<Allocation, String> {
    Ok(Allocation {
        destination: parse_b256("destination", &w.destination)?,
        amount: parse_u256("amount", &w.amount)?,
        allocation_type: w.allocation_type,
        metadata: decode_bytes_hex("metadata_hex", &w.metadata_hex)?,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireAssetMetadata {
    pub asset_type: u8,
    pub metadata_hex: String,
}

fn wire_asset_metadata(m: &AssetMetadata) -> WireAssetMetadata {
    WireAssetMetadata { asset_type: m.asset_type, metadata_hex: bytes_hex(&m.metadata) }
}

fn asset_metadata_from_wire(w: &WireAssetMetadata) -> Result<AssetMetadata, String> {
    Ok(AssetMetadata { asset_type: w.asset_type, metadata: decode_bytes_hex("metadata_hex", &w.metadata_hex)? })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireSingleAssetExit {
    pub asset: String,
    pub asset_metadata: WireAssetMetadata,
    pub allocations: Vec<WireAllocation>,
}

pub fn wire_single_asset_exit(e: &SingleAssetExit) -> WireSingleAssetExit {
    WireSingleAssetExit {
        asset: e.asset.to_string(),
        asset_metadata: wire_asset_metadata(&e.asset_metadata),
        allocations: e.allocations.iter().map(wire_allocation).collect(),
    }
}

fn single_asset_exit_from_wire(w: &WireSingleAssetExit) -> Result<SingleAssetExit, String> {
    Ok(SingleAssetExit {
        asset: parse_address("asset", &w.asset)?,
        asset_metadata: asset_metadata_from_wire(&w.asset_metadata)?,
        allocations: w.allocations.iter().map(allocation_from_wire).collect::<Result<Vec<_>, _>>()?,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireVariablePart {
    pub outcome: Vec<WireSingleAssetExit>,
    pub app_data_hex: String,
    pub turn_num: u64,
    pub is_final: bool,
}

pub fn wire_variable_part(vp: &VariablePart) -> WireVariablePart {
    WireVariablePart {
        outcome: vp.outcome.iter().map(wire_single_asset_exit).collect(),
        app_data_hex: bytes_hex(&vp.app_data),
        turn_num: vp.turn_num,
        is_final: vp.is_final,
    }
}

pub fn variable_part_from_wire(w: &WireVariablePart) -> Result<VariablePart, String> {
    Ok(VariablePart {
        outcome: w.outcome.iter().map(single_asset_exit_from_wire).collect::<Result<Vec<_>, _>>()?,
        app_data: decode_bytes_hex("app_data_hex", &w.app_data_hex)?,
        turn_num: w.turn_num,
        is_final: w.is_final,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireChannelSignature {
    pub v: u8,
    pub r: String,
    pub s: String,
    pub raw_hex: String,
}

pub fn wire_channel_signature(sig: &ChannelSignature) -> WireChannelSignature {
    WireChannelSignature { v: sig.v, r: sig.r.to_string(), s: sig.s.to_string(), raw_hex: bytes_hex(&sig.raw) }
}

pub fn channel_signature_from_wire(w: &WireChannelSignature) -> Result<ChannelSignature, String> {
    Ok(ChannelSignature {
        v: w.v,
        r: parse_b256("r", &w.r)?,
        s: parse_b256("s", &w.s)?,
        raw: decode_bytes_hex("raw_hex", &w.raw_hex)?,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFixedPart {
    pub participants: Vec<String>,
    pub channel_nonce: u64,
    pub app_definition: String,
    pub challenge_duration: u64,
}

pub fn wire_fixed_part(fp: &FixedPart) -> WireFixedPart {
    WireFixedPart {
        participants: fp.participants.iter().map(|p| p.to_string()).collect(),
        channel_nonce: fp.channel_nonce,
        app_definition: fp.app_definition.to_string(),
        challenge_duration: fp.challenge_duration,
    }
}

pub fn fixed_part_from_wire(w: &WireFixedPart) -> Result<FixedPart, String> {
    Ok(FixedPart {
        participants: w.participants.iter().map(|p| parse_address("participants[]", p)).collect::<Result<Vec<_>, _>>()?,
        channel_nonce: w.channel_nonce,
        app_definition: parse_address("app_definition", &w.app_definition)?,
        challenge_duration: w.challenge_duration,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum WireChannelKind {
    Ledger,
    Virtual { ledger_channel_id: String },
}

pub fn wire_channel_kind(kind: ChannelKind) -> WireChannelKind {
    match kind {
        ChannelKind::Ledger => WireChannelKind::Ledger,
        ChannelKind::Virtual { ledger_channel_id } => {
            WireChannelKind::Virtual { ledger_channel_id: ledger_channel_id.to_string() }
        }
    }
}

pub fn channel_kind_from_wire(w: &WireChannelKind) -> Result<ChannelKind, String> {
    Ok(match w {
        WireChannelKind::Ledger => ChannelKind::Ledger,
        WireChannelKind::Virtual { ledger_channel_id } => {
            ChannelKind::Virtual { ledger_channel_id: parse_b256("ledger_channel_id", ledger_channel_id)? }
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireSignatureEntry {
    pub participant: String,
    pub sig: WireChannelSignature,
}

fn wire_sig_entries(sigs: &[(Address, ChannelSignature)]) -> Vec<WireSignatureEntry> {
    sigs.iter().map(|(a, s)| WireSignatureEntry { participant: a.to_string(), sig: wire_channel_signature(s) }).collect()
}

fn sig_entries_from_wire(entries: &[WireSignatureEntry]) -> Result<Vec<(Address, ChannelSignature)>, String> {
    entries
        .iter()
        .map(|e| Ok((parse_address("participant", &e.participant)?, channel_signature_from_wire(&e.sig)?)))
        .collect()
}

/// Content topic convention `/armada/nitro/v1/channel/<channel_id_hex>` —
/// the shared channel-scoped topic every participant publishes/polls
/// turn-protocol `NitroWireMessage`s under.
pub fn channel_topic(channel_id: B256) -> String {
    format!("/armada/nitro/v1/channel/{}", armada_crypto::hex::encode(channel_id.as_slice()))
}

/// Content topic convention `/armada/nitro/v1/inbox/<participant_addr_hex>`
/// — a per-participant inbox topic for messages addressed to one
/// specific participant rather than broadcast to every channel member
/// (e.g. a direct `AcceptChannel` reply to the proposer).
pub fn inbox_topic(participant: Address) -> String {
    format!("/armada/nitro/v1/inbox/{}", armada_crypto::hex::encode(participant.as_slice()))
}

/// Typed Nitro P2P turn-protocol wire envelope — every variant carries
/// hex-stringed `Wire*` DTOs (never the binary ABI calldata shape the
/// `calldata` submodule produces), so it serializes losslessly through
/// `serde_json` over any `MessageTransport`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum NitroWireMessage {
    ProposeChannel {
        fixed_part: WireFixedPart,
        initial_outcome: Vec<WireSingleAssetExit>,
        kind: WireChannelKind,
        proposer: String,
        proposer_sig: WireChannelSignature,
    },
    AcceptChannel {
        channel_id: String,
        acceptor: String,
        acceptor_sig: WireChannelSignature,
    },
    ProposeTurn {
        channel_id: String,
        variable_part: WireVariablePart,
        proposer: String,
        proposer_sig: WireChannelSignature,
    },
    SignTurn {
        channel_id: String,
        turn_num: u64,
        signer: String,
        signer_sig: WireChannelSignature,
    },
    ProposeVirtualChannel {
        fixed_part: WireFixedPart,
        ledger_channel_id: String,
        initial_outcome: Vec<WireSingleAssetExit>,
        proposer: String,
        proposer_sig: WireChannelSignature,
    },
    CloseChannel {
        channel_id: String,
        variable_part: WireVariablePart,
        closer: String,
        closer_sig: WireChannelSignature,
    },
}

// =====================================================================
// SQLite CRUD (every call opens its own short-lived connection, matching
// `store.rs`/`watcher.rs`'s own convention)
// =====================================================================

fn db_insert_channel(db_path: &Path, channel_id: B256, kind: ChannelKind, fixed_part: &FixedPart) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    let (kind_label, ledger_channel_id): (&str, Option<String>) = match kind {
        ChannelKind::Ledger => ("ledger", None),
        ChannelKind::Virtual { ledger_channel_id } => ("virtual", Some(ledger_channel_id.to_string())),
    };
    let fixed_part_json = serde_json::to_string(&wire_fixed_part(fixed_part)).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO nitro_channels (channel_id, kind, ledger_channel_id, fixed_part_json) VALUES (?1, ?2, ?3, ?4)",
        params![channel_id.to_string(), kind_label, ledger_channel_id, fixed_part_json],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn db_set_pending_turn(
    db_path: &Path,
    channel_id: B256,
    vp: &VariablePart,
    sigs: &[(Address, ChannelSignature)],
) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    let vp_json = serde_json::to_string(&wire_variable_part(vp)).map_err(|e| e.to_string())?;
    let sigs_json = serde_json::to_string(&wire_sig_entries(sigs)).map_err(|e| e.to_string())?;
    conn.execute(
        "UPDATE nitro_channels SET pending_turn_num = ?2, pending_variable_part_json = ?3, pending_sigs_json = ?4 \
         WHERE channel_id = ?1",
        params![channel_id.to_string(), vp.turn_num as i64, vp_json, sigs_json],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

fn db_promote_turn(
    db_path: &Path,
    channel_id: B256,
    vp: &VariablePart,
    sigs: &[(Address, ChannelSignature)],
) -> Result<(), String> {
    let mut conn = store::open(db_path).map_err(|e| e.to_string())?;
    let vp_json = serde_json::to_string(&wire_variable_part(vp)).map_err(|e| e.to_string())?;
    let sigs_json = serde_json::to_string(&wire_sig_entries(sigs)).map_err(|e| e.to_string())?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|e| e.to_string())?;
    tx.execute(
        "INSERT INTO nitro_turns (channel_id, turn_num, variable_part_json, sigs_json) VALUES (?1, ?2, ?3, ?4)",
        params![channel_id.to_string(), vp.turn_num as i64, vp_json, sigs_json],
    )
    .map_err(|e| e.to_string())?;
    tx.execute(
        "UPDATE nitro_channels SET latest_turn_num = ?2, latest_variable_part_json = ?3, latest_sigs_json = ?4, \
         pending_turn_num = NULL, pending_variable_part_json = NULL, pending_sigs_json = NULL WHERE channel_id = ?1",
        params![channel_id.to_string(), vp.turn_num as i64, vp_json, sigs_json],
    )
    .map_err(|e| e.to_string())?;
    tx.commit().map_err(|e| e.to_string())?;
    Ok(())
}

fn db_set_held_collateral_commitment(db_path: &Path, channel_id: B256, commitment: B256) -> Result<(), String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute(
        "UPDATE nitro_channels SET held_collateral_commitment = ?2 WHERE channel_id = ?1",
        params![channel_id.to_string(), commitment.to_string()],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

type TurnRow = (VariablePart, Vec<(Address, ChannelSignature)>);
/// `(turn_num, variable_part, sigs)` — one `nitro_turns` history row,
/// decoded.
pub type TurnHistoryEntry = (u64, VariablePart, Vec<(Address, ChannelSignature)>);

fn db_load_channel(db_path: &Path, channel_id: B256) -> Result<Option<NitroChannelRecord>, String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    let row = conn
        .query_row(
            "SELECT kind, ledger_channel_id, fixed_part_json, latest_variable_part_json, latest_sigs_json, \
             pending_variable_part_json, pending_sigs_json, held_collateral_commitment \
             FROM nitro_channels WHERE channel_id = ?1",
            params![channel_id.to_string()],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())?;
    let Some((
        kind_label,
        ledger_channel_id,
        fixed_part_json,
        latest_vp_json,
        latest_sigs_json,
        pending_vp_json,
        pending_sigs_json,
        held_commitment,
    )) = row
    else {
        return Ok(None);
    };

    let fixed_part: FixedPart = fixed_part_from_wire(
        &serde_json::from_str::<WireFixedPart>(&fixed_part_json).map_err(|e| e.to_string())?,
    )?;
    let kind = match kind_label.as_str() {
        "ledger" => ChannelKind::Ledger,
        "virtual" => ChannelKind::Virtual {
            ledger_channel_id: parse_b256(
                "ledger_channel_id",
                &ledger_channel_id.ok_or_else(|| "missing ledger_channel_id for virtual channel".to_string())?,
            )?,
        },
        other => return Err(format!("unknown stored channel kind: {other}")),
    };

    fn decode_turn(vp_json: Option<String>, sigs_json: Option<String>) -> Result<Option<TurnRow>, String> {
        match (vp_json, sigs_json) {
            (Some(vp_json), Some(sigs_json)) => {
                let vp = variable_part_from_wire(&serde_json::from_str::<WireVariablePart>(&vp_json).map_err(|e| e.to_string())?)?;
                let sigs = sig_entries_from_wire(
                    &serde_json::from_str::<Vec<WireSignatureEntry>>(&sigs_json).map_err(|e| e.to_string())?,
                )?;
                Ok(Some((vp, sigs)))
            }
            _ => Ok(None),
        }
    }

    let latest_turn = decode_turn(latest_vp_json, latest_sigs_json)?;
    let pending_turn = decode_turn(pending_vp_json, pending_sigs_json)?;
    let held_collateral_commitment = held_commitment.map(|s| parse_b256("held_collateral_commitment", &s)).transpose()?;

    Ok(Some(NitroChannelRecord { channel_id, fixed_part, kind, latest_turn, pending_turn, held_collateral_commitment }))
}

fn db_list_channels(db_path: &Path) -> Result<Vec<NitroChannelRecord>, String> {
    let channel_ids: Vec<String> = {
        let conn = store::open(db_path).map_err(|e| e.to_string())?;
        let mut stmt = conn.prepare("SELECT channel_id FROM nitro_channels ORDER BY channel_id").map_err(|e| e.to_string())?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0)).map_err(|e| e.to_string())?;
        rows.collect::<Result<Vec<_>, _>>().map_err(|e| e.to_string())?
    };
    let mut out = Vec::with_capacity(channel_ids.len());
    for id_hex in channel_ids {
        let channel_id = parse_b256("channel_id", &id_hex)?;
        if let Some(record) = db_load_channel(db_path, channel_id)? {
            out.push(record);
        }
    }
    Ok(out)
}

fn db_load_turn_history(db_path: &Path, channel_id: B256) -> Result<Vec<TurnHistoryEntry>, String> {
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    let mut stmt = conn
        .prepare(
            "SELECT turn_num, variable_part_json, sigs_json FROM nitro_turns WHERE channel_id = ?1 ORDER BY turn_num",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![channel_id.to_string()], |row| {
            Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?))
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        let (turn_num, vp_json, sigs_json) = row.map_err(|e| e.to_string())?;
        let vp = variable_part_from_wire(&serde_json::from_str::<WireVariablePart>(&vp_json).map_err(|e| e.to_string())?)?;
        let sigs =
            sig_entries_from_wire(&serde_json::from_str::<Vec<WireSignatureEntry>>(&sigs_json).map_err(|e| e.to_string())?)?;
        out.push((turn_num as u64, vp, sigs));
    }
    Ok(out)
}

// =====================================================================
// Watchtower checkpoint registration
// =====================================================================

/// A real, ready-to-register `checkpoint()` calldata for a just-became-
/// unanimous turn — `channel_nonce` is the integer key
/// `persist_watchtower_checkpoint` writes into
/// `crate::watcher`'s own `watchtower_checkpoint_payload` table (see this
/// module's own top doc comment for why `channelNonce`, not the full
/// `B256 channel_id`, is that table's key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchtowerCheckpointRegistration {
    pub channel_id: B256,
    pub channel_nonce: u64,
    pub held_turn: u64,
    pub calldata_hex: String,
}

fn build_watchtower_registration(
    channel_id: B256,
    fixed_part: &FixedPart,
    vp: &VariablePart,
    sigs: &[(Address, ChannelSignature)],
) -> WatchtowerCheckpointRegistration {
    let candidate = SignedVariablePart { variable_part: vp.clone(), sigs: sigs.iter().map(|(_, s)| s.clone()).collect() };
    let args = nitro_abi::encode_checkpoint_args(fixed_part, &[], &candidate);
    let mut calldata = checkpoint_abi::checkpoint_selector().to_vec();
    calldata.extend_from_slice(&args);
    WatchtowerCheckpointRegistration {
        channel_id,
        channel_nonce: fixed_part.channel_nonce,
        held_turn: vp.turn_num,
        calldata_hex: format!("0x{}", armada_crypto::hex::encode(&calldata)),
    }
}

/// Promotes `(vp, sigs)` to `latest_turn` (and builds a real watchtower
/// checkpoint registration) if `sigs` already covers every participant,
/// else persists it as the pending turn awaiting more signatures — the
/// ONE place every one of `NitroPeerManager`'s turn-advancing methods
/// routes through, so a 2-participant channel's `accept_channel`/
/// `receive_proposed_turn` (which already hold both signatures) finalize
/// immediately rather than requiring a spurious extra round trip.
fn finalize_or_pend(
    db_path: &Path,
    channel_id: B256,
    fixed_part: &FixedPart,
    vp: &VariablePart,
    sigs: &[(Address, ChannelSignature)],
) -> Result<TurnOutcome, String> {
    if is_unanimous(fixed_part, sigs) {
        db_promote_turn(db_path, channel_id, vp, sigs)?;
        let registration = build_watchtower_registration(channel_id, fixed_part, vp, sigs);
        Ok(TurnOutcome::Unanimous { registration })
    } else {
        db_set_pending_turn(db_path, channel_id, vp, sigs)?;
        Ok(TurnOutcome::Partial { signer_count: sigs.len(), participant_count: fixed_part.participants.len() })
    }
}

/// Writes `registration` directly into `crate::watcher`'s own
/// `watchtower_checkpoint_payload` table (calling `crate::watcher::init`
/// first — idempotent, creates the table if this process never ran the
/// watcher's own startup path) so a live watchtower polling that table
/// immediately arms itself with this channel's real, co-signed
/// `checkpoint()` calldata, exactly the shape
/// `watcher::lookup_registered_checkpoint`/`persist_polled_chunk` already
/// consume — never a second, divergent payload table.
pub fn persist_watchtower_checkpoint(db_path: &Path, registration: &WatchtowerCheckpointRegistration) -> Result<(), String> {
    crate::watcher::init(db_path).map_err(|e| e.to_string())?;
    let conn = store::open(db_path).map_err(|e| e.to_string())?;
    conn.execute(
        "INSERT INTO watchtower_checkpoint_payload (channel_id, held_turn, calldata_hex) VALUES (?1, ?2, ?3) \
         ON CONFLICT(channel_id) DO UPDATE SET held_turn = excluded.held_turn, calldata_hex = excluded.calldata_hex",
        params![registration.channel_nonce as i64, registration.held_turn as i64, registration.calldata_hex],
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

/// Builds the real, unanimous `conclude()` candidate for `record` —
/// fails closed (never a best-effort partial close) unless the channel
/// has a latest co-signed turn, that turn is `is_final`, and every
/// participant in `fixed_part.participants` actually signed it. This is
/// the ONE gate `encode_conclude_calldata`'s caller must pass through —
/// `ConsensusApp` unanimity enforced at the exact point a `conclude()`
/// calldata could otherwise be built from a non-unanimous state.
pub fn build_conclude_candidate(record: &NitroChannelRecord) -> Result<SignedVariablePart, String> {
    let (vp, sigs) = record.latest_turn.as_ref().ok_or_else(|| "channel has no co-signed turn yet".to_string())?;
    if !vp.is_final {
        return Err("latest co-signed turn is not final".to_string());
    }
    if !is_unanimous(&record.fixed_part, sigs) {
        return Err(format!(
            "latest turn is not unanimously signed: {} of {} participants signed",
            sigs.len(),
            record.fixed_part.participants.len()
        ));
    }
    Ok(SignedVariablePart { variable_part: vp.clone(), sigs: sigs.iter().map(|(_, s)| s.clone()).collect() })
}

// =====================================================================
// NitroPeerManager
// =====================================================================

#[derive(Debug, Clone)]
pub enum TurnOutcome {
    Partial { signer_count: usize, participant_count: usize },
    Unanimous { registration: WatchtowerCheckpointRegistration },
}

/// Closed signing-identity sum type for `NitroPeerManager`:
/// - `Eoa`: a plain secp256k1 EOA signing `state_hash_of(channel_id, vp)` via
///   recoverable ECDSA (`v ∈ {27, 28}, r, s, raw: []`).
/// - `HubCustodianFrost`: a real deployed `HubCustodianSol` smart-contract
///   participant signing `state_hash_of(channel_id, vp)` via 2-of-3
///   `frost-secp256k1-evm` (`v: 0, r: 0, s: 0, raw: [96 bytes]` matching
///   `HubCustodianSol.isValidSignature` / `FROSTExternal.verifySignature`).
///
/// Makes emitting an ECDSA signature for a FROST custodian or a 96-byte FROST
/// signature for an EOA unrepresentable by construction.
pub enum PeerSigner {
    Eoa(PersonaSigningKey),
    /// `group` is `Arc`-wrapped so the SAME loaded 2-of-3 FROST shares can
    /// also back `crate::hub_option2::HubVaultRuntime`'s own
    /// `HubCustodianSol.execute()` signing without a second,
    /// independently-deserialized copy of the key material (`lib.rs::run`
    /// builds one `Arc<FrostGroup>` and clones the `Arc` into both).
    HubCustodianFrost { custodian: Address, group: Arc<FrostGroup> },
}

impl PeerSigner {
    pub fn address(&self) -> Address {
        match self {
            PeerSigner::Eoa(key) => key.address,
            PeerSigner::HubCustodianFrost { custodian, .. } => *custodian,
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            PeerSigner::Eoa(_) => "eoa",
            PeerSigner::HubCustodianFrost { .. } => "hub_custodian_frost",
        }
    }

    pub fn sign_variable_part(&self, channel_id: B256, vp: &VariablePart) -> Result<ChannelSignature, String> {
        match self {
            PeerSigner::Eoa(key) => Ok(sign_variable_part_with_key(key, channel_id, vp)),
            PeerSigner::HubCustodianFrost { group, .. } => {
                let digest = state_hash_of(channel_id, vp);
                let mut rng = ChaCha20Rng::from_seed(armada_crypto::random_frost_seed());
                let sig = group
                    .sign_with_loaded_shares(digest, &mut rng)
                    .map_err(|e| format!("FROST threshold sign failed: {e}"))?;
                Ok(ChannelSignature {
                    v: 0,
                    r: B256::ZERO,
                    s: B256::ZERO,
                    raw: sig.encode_eip1271_raw().to_vec(),
                })
            }
        }
    }
}

/// A real, SQLite-backed Nitro peer: one typed signing identity (`PeerSigner`,
/// either an EOA or a 2-of-3 FROST `HubCustodianSol` participant) plus the
/// typed turn protocol over any `crate::transport::MessageTransport` —
/// `transport` is this peer's own inbox (`InMemoryRouter`, the exact shape a
/// hand-rolled HTTP server delegates `/transport/send`/`/transport/messages`
/// into via `crate::routes::transport_send`/`transport_messages`, never a
/// second router implementation).
pub struct NitroPeerManager {
    pub db_path: PathBuf,
    pub address: Address,
    signer: PeerSigner,
    trusted_frost_custodian: Option<(Address, U256, U256)>,
    pub transport: InMemoryRouter,
}

impl NitroPeerManager {
    pub fn new(db_path: PathBuf, key_material: Zeroizing<[u8; 32]>) -> Result<Self, String> {
        init(&db_path)?;
        let signing_key = PersonaSigningKey::from_key_material(key_material).map_err(|e| e.to_string())?;
        let address = signing_key.address;
        Ok(Self {
            db_path,
            address,
            signer: PeerSigner::Eoa(signing_key),
            trusted_frost_custodian: None,
            transport: InMemoryRouter::default(),
        })
    }

    /// Constructs a `NitroPeerManager` whose participant identity is a live
    /// `HubCustodianSol` contract backed by a real 2-of-3 `FrostGroup` loaded
    /// from serialized `KeyPackage` shares (`--frost-shares`).
    pub fn new_hub_custodian_frost(db_path: PathBuf, custodian: Address, group: Arc<FrostGroup>) -> Result<Self, String> {
        init(&db_path)?;
        let (gx, gy) = group.group_key();
        Ok(Self {
            db_path,
            address: custodian,
            signer: PeerSigner::HubCustodianFrost { custodian, group },
            trusted_frost_custodian: Some((custodian, gx, gy)),
            transport: InMemoryRouter::default(),
        })
    }

    /// Registers a live on-chain `HubCustodianSol`'s `(custodian, groupKeyX,
    /// groupKeyY)` so an EOA peer cryptographically verifies incoming 96-byte
    /// EIP-1271 FROST signatures from `custodian` before promoting any turn.
    pub fn set_trusted_frost_custodian(&mut self, custodian: Address, group_key_x: U256, group_key_y: U256) {
        self.trusted_frost_custodian = Some((custodian, group_key_x, group_key_y));
    }

    pub fn signer_kind_label(&self) -> &'static str {
        self.signer.kind_label()
    }

    fn verify_turn_sig(
        &self,
        channel_id: B256,
        vp: &VariablePart,
        sig: &ChannelSignature,
        expected_participant: Address,
    ) -> bool {
        if is_frost_hub_signature_well_formed(sig) {
            let Some((custodian, gx, gy)) = self.trusted_frost_custodian else {
                return false;
            };
            if expected_participant != custodian {
                return false;
            }
            let Ok(decoded) = GroupSignature::decode_eip1271_raw(&sig.raw) else {
                return false;
            };
            let digest = state_hash_of(channel_id, vp);
            FrostGroup::verify_group_signature(gx, gy, digest, decoded).is_ok()
        } else {
            verify_ecdsa_turn_sig(channel_id, vp, sig, expected_participant)
        }
    }

    /// Proposes a brand-new channel (ledger or virtual): derives
    /// `channel_id` via `nitro_abi::channel_id_of`, self-signs turn 0,
    /// and persists it as a pending turn awaiting every other
    /// participant's signature. Fails closed if the channel already
    /// exists or this peer's own `address` is not even a listed
    /// participant.
    pub fn propose_channel(
        &mut self,
        fixed_part: FixedPart,
        initial_outcome: Vec<SingleAssetExit>,
        kind: ChannelKind,
    ) -> Result<(B256, ChannelSignature, TurnOutcome), String> {
        let channel_id = channel_id_of(&fixed_part);
        if db_load_channel(&self.db_path, channel_id)?.is_some() {
            return Err("channel already exists".to_string());
        }
        if !fixed_part.participants.contains(&self.address) {
            return Err("this peer is not a listed participant of fixed_part".to_string());
        }
        let vp0 = VariablePart { outcome: initial_outcome, app_data: Vec::new(), turn_num: 0, is_final: false };
        let own_sig = self.signer.sign_variable_part(channel_id, &vp0)?;
        db_insert_channel(&self.db_path, channel_id, kind, &fixed_part)?;
        let outcome = finalize_or_pend(&self.db_path, channel_id, &fixed_part, &vp0, &[(self.address, own_sig.clone())])?;
        Ok((channel_id, own_sig, outcome))
    }

    /// The receiving side of `propose_channel`: verifies `proposer_sig`
    /// over the SAME derived turn-0 `VariablePart`, creates the local
    /// channel row, and counter-signs — immediately unanimous (and thus
    /// promoted to `latest_turn` in this same call) for a 2-participant
    /// channel, since both signatures are already in hand. Fails closed
    /// on a forged proposer signature, an unlisted proposer, or a
    /// channel that already exists locally.
    pub fn accept_channel(
        &mut self,
        fixed_part: FixedPart,
        initial_outcome: Vec<SingleAssetExit>,
        kind: ChannelKind,
        proposer: Address,
        proposer_sig: ChannelSignature,
    ) -> Result<(B256, ChannelSignature, TurnOutcome), String> {
        let channel_id = channel_id_of(&fixed_part);
        if db_load_channel(&self.db_path, channel_id)?.is_some() {
            return Err("channel already exists".to_string());
        }
        if !fixed_part.participants.contains(&proposer) {
            return Err("proposer is not a listed participant".to_string());
        }
        if !fixed_part.participants.contains(&self.address) {
            return Err("this peer is not a listed participant of fixed_part".to_string());
        }
        let vp0 = VariablePart { outcome: initial_outcome, app_data: Vec::new(), turn_num: 0, is_final: false };
        if !self.verify_turn_sig(channel_id, &vp0, &proposer_sig, proposer) {
            return Err("forged proposer signature".to_string());
        }
        let own_sig = self.signer.sign_variable_part(channel_id, &vp0)?;
        db_insert_channel(&self.db_path, channel_id, kind, &fixed_part)?;
        let sigs = [(proposer, proposer_sig), (self.address, own_sig.clone())];
        let outcome = finalize_or_pend(&self.db_path, channel_id, &fixed_part, &vp0, &sigs)?;
        Ok((channel_id, own_sig, outcome))
    }

    /// Proposes turn `variable_part.turn_num` for an already-open
    /// channel — strictly monotonic over the channel's `latest_turn`,
    /// never equal to or below it.
    pub fn propose_turn(
        &mut self,
        channel_id: B256,
        variable_part: VariablePart,
    ) -> Result<(ChannelSignature, TurnOutcome), String> {
        let record = db_load_channel(&self.db_path, channel_id)?.ok_or_else(|| "unknown channel".to_string())?;
        if let Some((latest_vp, _)) = &record.latest_turn {
            if variable_part.turn_num <= latest_vp.turn_num {
                return Err(format!("stale turn_num {} (latest co-signed is {})", variable_part.turn_num, latest_vp.turn_num));
            }
        }
        let own_sig = self.signer.sign_variable_part(channel_id, &variable_part)?;
        let outcome = finalize_or_pend(
            &self.db_path,
            channel_id,
            &record.fixed_part,
            &variable_part,
            &[(self.address, own_sig.clone())],
        )?;
        Ok((own_sig, outcome))
    }

    /// The receiving side of `propose_turn`/a `CloseChannel` proposal:
    /// verifies `proposer_sig`, counter-signs, and stores both as the
    /// pending turn — immediately unanimous for a 2-participant channel.
    /// Fails closed on a stale `turn_num`, an unlisted proposer, or a
    /// forged signature.
    pub fn receive_proposed_turn(
        &mut self,
        channel_id: B256,
        variable_part: VariablePart,
        proposer: Address,
        proposer_sig: ChannelSignature,
    ) -> Result<(ChannelSignature, TurnOutcome), String> {
        let record = db_load_channel(&self.db_path, channel_id)?.ok_or_else(|| "unknown channel".to_string())?;
        if !record.fixed_part.participants.contains(&proposer) {
            return Err("proposer is not a channel participant".to_string());
        }
        if let Some((latest_vp, _)) = &record.latest_turn {
            if variable_part.turn_num <= latest_vp.turn_num {
                return Err(format!("stale turn_num {} (latest co-signed is {})", variable_part.turn_num, latest_vp.turn_num));
            }
        }
        if !self.verify_turn_sig(channel_id, &variable_part, &proposer_sig, proposer) {
            return Err("forged proposer signature".to_string());
        }
        let own_sig = self.signer.sign_variable_part(channel_id, &variable_part)?;
        let sigs = [(proposer, proposer_sig), (self.address, own_sig.clone())];
        let outcome = finalize_or_pend(&self.db_path, channel_id, &record.fixed_part, &variable_part, &sigs)?;
        Ok((own_sig, outcome))
    }

    /// Merges `signer`'s signature into the channel's pending turn —
    /// fails closed on a forged signature, an unlisted signer, or no
    /// pending turn at all. Promotes the pending turn to `latest_turn`
    /// (appending it to `nitro_turns`'s history) the moment every
    /// participant has signed, building a real `checkpoint()` watchtower
    /// registration in the same step.
    pub fn receive_turn_signature(
        &mut self,
        channel_id: B256,
        signer: Address,
        sig: ChannelSignature,
    ) -> Result<TurnOutcome, String> {
        let record = db_load_channel(&self.db_path, channel_id)?.ok_or_else(|| "unknown channel".to_string())?;
        let (vp, mut sigs) = record.pending_turn.ok_or_else(|| "no pending turn awaiting signatures".to_string())?;
        if !record.fixed_part.participants.contains(&signer) {
            return Err("signer is not a channel participant".to_string());
        }
        if !self.verify_turn_sig(channel_id, &vp, &sig, signer) {
            return Err("forged signature".to_string());
        }
        if !sigs.iter().any(|(addr, _)| *addr == signer) {
            sigs.push((signer, sig));
        }
        finalize_or_pend(&self.db_path, channel_id, &record.fixed_part, &vp, &sigs)
    }

    pub fn load_channel(&self, channel_id: B256) -> Result<Option<NitroChannelRecord>, String> {
        db_load_channel(&self.db_path, channel_id)
    }

    pub fn list_channels(&self) -> Result<Vec<NitroChannelRecord>, String> {
        db_list_channels(&self.db_path)
    }

    pub fn turn_history(&self, channel_id: B256) -> Result<Vec<TurnHistoryEntry>, String> {
        db_load_turn_history(&self.db_path, channel_id)
    }

    pub fn set_held_collateral_commitment(&mut self, channel_id: B256, commitment: B256) -> Result<(), String> {
        db_set_held_collateral_commitment(&self.db_path, channel_id, commitment)
    }
}

// =====================================================================
// Wire-message builders (the proposing side's own outbound envelope)
// =====================================================================

pub fn propose_channel_message(
    fixed_part: &FixedPart,
    initial_outcome: &[SingleAssetExit],
    kind: ChannelKind,
    proposer: Address,
    proposer_sig: &ChannelSignature,
) -> NitroWireMessage {
    NitroWireMessage::ProposeChannel {
        fixed_part: wire_fixed_part(fixed_part),
        initial_outcome: initial_outcome.iter().map(wire_single_asset_exit).collect(),
        kind: wire_channel_kind(kind),
        proposer: proposer.to_string(),
        proposer_sig: wire_channel_signature(proposer_sig),
    }
}

pub fn propose_virtual_channel_message(
    fixed_part: &FixedPart,
    ledger_channel_id: B256,
    initial_outcome: &[SingleAssetExit],
    proposer: Address,
    proposer_sig: &ChannelSignature,
) -> NitroWireMessage {
    NitroWireMessage::ProposeVirtualChannel {
        fixed_part: wire_fixed_part(fixed_part),
        ledger_channel_id: ledger_channel_id.to_string(),
        initial_outcome: initial_outcome.iter().map(wire_single_asset_exit).collect(),
        proposer: proposer.to_string(),
        proposer_sig: wire_channel_signature(proposer_sig),
    }
}

pub fn accept_channel_message(channel_id: B256, acceptor: Address, acceptor_sig: &ChannelSignature) -> NitroWireMessage {
    NitroWireMessage::AcceptChannel {
        channel_id: channel_id.to_string(),
        acceptor: acceptor.to_string(),
        acceptor_sig: wire_channel_signature(acceptor_sig),
    }
}

pub fn propose_turn_message(
    channel_id: B256,
    variable_part: &VariablePart,
    proposer: Address,
    proposer_sig: &ChannelSignature,
) -> NitroWireMessage {
    NitroWireMessage::ProposeTurn {
        channel_id: channel_id.to_string(),
        variable_part: wire_variable_part(variable_part),
        proposer: proposer.to_string(),
        proposer_sig: wire_channel_signature(proposer_sig),
    }
}

pub fn close_channel_message(
    channel_id: B256,
    variable_part: &VariablePart,
    closer: Address,
    closer_sig: &ChannelSignature,
) -> NitroWireMessage {
    NitroWireMessage::CloseChannel {
        channel_id: channel_id.to_string(),
        variable_part: wire_variable_part(variable_part),
        closer: closer.to_string(),
        closer_sig: wire_channel_signature(closer_sig),
    }
}

pub fn sign_turn_message(channel_id: B256, turn_num: u64, signer: Address, signer_sig: &ChannelSignature) -> NitroWireMessage {
    NitroWireMessage::SignTurn {
        channel_id: channel_id.to_string(),
        turn_num,
        signer: signer.to_string(),
        signer_sig: wire_channel_signature(signer_sig),
    }
}

// =====================================================================
// Real on-chain calldata encoders for Charter `AdjudicatorSol`
// =====================================================================

/// `AdjudicatorSol.ReclaimArgs(bytes32 sourceChannelId, FixedPart
/// fixedPart, VariablePart variablePart, bytes sourceOutcomeBytes,
/// uint256 sourceAssetIndex, uint256 indexOfTargetInSource, bytes32
/// targetStateHash, bytes targetOutcomeBytes, uint256 targetAssetIndex)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimArgs {
    pub source_channel_id: B256,
    pub fixed_part: FixedPart,
    pub variable_part: VariablePart,
    pub source_outcome_bytes: Vec<u8>,
    pub source_asset_index: U256,
    pub index_of_target_in_source: U256,
    pub target_state_hash: B256,
    pub target_outcome_bytes: Vec<u8>,
    pub target_asset_index: U256,
}

/// Low-level ABI word/array encoding mirrored (never imported — see this
/// module's own top doc comment) from `crate::nitro_abi`'s identical
/// private helpers, used only by the real on-chain calldata encoders
/// below. `AdjudicatorSol.Transaction[]` (the real deployed privacy-pool
/// shielded-transaction array `transfer`/`reclaim`/`depositFromNote` all
/// take for `spendTx`/`transactions`/`mergeTx`) is modeled here as
/// already-ABI-encoded opaque tuple bytes (`&[Vec<u8>]`) rather than a
/// full `SnarkProof`/`BoundParams`/`CommitmentCiphertext` struct family —
/// that shape belongs to `crate::transact_abi`'s own shielded-pool
/// domain, well outside this module's Nitro P2P channel-protocol scope;
/// every caller in this crate's own tests exercises the real, valid
/// "zero privacy-pool transactions merged" case (a plain `[]`), which
/// `encode_dynamic_array_block` below encodes exactly as the real ABI
/// requires for an empty dynamic array.
mod calldata {
    use armada_crypto::{Address, B256, U256};

    use super::{FixedPart, ReclaimArgs, SignedVariablePart, VariablePart};
    use crate::nitro_abi::{Allocation, AssetMetadata, SingleAssetExit};

    const WORD: usize = 32;

    pub(super) fn word_u64(v: u64) -> [u8; 32] {
        U256::from(v).to_be_bytes::<32>()
    }

    pub(super) fn word_u8(v: u8) -> [u8; 32] {
        word_u64(v as u64)
    }

    pub(super) fn word_bool(v: bool) -> [u8; 32] {
        word_u8(v as u8)
    }

    pub(super) fn word_u256(v: U256) -> [u8; 32] {
        v.to_be_bytes::<32>()
    }

    pub(super) fn word_address(a: Address) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(a.as_slice());
        w
    }

    pub(super) fn encode_bytes_block(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + data.len().div_ceil(32) * 32);
        out.extend_from_slice(&word_u64(data.len() as u64));
        out.extend_from_slice(data);
        let pad = (32 - data.len() % 32) % 32;
        out.resize(out.len() + pad, 0u8);
        out
    }

    pub(super) fn encode_static_words_array_block(words: &[[u8; 32]]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + words.len() * 32);
        out.extend_from_slice(&word_u64(words.len() as u64));
        for w in words {
            out.extend_from_slice(w);
        }
        out
    }

    pub(super) fn encode_dynamic_array_block(elements: &[Vec<u8>]) -> Vec<u8> {
        let offsets_len = elements.len() * WORD;
        let mut out = Vec::with_capacity(32 + offsets_len + elements.iter().map(Vec::len).sum::<usize>());
        out.extend_from_slice(&word_u64(elements.len() as u64));
        let mut running = offsets_len;
        for e in elements {
            out.extend_from_slice(&word_u64(running as u64));
            running += e.len();
        }
        for e in elements {
            out.extend_from_slice(e);
        }
        out
    }

    pub(super) fn encode_fixed_part(fp: &FixedPart) -> Vec<u8> {
        let participant_words: Vec<[u8; 32]> = fp.participants.iter().map(|p| word_address(*p)).collect();
        let participants_block = encode_static_words_array_block(&participant_words);
        let head_len = 4 * WORD;
        let mut out = Vec::with_capacity(head_len + participants_block.len());
        out.extend_from_slice(&word_u64(head_len as u64));
        out.extend_from_slice(&word_u64(fp.channel_nonce));
        out.extend_from_slice(&word_address(fp.app_definition));
        out.extend_from_slice(&word_u64(fp.challenge_duration));
        out.extend_from_slice(&participants_block);
        out
    }

    fn encode_asset_metadata(m: &AssetMetadata) -> Vec<u8> {
        let metadata_block = encode_bytes_block(&m.metadata);
        let head_len = 2 * WORD;
        let mut out = Vec::with_capacity(head_len + metadata_block.len());
        out.extend_from_slice(&word_u8(m.asset_type));
        out.extend_from_slice(&word_u64(head_len as u64));
        out.extend_from_slice(&metadata_block);
        out
    }

    fn encode_allocation(a: &Allocation) -> Vec<u8> {
        let metadata_block = encode_bytes_block(&a.metadata);
        let head_len = 4 * WORD;
        let mut out = Vec::with_capacity(head_len + metadata_block.len());
        out.extend_from_slice(a.destination.as_slice());
        out.extend_from_slice(&word_u256(a.amount));
        out.extend_from_slice(&word_u8(a.allocation_type));
        out.extend_from_slice(&word_u64(head_len as u64));
        out.extend_from_slice(&metadata_block);
        out
    }

    fn encode_single_asset_exit(e: &SingleAssetExit) -> Vec<u8> {
        let asset_metadata_block = encode_asset_metadata(&e.asset_metadata);
        let allocation_blocks: Vec<Vec<u8>> = e.allocations.iter().map(encode_allocation).collect();
        let allocations_block = encode_dynamic_array_block(&allocation_blocks);
        let head_len = 3 * WORD;
        let mut out = Vec::with_capacity(head_len + asset_metadata_block.len() + allocations_block.len());
        out.extend_from_slice(&word_address(e.asset));
        out.extend_from_slice(&word_u64(head_len as u64));
        out.extend_from_slice(&word_u64((head_len + asset_metadata_block.len()) as u64));
        out.extend_from_slice(&asset_metadata_block);
        out.extend_from_slice(&allocations_block);
        out
    }

    pub(super) fn encode_variable_part(vp: &VariablePart) -> Vec<u8> {
        let outcome_blocks: Vec<Vec<u8>> = vp.outcome.iter().map(encode_single_asset_exit).collect();
        let outcome_block = encode_dynamic_array_block(&outcome_blocks);
        let app_data_block = encode_bytes_block(&vp.app_data);
        let head_len = 4 * WORD;
        let mut out = Vec::with_capacity(head_len + outcome_block.len() + app_data_block.len());
        out.extend_from_slice(&word_u64(head_len as u64));
        out.extend_from_slice(&word_u64((head_len + outcome_block.len()) as u64));
        out.extend_from_slice(&word_u64(vp.turn_num));
        out.extend_from_slice(&word_bool(vp.is_final));
        out.extend_from_slice(&outcome_block);
        out.extend_from_slice(&app_data_block);
        out
    }

    /// `conclude(FixedPart fixedPart, SignedVariablePart candidate)` —
    /// selector cross-checked in `#[cfg(test)]` against a real `cast
    /// sig` derivation AND a real `cast calldata` known-answer fixture.
    pub fn encode_conclude_calldata(fixed_part: &FixedPart, candidate: &SignedVariablePart) -> Vec<u8> {
        let fixed_part_block = encode_fixed_part(fixed_part);
        let candidate_block = crate::nitro_abi::encode_signed_variable_part(candidate);
        let head_len = 2 * WORD;
        let mut out = Vec::with_capacity(4 + head_len + fixed_part_block.len() + candidate_block.len());
        out.extend_from_slice(&armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDE_SELECTOR);
        out.extend_from_slice(&word_u64(head_len as u64));
        out.extend_from_slice(&word_u64((head_len + fixed_part_block.len()) as u64));
        out.extend_from_slice(&fixed_part_block);
        out.extend_from_slice(&candidate_block);
        out
    }

    /// `transfer(uint256 assetIndex, bytes32 fromChannelId, bytes
    /// outcomeBytes, bytes32 stateHash, uint256[] indices, uint256
    /// remainderRandom, Transaction[] spendTx)` — selector
    /// cross-checked against a real `cast sig` derivation AND a real
    /// `cast calldata` known-answer fixture (empty `spendTx`).
    pub fn encode_transfer_calldata(
        asset_index: U256,
        from_channel_id: B256,
        outcome_bytes: &[u8],
        state_hash: B256,
        indices: &[U256],
        remainder_random: U256,
        spend_tx: &[Vec<u8>],
    ) -> Vec<u8> {
        let outcome_block = encode_bytes_block(outcome_bytes);
        let indices_words: Vec<[u8; 32]> = indices.iter().map(|v| v.to_be_bytes::<32>()).collect();
        let indices_block = encode_static_words_array_block(&indices_words);
        let spend_tx_block = encode_dynamic_array_block(spend_tx);

        let head_len = 7 * WORD;
        let outcome_offset = head_len;
        let indices_offset = outcome_offset + outcome_block.len();
        let spend_tx_offset = indices_offset + indices_block.len();

        let mut out =
            Vec::with_capacity(4 + head_len + outcome_block.len() + indices_block.len() + spend_tx_block.len());
        out.extend_from_slice(&armada_crypto::generated::charter_abi::armada_nitro_adjudicator::TRANSFER_SELECTOR);
        out.extend_from_slice(&word_u256(asset_index));
        out.extend_from_slice(from_channel_id.as_slice());
        out.extend_from_slice(&word_u64(outcome_offset as u64));
        out.extend_from_slice(state_hash.as_slice());
        out.extend_from_slice(&word_u64(indices_offset as u64));
        out.extend_from_slice(&word_u256(remainder_random));
        out.extend_from_slice(&word_u64(spend_tx_offset as u64));
        out.extend_from_slice(&outcome_block);
        out.extend_from_slice(&indices_block);
        out.extend_from_slice(&spend_tx_block);
        out
    }

    fn encode_reclaim_args_tuple(args: &ReclaimArgs) -> Vec<u8> {
        let fixed_part_block = encode_fixed_part(&args.fixed_part);
        let variable_part_block = encode_variable_part(&args.variable_part);
        let source_outcome_block = encode_bytes_block(&args.source_outcome_bytes);
        let target_outcome_block = encode_bytes_block(&args.target_outcome_bytes);

        let head_len = 9 * WORD;
        let fixed_part_offset = head_len;
        let variable_part_offset = fixed_part_offset + fixed_part_block.len();
        let source_outcome_offset = variable_part_offset + variable_part_block.len();
        let target_outcome_offset = source_outcome_offset + source_outcome_block.len();

        let mut out = Vec::with_capacity(
            head_len + fixed_part_block.len() + variable_part_block.len() + source_outcome_block.len() + target_outcome_block.len(),
        );
        out.extend_from_slice(args.source_channel_id.as_slice());
        out.extend_from_slice(&word_u64(fixed_part_offset as u64));
        out.extend_from_slice(&word_u64(variable_part_offset as u64));
        out.extend_from_slice(&word_u64(source_outcome_offset as u64));
        out.extend_from_slice(&word_u256(args.source_asset_index));
        out.extend_from_slice(&word_u256(args.index_of_target_in_source));
        out.extend_from_slice(args.target_state_hash.as_slice());
        out.extend_from_slice(&word_u64(target_outcome_offset as u64));
        out.extend_from_slice(&word_u256(args.target_asset_index));
        out.extend_from_slice(&fixed_part_block);
        out.extend_from_slice(&variable_part_block);
        out.extend_from_slice(&source_outcome_block);
        out.extend_from_slice(&target_outcome_block);
        out
    }

    /// `reclaim(ReclaimArgs args, bytes newSourceOutcomeBytes, uint256
    /// sourceRandom, uint256 targetRandom, Transaction[] spendTx)` —
    /// selector cross-checked against a real `cast sig` derivation AND a
    /// real `cast calldata` known-answer fixture (empty `spendTx`).
    pub fn encode_reclaim_calldata(
        args: &ReclaimArgs,
        new_source_outcome_bytes: &[u8],
        source_random: U256,
        target_random: U256,
        spend_tx: &[Vec<u8>],
    ) -> Vec<u8> {
        let args_block = encode_reclaim_args_tuple(args);
        let new_source_outcome_block = encode_bytes_block(new_source_outcome_bytes);
        let spend_tx_block = encode_dynamic_array_block(spend_tx);

        let head_len = 5 * WORD;
        let args_offset = head_len;
        let new_source_outcome_offset = args_offset + args_block.len();
        let spend_tx_offset = new_source_outcome_offset + new_source_outcome_block.len();

        let mut out =
            Vec::with_capacity(4 + head_len + args_block.len() + new_source_outcome_block.len() + spend_tx_block.len());
        out.extend_from_slice(&armada_crypto::generated::charter_abi::armada_nitro_adjudicator::RECLAIM_SELECTOR);
        out.extend_from_slice(&word_u64(args_offset as u64));
        out.extend_from_slice(&word_u64(new_source_outcome_offset as u64));
        out.extend_from_slice(&word_u256(source_random));
        out.extend_from_slice(&word_u256(target_random));
        out.extend_from_slice(&word_u64(spend_tx_offset as u64));
        out.extend_from_slice(&args_block);
        out.extend_from_slice(&new_source_outcome_block);
        out.extend_from_slice(&spend_tx_block);
        out
    }

    /// `depositFromNote(bytes32 channelId, uint256 expectedHeld, uint256
    /// depositRandom, uint256 mergedRandom, Transaction[] transactions,
    /// Transaction[] mergeTx)` — selector cross-checked against a real
    /// `cast sig` derivation AND a real `cast calldata` known-answer
    /// fixture (empty `transactions`/`mergeTx`); matches the task's own
    /// `0x8c6bd34b`.
    pub fn encode_deposit_from_note_calldata(
        channel_id: B256,
        expected_held: U256,
        deposit_random: U256,
        merged_random: U256,
        transactions: &[Vec<u8>],
        merge_tx: &[Vec<u8>],
    ) -> Vec<u8> {
        let transactions_block = encode_dynamic_array_block(transactions);
        let merge_tx_block = encode_dynamic_array_block(merge_tx);
        let head_len = 6 * WORD;
        let transactions_offset = head_len;
        let merge_tx_offset = transactions_offset + transactions_block.len();

        let mut out = Vec::with_capacity(4 + head_len + transactions_block.len() + merge_tx_block.len());
        out.extend_from_slice(&armada_crypto::generated::charter_abi::armada_nitro_adjudicator::DEPOSIT_FROM_NOTE_SELECTOR);
        out.extend_from_slice(channel_id.as_slice());
        out.extend_from_slice(&word_u256(expected_held));
        out.extend_from_slice(&word_u256(deposit_random));
        out.extend_from_slice(&word_u256(merged_random));
        out.extend_from_slice(&word_u64(transactions_offset as u64));
        out.extend_from_slice(&word_u64(merge_tx_offset as u64));
        out.extend_from_slice(&transactions_block);
        out.extend_from_slice(&merge_tx_block);
        out
    }
}

pub use calldata::{
    encode_conclude_calldata, encode_deposit_from_note_calldata, encode_reclaim_calldata, encode_transfer_calldata,
};

// =====================================================================
// Clean HTTP route handlers (ready for `server.rs` to mount)
// =====================================================================

fn json_response(status: u16, body: &impl Serialize) -> Response {
    Response::json(status, serde_json::to_string(body).unwrap_or_else(|_| "{}".to_string()))
}

fn bad_request(message: &str) -> Response {
    json_response(400, &serde_json::json!({ "error": message }))
}

fn internal_error(message: &str) -> Response {
    json_response(500, &serde_json::json!({ "error": message }))
}

fn channel_record_to_json(record: &NitroChannelRecord) -> serde_json::Value {
    serde_json::json!({
        "channel_id": record.channel_id.to_string(),
        "fixed_part": wire_fixed_part(&record.fixed_part),
        "kind": wire_channel_kind(record.kind),
        "latest_turn": record.latest_turn.as_ref().map(|(vp, sigs)| serde_json::json!({
            "variable_part": wire_variable_part(vp),
            "sigs": wire_sig_entries(sigs),
        })),
        "pending_turn": record.pending_turn.as_ref().map(|(vp, sigs)| serde_json::json!({
            "variable_part": wire_variable_part(vp),
            "sigs": wire_sig_entries(sigs),
        })),
        "held_collateral_commitment": record.held_collateral_commitment.map(|c| c.to_string()),
    })
}

/// `pub(crate)`: reused verbatim by `crate::hub_option2::handle_swap_countersign`
/// so an Option 2 swap channel's countersign response encodes
/// `TurnOutcome` identically to every `/channels/*` route, never a second
/// divergent encoding.
pub(crate) fn turn_outcome_to_json(outcome: &TurnOutcome) -> serde_json::Value {
    match outcome {
        TurnOutcome::Partial { signer_count, participant_count } => {
            serde_json::json!({ "status": "partial", "signer_count": signer_count, "participant_count": participant_count })
        }
        TurnOutcome::Unanimous { registration } => serde_json::json!({
            "status": "unanimous",
            "channel_id": registration.channel_id.to_string(),
            "channel_nonce": registration.channel_nonce,
            "held_turn": registration.held_turn,
            "calldata_hex": registration.calldata_hex,
        }),
    }
}

#[derive(Deserialize)]
struct OpenChannelRequest {
    fixed_part: WireFixedPart,
    initial_outcome: Vec<WireSingleAssetExit>,
    kind: WireChannelKind,
    /// Present together with `proposer_sig` iff this request is
    /// ACCEPTING another participant's already-proposed channel
    /// (`NitroPeerManager::accept_channel`); absent (both fields) when
    /// this peer is itself proposing a brand-new channel
    /// (`NitroPeerManager::propose_channel`) — one HTTP endpoint for
    /// both sides of the same handshake, matching this module's exactly
    /// six named route handlers.
    #[serde(default)]
    proposer: Option<String>,
    #[serde(default)]
    proposer_sig: Option<WireChannelSignature>,
}

/// `POST` body: `OpenChannelRequest` — proposes a new channel (or, with
/// `proposer`/`proposer_sig` set, accepts a peer's proposed channel) on
/// `mgr`, returning `{channel_id, sig, outcome}` on success.
pub fn handle_open_channel(mgr: &mut NitroPeerManager, body: &[u8]) -> Response {
    let req: OpenChannelRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid JSON body: {e}")),
    };
    let fixed_part = match fixed_part_from_wire(&req.fixed_part) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let outcome = match req.initial_outcome.iter().map(single_asset_exit_from_wire).collect::<Result<Vec<_>, _>>() {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let kind = match channel_kind_from_wire(&req.kind) {
        Ok(k) => k,
        Err(e) => return bad_request(&e),
    };
    let result = match (req.proposer, req.proposer_sig) {
        (Some(proposer), Some(proposer_sig)) => {
            let proposer_addr = match parse_address("proposer", &proposer) {
                Ok(v) => v,
                Err(e) => return bad_request(&e),
            };
            let sig = match channel_signature_from_wire(&proposer_sig) {
                Ok(v) => v,
                Err(e) => return bad_request(&e),
            };
            mgr.accept_channel(fixed_part, outcome, kind, proposer_addr, sig)
        }
        (None, None) => mgr.propose_channel(fixed_part, outcome, kind),
        _ => return bad_request("'proposer' and 'proposer_sig' must both be present or both absent"),
    };
    match result {
        Ok((channel_id, own_sig, turn_outcome)) => json_response(
            200,
            &serde_json::json!({
                "channel_id": channel_id.to_string(),
                "sig": wire_channel_signature(&own_sig),
                "outcome": turn_outcome_to_json(&turn_outcome),
            }),
        ),
        Err(e) => bad_request(&e),
    }
}

#[derive(Deserialize)]
struct ProposeTurnRequest {
    channel_id: String,
    variable_part: WireVariablePart,
    /// Present together with `proposer_sig` iff this request is
    /// COUNTER-SIGNING another participant's already-proposed turn
    /// (`NitroPeerManager::receive_proposed_turn`, also used for a
    /// `CloseChannel` proposal's `is_final = true` turn); absent when
    /// this peer is itself proposing the next turn
    /// (`NitroPeerManager::propose_turn`).
    #[serde(default)]
    proposer: Option<String>,
    #[serde(default)]
    proposer_sig: Option<WireChannelSignature>,
}

/// `POST` body: `ProposeTurnRequest` — proposes the next turn on an
/// already-open channel (or, with `proposer`/`proposer_sig` set,
/// counter-signs a peer's proposed turn), returning `{sig, outcome}` on
/// success.
pub fn handle_propose_turn(mgr: &mut NitroPeerManager, body: &[u8]) -> Response {
    let req: ProposeTurnRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid JSON body: {e}")),
    };
    let channel_id = match parse_b256("channel_id", &req.channel_id) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let vp = match variable_part_from_wire(&req.variable_part) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let result = match (req.proposer, req.proposer_sig) {
        (Some(proposer), Some(proposer_sig)) => {
            let proposer_addr = match parse_address("proposer", &proposer) {
                Ok(v) => v,
                Err(e) => return bad_request(&e),
            };
            let sig = match channel_signature_from_wire(&proposer_sig) {
                Ok(v) => v,
                Err(e) => return bad_request(&e),
            };
            mgr.receive_proposed_turn(channel_id, vp, proposer_addr, sig)
        }
        (None, None) => mgr.propose_turn(channel_id, vp),
        _ => return bad_request("'proposer' and 'proposer_sig' must both be present or both absent"),
    };
    match result {
        Ok((sig, turn_outcome)) => {
            json_response(200, &serde_json::json!({ "sig": wire_channel_signature(&sig), "outcome": turn_outcome_to_json(&turn_outcome) }))
        }
        Err(e) => bad_request(&e),
    }
}

#[derive(Deserialize)]
struct SignTurnRequest {
    channel_id: String,
    signer: String,
    sig: WireChannelSignature,
}

/// `POST` body: `SignTurnRequest` — merges `signer`'s signature into the
/// channel's pending turn, returning `{outcome}` (`status:
/// "partial"|"unanimous"`; `"unanimous"` carries the real checkpoint
/// registration fields).
pub fn handle_sign_turn(mgr: &mut NitroPeerManager, body: &[u8]) -> Response {
    let req: SignTurnRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(e) => return bad_request(&format!("invalid JSON body: {e}")),
    };
    let channel_id = match parse_b256("channel_id", &req.channel_id) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let signer = match parse_address("signer", &req.signer) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    let sig = match channel_signature_from_wire(&req.sig) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    match mgr.receive_turn_signature(channel_id, signer, sig) {
        Ok(turn_outcome) => json_response(200, &turn_outcome_to_json(&turn_outcome)),
        Err(e) => bad_request(&e),
    }
}

/// `GET ?topic=<content-topic>` — polls `mgr`'s own transport inbox for
/// `topic`, decoding each stored payload as a `NitroWireMessage` (fails
/// closed, as a `500`, on a stored payload that is not valid JSON for
/// this wire envelope — never a silent skip).
pub fn handle_poll_peer_messages(mgr: &NitroPeerManager, query: &str) -> Response {
    let params = crate::watcher::parse_query(query);
    let topic = match params.get("topic") {
        Some(t) => t.clone(),
        None => return bad_request("missing 'topic' query parameter"),
    };
    let stored = match mgr.transport.messages(&topic) {
        Ok(m) => m,
        Err(e) => return internal_error(&e.to_string()),
    };
    let mut messages = Vec::with_capacity(stored.len());
    for m in stored {
        let decoded: NitroWireMessage = match serde_json::from_slice(&m.payload) {
            Ok(v) => v,
            Err(e) => return internal_error(&format!("malformed stored message at seq {}: {e}", m.seq)),
        };
        messages.push(serde_json::json!({ "seq": m.seq, "message": decoded }));
    }
    json_response(200, &serde_json::json!({ "messages": messages }))
}

/// `GET` — every channel this manager knows about.
pub fn handle_list_channels(mgr: &NitroPeerManager) -> Response {
    match mgr.list_channels() {
        Ok(records) => json_response(200, &serde_json::json!({ "channels": records.iter().map(channel_record_to_json).collect::<Vec<_>>() })),
        Err(e) => internal_error(&e),
    }
}

/// `GET /nitro/channels/<channel_id_hex>` — one channel's full state, or
/// `404` if unknown.
pub fn handle_get_channel(mgr: &NitroPeerManager, channel_id_hex: &str) -> Response {
    let channel_id = match parse_b256("channel_id", channel_id_hex) {
        Ok(v) => v,
        Err(e) => return bad_request(&e),
    };
    match mgr.load_channel(channel_id) {
        Ok(Some(record)) => json_response(200, &channel_record_to_json(&record)),
        Ok(None) => json_response(404, &serde_json::json!({ "error": "channel not found" })),
        Err(e) => internal_error(&e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_db(name: &str) -> PathBuf {
        let root = std::env::var("CARGO_TARGET_TMPDIR").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
        let dir = root.join("nitro_peer");
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        let db = dir.join(format!("{name}.sqlite3"));
        let _ = std::fs::remove_file(&db);
        db
    }

    fn sample_fixed_part(participants: Vec<Address>, nonce: u64) -> FixedPart {
        FixedPart {
            participants,
            channel_nonce: nonce,
            app_definition: "0x0000000000000000000000000000000000003002".parse().unwrap(),
            challenge_duration: 100,
        }
    }

    fn sample_outcome(dest: Address, amount: u64) -> Vec<SingleAssetExit> {
        vec![SingleAssetExit {
            asset: Address::ZERO,
            asset_metadata: AssetMetadata { asset_type: 0, metadata: Vec::new() },
            allocations: vec![Allocation {
                destination: {
                    let mut b = [0u8; 32];
                    b[12..].copy_from_slice(dest.as_slice());
                    B256::from(b)
                },
                amount: U256::from(amount),
                allocation_type: ForceMoveAllocationType::Simple as u8,
                metadata: Vec::new(),
            }],
        }]
    }

    #[test]
    fn sign_variable_part_round_trips_through_verify_ecdsa_turn_sig() {
        let key = [0x11u8; 32];
        let signing_key = PersonaSigningKey::from_key_material(Zeroizing::new(key)).unwrap();
        let channel_id = B256::from([0x22; 32]);
        let vp = VariablePart { outcome: Vec::new(), app_data: vec![1, 2, 3], turn_num: 5, is_final: false };
        let sig = sign_variable_part(&key, channel_id, &vp).expect("signs");
        assert!(verify_ecdsa_turn_sig(channel_id, &vp, &sig, signing_key.address));
    }

    #[test]
    fn verify_ecdsa_turn_sig_rejects_a_forged_signature() {
        let key_a = [0x11u8; 32];
        let key_b = [0x33u8; 32];
        let address_b = PersonaSigningKey::from_key_material(Zeroizing::new(key_b)).unwrap().address;
        let channel_id = B256::from([0x22; 32]);
        let vp = VariablePart { outcome: Vec::new(), app_data: vec![1, 2, 3], turn_num: 5, is_final: false };
        let sig = sign_variable_part(&key_a, channel_id, &vp).expect("signs");
        // `sig` is signed by `key_a`'s address, never `address_b`.
        assert!(!verify_ecdsa_turn_sig(channel_id, &vp, &sig, address_b));
    }

    #[test]
    fn verify_ecdsa_turn_sig_rejects_a_tampered_digest() {
        let key = [0x11u8; 32];
        let signing_key = PersonaSigningKey::from_key_material(Zeroizing::new(key)).unwrap();
        let channel_id = B256::from([0x22; 32]);
        let vp = VariablePart { outcome: Vec::new(), app_data: vec![1, 2, 3], turn_num: 5, is_final: false };
        let sig = sign_variable_part(&key, channel_id, &vp).expect("signs");
        let tampered_vp = VariablePart { turn_num: 6, ..vp };
        assert!(!verify_ecdsa_turn_sig(channel_id, &tampered_vp, &sig, signing_key.address));
    }

    #[test]
    fn verify_ecdsa_turn_sig_rejects_a_96_byte_frost_shaped_raw() {
        let channel_id = B256::from([0x22; 32]);
        let vp = VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num: 0, is_final: false };
        let sig = ChannelSignature { v: 27, r: B256::ZERO, s: B256::ZERO, raw: vec![0u8; 96] };
        assert!(is_frost_hub_signature_well_formed(&sig));
        assert!(!verify_ecdsa_turn_sig(channel_id, &vp, &sig, Address::ZERO));
    }

    #[test]
    fn guarantee_metadata_round_trips_through_encode_then_decode() {
        let meta = GuaranteeMetadata { left: B256::from([0x01; 32]), right: B256::from([0x02; 32]) };
        let encoded = meta.encode();
        assert_eq!(encoded.len(), 64);
        assert_eq!(GuaranteeMetadata::decode(&encoded).unwrap(), meta);
    }

    #[test]
    fn two_party_channel_reaches_unanimous_turn_0_and_builds_a_real_checkpoint_registration() {
        let key_a = [0xaau8; 32];
        let key_b = [0xbbu8; 32];
        let mut alice = NitroPeerManager::new(scratch_db("two-party-alice"), Zeroizing::new(key_a)).unwrap();
        let mut bob = NitroPeerManager::new(scratch_db("two-party-bob"), Zeroizing::new(key_b)).unwrap();

        let fixed_part = sample_fixed_part(vec![alice.address, bob.address], 42);
        let outcome = sample_outcome(alice.address, 1_000);

        let (channel_id, alice_sig, _) = alice.propose_channel(fixed_part.clone(), outcome.clone(), ChannelKind::Ledger).unwrap();
        let (bob_channel_id, bob_sig, bob_outcome) =
            bob.accept_channel(fixed_part.clone(), outcome, ChannelKind::Ledger, alice.address, alice_sig).unwrap();
        assert_eq!(channel_id, bob_channel_id);
        // 2-of-2: Bob already holds both signatures the moment he
        // accepts, so his own side is immediately unanimous.
        assert!(matches!(bob_outcome, TurnOutcome::Unanimous { .. }));

        let alice_outcome = alice.receive_turn_signature(channel_id, bob.address, bob_sig).unwrap();
        let registration = match alice_outcome {
            TurnOutcome::Unanimous { registration } => registration,
            TurnOutcome::Partial { .. } => panic!("2-of-2 should be unanimous"),
        };
        assert_eq!(registration.held_turn, 0);
        assert_eq!(registration.channel_nonce, 42);

        let parsed = checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(&registration.calldata_hex)
            .expect("real checkpoint() calldata parses");
        assert_eq!(&parsed.as_bytes()[0..4], &checkpoint_abi::checkpoint_selector());

        persist_watchtower_checkpoint(&alice.db_path, &registration).expect("persists");

        let record = alice.load_channel(channel_id).unwrap().expect("channel exists");
        let (latest_vp, latest_sigs) = record.latest_turn.expect("turn 0 co-signed");
        assert_eq!(latest_vp.turn_num, 0);
        assert_eq!(latest_sigs.len(), 2);
        assert!(record.pending_turn.is_none());
    }

    #[test]
    fn stale_turn_num_is_rejected() {
        let key_a = [0xaau8; 32];
        let key_b = [0xbbu8; 32];
        let mut alice = NitroPeerManager::new(scratch_db("stale-alice"), Zeroizing::new(key_a)).unwrap();
        let mut bob = NitroPeerManager::new(scratch_db("stale-bob"), Zeroizing::new(key_b)).unwrap();

        let fixed_part = sample_fixed_part(vec![alice.address, bob.address], 7);
        let outcome = sample_outcome(alice.address, 1_000);
        let (channel_id, alice_sig, _) = alice.propose_channel(fixed_part.clone(), outcome.clone(), ChannelKind::Ledger).unwrap();
        let (_, bob_sig, _) = bob.accept_channel(fixed_part, outcome.clone(), ChannelKind::Ledger, alice.address, alice_sig).unwrap();
        alice.receive_turn_signature(channel_id, bob.address, bob_sig).unwrap();

        // Turn 0 is now co-signed on Alice's side too (2-of-2 finalizes
        // immediately); proposing turn 0 again (or anything <= 0) must
        // be rejected as stale.
        let vp0_again = VariablePart { outcome, app_data: Vec::new(), turn_num: 0, is_final: false };
        let err = alice.propose_turn(channel_id, vp0_again).unwrap_err();
        assert!(err.contains("stale"), "expected a stale-turn error, got: {err}");
    }

    #[test]
    fn forged_proposer_signature_is_rejected() {
        let key_a = [0xaau8; 32];
        let key_b = [0xbbu8; 32];
        let key_mallory = [0xccu8; 32];
        let alice = NitroPeerManager::new(scratch_db("forged-alice"), Zeroizing::new(key_a)).unwrap();
        let mut bob = NitroPeerManager::new(scratch_db("forged-bob"), Zeroizing::new(key_b)).unwrap();

        let fixed_part = sample_fixed_part(vec![alice.address, bob.address], 9);
        let outcome = sample_outcome(alice.address, 1_000);
        let vp0 = VariablePart { outcome: outcome.clone(), app_data: Vec::new(), turn_num: 0, is_final: false };
        let channel_id = channel_id_of(&fixed_part);
        // A signature over the right digest but produced by a key that
        // is not Alice's own.
        let forged_sig = sign_variable_part(&key_mallory, channel_id, &vp0).unwrap();

        let err = bob.accept_channel(fixed_part, outcome, ChannelKind::Ledger, alice.address, forged_sig).unwrap_err();
        assert!(err.contains("forged"), "expected a forged-signature error, got: {err}");
    }

    #[test]
    fn non_unanimous_conclude_is_rejected() {
        let key_a = [0xaau8; 32];
        let key_b = [0xbbu8; 32];
        let address_a = PersonaSigningKey::from_key_material(Zeroizing::new(key_a)).unwrap().address;
        let address_b = PersonaSigningKey::from_key_material(Zeroizing::new(key_b)).unwrap().address;
        let fixed_part = sample_fixed_part(vec![address_a, address_b], 3);
        let channel_id = channel_id_of(&fixed_part);
        let vp_final = VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num: 1, is_final: true };
        let only_a_sig = sign_variable_part(&key_a, channel_id, &vp_final).unwrap();

        let record = NitroChannelRecord {
            channel_id,
            fixed_part,
            kind: ChannelKind::Ledger,
            latest_turn: Some((vp_final, vec![(address_a, only_a_sig)])),
            pending_turn: None,
            held_collateral_commitment: None,
        };
        let err = build_conclude_candidate(&record).unwrap_err();
        assert!(err.contains("unanimous") || err.contains("participants signed"), "got: {err}");
    }

    #[test]
    fn sqlite_reload_preserves_full_channel_and_turn_history() {
        let key_a = [0xaau8; 32];
        let key_b = [0xbbu8; 32];
        let db_path = scratch_db("reload-alice");
        let mut alice = NitroPeerManager::new(db_path.clone(), Zeroizing::new(key_a)).unwrap();
        let mut bob = NitroPeerManager::new(scratch_db("reload-bob"), Zeroizing::new(key_b)).unwrap();

        let fixed_part = sample_fixed_part(vec![alice.address, bob.address], 11);
        let outcome = sample_outcome(alice.address, 1_000);
        let (channel_id, alice_sig, _) = alice.propose_channel(fixed_part.clone(), outcome.clone(), ChannelKind::Ledger).unwrap();
        let (_, bob_sig, _) = bob.accept_channel(fixed_part, outcome.clone(), ChannelKind::Ledger, alice.address, alice_sig).unwrap();
        alice.receive_turn_signature(channel_id, bob.address, bob_sig).unwrap();

        let vp1 = VariablePart { outcome, app_data: vec![9, 9], turn_num: 1, is_final: false };
        let (alice_sig1, _) = alice.propose_turn(channel_id, vp1.clone()).unwrap();
        let (bob_sig1, bob_outcome1) = bob.receive_proposed_turn(channel_id, vp1, alice.address, alice_sig1).unwrap();
        assert!(matches!(bob_outcome1, TurnOutcome::Unanimous { .. }));
        alice.receive_turn_signature(channel_id, bob.address, bob_sig1).unwrap();

        // Drop and reopen a fresh `NitroPeerManager` against the SAME
        // on-disk database — a real restart, never an in-process clone.
        drop(alice);
        let reopened = NitroPeerManager::new(db_path, Zeroizing::new(key_a)).unwrap();
        let record = reopened.load_channel(channel_id).unwrap().expect("channel survives restart");
        assert_eq!(record.latest_turn.unwrap().0.turn_num, 1);
        let history = reopened.turn_history(channel_id).unwrap();
        assert_eq!(history.len(), 2, "both turn 0 and turn 1 persisted");
        assert_eq!(history[0].0, 0);
        assert_eq!(history[1].0, 1);
        assert_eq!(history[1].2.len(), 2, "turn 1 kept both co-signatures");
    }

    #[test]
    fn encode_conclude_calldata_matches_a_real_cast_calldata_known_answer() {
        let fixed_part = FixedPart {
            participants: vec![Address::from_slice(&[0x01; 20]), Address::from_slice(&[0x02; 20])],
            channel_nonce: 7,
            app_definition: Address::from_slice(&[0x55; 20]),
            challenge_duration: 100,
        };
        let candidate = SignedVariablePart {
            variable_part: VariablePart {
                outcome: vec![SingleAssetExit {
                    asset: Address::from_slice(&[0x11; 20]),
                    asset_metadata: AssetMetadata { asset_type: 1, metadata: vec![0xaa, 0xbb] },
                    allocations: vec![Allocation {
                        destination: B256::from([0x22; 32]),
                        amount: U256::from(1_000u64),
                        allocation_type: 3,
                        metadata: vec![],
                    }],
                }],
                app_data: vec![0xde, 0xad, 0xbe, 0xef],
                turn_num: 2,
                is_final: true,
            },
            sigs: vec![ChannelSignature { v: 27, r: B256::from([0x33; 32]), s: B256::from([0x44; 32]), raw: vec![] }],
        };

        let calldata = encode_conclude_calldata(&fixed_part, &candidate);
        assert_eq!(&calldata[0..4], &armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDE_SELECTOR);
        assert_eq!(calldata[0..4], [0x17, 0xff, 0xba, 0x0c]);

        let expected_hex = include_str!("../testdata/conclude_known_answer.hex").trim();
        let expected = armada_crypto::hex::decode(expected_hex.strip_prefix("0x").unwrap()).expect("valid hex fixture");
        assert_eq!(calldata, expected);
    }

    #[test]
    fn encode_transfer_calldata_matches_a_real_cast_calldata_known_answer() {
        let channel_id: B256 =
            "0xab9b00eb7318fac4aeb595a2df62ef1b617b0137e0f0c38403e491c22a4a9a4e".parse().unwrap();
        let state_hash: B256 =
            "0xcfa08461180d44eb4cff81504380fbb25a937c58b8a8c4c5e82f043ec3e3acff".parse().unwrap();
        let calldata = encode_transfer_calldata(
            U256::from(0u64),
            channel_id,
            &[0xaa, 0xbb, 0xcc],
            state_hash,
            &[U256::from(0u64), U256::from(1u64)],
            U256::from(777u64),
            &[],
        );
        assert_eq!(calldata[0..4], [0xa3, 0x8d, 0x43, 0x32]);
        let expected_hex = include_str!("../testdata/transfer_known_answer.hex").trim();
        let expected = armada_crypto::hex::decode(expected_hex.strip_prefix("0x").unwrap()).expect("valid hex fixture");
        assert_eq!(calldata, expected);
    }

    #[test]
    fn encode_reclaim_calldata_matches_a_real_cast_calldata_known_answer() {
        let channel_id: B256 =
            "0xab9b00eb7318fac4aeb595a2df62ef1b617b0137e0f0c38403e491c22a4a9a4e".parse().unwrap();
        let state_hash: B256 =
            "0xcfa08461180d44eb4cff81504380fbb25a937c58b8a8c4c5e82f043ec3e3acff".parse().unwrap();
        let fixed_part = FixedPart {
            participants: vec![Address::from_slice(&[0x01; 20]), Address::from_slice(&[0x02; 20])],
            channel_nonce: 7,
            app_definition: Address::from_slice(&[0x55; 20]),
            challenge_duration: 100,
        };
        let variable_part = VariablePart {
            outcome: vec![SingleAssetExit {
                asset: Address::from_slice(&[0x11; 20]),
                asset_metadata: AssetMetadata { asset_type: 1, metadata: vec![0xaa, 0xbb] },
                allocations: vec![Allocation {
                    destination: B256::from([0x22; 32]),
                    amount: U256::from(1_000u64),
                    allocation_type: 3,
                    metadata: vec![],
                }],
            }],
            app_data: vec![0xde, 0xad, 0xbe, 0xef],
            turn_num: 1,
            is_final: false,
        };
        let args = ReclaimArgs {
            source_channel_id: channel_id,
            fixed_part,
            variable_part,
            source_outcome_bytes: vec![0xaa, 0xbb],
            source_asset_index: U256::from(0u64),
            index_of_target_in_source: U256::from(1u64),
            target_state_hash: state_hash,
            target_outcome_bytes: vec![0xcc, 0xdd],
            target_asset_index: U256::from(2u64),
        };
        let calldata = encode_reclaim_calldata(&args, &[0xaa, 0xbb], U256::from(11u64), U256::from(22u64), &[]);
        assert_eq!(calldata[0..4], [0xcc, 0xde, 0xeb, 0xe5]);
        let expected_hex = include_str!("../testdata/reclaim_known_answer.hex").trim();
        let expected = armada_crypto::hex::decode(expected_hex.strip_prefix("0x").unwrap()).expect("valid hex fixture");
        assert_eq!(calldata, expected);
    }

    #[test]
    fn encode_deposit_from_note_calldata_matches_a_real_cast_calldata_known_answer() {
        let channel_id: B256 =
            "0xab9b00eb7318fac4aeb595a2df62ef1b617b0137e0f0c38403e491c22a4a9a4e".parse().unwrap();
        let calldata = encode_deposit_from_note_calldata(
            channel_id,
            U256::from(5_000u64),
            U256::from(11u64),
            U256::from(22u64),
            &[],
            &[],
        );
        assert_eq!(calldata[0..4], [0x8c, 0x6b, 0xd3, 0x4b]);
        let expected_hex = include_str!("../testdata/deposit_from_note_known_answer.hex").trim();
        let expected = armada_crypto::hex::decode(expected_hex.strip_prefix("0x").unwrap()).expect("valid hex fixture");
        assert_eq!(calldata, expected);
    }

    #[test]
    fn nitro_wire_message_round_trips_through_json() {
        let key = [0x11u8; 32];
        let signing_key = PersonaSigningKey::from_key_material(Zeroizing::new(key)).unwrap();
        let fixed_part = sample_fixed_part(vec![signing_key.address], 1);
        let channel_id = channel_id_of(&fixed_part);
        let vp = VariablePart { outcome: Vec::new(), app_data: Vec::new(), turn_num: 0, is_final: false };
        let sig = sign_variable_part(&key, channel_id, &vp).unwrap();

        let msg = propose_channel_message(&fixed_part, &[], ChannelKind::Ledger, signing_key.address, &sig);
        let json = serde_json::to_string(&msg).unwrap();
        let decoded: NitroWireMessage = serde_json::from_str(&json).unwrap();
        match decoded {
            NitroWireMessage::ProposeChannel { proposer, .. } => assert_eq!(proposer, signing_key.address.to_string()),
            other => panic!("expected ProposeChannel, got {other:?}"),
        }
    }

    #[test]
    fn eoa_and_hub_custodian_frost_peer_co_sign_full_lifecycle_and_reject_forged_frost_sig() {
        let mut rng = ChaCha20Rng::seed_from_u64(99);
        let full_group = FrostGroup::keygen_2_of_3(&mut rng).unwrap();
        let serialized_pkgs = full_group.serialize_key_packages().unwrap();
        let hub_group = FrostGroup::from_serialized_key_packages(&[&serialized_pkgs[0], &serialized_pkgs[1]]).unwrap();
        let (gx, gy) = hub_group.group_key();

        let custodian: Address = "0x0000000000000000000000000000000000003003".parse().unwrap();
        let alice_key = [0x44u8; 32];
        let mut alice = NitroPeerManager::new(scratch_db("frost-alice"), Zeroizing::new(alice_key)).unwrap();
        alice.set_trusted_frost_custodian(custodian, gx, gy);
        let mut hub =
            NitroPeerManager::new_hub_custodian_frost(scratch_db("frost-hub"), custodian, Arc::new(hub_group)).unwrap();

        assert_eq!(alice.signer_kind_label(), "eoa");
        assert_eq!(hub.signer_kind_label(), "hub_custodian_frost");
        assert_eq!(hub.address, custodian);

        let fp = sample_fixed_part(vec![alice.address, custodian], 777);
        let out0 = sample_outcome(alice.address, 20_000_000);

        // Turn 0: Alice proposes -> Hub accepts with 96-byte FROST EIP-1271 sig -> Alice merges & verifies.
        let (channel_id, alice_sig0, o0) = alice.propose_channel(fp.clone(), out0.clone(), ChannelKind::Ledger).unwrap();
        assert!(matches!(o0, TurnOutcome::Partial { signer_count: 1, participant_count: 2 }));
        assert!(alice_sig0.raw.is_empty());

        let (hub_cid, hub_sig0, hub_o0) =
            hub.accept_channel(fp.clone(), out0.clone(), ChannelKind::Ledger, alice.address, alice_sig0).unwrap();
        assert_eq!(hub_cid, channel_id);
        assert_eq!(hub_sig0.v, 0);
        assert_eq!(hub_sig0.r, B256::ZERO);
        assert_eq!(hub_sig0.s, B256::ZERO);
        assert_eq!(hub_sig0.raw.len(), 96);
        assert!(matches!(hub_o0, TurnOutcome::Unanimous { .. }));

        // Negative: tampered 96-byte FROST sig is rejected fail-closed by Alice.
        let mut forged_hub_sig0 = hub_sig0.clone();
        forged_hub_sig0.raw[95] ^= 0x01;
        assert!(alice.receive_turn_signature(channel_id, custodian, forged_hub_sig0).is_err());

        // Positive: authentic 96-byte FROST sig promotes turn 0 to unanimous on Alice.
        let alice_o0 = alice.receive_turn_signature(channel_id, custodian, hub_sig0).unwrap();
        assert!(matches!(alice_o0, TurnOutcome::Unanimous { .. }));

        // Turn 1 (final): Alice proposes -> Hub counter-signs with fresh FROST nonce -> Alice finalizes -> conclude candidate builds.
        let vp1 = VariablePart {
            outcome: sample_outcome(alice.address, 24_975_000),
            app_data: Vec::new(),
            turn_num: 1,
            is_final: true,
        };
        let (alice_sig1, _) = alice.propose_turn(channel_id, vp1.clone()).unwrap();
        let (hub_sig1, hub_o1) = hub.receive_proposed_turn(channel_id, vp1.clone(), alice.address, alice_sig1).unwrap();
        assert!(matches!(hub_o1, TurnOutcome::Unanimous { .. }));
        let alice_o1 = alice.receive_turn_signature(channel_id, custodian, hub_sig1).unwrap();
        assert!(matches!(alice_o1, TurnOutcome::Unanimous { .. }));

        let rec = alice.load_channel(channel_id).unwrap().unwrap();
        let candidate = build_conclude_candidate(&rec).unwrap();
        assert_eq!(candidate.sigs.len(), 2);
        let calldata = encode_conclude_calldata(&rec.fixed_part, &candidate);
        assert_eq!(&calldata[0..4], &armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDE_SELECTOR);
    }
}
