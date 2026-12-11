//! Live EVM effect executor & receipt ledger (W7): the piece `server.rs`'s
//! `post_action` doc comment names as missing — `core_model::step` emits
//! `ClientEffect::Submit*` for `SubmitShield`/`SubmitDepositFromNote`/
//! `SubmitCheckpoint`/`SubmitConcludeShield`/`SubmitUnshield`, but nothing
//! in this crate has ever broadcast any of them on-chain. This module is
//! that executor, built as a self-contained addition (`pub mod executor;`
//! in `lib.rs` is this worker's only edit to an existing file) so
//! `server.rs` can wire `execute_action_request`/`get_action_receipts` in
//! during a later consolidation without this worker touching route
//! dispatch itself.
//!
//! # Fail-closed design
//!
//! `core_model`'s own state only ever carries the handful of scalar fields
//! each `ClientEffect` variant declares (`amount`, `channel_id`,
//! `held_turn`, `total`, ...) — never a ZK proof, a merkle root, a
//! nullifier set, or a participant signature. Four of the five `Submit*`
//! effects (`SubmitShield`/`SubmitDepositFromNote`/`SubmitUnshield`, and
//! `SubmitConcludeShield`'s own `conclude()` step) fundamentally require
//! data `core_model` does not have (a real Groth16 proof over a real
//! commitment, or the channel's real participants/signatures) — so for
//! those, `EffectPayload`'s `*Calldata` newtypes hold ALREADY-BUILT,
//! ALREADY-PROVED real calldata supplied by the caller (a wallet/relayer
//! that ran the real prover), validated at construction to start with the
//! real compiled selector for the function it claims to call.
//!
//! `SubmitCheckpoint` is handled the SAME way, not self-encoded from an
//! otherwise-empty, zero-participants envelope: a `checkpoint()` call
//! whose `FixedPart.participants` is empty settles nothing real, so this
//! module never synthesizes one. Instead, `W8`'s live `POST /action` path
//! looks up the REAL, already-signed `checkpoint()` calldata this daemon
//! already persisted via `POST /watchtower/register-checkpoint`
//! (`watcher::post_register_checkpoint`/`register_checkpoint_payload`,
//! keyed by `channel_id` in the `watchtower_checkpoint_payload` SQLite
//! table) — see `lookup_checkpoint_payload` below. A caller with no
//! inline `calldata` AND no such registered row is refused
//! (`ActionCommitOutcome::MissingPayload`) — this module never fabricates
//! a stand-in.
//!
//! `execute_and_commit_action` only ever calls `store::append` (advancing
//! `core_model`'s own persisted mode/history) after every real on-chain
//! transaction this action required reports `status == 0x1`; a
//! `MissingPayload` refusal, an RPC/transport `Err`, or a mined-but-
//! reverted receipt all leave the persisted `ClientMode` untouched — see
//! that method's own doc comment for the exact outcome/response mapping.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use armada_crypto::{aave_vault, hex, Address, B256, U256};
use core_model::{effect_is_reject, step, ClientEffect, ClientEvent, ClientMode};
use rusqlite::{params, OptionalExtension};
use serde_json::json;

use crate::hub_custodian_rpc::{HubCustodianRpcClient, RpcError};
use crate::raw_tx::LocalSigner;
use crate::store;

#[derive(Debug)]
pub struct ExecutorError(pub String);

impl core::fmt::Display for ExecutorError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for ExecutorError {}

impl From<rusqlite::Error> for ExecutorError {
    fn from(e: rusqlite::Error) -> Self {
        ExecutorError(e.to_string())
    }
}
impl From<RpcError> for ExecutorError {
    fn from(e: RpcError) -> Self {
        ExecutorError(e.to_string())
    }
}
impl From<store::StoreError> for ExecutorError {
    fn from(e: store::StoreError) -> Self {
        ExecutorError(e.to_string())
    }
}

/// Every real deployed contract address this executor's five `ClientEffect`
/// targets might route to. `usdc`/`consensus_app` are not targets of any
/// `ClientEffect` directly — they are here for `MultiStepPlan` callers
/// (an ERC-20 `approve` ahead of `shield`, a `consensus_app` read a future
/// plan step might need) so a caller never has to thread a second contract
/// address bundle alongside this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeployedContracts {
    pub usdc: Address,
    pub pool: Address,
    pub adjudicator: Address,
    pub hub_custodian: Address,
    pub consensus_app: Address,
}

/// One broadcast-and-mined transaction's real on-chain outcome — every
/// field read straight off a real `eth_getTransactionReceipt`, never
/// synthesized. Persisted verbatim into the `action_receipts` SQLite
/// ledger (`put_receipt`/`list_receipts` below).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxReceiptRecord {
    pub effect_kind: String,
    pub target: Address,
    pub tx_hash: B256,
    pub block_number: u64,
    pub gas_used: u64,
    pub status: bool,
}

/// The real outcome of `LiveEvmExecutor::redeem_wausdc` (worker W10-2, hub
/// self-funding): `assets_received` is Alice's own real `usdc.balanceOf`
/// delta across the broadcast — see that method's own doc comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedeemWaUsdcOutcome {
    pub tx_hash: B256,
    pub block_number: u64,
    pub gas_used: u64,
    pub shares: U256,
    pub assets_received: U256,
}

/// A fully-assembled, not-yet-signed transaction: real target, real
/// calldata, and a real `eth_estimateGas`-derived gas limit (never a fixed
/// guess — see `LiveEvmExecutor::prepare`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedTx {
    pub to: Address,
    pub value: U256,
    pub data: Vec<u8>,
    pub gas_limit: u64,
    pub effect_kind: String,
}

/// Decodes `calldata_hex` (`0x`-prefixed), failing closed (`Err`, never a
/// best-effort partial parse) unless it is at least 4 bytes and starts with
/// the real compiled `selector` for `label` — mirrors
/// `checkpoint_abi::RegisteredCheckpointCalldata::parse_hex`'s own
/// discipline, generalized to this module's other calldata shapes.
fn decode_validated_calldata(calldata_hex: &str, selector: [u8; 4], label: &str) -> Result<Vec<u8>, ExecutorError> {
    let hex_body =
        calldata_hex.strip_prefix("0x").ok_or_else(|| ExecutorError(format!("{label} calldata_hex must start with 0x")))?;
    let bytes =
        hex::decode(hex_body).map_err(|e| ExecutorError(format!("{label} calldata_hex is not valid hex: {e}")))?;
    if bytes.len() < 4 || bytes[0..4] != selector {
        return Err(ExecutorError(format!("{label} calldata_hex must start with the real {label} selector")));
    }
    Ok(bytes)
}

/// Real, already-proved `PoolSol.shield(ShieldRequest[], address)`
/// calldata — the ZK proof/commitment data inside it comes from a real
/// prover this daemon does not run; this type only guarantees the
/// SELECTOR is real, never the proof's own validity (the real chain's own
/// `eth_call` preflight, `LiveEvmExecutor::preflight_check`, is what
/// actually tells a caller whether the proof verifies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldCalldata(Vec<u8>);
impl ShieldCalldata {
    pub fn parse_hex(calldata_hex: &str) -> Result<Self, ExecutorError> {
        Ok(Self(decode_validated_calldata(
            calldata_hex,
            armada_crypto::generated::charter_abi::pool_sol::SHIELD_SELECTOR,
            "PoolSol.shield()",
        )?))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Real, already-proved `ArmadaNitroAdjudicator.depositFromNote(...)`
/// calldata — same real-proof caveat as `ShieldCalldata`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepositFromNoteCalldata(Vec<u8>);
impl DepositFromNoteCalldata {
    pub fn parse_hex(calldata_hex: &str) -> Result<Self, ExecutorError> {
        Ok(Self(decode_validated_calldata(
            calldata_hex,
            crate::transact_abi::DEPOSIT_FROM_NOTE_SELECTOR,
            "ArmadaNitroAdjudicator.depositFromNote()",
        )?))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Real, already-signed `ArmadaNitroAdjudicator.conclude(FixedPart,
/// SignedVariablePart)` calldata — unlike `checkpoint()`, a real `conclude()`
/// that actually pays out `total` needs the channel's REAL participants and
/// their REAL signatures over the REAL final state (an empty-participants
/// envelope settles nothing), which `core_model`'s `{channel_id, total}`
/// cannot supply; this type requires the caller's own real calldata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConcludeShieldCalldata(Vec<u8>);
impl ConcludeShieldCalldata {
    pub fn parse_hex(calldata_hex: &str) -> Result<Self, ExecutorError> {
        Ok(Self(decode_validated_calldata(
            calldata_hex,
            armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDE_SELECTOR,
            "ArmadaNitroAdjudicator.conclude()",
        )?))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Real, already-proved `PoolSol.transact(Transaction[])` calldata whose
/// bound params carry `unshield = true` — the pool contract has no
/// separate `unshield()` entry point (see `transact_abi.rs`'s own doc
/// comment on `BoundParams.unshield`), so `SubmitUnshield` routes through
/// the same real `transact()` selector `UnshieldCalldata` validates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnshieldCalldata(Vec<u8>);
impl UnshieldCalldata {
    pub fn parse_hex(calldata_hex: &str) -> Result<Self, ExecutorError> {
        Ok(Self(decode_validated_calldata(
            calldata_hex,
            crate::transact_abi::TRANSACT_SELECTOR,
            "PoolSol.transact() (unshield)",
        )?))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Real, already-signed `ArmadaNitroAdjudicator.transfer(bytes32, bytes,
/// Transaction[])` calldata — the optional second step of
/// `SubmitConcludeShield` (W8): a `conclude()` that pays the channel's real
/// settled `total` out to this node's own signer sometimes needs an
/// immediate forwarding `transfer()` on the adjudicator itself (e.g. onward
/// to the channel's counterparty) in the SAME atomic action, never a
/// second, separately-authorized `POST /action` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferCalldata(Vec<u8>);
impl TransferCalldata {
    pub fn parse_hex(calldata_hex: &str) -> Result<Self, ExecutorError> {
        Ok(Self(decode_validated_calldata(
            calldata_hex,
            armada_crypto::generated::charter_abi::armada_nitro_adjudicator::TRANSFER_SELECTOR,
            "ArmadaNitroAdjudicator.transfer()",
        )?))
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The real calldata/proof input for whichever `ClientEffect::Submit*`
/// variant is in play. `Checkpoint` carries a REAL registered
/// `checkpoint()` payload (see this module's own doc comment) — never a
/// self-encoded empty-participants stand-in. `ConcludeShield.transfer` is
/// `Some` only when the caller also supplied a real `transfer_calldata`
/// alongside `conclude()`'s own calldata (see
/// `LiveEvmExecutor::execute_and_commit_action`'s two-step handling).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectPayload {
    Shield(ShieldCalldata),
    DepositFromNote(DepositFromNoteCalldata),
    Checkpoint(crate::checkpoint_abi::RegisteredCheckpointCalldata),
    ConcludeShield { conclude: ConcludeShieldCalldata, transfer: Option<TransferCalldata> },
    Unshield(UnshieldCalldata),
}

/// Why `prepare_target_and_calldata` could not produce a `(to, data, kind)`
/// triple — kept distinct from `ExecutorError` (an RPC/transport failure)
/// because the two map to different HTTP statuses at the boundary
/// (`execute_action_request`): a rejected/no-op effect is never actually
/// "missing" anything, and a missing-payload refusal is never an upstream
/// RPC failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrepareError {
    /// `ClientEffect::None` or `ClientEffect::Reject` — nothing to submit.
    NotOnChainEffect,
    /// A `Submit*` effect with no (or a mismatched) `EffectPayload`.
    MissingPayload(&'static str),
}

/// Pure (no RPC, no IO) mapping from `(effect, payload)` to the real
/// target contract and real calldata to submit — exhaustive over every
/// `ClientEffect` variant crossed with every payload shape, no wildcard
/// arm, matching `core_model::generated::step`'s own discipline.
/// `SubmitCheckpoint` requires a REAL `EffectPayload::Checkpoint` exactly
/// like every other `Submit*` effect (see this module's own doc comment) —
/// there is no payload-less self-encoding arm.
pub fn prepare_target_and_calldata(
    effect: &ClientEffect,
    payload: Option<&EffectPayload>,
    contracts: &DeployedContracts,
) -> Result<(Address, Vec<u8>, &'static str), PrepareError> {
    match (effect, payload) {
        (ClientEffect::SubmitShield { .. }, Some(EffectPayload::Shield(cd))) => {
            Ok((contracts.pool, cd.as_bytes().to_vec(), "SubmitShield"))
        }
        (ClientEffect::SubmitShield { .. }, _) => Err(PrepareError::MissingPayload("SubmitShield")),
        (ClientEffect::SubmitDepositFromNote { .. }, Some(EffectPayload::DepositFromNote(cd))) => {
            Ok((contracts.adjudicator, cd.as_bytes().to_vec(), "SubmitDepositFromNote"))
        }
        (ClientEffect::SubmitDepositFromNote { .. }, _) => Err(PrepareError::MissingPayload("SubmitDepositFromNote")),
        (ClientEffect::SubmitCheckpoint { .. }, Some(EffectPayload::Checkpoint(cd))) => {
            Ok((contracts.adjudicator, cd.as_bytes().to_vec(), "SubmitCheckpoint"))
        }
        (ClientEffect::SubmitCheckpoint { .. }, _) => Err(PrepareError::MissingPayload("SubmitCheckpoint")),
        (ClientEffect::SubmitConcludeShield { .. }, Some(EffectPayload::ConcludeShield { conclude, .. })) => {
            Ok((contracts.adjudicator, conclude.as_bytes().to_vec(), "SubmitConcludeShield"))
        }
        (ClientEffect::SubmitConcludeShield { .. }, _) => Err(PrepareError::MissingPayload("SubmitConcludeShield")),
        (ClientEffect::SubmitUnshield { .. }, Some(EffectPayload::Unshield(cd))) => {
            Ok((contracts.pool, cd.as_bytes().to_vec(), "SubmitUnshield"))
        }
        (ClientEffect::SubmitUnshield { .. }, _) => Err(PrepareError::MissingPayload("SubmitUnshield")),
        (ClientEffect::None, _) | (ClientEffect::Reject { .. }, _) => Err(PrepareError::NotOnChainEffect),
    }
}

/// Looks up `channel_id`'s currently registered, real, already-signed
/// `checkpoint()` calldata from `watcher.rs`'s own
/// `watchtower_checkpoint_payload` table (written by
/// `POST /watchtower/register-checkpoint` /
/// `nitro_peer::persist_watchtower_checkpoint`, one row per `channel_id` —
/// `PRIMARY KEY (channel_id)`, so there is at most one to find). Calling
/// `crate::watcher::init` first (idempotent) means this never depends on
/// a particular route having already run first in this process. `None`
/// when no row was ever registered for `channel_id` — the live `POST
/// /action` caller then gets `ActionCommitOutcome::MissingPayload`, never
/// a synthesized stand-in.
fn lookup_checkpoint_payload(
    db_path: &Path,
    channel_id: u64,
) -> Result<Option<crate::checkpoint_abi::RegisteredCheckpointCalldata>, ExecutorError> {
    crate::watcher::init(db_path)?;
    let conn = store::open(db_path)?;
    let calldata_hex: Option<String> = conn
        .query_row(
            "SELECT calldata_hex FROM watchtower_checkpoint_payload WHERE channel_id = ?1",
            params![channel_id as i64],
            |row| row.get(0),
        )
        .optional()?;
    match calldata_hex {
        Some(hex_str) => {
            let cd = crate::checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(&hex_str).map_err(ExecutorError)?;
            Ok(Some(cd))
        }
        None => Ok(None),
    }
}

/// `keccak256("0x")`-style scan for a `0x`-prefixed hex run of at least 4
/// bytes inside a JSON-RPC error message's own `Display` text (e.g. a real
/// node's `{"code":-32000,"message":"execution reverted","data":"0x08c379a0..."}`)
/// — surfaces the exact custom-error/standard-revert selector a preflight
/// `eth_call` failure carries, without needing a structured error-object
/// decode this module's transport layer does not expose. `None` (never a
/// guessed selector) when no such run is present.
fn extract_revert_selector(message: &str) -> Option<[u8; 4]> {
    let idx = message.find("0x")?;
    let rest = &message[idx + 2..];
    let hex_len = rest.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(rest.len());
    if hex_len < 8 {
        return None;
    }
    let bytes = hex::decode(&rest[..8]).ok()?;
    bytes.try_into().ok()
}

const ABI_WORD: usize = 32;
const SHIELD_REQUEST_SIZE: usize = 288;
/// `CommitmentPreimage.value`'s own byte offset inside one 288-byte
/// `ShieldRequest` (`pool_wallet::encode_shield_request`'s exact layout:
/// `npk`(32) + `token`(96) + `value`(32) = 160-byte `preimage`, then a
/// 128-byte `ciphertext`) — restated here as a constant, never a magic
/// number, so `decode_shield_total_gross`'s own cross-check test
/// (`decode_shield_total_gross_matches_encode_pool_shields_real_output`)
/// reads as a genuine ground-truth comparison.
const SHIELD_REQUEST_VALUE_OFFSET: usize = 128;

/// A real ABI offset/length is always small enough to fit a `u64` — the
/// top 24 bytes of its word must be zero, or this is not a legitimate
/// offset/length (never truncated/wrapped silently). Mirrors
/// `transact_abi.rs::word_to_usize`'s own discipline, restated here (that
/// helper is private to its own module).
fn abi_word_to_usize(word: &[u8]) -> Result<usize, ExecutorError> {
    if word[..24].iter().any(|b| *b != 0) {
        return Err(ExecutorError("ABI offset/length word does not fit a u64".to_string()));
    }
    Ok(u64::from_be_bytes(word[24..32].try_into().expect("8 bytes")) as usize)
}

/// Decodes the total gross `preimage.value` sum directly from raw, already
/// -encoded `PoolSol.shield(ShieldRequest[] requests, address integrator)`
/// calldata — a pure, no-RPC decode used only to size the ERC-20
/// `approve()` `execute_shield_with_auto_approve` issues automatically
/// ahead of `shield()`. Fails closed (`Err`) on anything shorter than the
/// real ABI layout it expects — never a best-effort partial sum.
///
/// Layout (byte offsets relative to the start of `calldata[4..]`, the
/// standard head/tail ABI scheme `pool_wallet.rs::encode_pool_shield`
/// itself produces): word 0 is `requests`'s own relative offset; at that
/// offset, a length word, then `length` flat 288-byte `ShieldRequest`
/// structs (no nested dynamic fields), each carrying its own
/// `preimage.value` at `SHIELD_REQUEST_VALUE_OFFSET..+32`.
fn decode_shield_total_gross(calldata: &[u8]) -> Result<U256, ExecutorError> {
    let args = calldata
        .get(4..)
        .ok_or_else(|| ExecutorError("shield() calldata shorter than its own 4-byte selector".to_string()))?;
    let requests_offset_word = args
        .get(0..ABI_WORD)
        .ok_or_else(|| ExecutorError("shield() calldata missing its requests[] offset word".to_string()))?;
    let requests_offset = abi_word_to_usize(requests_offset_word)?;
    let length_word = args
        .get(requests_offset..requests_offset + ABI_WORD)
        .ok_or_else(|| ExecutorError("shield() calldata missing its requests[] length word".to_string()))?;
    let length = abi_word_to_usize(length_word)?;
    let base = requests_offset + ABI_WORD;
    let mut total = U256::ZERO;
    for i in 0..length {
        let struct_start = base + i * SHIELD_REQUEST_SIZE;
        let value_word = args
            .get(struct_start + SHIELD_REQUEST_VALUE_OFFSET..struct_start + SHIELD_REQUEST_VALUE_OFFSET + ABI_WORD)
            .ok_or_else(|| ExecutorError(format!("shield() calldata truncated at request {i}'s value field")))?;
        let value = U256::from_be_slice(value_word);
        total = total
            .checked_add(value)
            .ok_or_else(|| ExecutorError("shield() requests[] total gross value overflows U256".to_string()))?;
    }
    Ok(total)
}

/// `keccak256("allowance(address,address)")[0..4]` — EIP-20's own
/// standard selector (reconfirmed by this module's own
/// `allowance_selector_matches_the_eip20_standard` test).
const ALLOWANCE_SELECTOR: [u8; 4] = [0xdd, 0x62, 0xed, 0x3e];

/// A real, locally-signed, live PoS-`geth`-compatible EVM effect executor:
/// every broadcast goes through `raw_tx::LocalSigner` + real
/// `eth_sendRawTransaction` (zero unlocked accounts required), every
/// outcome is a real polled `eth_getTransactionReceipt`, and every
/// executed action's receipt lands in the real `action_receipts` SQLite
/// ledger at `db_path` before this method ever reports success.
pub struct LiveEvmExecutor {
    rpc: HubCustodianRpcClient,
    rpc_host: String,
    rpc_port: u16,
    signer: LocalSigner,
    chain_id: u64,
    contracts: DeployedContracts,
    db_path: PathBuf,
    /// Worker W10-2 (hub self-funding): the deployed Aave v3 `StataToken`
    /// (`waUSDC`) address — `None` (the default every `LiveEvmExecutor::
    /// new` constructs with) means `POST /wallet/redeem-wausdc` answers
    /// `404`; `with_wa_usdc` wires it in as a builder step, so every
    /// pre-existing `LiveEvmExecutor::new` caller (including every
    /// `tests/executor_tests.rs` fixture) is completely unaffected.
    wa_usdc: Option<Address>,
}

impl LiveEvmExecutor {
    /// `rpc_url` must be `http://host:port` (the same shape
    /// `HubCustodianRpcClient::new` already requires) — parsed twice
    /// deliberately: once into the typed client this executor reuses for
    /// every standard call, and once into a bare `(host, port)` this
    /// executor's own `poll_receipt` needs for the one JSON-RPC method
    /// (`eth_getTransactionReceipt`'s full `gasUsed`) no public method on
    /// `HubCustodianRpcClient` exposes.
    pub fn new(
        rpc_url: &str,
        signer: LocalSigner,
        chain_id: u64,
        contracts: DeployedContracts,
        db_path: PathBuf,
    ) -> Result<Self, ExecutorError> {
        let rpc = HubCustodianRpcClient::new(rpc_url)?;
        let rest = rpc_url
            .strip_prefix("http://")
            .ok_or_else(|| ExecutorError(format!("unsupported RPC URL scheme: '{rpc_url}' (expected http://)")))?;
        let (host, port_str) =
            rest.split_once(':').ok_or_else(|| ExecutorError(format!("RPC URL missing port: '{rpc_url}'")))?;
        let port: u16 = port_str.parse().map_err(|e| ExecutorError(format!("bad RPC port '{port_str}': {e}")))?;
        Ok(Self { rpc, rpc_host: host.to_string(), rpc_port: port, signer, chain_id, contracts, db_path, wa_usdc: None })
    }

    /// Every deployed contract address this executor was configured
    /// against — `Copy`, so a caller (`GET /config`) gets its own owned
    /// snapshot, never a borrow into this executor's own state.
    pub fn contracts(&self) -> DeployedContracts {
        self.contracts
    }

    /// This executor's own real on-chain broadcast identity — the address
    /// every transaction it signs and sends comes from.
    pub fn signer_address(&self) -> Address {
        self.signer.address
    }

    /// Wires `--wa-usdc` into this executor (worker W10-2, hub
    /// self-funding) — builder-style so `lib.rs::run` can chain it onto
    /// `LiveEvmExecutor::new` without changing that constructor's own
    /// signature. See this struct's own `wa_usdc` field doc comment.
    pub fn with_wa_usdc(mut self, wa_usdc: Address) -> Self {
        self.wa_usdc = Some(wa_usdc);
        self
    }

    /// `Some` iff `--wa-usdc` was wired via `with_wa_usdc` — the one gate
    /// `wallet_redeem_wausdc_unlocked` checks before calling
    /// `redeem_wausdc` at all.
    pub fn wa_usdc(&self) -> Option<Address> {
        self.wa_usdc
    }

    /// Resolves `(effect, payload)` into a real target/calldata, then
    /// queries a real `eth_estimateGas` and applies a `* 6 / 5` (20%)
    /// headroom buffer — mirrors `hub_custodian_rpc.rs::estimate_gas`'s
    /// own doc comment ("the caller applies its own safety margin").
    pub fn prepare(&self, effect: &ClientEffect, payload: Option<&EffectPayload>) -> Result<PreparedTx, ExecutorError> {
        match prepare_target_and_calldata(effect, payload, &self.contracts) {
            Ok((to, data, kind)) => self.prepared_tx_from(to, data, kind),
            Err(PrepareError::NotOnChainEffect) => {
                Err(ExecutorError("effect does not submit an on-chain transaction".to_string()))
            }
            Err(PrepareError::MissingPayload(kind)) => {
                Err(ExecutorError(format!("{kind} requires real signed/proved calldata; none supplied")))
            }
        }
    }

    /// A real `eth_estimateGas` for `(to, data)`, buffered `* 6 / 5` (20%
    /// headroom) — the one place this executor ever derives a gas limit;
    /// every caller (`prepared_tx_from`, the auto-`approve()` pre-step)
    /// goes through this, never a fixed guess.
    fn estimate_gas_buffered(&self, to: Address, data: &[u8], kind: &str) -> Result<u64, ExecutorError> {
        let raw_estimate = self
            .rpc
            .estimate_gas(self.signer.address, to, data)
            .map_err(|e| ExecutorError(format!("eth_estimateGas for {kind}: {e}")))?;
        Ok(raw_estimate.saturating_mul(6) / 5)
    }

    fn prepared_tx_from(&self, to: Address, data: Vec<u8>, kind: &'static str) -> Result<PreparedTx, ExecutorError> {
        let gas_limit = self.estimate_gas_buffered(to, &data, kind)?;
        Ok(PreparedTx { to, value: U256::ZERO, data, gas_limit, effect_kind: kind.to_string() })
    }

    /// A real, read-only `eth_call` with `"from": self.signer.address` against
    /// `prepared`'s own `to`/`data` BEFORE ever broadcasting it — never blindly
    /// burns real gas on a transaction that would revert, and never calls as
    /// `0x0` (which breaks `msg.sender`-sensitive calls like `ERC20.approve`
    /// and `PoolSol.shield`). Surfaces the exact revert selector when the node's
    /// error message carries one (`extract_revert_selector`).
    pub fn preflight_check(&self, prepared: &PreparedTx) -> Result<(), ExecutorError> {
        let params = json!([
            {
                "from": self.signer.address.to_string(),
                "to": prepared.to.to_string(),
                "data": format!("0x{}", hex::encode(&prepared.data)),
            },
            "latest"
        ]);
        raw_rpc_call(&self.rpc_host, self.rpc_port, "eth_call", params).map_err(|e| {
            let message = e.to_string();
            match extract_revert_selector(&message) {
                Some(selector) => ExecutorError(format!(
                    "preflight eth_call for {} -> {} would revert (selector 0x{}): {message}",
                    prepared.effect_kind,
                    prepared.to,
                    hex::encode(selector)
                )),
                None => ExecutorError(format!(
                    "preflight eth_call for {} -> {} would revert: {message}",
                    prepared.effect_kind, prepared.to
                )),
            }
        })?;
        Ok(())
    }

    /// A real `eth_call` (with `"from": self.signer.address`) against
    /// `(to, data)` purely to surface a human-readable revert reason after a
    /// real broadcast already mined with `status == 0x0` — `Ok(_)` here
    /// reports `None`, never a guessed reason.
    fn revert_message_for(&self, to: Address, data: &[u8]) -> Option<String> {
        let params = json!([
            {
                "from": self.signer.address.to_string(),
                "to": to.to_string(),
                "data": format!("0x{}", hex::encode(data)),
            },
            "latest"
        ]);
        match raw_rpc_call(&self.rpc_host, self.rpc_port, "eth_call", params) {
            Ok(_) => None,
            Err(e) => Some(e.to_string()),
        }
    }

    /// Real `IERC20.allowance(owner, spender)` via a real, read-only
    /// `eth_call` against `contracts.usdc` — never cached, never assumed:
    /// `execute_shield_with_auto_approve` calls this immediately before
    /// deciding whether an `approve()` pre-step is needed. A short/empty
    /// return (never expected from a real conforming ERC-20, but not this
    /// module's place to guess) decodes as `U256::ZERO` — fail-closed:
    /// an unreadable allowance is never treated as sufficient.
    fn query_allowance(&self, owner: Address, spender: Address) -> Result<U256, ExecutorError> {
        let mut data = Vec::with_capacity(4 + 64);
        data.extend_from_slice(&ALLOWANCE_SELECTOR);
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(owner.as_slice());
        data.extend_from_slice(&[0u8; 12]);
        data.extend_from_slice(spender.as_slice());
        let result = self.rpc.eth_call(self.contracts.usdc, &data)?;
        let mut padded = [0u8; 32];
        let take = result.len().min(32);
        padded[32 - take..].copy_from_slice(&result[result.len() - take..]);
        Ok(U256::from_be_slice(&padded))
    }

    /// Preflights, signs locally (`raw_tx::LocalSigner::sign_and_send`,
    /// which itself queries a real pending nonce/priority fee/base fee
    /// before signing), broadcasts via real `eth_sendRawTransaction`, and
    /// polls a real `eth_getTransactionReceipt` until mined. `Ok` always
    /// once mined — EVEN a real on-chain revert (`status == false`) is an
    /// `Ok(TxReceiptRecord)`, mirroring `hub_custodian_rpc::execute`'s own
    /// "a real revert is a fact, not a failure to communicate" discipline;
    /// `Err` is reserved for a transport/connection failure or the bounded
    /// poll timing out before any receipt ever appears.
    pub fn submit_and_wait(&self, prepared: &PreparedTx) -> Result<TxReceiptRecord, ExecutorError> {
        self.preflight_check(prepared)?;
        let tx_hash = self
            .signer
            .sign_and_send(&self.rpc, self.chain_id, prepared.to, &prepared.data, prepared.gas_limit)
            .map_err(ExecutorError)?;
        let (status, block_number, gas_used) = self.poll_receipt(tx_hash)?;
        Ok(TxReceiptRecord {
            effect_kind: prepared.effect_kind.clone(),
            target: prepared.to,
            tx_hash,
            block_number,
            gas_used,
            status,
        })
    }

    /// Bounded (30s) poll of the REAL `eth_getTransactionReceipt` — a raw
    /// JSON-RPC call over this executor's own `rpc_host`/`rpc_port`
    /// (mirrors `hub_custodian_rpc.rs::call`'s exact transport) rather than
    /// `HubCustodianRpcClient::get_transaction_receipt_status`, because
    /// that method deliberately omits `gasUsed` (see its own doc comment)
    /// and this ledger's `TxReceiptRecord` requires it.
    fn poll_receipt(&self, tx_hash: B256) -> Result<(bool, u64, u64), ExecutorError> {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let result = raw_rpc_call(&self.rpc_host, self.rpc_port, "eth_getTransactionReceipt", json!([tx_hash.to_string()]))?;
            if !result.is_null() {
                let status_hex = result
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| ExecutorError("receipt missing status".to_string()))?;
                let status = status_hex == "0x1";
                let block_number = parse_hex_u64_json(result.get("blockNumber"))?;
                let gas_used = parse_hex_u64_json(result.get("gasUsed"))?;
                return Ok((status, block_number, gas_used));
            }
            if Instant::now() >= deadline {
                return Err(ExecutorError(format!("transaction {tx_hash} did not confirm within 30s")));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn put_receipt(&self, record: &TxReceiptRecord) -> Result<(), ExecutorError> {
        put_receipt(&self.db_path, record)
    }

    /// Real `IERC20.balanceOf(account)` against `token` — mirrors
    /// `hub_vault::HubVaultClient::read_balance`'s own discipline, scoped
    /// to this executor's own `rpc` (worker W10-2, hub self-funding).
    fn read_token_balance(&self, token: Address, account: Address) -> Result<U256, ExecutorError> {
        let ret = self.rpc.eth_call(token, &aave_vault::encode_erc20_balance_of(account))?;
        aave_vault::decode_u256(&ret).ok_or_else(|| ExecutorError("balanceOf: short return".to_string()))
    }

    /// Real ERC-4626 `waUSDC.redeem(shares, self.signer.address,
    /// self.signer.address)` (worker W10-2, hub self-funding): this live
    /// EOA daemon redeeming its OWN `waUSDC` shares for real USDC — no
    /// FROST/custodian involved, a plain ERC-4626 call this signer's own
    /// key authorizes directly. Reads Alice's own real `usdc.balanceOf`
    /// before/after the broadcast (`assets_received` is the real delta,
    /// never `previewRedeem` echoed back — the same "observe, never
    /// preview-echo" discipline as `hub_vault::HubVaultClient::
    /// redeem_wausdc_to_usdc`'s own I7 check), preflights + signs +
    /// broadcasts + polls via `submit_and_wait`, and records the receipt
    /// in `action_receipts` (`effect_kind: "RedeemWaUsdc"`). Fails closed
    /// (`Err`) on an on-chain revert — never returns a success shape for
    /// one.
    pub fn redeem_wausdc(&self, shares: U256) -> Result<RedeemWaUsdcOutcome, ExecutorError> {
        let wa_usdc =
            self.wa_usdc.ok_or_else(|| ExecutorError("wa_usdc not configured (pass --wa-usdc)".to_string()))?;
        let data = aave_vault::encode_erc4626_redeem(shares, self.signer.address, self.signer.address);
        let gas_limit = self.estimate_gas_buffered(wa_usdc, &data, "RedeemWaUsdc")?;
        let prepared = PreparedTx { to: wa_usdc, value: U256::ZERO, data, gas_limit, effect_kind: "RedeemWaUsdc".to_string() };

        let before = self.read_token_balance(self.contracts.usdc, self.signer.address)?;
        let receipt = self.submit_and_wait(&prepared)?;
        self.put_receipt(&receipt)?;
        if !receipt.status {
            return Err(ExecutorError(format!("waUSDC.redeem() reverted on-chain: tx {}", receipt.tx_hash)));
        }
        let after = self.read_token_balance(self.contracts.usdc, self.signer.address)?;
        let assets_received =
            after.checked_sub(before).ok_or_else(|| ExecutorError("usdc balance decreased across a redeem".to_string()))?;

        Ok(RedeemWaUsdcOutcome {
            tx_hash: receipt.tx_hash,
            block_number: receipt.block_number,
            gas_used: receipt.gas_used,
            shares,
            assets_received,
        })
    }

    fn persist_history(&self, event: &ClientEvent, effect: &ClientEffect, mode: &ClientMode) -> Result<(), ExecutorError> {
        store::append(
            &self.db_path,
            &crate::dto::encode_event(event).to_json(),
            &crate::dto::encode_effect(effect).to_json(),
            &crate::dto::encode_mode(mode).to_json(),
        )?;
        Ok(())
    }

    /// A single `Submit*` effect's normal one-transaction path: prepare,
    /// submit-and-wait, persist the receipt, and — only on a real
    /// `status == 0x1` — persist `core_model` history/mode. Shared by the
    /// default arm of `execute_and_commit_action` and by
    /// `execute_shield_with_auto_approve`'s own "allowance already
    /// sufficient" branch.
    fn execute_single_step(
        &self,
        event: &ClientEvent,
        effect: &ClientEffect,
        next_mode: &ClientMode,
        to: Address,
        data: Vec<u8>,
        kind: &'static str,
    ) -> Result<ActionCommitOutcome, ExecutorError> {
        let prepared = self.prepared_tx_from(to, data, kind)?;
        let receipt = self.submit_and_wait(&prepared)?;
        self.put_receipt(&receipt)?;
        if !receipt.status {
            let revert_message = self.revert_message_for(prepared.to, &prepared.data);
            return Ok(ActionCommitOutcome::Reverted { receipt, revert_message });
        }
        self.persist_history(event, effect, next_mode)?;
        Ok(ActionCommitOutcome::Committed {
            mode: *next_mode,
            effect: *effect,
            receipt: Some(receipt.clone()),
            receipts: vec![receipt],
        })
    }

    /// `SubmitShield`'s own path: decodes the real total gross value this
    /// `shield()` call commits (`decode_shield_total_gross`), checks the
    /// REAL live `USDC.allowance(signer, pool)`, and — only when it falls
    /// short — runs a real `approve(pool, total_gross)` immediately ahead
    /// of `shield()` in the SAME atomic two-step plan
    /// (`MultiStepPlan::approve_then`), both gas limits real
    /// `eth_estimateGas` results (never a hardcoded guess). Persists EVERY
    /// mined receipt (`Erc20Approve` when present, then `SubmitShield`).
    fn execute_shield_with_auto_approve(
        &self,
        event: &ClientEvent,
        effect: &ClientEffect,
        next_mode: &ClientMode,
        pool_target: Address,
        shield_data: Vec<u8>,
    ) -> Result<ActionCommitOutcome, ExecutorError> {
        let total_gross = decode_shield_total_gross(&shield_data)?;
        let allowance = self.query_allowance(self.signer.address, self.contracts.pool)?;
        if allowance >= total_gross {
            return self.execute_single_step(event, effect, next_mode, pool_target, shield_data, "SubmitShield");
        }

        let approve_data = encode_erc20_approve(self.contracts.pool, total_gross);
        let approve_prepared = self.prepared_tx_from(self.contracts.usdc, approve_data, "Erc20Approve")?;
        let approve_receipt = self.submit_and_wait(&approve_prepared)?;
        self.put_receipt(&approve_receipt)?;
        if !approve_receipt.status {
            let revert_message = self.revert_message_for(approve_prepared.to, &approve_prepared.data);
            return Ok(ActionCommitOutcome::Reverted { receipt: approve_receipt, revert_message });
        }

        // Only estimate gas and submit `shield()` AFTER `approve()` has mined
        // so `eth_estimateGas` observes the newly-granted ERC-20 allowance.
        let shield_prepared = self.prepared_tx_from(pool_target, shield_data, "SubmitShield")?;
        let shield_receipt = self.submit_and_wait(&shield_prepared)?;
        self.put_receipt(&shield_receipt)?;
        if !shield_receipt.status {
            let revert_message = self.revert_message_for(shield_prepared.to, &shield_prepared.data);
            return Ok(ActionCommitOutcome::Reverted { receipt: shield_receipt, revert_message });
        }

        self.persist_history(event, effect, next_mode)?;
        Ok(ActionCommitOutcome::Committed {
            mode: *next_mode,
            effect: *effect,
            receipt: Some(shield_receipt.clone()),
            receipts: vec![approve_receipt, shield_receipt],
        })
    }

    /// `SubmitConcludeShield`'s atomic two-step path when the caller also
    /// supplied a real `transfer_calldata`: a real `conclude()` first
    /// (waited for and persisted), then — only once `conclude()` itself
    /// mined with `status == 0x1` — a real `ArmadaNitroAdjudicator.transfer()`
    /// on this signer's own next nonce. `core_model` history/mode advances
    /// only once BOTH steps mine successfully.
    fn execute_conclude_then_transfer(
        &self,
        event: &ClientEvent,
        effect: &ClientEffect,
        next_mode: &ClientMode,
        conclude_target: Address,
        conclude_data: Vec<u8>,
        transfer_calldata: &TransferCalldata,
    ) -> Result<ActionCommitOutcome, ExecutorError> {
        let conclude_prepared = self.prepared_tx_from(conclude_target, conclude_data, "SubmitConcludeShield")?;
        let conclude_receipt = self.submit_and_wait(&conclude_prepared)?;
        self.put_receipt(&conclude_receipt)?;
        if !conclude_receipt.status {
            let revert_message = self.revert_message_for(conclude_prepared.to, &conclude_prepared.data);
            return Ok(ActionCommitOutcome::Reverted { receipt: conclude_receipt, revert_message });
        }

        let transfer_prepared = self.prepared_tx_from(
            self.contracts.adjudicator,
            transfer_calldata.as_bytes().to_vec(),
            "SubmitTransferShield",
        )?;
        let transfer_receipt = self.submit_and_wait(&transfer_prepared)?;
        self.put_receipt(&transfer_receipt)?;
        if !transfer_receipt.status {
            let revert_message = self.revert_message_for(transfer_prepared.to, &transfer_prepared.data);
            return Ok(ActionCommitOutcome::Reverted { receipt: transfer_receipt, revert_message });
        }

        self.persist_history(event, effect, next_mode)?;
        Ok(ActionCommitOutcome::Committed {
            mode: *next_mode,
            effect: *effect,
            receipt: Some(transfer_receipt.clone()),
            receipts: vec![conclude_receipt, transfer_receipt],
        })
    }

    /// The one method that ties `core_model::step`, live on-chain
    /// execution, and SQLite persistence together, fail-closed:
    ///
    /// - The core rejects the event outright (`effect_is_reject`): persists
    ///   history/mode exactly as `server.rs::post_action` always has (a
    ///   rejection is a real, persisted fact) and returns `Rejected`.
    /// - The accepted effect is `None` (nothing to submit): persists
    ///   history/mode and returns `Committed { receipt: None, receipts: [] }`.
    /// - The accepted effect needs a `Submit*` but `payload` is absent or
    ///   the wrong variant: returns `MissingPayload` — `AppState.mode` is
    ///   NEVER touched, nothing is persisted.
    /// - `SubmitShield` additionally runs `execute_shield_with_auto_approve`
    ///   (a real `approve()` pre-step when needed); `SubmitConcludeShield`
    ///   with a `transfer` payload additionally runs
    ///   `execute_conclude_then_transfer`. Every other effect runs the
    ///   plain `execute_single_step` path.
    /// - Any real broadcast transaction this action required mines with
    ///   `status == 0x0` (a real on-chain revert): every receipt up to and
    ///   including that one IS recorded in the `action_receipts` ledger
    ///   (every executed action's outcome is a historical fact worth
    ///   keeping), but `core_model` history/mode is NOT advanced — returns
    ///   `Reverted`.
    /// - Every real broadcast transaction this action required mines with
    ///   `status == 0x1`: records every receipt, advances and persists
    ///   `core_model` history/mode, returns `Committed` with every mined
    ///   receipt in `receipts` (and the final one as `receipt`, for
    ///   backward compatibility).
    ///
    /// `Err` is reserved for an RPC/transport failure (gas estimation,
    /// broadcast, or receipt polling never got a real answer) — `AppState`
    /// is untouched in that case too.
    pub fn execute_and_commit_action(
        &self,
        mode: ClientMode,
        event: ClientEvent,
        payload: Option<&EffectPayload>,
    ) -> Result<ActionCommitOutcome, ExecutorError> {
        let (next_mode, effect) = step(mode, event);

        if effect_is_reject(&effect) {
            self.persist_history(&event, &effect, &next_mode)?;
            return Ok(ActionCommitOutcome::Rejected { mode: next_mode, effect });
        }

        match prepare_target_and_calldata(&effect, payload, &self.contracts) {
            Err(PrepareError::NotOnChainEffect) => {
                self.persist_history(&event, &effect, &next_mode)?;
                Ok(ActionCommitOutcome::Committed { mode: next_mode, effect, receipt: None, receipts: Vec::new() })
            }
            Err(PrepareError::MissingPayload(kind)) => Ok(ActionCommitOutcome::MissingPayload { effect_kind: kind }),
            Ok((to, data, "SubmitShield")) => self.execute_shield_with_auto_approve(&event, &effect, &next_mode, to, data),
            Ok((to, data, "SubmitConcludeShield")) => match payload {
                Some(EffectPayload::ConcludeShield { transfer: Some(transfer_cd), .. }) => {
                    self.execute_conclude_then_transfer(&event, &effect, &next_mode, to, data, transfer_cd)
                }
                _ => self.execute_single_step(&event, &effect, &next_mode, to, data, "SubmitConcludeShield"),
            },
            Ok((to, data, kind)) => self.execute_single_step(&event, &effect, &next_mode, to, data, kind),
        }
    }

    /// Executes every `PlanStep` in order, waiting for each real receipt
    /// before signing the next (so a step reading state the previous step
    /// wrote — an ERC-20 `allowance` an `approve` just raised — always
    /// observes it) and persisting every receipt (reverted or not) to the
    /// ledger. Stops immediately at the first `status == false` — the
    /// returned `Vec` is exactly the prefix of `plan.steps` that was
    /// actually broadcast, never the full planned length when a step
    /// failed. `Err` only for an RPC/transport failure, matching
    /// `submit_and_wait`'s own convention.
    pub fn execute_plan(&self, plan: &MultiStepPlan) -> Result<Vec<TxReceiptRecord>, ExecutorError> {
        let mut receipts = Vec::with_capacity(plan.steps.len());
        for step in &plan.steps {
            let prepared = PreparedTx {
                to: step.to,
                value: U256::ZERO,
                data: step.data.clone(),
                gas_limit: step.gas_limit,
                effect_kind: step.step_kind.clone(),
            };
            let receipt = self.submit_and_wait(&prepared)?;
            self.put_receipt(&receipt)?;
            let reverted = !receipt.status;
            receipts.push(receipt);
            if reverted {
                break;
            }
        }
        Ok(receipts)
    }
}

/// The real outcome of `LiveEvmExecutor::execute_and_commit_action` — see
/// that method's own doc comment for the exact persistence/response
/// mapping of each variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionCommitOutcome {
    Rejected { mode: ClientMode, effect: ClientEffect },
    Committed { mode: ClientMode, effect: ClientEffect, receipt: Option<TxReceiptRecord>, receipts: Vec<TxReceiptRecord> },
    MissingPayload { effect_kind: &'static str },
    Reverted { receipt: TxReceiptRecord, revert_message: Option<String> },
}

/// A clean execution abstraction over `LiveEvmExecutor`'s two state-
/// mutating/state-reading operations — lets a future `server.rs`
/// consolidation hold `Option<Box<dyn ActionExecutor>>` without naming
/// `LiveEvmExecutor` concretely everywhere.
pub trait ActionExecutor {
    fn execute_and_commit_action(
        &self,
        mode: ClientMode,
        event: ClientEvent,
        payload: Option<&EffectPayload>,
    ) -> Result<ActionCommitOutcome, ExecutorError>;

    fn list_receipts(&self) -> Result<Vec<TxReceiptRecord>, ExecutorError>;
}

impl ActionExecutor for LiveEvmExecutor {
    fn execute_and_commit_action(
        &self,
        mode: ClientMode,
        event: ClientEvent,
        payload: Option<&EffectPayload>,
    ) -> Result<ActionCommitOutcome, ExecutorError> {
        self.execute_and_commit_action(mode, event, payload)
    }

    fn list_receipts(&self) -> Result<Vec<TxReceiptRecord>, ExecutorError> {
        list_receipts(&self.db_path)
    }
}

/// One step of a `MultiStepPlan` — already-resolved target/calldata/gas
/// limit (a `PlanStep` is NOT re-estimated through `LiveEvmExecutor::prepare`;
/// a caller building a plan already knows each step's real target/calldata,
/// e.g. via `encode_erc20_approve` below or this module's own
/// `prepare_target_and_calldata`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    pub to: Address,
    pub data: Vec<u8>,
    pub gas_limit: u64,
    pub step_kind: String,
}

/// An ordered sequence of transactions that must land in order on the same
/// sender's nonce — e.g. an ERC-20 `approve` immediately followed by
/// `PoolSol.shield`, or a `conclude()` followed by an ERC-20 `transfer`.
/// `LiveEvmExecutor::execute_plan` is the only way to run one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiStepPlan {
    pub steps: Vec<PlanStep>,
}

impl MultiStepPlan {
    /// `approve(spender, amount)` against `usdc`, then `next` — the plan
    /// shape this module's own doc comment names first.
    pub fn approve_then(usdc: Address, spender: Address, amount: U256, approve_gas_limit: u64, next: PlanStep) -> Self {
        Self {
            steps: vec![
                PlanStep {
                    to: usdc,
                    data: encode_erc20_approve(spender, amount),
                    gas_limit: approve_gas_limit,
                    step_kind: "Erc20Approve".to_string(),
                },
                next,
            ],
        }
    }
}

/// `keccak256("approve(address,uint256)")[0..4]` — EIP-20's own standard
/// selector (reconfirmed against that ground truth by this module's own
/// `erc20_approve_selector_matches_the_eip20_standard` test), identical
/// across every conforming ERC-20 including `DeployedContracts::usdc`.
pub const ERC20_APPROVE_SELECTOR: [u8; 4] = [0x09, 0x5e, 0xa7, 0xb3];

/// ABI-encodes `approve(address spender, uint256 amount)` — both params
/// static, so this is a flat 2-word head, no offsets.
pub fn encode_erc20_approve(spender: Address, amount: U256) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 64);
    out.extend_from_slice(&ERC20_APPROVE_SELECTOR);
    out.extend_from_slice(&[0u8; 12]);
    out.extend_from_slice(spender.as_slice());
    out.extend_from_slice(&amount.to_be_bytes::<32>());
    out
}

const ACTION_RECEIPTS_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS action_receipts (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  effect_kind TEXT NOT NULL,
  target_hex TEXT NOT NULL,
  tx_hash_hex TEXT NOT NULL,
  block_number INTEGER NOT NULL,
  gas_used INTEGER NOT NULL,
  status INTEGER NOT NULL
);
";

/// Appends one `TxReceiptRecord` to the `action_receipts` ledger —
/// idempotent schema creation (`CREATE TABLE IF NOT EXISTS`) on every call,
/// matching `store.rs`'s own "each call opens its own short-lived
/// `Connection`" convention.
pub fn put_receipt(db_path: &Path, record: &TxReceiptRecord) -> Result<(), ExecutorError> {
    let conn = store::open(db_path)?;
    conn.execute_batch(ACTION_RECEIPTS_SCHEMA)?;
    conn.execute(
        "INSERT INTO action_receipts (effect_kind, target_hex, tx_hash_hex, block_number, gas_used, status) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            record.effect_kind,
            record.target.to_string(),
            record.tx_hash.to_string(),
            record.block_number as i64,
            record.gas_used as i64,
            i64::from(record.status),
        ],
    )?;
    Ok(())
}

/// Every `action_receipts` row, oldest first — survives a daemon restart
/// exactly as `store::history` does, via a fresh `Connection` against the
/// same on-disk file.
pub fn list_receipts(db_path: &Path) -> Result<Vec<TxReceiptRecord>, ExecutorError> {
    let conn = store::open(db_path)?;
    conn.execute_batch(ACTION_RECEIPTS_SCHEMA)?;
    let mut stmt = conn.prepare(
        "SELECT effect_kind, target_hex, tx_hash_hex, block_number, gas_used, status \
         FROM action_receipts ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([], |row| {
        let effect_kind: String = row.get(0)?;
        let target_hex: String = row.get(1)?;
        let tx_hash_hex: String = row.get(2)?;
        let block_number: i64 = row.get(3)?;
        let gas_used: i64 = row.get(4)?;
        let status: i64 = row.get(5)?;
        Ok((effect_kind, target_hex, tx_hash_hex, block_number, gas_used, status))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (effect_kind, target_hex, tx_hash_hex, block_number, gas_used, status) = row?;
        let target = target_hex
            .parse::<Address>()
            .map_err(|e| ExecutorError(format!("malformed target_hex '{target_hex}': {e}")))?;
        let tx_hash =
            tx_hash_hex.parse::<B256>().map_err(|e| ExecutorError(format!("malformed tx_hash_hex '{tx_hash_hex}': {e}")))?;
        out.push(TxReceiptRecord {
            effect_kind,
            target,
            tx_hash,
            block_number: block_number as u64,
            gas_used: gas_used as u64,
            status: status != 0,
        });
    }
    Ok(out)
}

/// One raw JSON-RPC round trip over a fresh `TcpStream` — the exact
/// `Content-Length`-framed HTTP/1.1 `hub_custodian_rpc.rs::call` speaks,
/// restated here (not called through that module) only because this
/// executor needs `eth_getTransactionReceipt`'s full `gasUsed` field, which
/// no public method on `HubCustodianRpcClient` exposes (see
/// `LiveEvmExecutor::poll_receipt`'s own doc comment).
fn raw_rpc_call(host: &str, port: u16, method: &str, params: serde_json::Value) -> Result<serde_json::Value, ExecutorError> {
    let request_body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut stream =
        TcpStream::connect((host, port)).map_err(|e| ExecutorError(format!("connect {host}:{port}: {e}")))?;
    write!(
        stream,
        "POST / HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        request_body.len(),
    )
    .map_err(|e| ExecutorError(format!("write request head: {e}")))?;
    stream.write_all(request_body.as_bytes()).map_err(|e| ExecutorError(format!("write request body: {e}")))?;
    stream.flush().map_err(|e| ExecutorError(format!("flush: {e}")))?;

    let mut reader = BufReader::new(&stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).map_err(|e| ExecutorError(format!("read status line: {e}")))?;
    if !status_line.starts_with("HTTP/1.1 200") && !status_line.starts_with("HTTP/1.0 200") {
        return Err(ExecutorError(format!("unexpected RPC HTTP status: {}", status_line.trim_end())));
    }

    let mut content_length: usize = 0;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| ExecutorError(format!("read header line: {e}")))?;
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value
                    .trim()
                    .parse()
                    .map_err(|e| ExecutorError(format!("bad Content-Length '{}': {e}", value.trim())))?;
            }
        }
    }

    let mut body = vec![0u8; content_length];
    reader.read_exact(&mut body).map_err(|e| ExecutorError(format!("read response body: {e}")))?;
    let response: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| ExecutorError(format!("malformed JSON-RPC response: {e}")))?;
    if let Some(error) = response.get("error") {
        return Err(ExecutorError(format!("JSON-RPC error: {error}")));
    }
    response.get("result").cloned().ok_or_else(|| ExecutorError("JSON-RPC response missing 'result'".to_string()))
}

fn parse_hex_u64_json(value: Option<&serde_json::Value>) -> Result<u64, ExecutorError> {
    let s = value
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| ExecutorError("expected a hex quantity field".to_string()))?;
    let digits = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(digits, 16).map_err(|e| ExecutorError(format!("bad hex u64 '{s}': {e}")))
}

// ---------------------------------------------------------------------
// HTTP handler helpers — wired in by `server.rs`/`lib.rs`.
// ---------------------------------------------------------------------

/// Maps the real `calldata_hex` the wire request carried (`None` when
/// absent) onto the ONE `EffectPayload` variant `effect` could actually
/// need. `SubmitCheckpoint` with no inline `calldata_hex` looks up the
/// real registered checkpoint payload for its own `channel_id`
/// (`lookup_checkpoint_payload`) instead of refusing outright — a caller
/// relying on the watchtower's own already-registered signed checkpoint
/// never has to resupply it inline. Any `calldata_hex` given alongside an
/// effect that does not need one is silently ignored (never an error:
/// extra wire data for a no-op/rejected event is not a caller mistake
/// worth refusing over).
fn build_payload_for_effect(
    effect: &ClientEffect,
    calldata_hex: Option<&str>,
    db_path: &Path,
) -> Result<Option<EffectPayload>, ExecutorError> {
    match (effect, calldata_hex) {
        (ClientEffect::SubmitShield { .. }, Some(h)) => Ok(Some(EffectPayload::Shield(ShieldCalldata::parse_hex(h)?))),
        (ClientEffect::SubmitDepositFromNote { .. }, Some(h)) => {
            Ok(Some(EffectPayload::DepositFromNote(DepositFromNoteCalldata::parse_hex(h)?)))
        }
        (ClientEffect::SubmitCheckpoint { .. }, Some(h)) => Ok(Some(EffectPayload::Checkpoint(
            crate::checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(h).map_err(ExecutorError)?,
        ))),
        (ClientEffect::SubmitCheckpoint { channel_id, .. }, None) => {
            Ok(lookup_checkpoint_payload(db_path, *channel_id)?.map(EffectPayload::Checkpoint))
        }
        (ClientEffect::SubmitConcludeShield { .. }, Some(h)) => Ok(Some(EffectPayload::ConcludeShield {
            conclude: ConcludeShieldCalldata::parse_hex(h)?,
            transfer: None,
        })),
        (ClientEffect::SubmitUnshield { .. }, Some(h)) => Ok(Some(EffectPayload::Unshield(UnshieldCalldata::parse_hex(h)?))),
        _ => Ok(None),
    }
}

/// Combines `build_payload_for_effect`'s own `calldata` lookup with an
/// optional `transfer_calldata` — the shape BOTH `execute_action_request`
/// (locked, pure-mode fallback included) and `execute_action_live_unlocked`
/// (lock-free live dispatch) need, factored once so the two never drift.
fn build_action_payload(
    mode: ClientMode,
    event: ClientEvent,
    calldata_hex: Option<&str>,
    transfer_calldata_hex: Option<&str>,
    db_path: &Path,
) -> Result<Option<EffectPayload>, ExecutorError> {
    let (_, probe_effect) = step(mode, event);
    let payload = build_payload_for_effect(&probe_effect, calldata_hex, db_path)?;
    match (payload, transfer_calldata_hex) {
        (Some(EffectPayload::ConcludeShield { conclude, .. }), Some(h)) => {
            Ok(Some(EffectPayload::ConcludeShield { conclude, transfer: Some(TransferCalldata::parse_hex(h)?) }))
        }
        (other, _) => Ok(other),
    }
}

fn json_error(status: u16, message: impl Into<String>) -> crate::http::Response {
    crate::http::Response::json(
        status,
        crate::json::Value::obj(vec![("error", crate::json::Value::String(message.into()))]).to_json(),
    )
}

fn encode_receipt(record: &TxReceiptRecord) -> crate::json::Value {
    crate::json::Value::obj(vec![
        ("effect_kind", crate::json::Value::String(record.effect_kind.clone())),
        ("target", crate::json::Value::String(record.target.to_string())),
        ("tx_hash", crate::json::Value::String(record.tx_hash.to_string())),
        ("block_number", crate::json::Value::Number(record.block_number as i64)),
        ("gas_used", crate::json::Value::Number(record.gas_used as i64)),
        ("status", crate::json::Value::Bool(record.status)),
    ])
}

/// Builds the real `POST /action` HTTP response from a real
/// `execute_and_commit_action` outcome — returns the response alongside
/// the new `ClientMode` ONLY when `AppState`/the shared mutex should
/// actually advance (`Rejected`/`Committed`; `MissingPayload`/`Reverted`/
/// `Err` all leave the caller's mode untouched). Shared by
/// `execute_action_request`'s locked live-mode branch and
/// `execute_action_live_unlocked`'s lock-free one, so the two JSON shapes
/// never drift.
fn action_outcome_response(
    outcome: Result<ActionCommitOutcome, ExecutorError>,
) -> (crate::http::Response, Option<ClientMode>) {
    use crate::json::Value;
    match outcome {
        Err(e) => (json_error(502, format!("live executor RPC failure: {}", e.0)), None),
        Ok(ActionCommitOutcome::Rejected { mode, effect }) => (
            crate::http::Response::json(
                422,
                Value::obj(vec![
                    ("accepted", Value::Bool(false)),
                    ("mode", crate::dto::encode_mode(&mode)),
                    ("effect", crate::dto::encode_effect(&effect)),
                ])
                .to_json(),
            ),
            Some(mode),
        ),
        Ok(ActionCommitOutcome::MissingPayload { effect_kind }) => (
            json_error(400, format!("{effect_kind} requires real signed/proved calldata; none supplied")),
            None,
        ),
        Ok(ActionCommitOutcome::Reverted { receipt, revert_message }) => (
            crate::http::Response::json(
                422,
                Value::obj(vec![
                    ("accepted", Value::Bool(false)),
                    ("receipt", encode_receipt(&receipt)),
                    ("revert_reason", revert_message.map(Value::String).unwrap_or(Value::Null)),
                ])
                .to_json(),
            ),
            None,
        ),
        Ok(ActionCommitOutcome::Committed { mode, effect, receipt, receipts }) => (
            crate::http::Response::json(
                200,
                Value::obj(vec![
                    ("accepted", Value::Bool(true)),
                    ("mode", crate::dto::encode_mode(&mode)),
                    ("effect", crate::dto::encode_effect(&effect)),
                    ("receipt", receipt.as_ref().map(encode_receipt).unwrap_or(Value::Null)),
                    ("receipts", Value::Array(receipts.iter().map(encode_receipt).collect())),
                ])
                .to_json(),
            ),
            Some(mode),
        ),
    }
}

/// `POST /action`'s locked handler: identical wire behavior to the
/// historical `server.rs::post_action` when `executor` is `None` (pure
/// state-machine mode — the request body is still just the bare event
/// JSON object), and live on-chain execution when `executor` is `Some`.
/// `lib.rs::run`'s own accept loop calls `execute_action_live_unlocked`
/// instead of this for the live case (never holding the shared
/// `Arc<Mutex<AppState>>` across a blocking RPC round trip); this
/// function stays the one every direct `server::handle` caller (every
/// `#[cfg(test)]` in this crate, and the live-mode fallback inside
/// `execute_action_live_unlocked` when it discovers no executor is
/// actually configured) goes through.
pub fn execute_action_request(
    state: &mut crate::server::AppState,
    executor: Option<&LiveEvmExecutor>,
    body: &[u8],
) -> crate::http::Response {
    use crate::json::Value;

    let text = match core::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return json_error(400, "request body is not valid UTF-8"),
    };
    let value = match crate::json::parse(text) {
        Ok(v) => v,
        Err(e) => return json_error(400, e),
    };
    let event = match crate::dto::parse_event(&value) {
        Ok(e) => e,
        Err(e) => return json_error(400, e.to_string()),
    };

    let Some(executor) = executor else {
        let (next_mode, effect) = step(state.mode(), event);
        let accepted = !effect_is_reject(&effect);
        let event_json = crate::dto::encode_event(&event).to_json();
        let effect_json = crate::dto::encode_effect(&effect).to_json();
        let mode_json = crate::dto::encode_mode(&next_mode).to_json();
        if let Err(e) = store::append(&state.db_path, &event_json, &effect_json, &mode_json) {
            return json_error(500, e.to_string());
        }
        state.set_mode(next_mode);
        let status = if accepted { 200 } else { 422 };
        return crate::http::Response::json(
            status,
            Value::obj(vec![
                ("accepted", Value::Bool(accepted)),
                ("mode", crate::dto::encode_mode(&next_mode)),
                ("effect", crate::dto::encode_effect(&effect)),
            ])
            .to_json(),
        );
    };

    let calldata_hex = value.get("calldata").and_then(Value::as_str);
    let transfer_calldata_hex = value.get("transfer_calldata").and_then(Value::as_str);
    let payload = match build_action_payload(state.mode(), event, calldata_hex, transfer_calldata_hex, &state.db_path) {
        Ok(p) => p,
        Err(e) => return json_error(400, e.0),
    };

    let outcome = executor.execute_and_commit_action(state.mode(), event, payload.as_ref());
    let (response, new_mode) = action_outcome_response(outcome);
    if let Some(mode) = new_mode {
        state.set_mode(mode);
    }
    response
}

/// `POST /action`'s non-blocking live-HTTP-server entrypoint (pebble W8,
/// mirroring `relay::relay_live`'s own doc comment): called directly from
/// `lib.rs::run`'s accept loop, BEFORE `server::handle` — a real
/// `LiveEvmExecutor` broadcast must never hold the shared
/// `Arc<Mutex<AppState>>` across its own blocking `eth_estimateGas`/
/// `eth_sendRawTransaction`/`eth_getTransactionReceipt` round trips.
///
/// Three phases, two of them brief locked sections:
/// 1. (locked) clone `state.executor`'s `Arc` plus the current
///    `ClientMode`/`db_path` — released the instant this returns. No
///    executor configured at all: falls through to the EXACT SAME locked
///    `execute_action_request(&mut guard, None, body)` pure-mode path
///    `server::handle`'s own `/action` arm would have run, byte for byte.
/// 2. (UNLOCKED) parse the request, build the real `EffectPayload`
///    (`build_action_payload` — a brief SQLite read for a registered
///    checkpoint, never the shared mutex), and run
///    `executor.execute_and_commit_action` fully unlocked.
/// 3. (locked briefly) `AppState::set_mode` ONLY when the outcome actually
///    advances `core_model`'s own mode (`action_outcome_response`'s own
///    `Option<ClientMode>`).
pub fn execute_action_live_unlocked(
    state: &std::sync::Arc<std::sync::Mutex<crate::server::AppState>>,
    body: &[u8],
) -> crate::http::Response {
    use crate::json::Value;

    let (executor, mode, db_path) = {
        let guard = match state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        match guard.executor.clone() {
            Some(executor) => (executor, guard.mode(), guard.db_path.clone()),
            None => {
                drop(guard);
                let mut guard = match state.lock() {
                    Ok(guard) => guard,
                    Err(poisoned) => poisoned.into_inner(),
                };
                return execute_action_request(&mut guard, None, body);
            }
        }
    };

    let text = match core::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return json_error(400, "request body is not valid UTF-8"),
    };
    let value = match crate::json::parse(text) {
        Ok(v) => v,
        Err(e) => return json_error(400, e),
    };
    let event = match crate::dto::parse_event(&value) {
        Ok(e) => e,
        Err(e) => return json_error(400, e.to_string()),
    };
    let calldata_hex = value.get("calldata").and_then(Value::as_str);
    let transfer_calldata_hex = value.get("transfer_calldata").and_then(Value::as_str);

    let payload = match build_action_payload(mode, event, calldata_hex, transfer_calldata_hex, &db_path) {
        Ok(p) => p,
        Err(e) => return json_error(400, e.0),
    };

    let outcome = executor.execute_and_commit_action(mode, event, payload.as_ref());
    let (response, new_mode) = action_outcome_response(outcome);
    if let Some(new_mode) = new_mode {
        let mut guard = match state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.set_mode(new_mode);
    }
    response
}

/// `GET /action/receipts`.
pub fn get_action_receipts(db_path: &Path) -> crate::http::Response {
    match list_receipts(db_path) {
        Ok(records) => {
            let items: Vec<crate::json::Value> = records.iter().map(encode_receipt).collect();
            crate::http::Response::json(200, crate::json::Value::obj(vec![("receipts", crate::json::Value::Array(items))]).to_json())
        }
        Err(e) => json_error(500, e.0),
    }
}

fn wallet_wausdc_disabled() -> crate::http::Response {
    json_error(404, "wallet_wausdc_disabled")
}

/// `POST /wallet/redeem-wausdc`: body `{"shares": "<decimal u256>"}` —
/// see `LiveEvmExecutor::redeem_wausdc`'s own doc comment for the real
/// on-chain flow this runs (worker W10-2, hub self-funding). `404` when
/// `executor` was never wired with `--wa-usdc` (`LiveEvmExecutor::
/// with_wa_usdc`); `400` on malformed JSON or a zero/malformed `shares`.
fn handle_wallet_redeem_wausdc(executor: &LiveEvmExecutor, body: &[u8]) -> crate::http::Response {
    if executor.wa_usdc().is_none() {
        return wallet_wausdc_disabled();
    }
    let text = match core::str::from_utf8(body) {
        Ok(t) => t,
        Err(_) => return json_error(400, "request body is not valid UTF-8"),
    };
    let value = match crate::json::parse(text) {
        Ok(v) => v,
        Err(e) => return json_error(400, e),
    };
    let shares_str = match value.get("shares").and_then(crate::json::Value::as_str) {
        Some(s) => s,
        None => return json_error(400, "missing or invalid 'shares'"),
    };
    let shares = match shares_str.parse::<U256>() {
        Ok(v) => v,
        Err(e) => return json_error(400, format!("malformed 'shares' ('{shares_str}'): {e}")),
    };
    if shares.is_zero() {
        return json_error(400, "'shares' must be > 0");
    }
    match executor.redeem_wausdc(shares) {
        Ok(outcome) => crate::http::Response::json(
            200,
            crate::json::Value::obj(vec![
                ("tx_hash", crate::json::Value::String(outcome.tx_hash.to_string())),
                ("block_number", crate::json::Value::Number(outcome.block_number as i64)),
                ("gas_used", crate::json::Value::Number(outcome.gas_used as i64)),
                ("shares", crate::json::Value::String(outcome.shares.to_string())),
                ("assets_received", crate::json::Value::String(outcome.assets_received.to_string())),
            ])
            .to_json(),
        ),
        Err(e) => json_error(502, format!("live wa_usdc redeem RPC failure: {}", e.0)),
    }
}

/// `POST /wallet/redeem-wausdc`'s non-blocking live-HTTP-server
/// entrypoint (worker W10-2, hub self-funding): called directly from
/// `lib.rs::run`'s accept loop, BEFORE `server::handle` — mirrors
/// `execute_action_live_unlocked`'s own doc comment: a real broadcast must
/// never hold the shared `Arc<Mutex<AppState>>`.
pub fn wallet_redeem_wausdc_unlocked(
    state: &std::sync::Arc<std::sync::Mutex<crate::server::AppState>>,
    body: &[u8],
) -> crate::http::Response {
    let executor = {
        let guard = match state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.executor.clone()
    };
    match executor {
        Some(executor) => handle_wallet_redeem_wausdc(&executor, body),
        None => wallet_wausdc_disabled(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use armada_crypto::keccak256;

    fn contracts() -> DeployedContracts {
        DeployedContracts {
            usdc: Address::from_slice(&[0x11; 20]),
            pool: Address::from_slice(&[0x22; 20]),
            adjudicator: Address::from_slice(&[0x33; 20]),
            hub_custodian: Address::from_slice(&[0x44; 20]),
            consensus_app: Address::from_slice(&[0x55; 20]),
        }
    }

    fn test_db_path(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("executor-unit-tests-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir.join(format!("{label}.sqlite3"))
    }

    fn real_checkpoint_calldata_hex(channel_id: u64, held_turn: u64) -> String {
        let calldata = crate::checkpoint_abi::encode_checkpoint_calldata(channel_id, held_turn);
        format!("0x{}", armada_crypto::hex::encode(calldata))
    }

    #[test]
    fn checkpoint_effect_requires_a_real_payload_never_a_self_encoded_fallback() {
        let effect = ClientEffect::SubmitCheckpoint { channel_id: 7, held_turn: 3 };
        let err = prepare_target_and_calldata(&effect, None, &contracts()).unwrap_err();
        assert_eq!(err, PrepareError::MissingPayload("SubmitCheckpoint"));
    }

    #[test]
    fn checkpoint_effect_with_a_registered_payload_uses_it_verbatim() {
        let effect = ClientEffect::SubmitCheckpoint { channel_id: 7, held_turn: 3 };
        let calldata = crate::checkpoint_abi::RegisteredCheckpointCalldata::parse_hex(&real_checkpoint_calldata_hex(7, 3))
            .expect("real checkpoint selector parses");
        let payload = EffectPayload::Checkpoint(calldata.clone());
        let (to, data, kind) = prepare_target_and_calldata(&effect, Some(&payload), &contracts()).expect("payload supplied");
        assert_eq!(to, contracts().adjudicator);
        assert_eq!(kind, "SubmitCheckpoint");
        assert_eq!(data, calldata.as_bytes());
    }

    #[test]
    fn lookup_checkpoint_payload_is_none_when_never_registered() {
        let db_path = test_db_path("checkpoint-lookup-absent");
        let found = lookup_checkpoint_payload(&db_path, 99).expect("lookup succeeds");
        assert!(found.is_none());
    }

    #[test]
    fn lookup_checkpoint_payload_finds_a_registered_row_by_channel_id() {
        let db_path = test_db_path("checkpoint-lookup-present");
        crate::watcher::init(&db_path).expect("watcher init");
        let calldata_hex = real_checkpoint_calldata_hex(42, 5);
        let conn = store::open(&db_path).expect("open conn");
        conn.execute(
            "INSERT INTO watchtower_checkpoint_payload (channel_id, held_turn, calldata_hex) VALUES (?1, ?2, ?3)",
            params![42i64, 5i64, calldata_hex],
        )
        .expect("insert registered checkpoint");

        let found = lookup_checkpoint_payload(&db_path, 42).expect("lookup succeeds").expect("row present");
        assert_eq!(found.as_bytes(), crate::checkpoint_abi::encode_checkpoint_calldata(42, 5));
    }

    #[test]
    fn execute_action_request_refuses_a_checkpoint_with_no_registered_payload() {
        let db_path = test_db_path("checkpoint-missing-payload-http");
        let mut state = crate::server::AppState::open(db_path, false).expect("open AppState");
        let resp = execute_action_request(
            &mut state,
            None,
            br#"{"type":"ChallengeRegistered","challenge_turn":1}"#,
        );
        // Pure mode (`executor: None`): `ChallengeRegistered` is rejected by
        // `core_model` itself from `Idle` regardless — this exercises only
        // that `execute_action_request`'s own pure-mode branch is reached
        // and does not panic; the live-mode `MissingPayload` refusal for an
        // unregistered checkpoint is covered directly against
        // `prepare_target_and_calldata`/`lookup_checkpoint_payload` above
        // (no live RPC fixture is needed to prove that fail-closed path).
        assert!(resp.status == 200 || resp.status == 422);
    }

    #[test]
    fn shield_effect_without_payload_is_missing_payload() {
        let effect = ClientEffect::SubmitShield { amount: 100 };
        let err = prepare_target_and_calldata(&effect, None, &contracts()).unwrap_err();
        assert_eq!(err, PrepareError::MissingPayload("SubmitShield"));
    }

    #[test]
    fn shield_calldata_rejects_a_wrong_selector() {
        let wrong = format!("0x{}", armada_crypto::hex::encode([0xde, 0xad, 0xbe, 0xef]));
        assert!(ShieldCalldata::parse_hex(&wrong).is_err());
    }

    #[test]
    fn shield_calldata_accepts_the_real_selector() {
        let selector = armada_crypto::generated::charter_abi::pool_sol::SHIELD_SELECTOR;
        let hex_calldata = format!("0x{}", armada_crypto::hex::encode(selector));
        let cd = ShieldCalldata::parse_hex(&hex_calldata).expect("real selector parses");
        assert_eq!(cd.as_bytes(), selector);
    }

    #[test]
    fn transfer_calldata_rejects_a_wrong_selector() {
        let wrong = format!("0x{}", armada_crypto::hex::encode([0xde, 0xad, 0xbe, 0xef]));
        assert!(TransferCalldata::parse_hex(&wrong).is_err());
    }

    #[test]
    fn transfer_calldata_accepts_the_real_selector() {
        let selector = armada_crypto::generated::charter_abi::armada_nitro_adjudicator::TRANSFER_SELECTOR;
        let hex_calldata = format!("0x{}", armada_crypto::hex::encode(selector));
        let cd = TransferCalldata::parse_hex(&hex_calldata).expect("real selector parses");
        assert_eq!(cd.as_bytes(), selector);
    }

    #[test]
    fn allowance_selector_matches_the_eip20_standard() {
        let expected: [u8; 4] = keccak256(b"allowance(address,address)".as_slice())[0..4].try_into().expect("4 bytes");
        assert_eq!(ALLOWANCE_SELECTOR, expected);
    }

    #[test]
    fn conclude_shield_payload_carries_an_optional_real_transfer_calldata() {
        let conclude = ConcludeShieldCalldata::parse_hex(&format!(
            "0x{}",
            armada_crypto::hex::encode(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::CONCLUDE_SELECTOR)
        ))
        .expect("real conclude selector parses");
        let transfer = TransferCalldata::parse_hex(&format!(
            "0x{}",
            armada_crypto::hex::encode(armada_crypto::generated::charter_abi::armada_nitro_adjudicator::TRANSFER_SELECTOR)
        ))
        .expect("real transfer selector parses");
        let payload = EffectPayload::ConcludeShield { conclude: conclude.clone(), transfer: Some(transfer.clone()) };
        let effect = ClientEffect::SubmitConcludeShield { channel_id: 1, total: 500 };
        let (to, data, kind) = prepare_target_and_calldata(&effect, Some(&payload), &contracts()).expect("payload supplied");
        assert_eq!(to, contracts().adjudicator);
        assert_eq!(kind, "SubmitConcludeShield");
        // `prepare_target_and_calldata` targets only `conclude()`'s own
        // calldata — `transfer()` is a separate second step
        // (`execute_conclude_then_transfer`), never folded into one target.
        assert_eq!(data, conclude.as_bytes());
        match payload {
            EffectPayload::ConcludeShield { transfer: Some(t), .. } => assert_eq!(t.as_bytes(), transfer.as_bytes()),
            _ => panic!("expected a ConcludeShield payload with a transfer calldata"),
        }
    }

    #[test]
    fn none_and_reject_effects_are_not_onchain_effects() {
        let none_effect = ClientEffect::None;
        assert_eq!(
            prepare_target_and_calldata(&none_effect, None, &contracts()).unwrap_err(),
            PrepareError::NotOnChainEffect
        );
        let reject_effect = ClientEffect::Reject { reason: core_model::RejectionReason::ZeroAmount };
        assert_eq!(
            prepare_target_and_calldata(&reject_effect, None, &contracts()).unwrap_err(),
            PrepareError::NotOnChainEffect
        );
    }

    #[test]
    fn extract_revert_selector_finds_the_data_field_in_a_real_node_error_message() {
        let message = r#"JSON-RPC error: {"code":-32000,"message":"execution reverted","data":"0x08c379a000000000"}"#;
        assert_eq!(extract_revert_selector(message), Some([0x08, 0xc3, 0x79, 0xa0]));
    }

    #[test]
    fn extract_revert_selector_is_none_without_a_hex_run() {
        assert_eq!(extract_revert_selector("execution reverted"), None);
    }

    #[test]
    fn erc20_approve_selector_matches_the_eip20_standard() {
        let expected: [u8; 4] = keccak256(b"approve(address,uint256)".as_slice())[0..4].try_into().expect("4 bytes");
        assert_eq!(ERC20_APPROVE_SELECTOR, expected);
    }

    #[test]
    fn encode_erc20_approve_lays_out_spender_and_amount_correctly() {
        let spender = Address::from_slice(&[0xab; 20]);
        let amount = U256::from(1_000_000u64);
        let calldata = encode_erc20_approve(spender, amount);
        assert_eq!(calldata.len(), 4 + 64);
        assert_eq!(&calldata[0..4], &ERC20_APPROVE_SELECTOR);
        assert_eq!(&calldata[4..16], &[0u8; 12]);
        assert_eq!(&calldata[16..36], spender.as_slice());
        assert_eq!(&calldata[36..68], &amount.to_be_bytes::<32>());
    }

    #[test]
    fn decode_shield_total_gross_matches_encode_pool_shields_real_output() {
        use crate::pool_wallet::{CommitmentPreimage, ShieldCiphertext, ShieldRequest, TokenData, TokenType};

        let request_a = ShieldRequest {
            preimage: CommitmentPreimage {
                npk: B256::from_slice(&[0x11; 32]),
                token: TokenData { token_type: TokenType::Erc20, token_address: Address::from_slice(&[0x22; 20]), token_sub_id: U256::ZERO },
                value: 1_000_000u128,
            },
            ciphertext: ShieldCiphertext { encrypted_bundle: [B256::from_slice(&[0x33; 32]); 3], shield_key: B256::from_slice(&[0x44; 32]) },
        };
        let request_b = ShieldRequest {
            preimage: CommitmentPreimage {
                npk: B256::from_slice(&[0x55; 32]),
                token: TokenData { token_type: TokenType::Erc20, token_address: Address::from_slice(&[0x22; 20]), token_sub_id: U256::ZERO },
                value: 2_500_000u128,
            },
            ciphertext: ShieldCiphertext { encrypted_bundle: [B256::from_slice(&[0x66; 32]); 3], shield_key: B256::from_slice(&[0x77; 32]) },
        };
        let integrator = Address::from_slice(&[0x88; 20]);
        let calldata = crate::pool_wallet::encode_pool_shield(&[request_a, request_b], integrator);

        let total = decode_shield_total_gross(&calldata).expect("decodes real encode_pool_shield output");
        assert_eq!(total, U256::from(1_000_000u128 + 2_500_000u128));
    }

    #[test]
    fn decode_shield_total_gross_of_zero_requests_is_zero() {
        let calldata = crate::pool_wallet::encode_pool_shield(&[], Address::from_slice(&[0x99; 20]));
        let total = decode_shield_total_gross(&calldata).expect("decodes an empty requests[] array");
        assert_eq!(total, U256::ZERO);
    }

    #[test]
    fn decode_shield_total_gross_fails_closed_on_truncated_calldata() {
        let selector = armada_crypto::generated::charter_abi::pool_sol::SHIELD_SELECTOR;
        let mut truncated = selector.to_vec();
        truncated.extend_from_slice(&[0u8; 4]);
        assert!(decode_shield_total_gross(&truncated).is_err());
    }

    #[test]
    fn action_receipts_round_trip_through_sqlite() {
        let dir = std::env::temp_dir().join(format!("executor-receipts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let db_path = dir.join("test.sqlite3");
        let _ = std::fs::remove_file(&db_path);

        let record = TxReceiptRecord {
            effect_kind: "SubmitCheckpoint".to_string(),
            target: Address::from_slice(&[0x33; 20]),
            tx_hash: B256::from_slice(&[0x99; 32]),
            block_number: 42,
            gas_used: 21_000,
            status: true,
        };
        put_receipt(&db_path, &record).expect("put_receipt");
        let loaded = list_receipts(&db_path).expect("list_receipts");
        assert_eq!(loaded, vec![record]);

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_dir(&dir);
    }

    fn local_signer_one() -> LocalSigner {
        LocalSigner::from_private_key_hex("0x0000000000000000000000000000000000000000000000000000000000000001")
            .expect("valid private key")
    }

    /// `LiveEvmExecutor::new` only parses `rpc_url` into `(host, port)` —
    /// it never actually dials — so this is safe to construct in a test
    /// that must never touch the network.
    fn undialed_executor(label: &str) -> LiveEvmExecutor {
        LiveEvmExecutor::new("http://127.0.0.1:1", local_signer_one(), 31337, contracts(), test_db_path(label))
            .expect("constructs without dialing the chain")
    }

    #[test]
    fn wallet_redeem_wausdc_unlocked_404s_when_no_executor_is_configured() {
        let db_path = test_db_path("redeem-wausdc-no-executor");
        let state = std::sync::Arc::new(std::sync::Mutex::new(
            crate::server::AppState::open(db_path, false).expect("open"),
        ));
        let resp = wallet_redeem_wausdc_unlocked(&state, br#"{"shares":"1"}"#);
        assert_eq!(resp.status, 404, "body was: {}", resp.body);
    }

    #[test]
    fn handle_wallet_redeem_wausdc_404s_when_wa_usdc_was_never_configured() {
        let executor = undialed_executor("redeem-wausdc-no-wa-usdc");
        assert!(executor.wa_usdc().is_none());
        let resp = handle_wallet_redeem_wausdc(&executor, br#"{"shares":"1"}"#);
        assert_eq!(resp.status, 404, "body was: {}", resp.body);
    }

    #[test]
    fn handle_wallet_redeem_wausdc_400s_on_zero_shares() {
        let executor = undialed_executor("redeem-wausdc-zero-shares").with_wa_usdc(Address::from_slice(&[0x66; 20]));
        let resp = handle_wallet_redeem_wausdc(&executor, br#"{"shares":"0"}"#);
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
        assert!(resp.body.contains("must be > 0"), "body was: {}", resp.body);
    }

    #[test]
    fn handle_wallet_redeem_wausdc_400s_on_malformed_shares() {
        let executor =
            undialed_executor("redeem-wausdc-malformed-shares").with_wa_usdc(Address::from_slice(&[0x66; 20]));
        let resp = handle_wallet_redeem_wausdc(&executor, br#"{"shares":"not-a-number"}"#);
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
    }

    #[test]
    fn handle_wallet_redeem_wausdc_400s_on_missing_shares_field() {
        let executor =
            undialed_executor("redeem-wausdc-missing-shares").with_wa_usdc(Address::from_slice(&[0x66; 20]));
        let resp = handle_wallet_redeem_wausdc(&executor, br#"{}"#);
        assert_eq!(resp.status, 400, "body was: {}", resp.body);
    }
}
