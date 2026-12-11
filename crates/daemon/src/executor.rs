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
//! nullifier set, or a participant signature. `SubmitCheckpoint` is the
//! ONE effect whose real on-chain call (`checkpoint(FixedPart,
//! SignedVariablePart[], SignedVariablePart)`) is satisfiable from exactly
//! those fields with an otherwise-empty, real, ABI-correct envelope —
//! `checkpoint_abi::encode_checkpoint_calldata` (already in this crate)
//! does exactly that, and this module reuses it unmodified. The other
//! four effects fundamentally require data core_model does not have
//! (`shield()`/`depositFromNote()`/`transact()` all need a real Groth16
//! proof over a real commitment; nothing this daemon's pure core tracks
//! could ever synthesize one) — so for those, `EffectPayload`'s four
//! `*Calldata` newtypes hold ALREADY-BUILT, ALREADY-PROVED real calldata
//! supplied by the caller (a wallet/relayer that ran the real prover),
//! validated at construction to start with the real compiled selector for
//! the function it claims to call. A caller with no such calldata is
//! refused (`ActionCommitOutcome::MissingPayload`) — this module never
//! fabricates a stand-in.
//!
//! `execute_and_commit_action` only ever calls `store::append` (advancing
//! `core_model`'s own persisted mode/history) after a broadcast real
//! on-chain transaction's receipt reports `status == 0x1`; a `MissingPayload`
//! refusal, an RPC/transport `Err`, or a mined-but-reverted receipt all
//! leave the persisted `ClientMode` untouched — see that method's own doc
//! comment for the exact outcome/response mapping.
#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use armada_crypto::{hex, Address, B256, U256};
use core_model::{effect_is_reject, step, ClientEffect, ClientEvent, ClientMode};
use rusqlite::params;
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
/// discipline, generalized to this module's other three calldata shapes.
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

/// The real calldata/proof input for whichever `ClientEffect::Submit*`
/// variant is in play — `SubmitCheckpoint` has no variant here because it
/// self-encodes from `core_model`'s own fields (see this module's own doc
/// comment); every other `Submit*` effect requires exactly one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectPayload {
    Shield(ShieldCalldata),
    DepositFromNote(DepositFromNoteCalldata),
    ConcludeShield(ConcludeShieldCalldata),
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
        (ClientEffect::SubmitCheckpoint { channel_id, held_turn }, None) => Ok((
            contracts.adjudicator,
            crate::checkpoint_abi::encode_checkpoint_calldata(*channel_id, *held_turn),
            "SubmitCheckpoint",
        )),
        (ClientEffect::SubmitCheckpoint { .. }, Some(_)) => Err(PrepareError::MissingPayload("SubmitCheckpoint")),
        (ClientEffect::SubmitConcludeShield { .. }, Some(EffectPayload::ConcludeShield(cd))) => {
            Ok((contracts.adjudicator, cd.as_bytes().to_vec(), "SubmitConcludeShield"))
        }
        (ClientEffect::SubmitConcludeShield { .. }, _) => Err(PrepareError::MissingPayload("SubmitConcludeShield")),
        (ClientEffect::SubmitUnshield { .. }, Some(EffectPayload::Unshield(cd))) => {
            Ok((contracts.pool, cd.as_bytes().to_vec(), "SubmitUnshield"))
        }
        (ClientEffect::SubmitUnshield { .. }, _) => Err(PrepareError::MissingPayload("SubmitUnshield")),
        (ClientEffect::None, _) | (ClientEffect::Reject { .. }, _) => Err(PrepareError::NotOnChainEffect),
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
        Ok(Self { rpc, rpc_host: host.to_string(), rpc_port: port, signer, chain_id, contracts, db_path })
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

    fn prepared_tx_from(&self, to: Address, data: Vec<u8>, kind: &'static str) -> Result<PreparedTx, ExecutorError> {
        let raw_estimate = self
            .rpc
            .estimate_gas(self.signer.address, to, &data)
            .map_err(|e| ExecutorError(format!("eth_estimateGas for {kind}: {e}")))?;
        let gas_limit = raw_estimate.saturating_mul(6) / 5;
        Ok(PreparedTx { to, value: U256::ZERO, data, gas_limit, effect_kind: kind.to_string() })
    }

    /// A real, read-only `eth_call` against `prepared`'s own `to`/`data`
    /// BEFORE ever broadcasting it — never blindly burns real gas on a
    /// transaction that would revert. Surfaces the exact revert selector
    /// when the node's error message carries one (`extract_revert_selector`).
    pub fn preflight_check(&self, prepared: &PreparedTx) -> Result<(), ExecutorError> {
        self.rpc.eth_call(prepared.to, &prepared.data).map_err(|e| {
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

    fn persist_history(&self, event: &ClientEvent, effect: &ClientEffect, mode: &ClientMode) -> Result<(), ExecutorError> {
        store::append(
            &self.db_path,
            &crate::dto::encode_event(event).to_json(),
            &crate::dto::encode_effect(effect).to_json(),
            &crate::dto::encode_mode(mode).to_json(),
        )?;
        Ok(())
    }

    /// The one method that ties `core_model::step`, live on-chain
    /// execution, and SQLite persistence together, fail-closed:
    ///
    /// - The core rejects the event outright (`effect_is_reject`): persists
    ///   history/mode exactly as `server.rs::post_action` always has (a
    ///   rejection is a real, persisted fact) and returns `Rejected`.
    /// - The accepted effect is `None` (nothing to submit): persists
    ///   history/mode and returns `Committed { receipt: None }`.
    /// - The accepted effect needs a `Submit*` but `payload` is absent or
    ///   the wrong variant: returns `MissingPayload` — `AppState.mode` is
    ///   NEVER touched, nothing is persisted.
    /// - A real broadcast transaction mines with `status == 0x0` (a real
    ///   on-chain revert): the receipt IS recorded in the `action_receipts`
    ///   ledger (every executed action's outcome is a historical fact worth
    ///   keeping), but `core_model` history/mode is NOT advanced — returns
    ///   `Reverted`.
    /// - A real broadcast transaction mines with `status == 0x1`: records
    ///   the receipt, advances and persists `core_model` history/mode,
    ///   returns `Committed { receipt: Some(_) }`.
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
                Ok(ActionCommitOutcome::Committed { mode: next_mode, effect, receipt: None })
            }
            Err(PrepareError::MissingPayload(kind)) => Ok(ActionCommitOutcome::MissingPayload { effect_kind: kind }),
            Ok((to, data, kind)) => {
                let prepared = self.prepared_tx_from(to, data, kind)?;
                let receipt = self.submit_and_wait(&prepared)?;
                self.put_receipt(&receipt)?;
                if !receipt.status {
                    let revert_message = match self.rpc.eth_call(prepared.to, &prepared.data) {
                        Ok(_) => None,
                        Err(e) => Some(e.to_string()),
                    };
                    return Ok(ActionCommitOutcome::Reverted { receipt, revert_message });
                }
                self.persist_history(&event, &effect, &next_mode)?;
                Ok(ActionCommitOutcome::Committed { mode: next_mode, effect, receipt: Some(receipt) })
            }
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
    Committed { mode: ClientMode, effect: ClientEffect, receipt: Option<TxReceiptRecord> },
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
// HTTP handler helpers — ready for `server.rs` to wire in; this worker
// does not edit route dispatch itself (see this module's own doc comment).
// ---------------------------------------------------------------------

/// Maps the real `calldata_hex` the wire request carried (`None` when
/// absent) onto the ONE `EffectPayload` variant `effect` could actually
/// need — `SubmitCheckpoint` never needs one (self-encoded), and any
/// `calldata_hex` given alongside an effect that does not need one is
/// silently ignored (never an error: extra wire data for a no-op/rejected
/// event is not a caller mistake worth refusing over).
fn build_payload_for_effect(effect: &ClientEffect, calldata_hex: Option<&str>) -> Result<Option<EffectPayload>, ExecutorError> {
    match (effect, calldata_hex) {
        (ClientEffect::SubmitShield { .. }, Some(h)) => Ok(Some(EffectPayload::Shield(ShieldCalldata::parse_hex(h)?))),
        (ClientEffect::SubmitDepositFromNote { .. }, Some(h)) => {
            Ok(Some(EffectPayload::DepositFromNote(DepositFromNoteCalldata::parse_hex(h)?)))
        }
        (ClientEffect::SubmitConcludeShield { .. }, Some(h)) => {
            Ok(Some(EffectPayload::ConcludeShield(ConcludeShieldCalldata::parse_hex(h)?)))
        }
        (ClientEffect::SubmitUnshield { .. }, Some(h)) => Ok(Some(EffectPayload::Unshield(UnshieldCalldata::parse_hex(h)?))),
        _ => Ok(None),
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

/// `POST /action`'s replacement handler: identical wire behavior to
/// `server.rs::post_action` when `executor` is `None` (pure state-machine
/// mode — the request body is still just the bare event JSON object), and
/// live on-chain execution when `executor` is `Some` and the body ALSO
/// carries a `"calldata"` string field alongside the event's own fields
/// (ignored by `dto::parse_event`, read directly here) — a `Submit*` event
/// with no (or a mismatched) `calldata` refuses with `400`, never silently
/// falling back to pure mode.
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
    let (_, probe_effect) = step(state.mode(), event);
    let payload = match build_payload_for_effect(&probe_effect, calldata_hex) {
        Ok(p) => p,
        Err(e) => return json_error(400, e.0),
    };

    match executor.execute_and_commit_action(state.mode(), event, payload.as_ref()) {
        Err(e) => json_error(502, format!("live executor RPC failure: {}", e.0)),
        Ok(ActionCommitOutcome::Rejected { mode, effect }) => {
            state.set_mode(mode);
            crate::http::Response::json(
                422,
                Value::obj(vec![
                    ("accepted", Value::Bool(false)),
                    ("mode", crate::dto::encode_mode(&mode)),
                    ("effect", crate::dto::encode_effect(&effect)),
                ])
                .to_json(),
            )
        }
        Ok(ActionCommitOutcome::MissingPayload { effect_kind }) => {
            json_error(400, format!("{effect_kind} requires real signed/proved calldata; none supplied"))
        }
        Ok(ActionCommitOutcome::Reverted { receipt, revert_message }) => crate::http::Response::json(
            422,
            Value::obj(vec![
                ("accepted", Value::Bool(false)),
                ("receipt", encode_receipt(&receipt)),
                (
                    "revert_reason",
                    revert_message.map(Value::String).unwrap_or(Value::Null),
                ),
            ])
            .to_json(),
        ),
        Ok(ActionCommitOutcome::Committed { mode, effect, receipt }) => {
            state.set_mode(mode);
            crate::http::Response::json(
                200,
                Value::obj(vec![
                    ("accepted", Value::Bool(true)),
                    ("mode", crate::dto::encode_mode(&mode)),
                    ("effect", crate::dto::encode_effect(&effect)),
                    ("receipt", receipt.as_ref().map(encode_receipt).unwrap_or(Value::Null)),
                ])
                .to_json(),
            )
        }
    }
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

    #[test]
    fn checkpoint_effect_self_encodes_without_a_payload() {
        let effect = ClientEffect::SubmitCheckpoint { channel_id: 7, held_turn: 3 };
        let (to, data, kind) = prepare_target_and_calldata(&effect, None, &contracts()).expect("checkpoint needs no payload");
        assert_eq!(to, contracts().adjudicator);
        assert_eq!(kind, "SubmitCheckpoint");
        assert_eq!(data, crate::checkpoint_abi::encode_checkpoint_calldata(7, 3));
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
}
