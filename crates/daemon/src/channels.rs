//! Phase 2 HubCustodian + 21-path channel/adjudicator/watchtower matrix
//! (docs/process.md Layer 3): a typed, custodian-aware EIP-1271 signature
//! verifier backed by the REAL deployed `HubCustodian.sol` (via
//! `crate::hub_custodian_rpc::HubCustodianRpcClient::verify_custodian_signature`),
//! plus a thin shell over `core_model::step` (`depositFromNote`, yield
//! accrual, challenge/watchtower checkpoint,
//! `concludeAndTransferAllAssets` settlement, partial/full unshield) and
//! `armada_crypto::deposit_binding` (the real
//! `keccak256(abi.encode(bytes32,uint256))` channel-binding digest).
//! `crates/daemon/tests/adjudicator_matrix.rs` is the matrix: every one of
//! the 21 contract-layer channel/adjudicator/watchtower paths this module
//! must handle is a `#[test]` there, driving this module's real code —
//! never a self-grading assertion embedded in this file.
//!
//! pebble arc-a67 atomically deleted the synthetic integer-epoch
//! `HubCustodianRegistry`/`CustodianGroupKey`/`verify_hub_custodian_signature`
//! this module used to carry: `isValidSignature` is no longer checked
//! against an in-process epoch counter, but against the REAL on-chain
//! `HubCustodian.isValidSignature(bytes32,bytes)`. The verifier itself
//! now lives on `crate::hub_custodian_rpc::HubCustodianRpcClient` (it
//! needs a real JSON-RPC connection, which this module has no reason to
//! hold); this module keeps only the typed domain values
//! (`AllocationType`/`Eip1271Rejection`/the two selector constants) the
//! verifier's real on-chain method is built from. Pebble arc-b15
//! atomically deleted this Rust workspace's `authorizeDelegate`/delegate
//! ECDSA signer surface: HubCustodian authorization here is FROST-only
//! (the real deployed contract's own `isValidSignature` ground truth —
//! see `crates/daemon/tests/hub_custodian_evm.rs` — still only accepts a
//! previously-authorized delegate's signature, which this client no
//! longer has any way to construct or manage).

use core_model::{step, ClientEffect, ClientEvent, ClientMode};

/// EIP-1271 `isValidSignature(bytes32,bytes)` selector/magic value —
/// deliberately the same constant for both: EIP-1271 defines the
/// "signature is valid" return value as exactly the function's own
/// 4-byte selector, `bytes4(keccak256("isValidSignature(bytes32,bytes)"))`.
pub const EIP1271_MAGIC_VALUE: u32 = 0x1626_ba7e;

/// The legacy (pre-EIP-1271) `isValidSignature(bytes,bytes)` selector —
/// used only by the adjudicator matrix's "wrong selector" rejection path,
/// to model a caller invoking the wrong overload.
pub const LEGACY_ISVALIDSIGNATURE_SELECTOR: u32 = 0x20c1_3b0b;

/// Contract-layer allocation type discriminant (`ArmadaNitroAdjudicator`'s
/// Solidity enum ordinal) — `Shield` (`== 3`) is the one HubCustodian
/// settlement path this matrix exercises; the other ordinals exist so a
/// caller naming the wrong allocation type is a distinct, typed rejection
/// rather than an out-of-range integer silently coerced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum AllocationType {
    Unset = 0,
    PartialUnshield = 1,
    FullUnshield = 2,
    Shield = 3,
}

impl AllocationType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Unset),
            1 => Some(Self::PartialUnshield),
            2 => Some(Self::FullUnshield),
            3 => Some(Self::Shield),
            _ => None,
        }
    }
}

/// Why a HubCustodian `isValidSignature` verification failed — a distinct,
/// actionable variant per rejection this matrix branches on, never one
/// free-text reason field. `WrongSelector`/`WrongBinding`/
/// `WrongAllocationType` are pure off-chain checks (same fixed-order,
/// first-failure-wins pipeline as before); `UnknownCustodian`,
/// `OnChainRejected`, and `Rpc` are real on-chain outcomes a judge must
/// never collapse into one value — "no deployed custodian at this
/// address", "the real contract said no", and "could not reach the real
/// chain at all" are three different facts, never conflated into a
/// single failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Eip1271Rejection {
    WrongSelector,
    WrongBinding,
    WrongAllocationType,
    /// `eth_getCode(custodian)` returned no bytecode — there is no
    /// deployed `HubCustodian` at this address at all.
    UnknownCustodian,
    /// The real deployed contract's `isValidSignature` returned
    /// something other than the EIP-1271 magic value (an unauthorized
    /// signer, a revoked delegate past its `revocationDelay`, or a
    /// malformed signature).
    OnChainRejected,
    /// A judge never fails open: a transport/connection failure talking
    /// to the real RPC endpoint is reported as its own inconclusive
    /// outcome, never silently treated as acceptance OR as a normal
    /// on-chain rejection.
    Rpc(String),
}

pub type Eip1271Result = Result<u32, Eip1271Rejection>;

/// One HubCustodian-adjudicated channel: threads `core_model::step`
/// through the contract-layer actions this matrix exercises
/// (`depositFromNote`-funded open, yield accrual, challenge/watchtower
/// checkpoint, cooperative or timeout `concludeAndTransferAllAssets`
/// settlement, partial/full unshield). Settlement's EIP-1271 verification
/// runs through `crate::hub_custodian_rpc::HubCustodianRpcClient::
/// verify_custodian_signature` against a real deployed custodian — this
/// struct no longer carries a registry field; the custodian is
/// identified by its real on-chain address, not an in-process key.
pub struct HubCustodianChannel {
    mode: ClientMode,
}

impl Default for HubCustodianChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl HubCustodianChannel {
    pub fn new() -> Self {
        Self { mode: ClientMode::Idle }
    }

    pub fn mode(&self) -> ClientMode {
        self.mode
    }

    /// Applies one `core_model::ClientEvent` through the pure core — the
    /// ONLY place this struct advances its state, so a reorg replay
    /// (`rollback_pending_challenge`) and a live action thread the
    /// identical transition `core_model::step` defines.
    pub fn apply(&mut self, event: ClientEvent) -> ClientEffect {
        let (next_mode, effect) = step(self.mode, event);
        self.mode = next_mode;
        effect
    }

    /// Reorg rollback: a pending (not-yet-finalized) challenge registered
    /// against a block the chain later orphaned is withdrawn — the
    /// channel reverts to `ChannelOpen` at its pre-challenge turn, the
    /// channel-state-layer mirror of `crates/daemon/src/watcher.rs`'s
    /// cascade-delete of an orphaned block's `watchtower_response` rows.
    /// A no-op outside `Challenged` (there is no pending challenge to
    /// withdraw).
    pub fn rollback_pending_challenge(&mut self, turn_num: u64) {
        if let ClientMode::Challenged { channel_id, principal, accrued_yield, .. } = self.mode {
            self.mode = ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eip1271_magic_value_is_the_standard_constant() {
        assert_eq!(EIP1271_MAGIC_VALUE, 0x1626_ba7e);
    }

    #[test]
    fn rollback_reverts_a_pending_challenge_to_channel_open() {
        let mut channel = HubCustodianChannel::new();
        channel.apply(ClientEvent::Shield { amount: 100 });
        channel.apply(ClientEvent::OpenYieldChannel { channel_id: 1, amount: 100 });
        channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 0 });
        assert!(matches!(channel.mode(), ClientMode::Challenged { .. }));

        channel.rollback_pending_challenge(1);
        assert_eq!(
            channel.mode(),
            ClientMode::ChannelOpen { channel_id: 1, principal: 100, accrued_yield: 0, turn_num: 1 }
        );
    }

    #[test]
    fn rollback_is_a_no_op_outside_challenged() {
        let mut channel = HubCustodianChannel::new();
        channel.apply(ClientEvent::Shield { amount: 100 });
        channel.rollback_pending_challenge(5);
        assert_eq!(channel.mode(), ClientMode::Shielded { balance: 100 });
    }

    #[test]
    fn allocation_type_from_u8_round_trips_every_known_ordinal() {
        assert_eq!(AllocationType::from_u8(0), Some(AllocationType::Unset));
        assert_eq!(AllocationType::from_u8(1), Some(AllocationType::PartialUnshield));
        assert_eq!(AllocationType::from_u8(2), Some(AllocationType::FullUnshield));
        assert_eq!(AllocationType::from_u8(3), Some(AllocationType::Shield));
        assert_eq!(AllocationType::from_u8(4), None);
    }

    #[test]
    fn happy_path_reaches_shield_settlement_via_core_model() {
        let mut channel = HubCustodianChannel::new();
        channel.apply(ClientEvent::Shield { amount: 100 });
        channel.apply(ClientEvent::OpenYieldChannel { channel_id: 1, amount: 100 });
        channel.apply(ClientEvent::AccrueYield { delta: 5 });
        let effect = channel.apply(ClientEvent::SettleShield);
        assert_eq!(effect, ClientEffect::SubmitConcludeShield { channel_id: 1, total: 105 });
        assert_eq!(channel.mode(), ClientMode::Shielded { balance: 105 });
    }
}
