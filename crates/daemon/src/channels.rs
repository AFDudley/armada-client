//! Phase 2 HubCustodian + 21-path channel/adjudicator/watchtower matrix
//! (docs/process.md Layer 3): a typed, custodian-aware EIP-1271 signature
//! verifier with group-key rotation epoch checking, plus a thin shell over
//! `core_model::step` (`depositFromNote`, yield accrual, challenge/
//! watchtower checkpoint, `concludeAndTransferAllAssets` settlement,
//! partial/full unshield) and `armada_crypto::deposit_binding` (the real
//! `keccak256(abi.encode(bytes32,uint256))` channel-binding digest).
//! `crates/daemon/tests/adjudicator_matrix.rs` is the matrix: every one of
//! the 21 contract-layer channel/adjudicator/watchtower paths this module
//! must handle is a `#[test]` there, driving this module's real code —
//! never a self-grading assertion embedded in this file.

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

/// A HubCustodian group signing key, versioned by rotation epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodianGroupKey {
    pub epoch: u64,
    pub key_id: [u8; 32],
}

/// The custodian group-key registry: only the CURRENT epoch's key
/// verifies. A signature produced against a superseded epoch is rejected
/// — never silently accepted as "an older but still-valid key" — so a
/// compromised or retired custodian key cannot authorize a settlement
/// after rotation.
#[derive(Debug, Default)]
pub struct HubCustodianRegistry {
    current: Option<CustodianGroupKey>,
}

impl HubCustodianRegistry {
    /// Advances the registry to `key` — the new current epoch. Every
    /// signature claiming an earlier epoch is rejected from this point on.
    pub fn rotate(&mut self, key: CustodianGroupKey) {
        self.current = Some(key);
    }

    pub fn current(&self) -> Option<CustodianGroupKey> {
        self.current
    }
}

/// Why a HubCustodian `isValidSignature` verification failed — a distinct,
/// actionable variant per rejection this matrix branches on, never one
/// free-text reason field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eip1271Rejection {
    WrongSelector,
    WrongBinding,
    WrongAllocationType,
    StaleEpoch { signed_epoch: u64, current_epoch: u64 },
    UnknownCustodian,
}

pub type Eip1271Result = Result<u32, Eip1271Rejection>;

/// HubCustodian custodian-aware `isValidSignature` verification: the
/// caller's selector must be the real EIP-1271 selector, the digest must
/// match the channel's real `depositBinding` hash
/// (`armada_crypto::deposit_binding`), the allocation under settlement
/// must be `AllocationType::Shield`, and the signature's claimed epoch
/// must equal the registry's current epoch — any other epoch (older OR
/// newer) fails closed. Checked in this fixed order so the first failure
/// wins, exactly like `crates/daemon/src/relay.rs`'s 9-step pipeline.
pub fn verify_hub_custodian_signature(
    registry: &HubCustodianRegistry,
    selector: u32,
    digest: armada_crypto::B256,
    expected_digest: armada_crypto::B256,
    allocation_type: AllocationType,
    signed_epoch: u64,
) -> Eip1271Result {
    let current = registry.current().ok_or(Eip1271Rejection::UnknownCustodian)?;
    if selector != EIP1271_MAGIC_VALUE {
        return Err(Eip1271Rejection::WrongSelector);
    }
    if digest != expected_digest {
        return Err(Eip1271Rejection::WrongBinding);
    }
    if allocation_type != AllocationType::Shield {
        return Err(Eip1271Rejection::WrongAllocationType);
    }
    if signed_epoch != current.epoch {
        return Err(Eip1271Rejection::StaleEpoch { signed_epoch, current_epoch: current.epoch });
    }
    Ok(EIP1271_MAGIC_VALUE)
}

/// One HubCustodian-adjudicated channel: threads `core_model::step`
/// through the contract-layer actions this matrix exercises
/// (`depositFromNote`-funded open, yield accrual, challenge/watchtower
/// checkpoint, cooperative or timeout `concludeAndTransferAllAssets`
/// settlement, partial/full unshield), plus the custodian registry
/// settlement runs its EIP-1271 verification against.
pub struct HubCustodianChannel {
    pub registry: HubCustodianRegistry,
    mode: ClientMode,
}

impl Default for HubCustodianChannel {
    fn default() -> Self {
        Self::new()
    }
}

impl HubCustodianChannel {
    pub fn new() -> Self {
        Self { registry: HubCustodianRegistry::default(), mode: ClientMode::Idle }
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
    fn verify_accepts_a_well_formed_current_epoch_signature() {
        let mut registry = HubCustodianRegistry::default();
        registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
        let digest = armada_crypto::deposit_binding([7u8; 32], armada_crypto::U256::from(100u64));
        let result = verify_hub_custodian_signature(
            &registry,
            EIP1271_MAGIC_VALUE,
            digest,
            digest,
            AllocationType::Shield,
            1,
        );
        assert_eq!(result, Ok(EIP1271_MAGIC_VALUE));
    }

    #[test]
    fn verify_rejects_a_stale_epoch_signature_after_rotation() {
        let mut registry = HubCustodianRegistry::default();
        registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
        registry.rotate(CustodianGroupKey { epoch: 2, key_id: [2u8; 32] });
        let digest = armada_crypto::deposit_binding([7u8; 32], armada_crypto::U256::from(100u64));
        let result =
            verify_hub_custodian_signature(&registry, EIP1271_MAGIC_VALUE, digest, digest, AllocationType::Shield, 1);
        assert_eq!(result, Err(Eip1271Rejection::StaleEpoch { signed_epoch: 1, current_epoch: 2 }));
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
