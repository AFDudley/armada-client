//! Phase 2 (S2-0) 21-path channel/adjudicator/watchtower matrix.
//!
//! Every one of the 21 contract-layer paths this pebble's acceptance
//! criteria names is its own `#[test]` below, driving the REAL
//! `armada_daemon::channels` code (`core_model::step`,
//! `armada_crypto::deposit_binding`, the HubCustodian EIP-1271 verifier) —
//! never a self-grading assertion embedded in the production module. This
//! file is `crates/daemon`'s own crate (`armada_daemon`); `core_model` and
//! `armada_crypto` are reached directly (both are `[dependencies]` of
//! `armada-daemon`, which integration-test binaries see automatically —
//! see `tests/conformance.rs`'s own doc comment for the identical
//! `core_model` reasoning).

use armada_crypto::{deposit_binding, U256};
use armada_daemon::channels::{
    AllocationType, CustodianGroupKey, Eip1271Rejection, HubCustodianChannel, HubCustodianRegistry,
    EIP1271_MAGIC_VALUE, LEGACY_ISVALIDSIGNATURE_SELECTOR,
};
use armada_daemon::core_model::{ClientEffect, ClientEvent, ClientMode, RejectionReason};

fn channel_id(byte: u8) -> [u8; 32] {
    [byte; 32]
}

// 1. Happy-path direct shield-funded open -> yield accrual -> cooperative
// conclude/settle to SHIELD.
#[test]
fn path_01_happy_path_direct_shield_funded_open_yield_accrual_cooperative_settle() {
    let mut channel = HubCustodianChannel::new();
    assert_eq!(
        channel.apply(ClientEvent::Shield { amount: 1_000 }),
        ClientEffect::SubmitShield { amount: 1_000 }
    );
    assert_eq!(
        channel.apply(ClientEvent::OpenYieldChannel { channel_id: 1, amount: 1_000 }),
        ClientEffect::SubmitDepositFromNote { channel_id: 1, amount: 1_000 }
    );
    assert_eq!(channel.apply(ClientEvent::AccrueYield { delta: 50 }), ClientEffect::None);
    assert_eq!(
        channel.apply(ClientEvent::SettleShield),
        ClientEffect::SubmitConcludeShield { channel_id: 1, total: 1_050 }
    );
    assert_eq!(channel.mode(), ClientMode::Shielded { balance: 1_050 });
}

// 2. Stale challenge -> watchtower SubmitCheckpoint -> settle.
#[test]
fn path_02_stale_challenge_watchtower_submits_checkpoint_then_settles() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 500 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 2, amount: 500 });
    channel.apply(ClientEvent::AccrueYield { delta: 10 }); // turn_num: 1 -> 2
    let effect = channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 1 });
    assert_eq!(effect, ClientEffect::SubmitCheckpoint { channel_id: 2, held_turn: 2 });
    assert!(matches!(channel.mode(), ClientMode::Challenged { .. }));
    let settle = channel.apply(ClientEvent::SettleShield);
    assert_eq!(settle, ClientEffect::SubmitConcludeShield { channel_id: 2, total: 510 });
    assert!(matches!(channel.mode(), ClientMode::Settling { .. }));
}

// 3. Current (non-stale) challenge -> no spurious checkpoint.
#[test]
fn path_03_current_challenge_produces_no_spurious_checkpoint() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 500 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 3, amount: 500 }); // turn_num: 1
    let effect = channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 1 });
    assert_eq!(effect, ClientEffect::None);
    assert!(matches!(channel.mode(), ClientMode::ChannelOpen { .. }));
}

// 4. Timeout finalize: settling through a dispute, then a second
// SettleShield finalizes without re-litigating the challenge.
#[test]
fn path_04_timeout_finalize_settles_without_a_second_dispute() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 200 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 4, amount: 200 });
    channel.apply(ClientEvent::AccrueYield { delta: 1 });
    channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 1 });
    channel.apply(ClientEvent::SettleShield); // ChannelOpen/Challenged -> Settling
    let finalize = channel.apply(ClientEvent::SettleShield); // Settling -> Shielded
    assert_eq!(finalize, ClientEffect::None);
    assert_eq!(channel.mode(), ClientMode::Shielded { balance: 201 });
}

// 5. Wrong binding digest is rejected.
#[test]
fn path_05_wrong_binding_is_rejected() {
    let mut registry = HubCustodianRegistry::default();
    registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
    let expected = deposit_binding(channel_id(5), U256::from(1_000u64));
    let wrong = deposit_binding(channel_id(5), U256::from(999u64));
    let result = armada_daemon::channels::verify_hub_custodian_signature(
        &registry,
        EIP1271_MAGIC_VALUE,
        wrong,
        expected,
        AllocationType::Shield,
        1,
    );
    assert_eq!(result, Err(Eip1271Rejection::WrongBinding));
}

// 6. Wrong function selector is rejected.
#[test]
fn path_06_wrong_selector_is_rejected() {
    let mut registry = HubCustodianRegistry::default();
    registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
    let digest = deposit_binding(channel_id(6), U256::from(1_000u64));
    let result = armada_daemon::channels::verify_hub_custodian_signature(
        &registry,
        LEGACY_ISVALIDSIGNATURE_SELECTOR,
        digest,
        digest,
        AllocationType::Shield,
        1,
    );
    assert_eq!(result, Err(Eip1271Rejection::WrongSelector));
}

// 7. Wrong allocation type (not SHIELD) is rejected.
#[test]
fn path_07_wrong_allocation_type_is_rejected() {
    let mut registry = HubCustodianRegistry::default();
    registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
    let digest = deposit_binding(channel_id(7), U256::from(1_000u64));
    let result = armada_daemon::channels::verify_hub_custodian_signature(
        &registry,
        EIP1271_MAGIC_VALUE,
        digest,
        digest,
        AllocationType::FullUnshield,
        1,
    );
    assert_eq!(result, Err(Eip1271Rejection::WrongAllocationType));
}

// 8. Custodian group-key rotation: a signature against the CURRENT epoch
// is accepted.
#[test]
fn path_08_custodian_group_key_rotation_valid_epoch_accepted() {
    let mut registry = HubCustodianRegistry::default();
    registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
    registry.rotate(CustodianGroupKey { epoch: 2, key_id: [2u8; 32] });
    let digest = deposit_binding(channel_id(8), U256::from(1_000u64));
    let result = armada_daemon::channels::verify_hub_custodian_signature(
        &registry,
        EIP1271_MAGIC_VALUE,
        digest,
        digest,
        AllocationType::Shield,
        2,
    );
    assert_eq!(result, Ok(EIP1271_MAGIC_VALUE));
}

// 9. A signature against a SUPERSEDED (stale) epoch is rejected.
#[test]
fn path_09_custodian_group_key_stale_epoch_is_rejected() {
    let mut registry = HubCustodianRegistry::default();
    registry.rotate(CustodianGroupKey { epoch: 1, key_id: [1u8; 32] });
    registry.rotate(CustodianGroupKey { epoch: 2, key_id: [2u8; 32] });
    let digest = deposit_binding(channel_id(9), U256::from(1_000u64));
    let result = armada_daemon::channels::verify_hub_custodian_signature(
        &registry,
        EIP1271_MAGIC_VALUE,
        digest,
        digest,
        AllocationType::Shield,
        1,
    );
    assert_eq!(result, Err(Eip1271Rejection::StaleEpoch { signed_epoch: 1, current_epoch: 2 }));
}

// 10. Partial unshield.
#[test]
fn path_10_partial_unshield_succeeds() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 1_000 });
    let effect = channel.apply(ClientEvent::Unshield { amount: 400 });
    assert_eq!(effect, ClientEffect::SubmitUnshield { amount: 400 });
    assert_eq!(channel.mode(), ClientMode::Shielded { balance: 600 });
}

// 11. Full unshield.
#[test]
fn path_11_full_unshield_succeeds() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 1_000 });
    let effect = channel.apply(ClientEvent::Unshield { amount: 1_000 });
    assert_eq!(effect, ClientEffect::SubmitUnshield { amount: 1_000 });
    assert_eq!(channel.mode(), ClientMode::Unshielded);
}

// 12. Duplicate turn: a second ChallengeRegistered against an
// already-Challenged channel is rejected as a stale turn.
#[test]
fn path_12_duplicate_turn_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 100 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 12, amount: 100 });
    channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 0 });
    let effect = channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 0 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::StaleTurn });
}

// 13. Replayed turn: a challenge submitted after the channel has already
// closed (no active channel) is rejected, distinct from path 12's
// still-open duplicate.
#[test]
fn path_13_replayed_turn_after_channel_close_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 100 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 13, amount: 100 });
    channel.apply(ClientEvent::SettleShield); // ChannelOpen -> Shielded, channel closed
    let effect = channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 0 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel });
}

// 14. Reorg rollback of a pending challenge.
#[test]
fn path_14_reorg_rollback_of_pending_challenge() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 300 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 14, amount: 300 });
    channel.apply(ClientEvent::ChallengeRegistered { challenge_turn: 0 });
    assert!(matches!(channel.mode(), ClientMode::Challenged { .. }));
    channel.rollback_pending_challenge(1);
    assert_eq!(
        channel.mode(),
        ClientMode::ChannelOpen { channel_id: 14, principal: 300, accrued_yield: 0, turn_num: 1 }
    );
}

// 15. Zero-amount shield is rejected.
#[test]
fn path_15_zero_amount_shield_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    let effect = channel.apply(ClientEvent::Shield { amount: 0 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::ZeroAmount });
}

// 16. Opening a channel for more than the shielded balance is rejected.
#[test]
fn path_16_insufficient_balance_open_channel_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 100 });
    let effect = channel.apply(ClientEvent::OpenYieldChannel { channel_id: 16, amount: 200 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::InsufficientBalance });
}

// 17. Opening a second channel while one is already open is rejected.
#[test]
fn path_17_channel_already_open_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 100 });
    channel.apply(ClientEvent::OpenYieldChannel { channel_id: 17, amount: 100 });
    let effect = channel.apply(ClientEvent::OpenYieldChannel { channel_id: 18, amount: 100 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::ChannelAlreadyOpen });
}

// 18. Accruing yield with no active channel is rejected.
#[test]
fn path_18_no_active_channel_accrue_yield_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 100 });
    let effect = channel.apply(ClientEvent::AccrueYield { delta: 5 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel });
}

// 19. Unshielding more than the shielded balance is rejected.
#[test]
fn path_19_unshield_exceeding_balance_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    channel.apply(ClientEvent::Shield { amount: 100 });
    let effect = channel.apply(ClientEvent::Unshield { amount: 200 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::InsufficientBalance });
}

// 20. Unshielding from Idle (never shielded) is rejected.
#[test]
fn path_20_unshield_from_idle_is_rejected() {
    let mut channel = HubCustodianChannel::new();
    let effect = channel.apply(ClientEvent::Unshield { amount: 1 });
    assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::NoActiveChannel });
}

// 21. A custodian signature with no registered key at all (never rotated)
// is rejected as an unknown custodian.
#[test]
fn path_21_unknown_custodian_is_rejected() {
    let registry = HubCustodianRegistry::default();
    let digest = deposit_binding(channel_id(21), U256::from(1_000u64));
    let result = armada_daemon::channels::verify_hub_custodian_signature(
        &registry,
        EIP1271_MAGIC_VALUE,
        digest,
        digest,
        AllocationType::Shield,
        1,
    );
    assert_eq!(result, Err(Eip1271Rejection::UnknownCustodian));
}
