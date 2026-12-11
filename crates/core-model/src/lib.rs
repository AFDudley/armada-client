//! `crates/core-model` — the Stage 0 (S0-1) unified Lean -> Rust -> Lean pure
//! core (docs/process.md Layer 2), extended in Stage 3 (M1) with the MetaLeX
//! engagement core (AC-036/AC-037/AC-038) and in Stage 3 (W9/A1) with the
//! ADR-0017 Option 2 Hub swap channel core (AC-040/AC-041/AC-042/AC-043:
//! `USDC <-> waUSDC` atomic entry/exit swaps, `HubSwapState`/`HubSwapEvent`/
//! `HubSwapEffect`/`hub_swap_step`). `generated.rs` is emitted from
//! `lean/ArmadaClient/Spec/{Types,Machine,MetaLeX,HubSwap}.lean` by
//! `scripts/emit_core_model.py` — never hand-edit it; regenerate instead.
//!
//! `#![no_std]`/`#![forbid(unsafe_code)]` live here, in the crate root: an
//! inner attribute only takes effect at the crate root, never in a
//! submodule, so `generated.rs` (declared as a plain submodule below)
//! carries no crate attributes of its own.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

mod generated;
pub use generated::*;

#[cfg(test)]
mod tests {
    use super::*;

    // -- pure unit tests ----------------------------------------------------

    #[test]
    fn shield_from_idle_rejects_zero_amount() {
        let (mode, effect) = step(ClientMode::Idle, ClientEvent::Shield { amount: 0 });
        assert_eq!(mode, ClientMode::Idle);
        assert_eq!(effect, ClientEffect::Reject { reason: RejectionReason::ZeroAmount });
    }

    #[test]
    fn shield_from_idle_submits_and_moves_to_shielded() {
        let (mode, effect) = step(ClientMode::Idle, ClientEvent::Shield { amount: 100 });
        assert_eq!(mode, ClientMode::Shielded { balance: 100 });
        assert_eq!(effect, ClientEffect::SubmitShield { amount: 100 });
    }

    #[test]
    fn open_yield_channel_rejects_partial_and_over_balance() {
        let shielded = ClientMode::Shielded { balance: 100 };
        let (over_mode, over_effect) =
            step(shielded, ClientEvent::OpenYieldChannel { channel_id: 0, amount: 101 });
        assert_eq!(over_mode, shielded);
        assert_eq!(over_effect, ClientEffect::Reject { reason: RejectionReason::InsufficientBalance });

        let (partial_mode, partial_effect) =
            step(shielded, ClientEvent::OpenYieldChannel { channel_id: 0, amount: 99 });
        assert_eq!(partial_mode, shielded);
        assert_eq!(partial_effect, ClientEffect::Reject { reason: RejectionReason::InvalidTransition });
    }

    #[test]
    fn open_yield_channel_commits_full_balance() {
        let shielded = ClientMode::Shielded { balance: 100 };
        let (mode, effect) =
            step(shielded, ClientEvent::OpenYieldChannel { channel_id: 7, amount: 100 });
        assert_eq!(
            mode,
            ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 0, turn_num: 1 }
        );
        assert_eq!(effect, ClientEffect::SubmitDepositFromNote { channel_id: 7, amount: 100 });
    }

    #[test]
    fn accrue_yield_bumps_turn_and_conserves_principal() {
        let open = ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 0, turn_num: 1 };
        let (mode, effect) = step(open, ClientEvent::AccrueYield { delta: 5 });
        assert_eq!(
            mode,
            ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 5, turn_num: 2 }
        );
        assert_eq!(effect, ClientEffect::None);
    }

    #[test]
    fn watchtower_decide_matches_held_vs_challenge_turn() {
        assert_eq!(watchtower_decide(10, 3), WatchtowerDecision::RespondCheckpoint { held_turn: 10 });
        assert_eq!(watchtower_decide(10, 10), WatchtowerDecision::IgnoreCurrent);
        assert_eq!(watchtower_decide(10, 11), WatchtowerDecision::IgnoreCurrent);
    }

    #[test]
    fn challenge_registered_stale_disputes_with_checkpoint() {
        let open = ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 5, turn_num: 2 };
        let (mode, effect) = step(open, ClientEvent::ChallengeRegistered { challenge_turn: 0 });
        assert_eq!(
            mode,
            ClientMode::Challenged { channel_id: 7, challenge_turn: 0, principal: 100, accrued_yield: 5 }
        );
        assert_eq!(effect, ClientEffect::SubmitCheckpoint { channel_id: 7, held_turn: 2 });
    }

    #[test]
    fn challenge_registered_non_stale_is_ignored_and_channel_untouched() {
        let open = ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 5, turn_num: 2 };
        let (mode, effect) = step(open, ClientEvent::ChallengeRegistered { challenge_turn: 5 });
        assert_eq!(mode, open);
        assert_eq!(effect, ClientEffect::None);
    }

    #[test]
    fn settle_from_undisputed_channel_conserves_value_directly() {
        let open = ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 5, turn_num: 2 };
        let (mode, effect) = step(open, ClientEvent::SettleShield);
        assert_eq!(mode, ClientMode::Shielded { balance: 105 });
        assert_eq!(effect, ClientEffect::SubmitConcludeShield { channel_id: 7, total: 105 });
    }

    #[test]
    fn settle_from_challenged_channel_goes_through_settling_then_finalizes() {
        let challenged =
            ClientMode::Challenged { channel_id: 7, challenge_turn: 0, principal: 100, accrued_yield: 5 };
        let (settling_mode, settling_effect) = step(challenged, ClientEvent::SettleShield);
        assert_eq!(settling_mode, ClientMode::Settling { channel_id: 7, total: 105 });
        assert_eq!(settling_effect, ClientEffect::SubmitConcludeShield { channel_id: 7, total: 105 });

        let (final_mode, final_effect) = step(settling_mode, ClientEvent::SettleShield);
        assert_eq!(final_mode, ClientMode::Shielded { balance: 105 });
        assert_eq!(final_effect, ClientEffect::None);
    }

    #[test]
    fn unshield_full_balance_reaches_terminal_mode() {
        let shielded = ClientMode::Shielded { balance: 105 };
        let (mode, effect) = step(shielded, ClientEvent::Unshield { amount: 105 });
        assert_eq!(mode, ClientMode::Unshielded);
        assert_eq!(effect, ClientEffect::SubmitUnshield { amount: 105 });
    }

    #[test]
    fn unshield_rejects_zero_and_over_balance() {
        let shielded = ClientMode::Shielded { balance: 105 };
        let (zero_mode, zero_effect) = step(shielded, ClientEvent::Unshield { amount: 0 });
        assert_eq!(zero_mode, shielded);
        assert_eq!(zero_effect, ClientEffect::Reject { reason: RejectionReason::ZeroAmount });

        let (over_mode, over_effect) = step(shielded, ClientEvent::Unshield { amount: 106 });
        assert_eq!(over_mode, shielded);
        assert_eq!(over_effect, ClientEffect::Reject { reason: RejectionReason::InsufficientBalance });
    }

    #[test]
    fn unshielded_can_reshield() {
        let (mode, effect) = step(ClientMode::Unshielded, ClientEvent::Shield { amount: 50 });
        assert_eq!(mode, ClientMode::Shielded { balance: 50 });
        assert_eq!(effect, ClientEffect::SubmitShield { amount: 50 });
    }

    #[test]
    fn effect_is_reject_is_exhaustive_over_every_effect_variant() {
        assert!(!effect_is_reject(&ClientEffect::None));
        assert!(!effect_is_reject(&ClientEffect::SubmitShield { amount: 1 }));
        assert!(!effect_is_reject(&ClientEffect::SubmitDepositFromNote { channel_id: 0, amount: 1 }));
        assert!(!effect_is_reject(&ClientEffect::SubmitCheckpoint { channel_id: 0, held_turn: 1 }));
        assert!(!effect_is_reject(&ClientEffect::SubmitConcludeShield { channel_id: 0, total: 1 }));
        assert!(!effect_is_reject(&ClientEffect::SubmitUnshield { amount: 1 }));
        assert!(effect_is_reject(&ClientEffect::Reject { reason: RejectionReason::ZeroAmount }));
    }

    // -- deterministic property tests (Stratum 8.2: generator validity) -----

    /// A tiny deterministic xorshift PRNG — no external crate, no ambient
    /// randomness source (`getrandom` is banned by the purity boundary
    /// gate): seeded explicitly, so a failing property is reproducible from
    /// the printed seed alone.
    struct Xorshift64(u64);
    impl Xorshift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn next_amount(&mut self) -> u64 {
            1 + (self.next_u64() % 1_000)
        }
    }

    /// Generator validity check (Stratum 8.2): every amount the generator
    /// produces must itself satisfy the precondition `step` needs it to
    /// satisfy (`amount > 0`) — a generator that could emit `0` would make
    /// the property below vacuous rather than a real check.
    #[test]
    fn generator_produces_only_positive_amounts() {
        let mut rng = Xorshift64(0x9E3779B97F4A7C15);
        for _ in 0..256 {
            let amount = rng.next_amount();
            assert!(amount > 0, "generator validity: produced non-positive amount {amount}");
        }
    }

    /// Property: for every generated `(amount, delta, challenge_turn)`,
    /// shielding `amount` then immediately unshielding the same `amount`
    /// conserves value exactly and reaches the terminal mode — independent
    /// of `delta`/`challenge_turn`, which this property does not exercise
    /// (the full tour property below does).
    #[test]
    fn property_shield_then_unshield_conserves_value() {
        let mut rng = Xorshift64(0xD1B54A32D192ED03);
        for _ in 0..256 {
            let amount = rng.next_amount();
            let (shielded_mode, shield_effect) = step(ClientMode::Idle, ClientEvent::Shield { amount });
            assert_eq!(shielded_mode, ClientMode::Shielded { balance: amount });
            assert_eq!(shield_effect, ClientEffect::SubmitShield { amount });

            let (final_mode, unshield_effect) =
                step(shielded_mode, ClientEvent::Unshield { amount });
            assert_eq!(final_mode, ClientMode::Unshielded);
            assert_eq!(unshield_effect, ClientEffect::SubmitUnshield { amount });
        }
    }

    /// Property: for every generated `(amount, delta, challenge_turn)`, the
    /// full `minimal_tour_events` sequence conserves value exactly — the
    /// amount finally unshielded equals the original shielded amount plus
    /// the accrued yield — on BOTH watchtower branches (stale challenge
    /// disputed, non-stale challenge ignored), matching the Lean
    /// reachability theorem `shield_yield_watchtower_settle_unshield_tour`.
    #[test]
    fn property_full_tour_conserves_value_on_both_watchtower_branches() {
        let mut rng = Xorshift64(0x2545F4914F6CDD1D);
        for _ in 0..256 {
            let amount = rng.next_amount();
            let delta = rng.next_u64() % 1_000;
            for challenge_turn in [0u64, 2u64] {
                let events = minimal_tour_events(amount, delta, challenge_turn);
                let (final_mode, effects) = run_tour(ClientMode::Idle, &events);
                assert_eq!(final_mode, ClientMode::Unshielded);
                assert_eq!(
                    effects.last(),
                    Some(&ClientEffect::SubmitUnshield { amount: amount + delta })
                );
                // The stale-challenge branch (challenge_turn < turn_num) disputes
                // and settles through `Settling`: every step is productive. The
                // non-stale branch (challenge_turn >= turn_num) settles directly
                // on the first `SettleShield`, so the second `SettleShield` in
                // the fixed-length tour has nothing left to settle and rejects
                // `NoActiveChannel` — that is the one rejection this tour design
                // expects, not a transition it failed to anticipate.
                let reject_count = effects.iter().filter(|e| effect_is_reject(e)).count();
                if challenge_turn < 2 {
                    assert_eq!(reject_count, 0, "stale-challenge branch must never reject");
                } else {
                    assert_eq!(
                        reject_count, 1,
                        "non-stale branch must reject exactly the redundant second settle"
                    );
                }
            }
        }
    }

    // -- Stratum 7: the computed minimal transition tour touches every arm --

    #[test]
    fn minimal_tour_touches_every_client_mode_and_event_constructor() {
        let events = minimal_tour_events(100, 5, 0);
        let (final_mode, _effects) = run_tour(ClientMode::Idle, &events);

        let mut mode = ClientMode::Idle;
        let mut seen_modes = alloc::vec![mode];
        for event in &events {
            let (next_mode, _effect) = step(mode, *event);
            mode = next_mode;
            seen_modes.push(mode);
        }
        assert_eq!(mode, final_mode);

        let has_mode = |pred: &dyn Fn(&ClientMode) -> bool| seen_modes.iter().any(|m| pred(m));
        assert!(has_mode(&|m| matches!(m, ClientMode::Idle)));
        assert!(has_mode(&|m| matches!(m, ClientMode::Shielded { .. })));
        assert!(has_mode(&|m| matches!(m, ClientMode::ChannelOpen { .. })));
        assert!(has_mode(&|m| matches!(m, ClientMode::Challenged { .. })));
        assert!(has_mode(&|m| matches!(m, ClientMode::Settling { .. })));
        assert!(has_mode(&|m| matches!(m, ClientMode::Unshielded)));

        let has_event = |pred: &dyn Fn(&ClientEvent) -> bool| events.iter().any(|e| pred(e));
        assert!(has_event(&|e| matches!(e, ClientEvent::Shield { .. })));
        assert!(has_event(&|e| matches!(e, ClientEvent::OpenYieldChannel { .. })));
        assert!(has_event(&|e| matches!(e, ClientEvent::AccrueYield { .. })));
        assert!(has_event(&|e| matches!(e, ClientEvent::ChallengeRegistered { .. })));
        assert!(has_event(&|e| matches!(e, ClientEvent::SettleShield)));
        assert!(has_event(&|e| matches!(e, ClientEvent::Unshield { .. })));
    }

    // -- MetaLeX engagement core (Stage 3, M1): AC-036 non-reuse/disjointness
    // and AC-038 funding provenance, mirroring the proved
    // `lean/ArmadaClient/Spec/MetaLeX.lean` `engagementStep` theorems. --------

    #[test]
    fn issue_ephemeral_from_fresh_rejects_zero_index() {
        let (state, effect) = engagement_step(EngagementState::Fresh, EngagementEvent::IssueEphemeral { index: 0 });
        assert_eq!(state, EngagementState::Fresh);
        assert_eq!(effect, EngagementEffect::Refuse { reason: EngagementRejection::EphemeralIndexNotMonotonic });
    }

    #[test]
    fn issue_ephemeral_reissue_must_strictly_increase() {
        let issued = EngagementState::EphemeralIssued { index: 5 };
        let (same_state, same_effect) = engagement_step(issued, EngagementEvent::IssueEphemeral { index: 5 });
        assert_eq!(same_state, issued);
        assert_eq!(same_effect, EngagementEffect::Refuse { reason: EngagementRejection::EphemeralIndexNotMonotonic });

        let (lower_state, lower_effect) = engagement_step(issued, EngagementEvent::IssueEphemeral { index: 3 });
        assert_eq!(lower_state, issued);
        assert_eq!(lower_effect, EngagementEffect::Refuse { reason: EngagementRejection::EphemeralIndexNotMonotonic });

        let (higher_state, higher_effect) = engagement_step(issued, EngagementEvent::IssueEphemeral { index: 6 });
        assert_eq!(higher_state, EngagementState::EphemeralIssued { index: 6 });
        assert_eq!(higher_effect, EngagementEffect::DeriveEphemeralKey { index: 6 });
    }

    #[test]
    fn register_durable_from_fresh_binds_and_registering_same_persona_again_is_idempotent() {
        let (bound, effect) = engagement_step(
            EngagementState::Fresh,
            EngagementEvent::RegisterDurable {
                existing: PersonaRegistration::Unregistered,
                kind: PersonaKind::Round,
                id: 7,
            },
        );
        assert_eq!(bound, EngagementState::DurableBound { kind: PersonaKind::Round, id: 7 });
        assert_eq!(effect, EngagementEffect::BindDurablePersona { kind: PersonaKind::Round, id: 7 });

        let (rebound, _) = engagement_step(
            bound,
            EngagementEvent::RegisterDurable {
                existing: PersonaRegistration::RegisteredAs { kind: PersonaKind::Round },
                kind: PersonaKind::Round,
                id: 7,
            },
        );
        assert_eq!(rebound, bound);
    }

    #[test]
    fn register_durable_rejects_a_foreign_kind_or_id_disjointness() {
        let bound = EngagementState::DurableBound { kind: PersonaKind::Round, id: 7 };

        let (wrong_kind_state, wrong_kind_effect) = engagement_step(
            bound,
            EngagementEvent::RegisterDurable {
                existing: PersonaRegistration::RegisteredAs { kind: PersonaKind::Round },
                kind: PersonaKind::Deal,
                id: 7,
            },
        );
        assert_eq!(wrong_kind_state, bound);
        assert_eq!(wrong_kind_effect, EngagementEffect::Refuse { reason: EngagementRejection::PersonaKindMismatch });

        let (wrong_id_state, wrong_id_effect) = engagement_step(
            bound,
            EngagementEvent::RegisterDurable {
                existing: PersonaRegistration::RegisteredAs { kind: PersonaKind::Round },
                kind: PersonaKind::Round,
                id: 8,
            },
        );
        assert_eq!(wrong_id_state, bound);
        assert_eq!(wrong_id_effect, EngagementEffect::Refuse { reason: EngagementRejection::PersonaKindMismatch });
    }

    #[test]
    fn fund_inbound_accepts_every_legal_source_unchanged() {
        for source in [FundingSource::PrivacyPool, FundingSource::Relayer, FundingSource::ArmadaNitroHub] {
            let (state, effect) =
                engagement_step(EngagementState::EphemeralIssued { index: 1 }, EngagementEvent::FundInbound { source });
            assert_eq!(state, EngagementState::Funded { kind: EngagementKind::Ephemeral, source });
            assert_eq!(effect, EngagementEffect::AcceptInboundFunding { source });
        }
    }

    #[test]
    fn return_outbound_succeeds_only_to_zero_zk() {
        let funded = EngagementState::Funded { kind: EngagementKind::Durable, source: FundingSource::Relayer };

        let (returned, effect) =
            engagement_step(funded, EngagementEvent::ReturnOutbound { destination: WithdrawalDestination::ZeroZk });
        assert_eq!(returned, EngagementState::Returned);
        assert_eq!(effect, EngagementEffect::SubmitOutboundReturn);

        let (unchanged, rejected) =
            engagement_step(funded, EngagementEvent::ReturnOutbound { destination: WithdrawalDestination::External });
        assert_eq!(unchanged, funded);
        assert_eq!(rejected, EngagementEffect::Refuse { reason: EngagementRejection::OutboundNotZeroZk });
    }

    #[test]
    fn returned_is_terminal_every_event_refused() {
        let events = [
            EngagementEvent::IssueEphemeral { index: 1 },
            EngagementEvent::RegisterDurable {
                existing: PersonaRegistration::Unregistered,
                kind: PersonaKind::CyberAgreement,
                id: 1,
            },
            EngagementEvent::FundInbound { source: FundingSource::PrivacyPool },
            EngagementEvent::ReturnOutbound { destination: WithdrawalDestination::ZeroZk },
        ];
        for event in events {
            let (state, effect) = engagement_step(EngagementState::Returned, event);
            assert_eq!(state, EngagementState::Returned);
            assert_eq!(effect, EngagementEffect::Refuse { reason: EngagementRejection::NoActiveEngagement });
        }
    }
}
