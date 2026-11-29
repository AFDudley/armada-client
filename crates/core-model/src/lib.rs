//! `crates/core-model` — the Stage 0 (S0-1) unified Lean -> Rust -> Lean pure
//! core (docs/process.md Layer 2). `generated.rs` is emitted from
//! `lean/ArmadaClient/Spec/{Types,Machine}.lean` by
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
}
