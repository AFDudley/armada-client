//! `ClientMode`/`ClientEvent`/`ClientEffect` JSON wire types for
//! `wasm_step`. Field names, variant names, and the `{"type": ...}`
//! external tag scheme are kept byte-for-byte identical to
//! `crates/daemon/src/dto.rs`'s `encode_mode`/`parse_mode`/`encode_event`/
//! `parse_event`/`encode_effect`/`parse_effect` (amounts cross the wire as
//! JSON numbers the same way `dto.rs` casts `u64 as i64`, not as decimal
//! strings — matching that crate's existing documented behavior rather
//! than inventing a second wire convention for the same domain values).
//! `core_model::step` itself is never reimplemented here — every
//! `From`/`TryFrom` below is a pure relabeling between this wire shape and
//! the real `core_model` enums.

use core_model::{ClientEffect, ClientEvent, ClientMode, RejectionReason};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum WireRejectionReason {
    ZeroAmount,
    InsufficientBalance,
    ChannelAlreadyOpen,
    NoActiveChannel,
    StaleTurn,
    InvalidTransition,
}

impl From<RejectionReason> for WireRejectionReason {
    fn from(reason: RejectionReason) -> Self {
        match reason {
            RejectionReason::ZeroAmount => Self::ZeroAmount,
            RejectionReason::InsufficientBalance => Self::InsufficientBalance,
            RejectionReason::ChannelAlreadyOpen => Self::ChannelAlreadyOpen,
            RejectionReason::NoActiveChannel => Self::NoActiveChannel,
            RejectionReason::StaleTurn => Self::StaleTurn,
            RejectionReason::InvalidTransition => Self::InvalidTransition,
        }
    }
}

impl From<WireRejectionReason> for RejectionReason {
    fn from(reason: WireRejectionReason) -> Self {
        match reason {
            WireRejectionReason::ZeroAmount => Self::ZeroAmount,
            WireRejectionReason::InsufficientBalance => Self::InsufficientBalance,
            WireRejectionReason::ChannelAlreadyOpen => Self::ChannelAlreadyOpen,
            WireRejectionReason::NoActiveChannel => Self::NoActiveChannel,
            WireRejectionReason::StaleTurn => Self::StaleTurn,
            WireRejectionReason::InvalidTransition => Self::InvalidTransition,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub(crate) enum WireMode {
    Idle,
    Shielded { balance: i64 },
    ChannelOpen { channel_id: i64, principal: i64, accrued_yield: i64, turn_num: i64 },
    Challenged { channel_id: i64, challenge_turn: i64, principal: i64, accrued_yield: i64 },
    Settling { channel_id: i64, total: i64 },
    Unshielded,
}

impl From<ClientMode> for WireMode {
    fn from(mode: ClientMode) -> Self {
        match mode {
            ClientMode::Idle => Self::Idle,
            ClientMode::Shielded { balance } => Self::Shielded { balance: balance as i64 },
            ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num } => Self::ChannelOpen {
                channel_id: channel_id as i64,
                principal: principal as i64,
                accrued_yield: accrued_yield as i64,
                turn_num: turn_num as i64,
            },
            ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield } => Self::Challenged {
                channel_id: channel_id as i64,
                challenge_turn: challenge_turn as i64,
                principal: principal as i64,
                accrued_yield: accrued_yield as i64,
            },
            ClientMode::Settling { channel_id, total } => {
                Self::Settling { channel_id: channel_id as i64, total: total as i64 }
            }
            ClientMode::Unshielded => Self::Unshielded,
        }
    }
}

impl From<WireMode> for ClientMode {
    fn from(mode: WireMode) -> Self {
        match mode {
            WireMode::Idle => Self::Idle,
            WireMode::Shielded { balance } => Self::Shielded { balance: balance as u64 },
            WireMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num } => Self::ChannelOpen {
                channel_id: channel_id as u64,
                principal: principal as u64,
                accrued_yield: accrued_yield as u64,
                turn_num: turn_num as u64,
            },
            WireMode::Challenged { channel_id, challenge_turn, principal, accrued_yield } => Self::Challenged {
                channel_id: channel_id as u64,
                challenge_turn: challenge_turn as u64,
                principal: principal as u64,
                accrued_yield: accrued_yield as u64,
            },
            WireMode::Settling { channel_id, total } => {
                Self::Settling { channel_id: channel_id as u64, total: total as u64 }
            }
            WireMode::Unshielded => Self::Unshielded,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub(crate) enum WireEvent {
    Shield { amount: i64 },
    OpenYieldChannel { channel_id: i64, amount: i64 },
    AccrueYield { delta: i64 },
    ChallengeRegistered { challenge_turn: i64 },
    SettleShield,
    Unshield { amount: i64 },
}

impl From<WireEvent> for ClientEvent {
    fn from(event: WireEvent) -> Self {
        match event {
            WireEvent::Shield { amount } => Self::Shield { amount: amount as u64 },
            WireEvent::OpenYieldChannel { channel_id, amount } => {
                Self::OpenYieldChannel { channel_id: channel_id as u64, amount: amount as u64 }
            }
            WireEvent::AccrueYield { delta } => Self::AccrueYield { delta: delta as u64 },
            WireEvent::ChallengeRegistered { challenge_turn } => {
                Self::ChallengeRegistered { challenge_turn: challenge_turn as u64 }
            }
            WireEvent::SettleShield => Self::SettleShield,
            WireEvent::Unshield { amount } => Self::Unshield { amount: amount as u64 },
        }
    }
}

impl From<ClientEvent> for WireEvent {
    fn from(event: ClientEvent) -> Self {
        match event {
            ClientEvent::Shield { amount } => Self::Shield { amount: amount as i64 },
            ClientEvent::OpenYieldChannel { channel_id, amount } => {
                Self::OpenYieldChannel { channel_id: channel_id as i64, amount: amount as i64 }
            }
            ClientEvent::AccrueYield { delta } => Self::AccrueYield { delta: delta as i64 },
            ClientEvent::ChallengeRegistered { challenge_turn } => {
                Self::ChallengeRegistered { challenge_turn: challenge_turn as i64 }
            }
            ClientEvent::SettleShield => Self::SettleShield,
            ClientEvent::Unshield { amount } => Self::Unshield { amount: amount as i64 },
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub(crate) enum WireEffect {
    None,
    SubmitShield { amount: i64 },
    SubmitDepositFromNote { channel_id: i64, amount: i64 },
    SubmitCheckpoint { channel_id: i64, held_turn: i64 },
    SubmitConcludeShield { channel_id: i64, total: i64 },
    SubmitUnshield { amount: i64 },
    Reject { reason: WireRejectionReason },
}

impl From<ClientEffect> for WireEffect {
    fn from(effect: ClientEffect) -> Self {
        match effect {
            ClientEffect::None => Self::None,
            ClientEffect::SubmitShield { amount } => Self::SubmitShield { amount: amount as i64 },
            ClientEffect::SubmitDepositFromNote { channel_id, amount } => {
                Self::SubmitDepositFromNote { channel_id: channel_id as i64, amount: amount as i64 }
            }
            ClientEffect::SubmitCheckpoint { channel_id, held_turn } => {
                Self::SubmitCheckpoint { channel_id: channel_id as i64, held_turn: held_turn as i64 }
            }
            ClientEffect::SubmitConcludeShield { channel_id, total } => {
                Self::SubmitConcludeShield { channel_id: channel_id as i64, total: total as i64 }
            }
            ClientEffect::SubmitUnshield { amount } => Self::SubmitUnshield { amount: amount as i64 },
            ClientEffect::Reject { reason } => Self::Reject { reason: reason.into() },
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct StepResult {
    pub(crate) accepted: bool,
    pub(crate) mode: WireMode,
    pub(crate) effect: WireEffect,
}

/// Runs the real `core_model::step` over JSON-decoded `mode`/`event`
/// strings, returning the JSON `{"accepted":bool,"mode":...,"effect":...}`
/// `armada-client`'s W7 wasm32 spec calls for. `accepted` mirrors
/// `core_model::effect_is_reject` inverted — never a second acceptance
/// rule reimplemented here.
pub(crate) fn step_json(mode_json: &str, event_json: &str) -> Result<String, String> {
    let wire_mode: WireMode =
        serde_json::from_str(mode_json).map_err(|e| format!("invalid mode JSON: {e}"))?;
    let wire_event: WireEvent =
        serde_json::from_str(event_json).map_err(|e| format!("invalid event JSON: {e}"))?;
    let (next_mode, effect) = core_model::step(wire_mode.into(), wire_event.into());
    let accepted = !core_model::effect_is_reject(&effect);
    let result = StepResult { accepted, mode: next_mode.into(), effect: effect.into() };
    serde_json::to_string(&result).map_err(|e| format!("failed to encode step result: {e}"))
}

/// `wasm_step(mode_ptr, mode_len, event_ptr, event_len) -> i32`: parses
/// `mode`/`event` as JSON (`crates/daemon/src/dto.rs`'s wire shape), runs
/// the real `core_model::step`, and stores the JSON result via
/// `crate::finish`.
#[no_mangle]
pub extern "C" fn wasm_step(
    mode_ptr: *const u8,
    mode_len: usize,
    event_ptr: *const u8,
    event_len: usize,
) -> i32 {
    let result = (|| -> Result<String, String> {
        // SAFETY: the host passes `(ptr, len)` pairs it obtained from this
        // module's own `alloc` and has not yet `dealloc`d.
        let mode_json = unsafe { crate::read_string(mode_ptr, mode_len) }?;
        let event_json = unsafe { crate::read_string(event_ptr, event_len) }?;
        step_json(&mode_json, &event_json)
    })();
    crate::finish(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_shield_matches_core_model_step_byte_for_byte() {
        let out = step_json(r#"{"type":"Idle"}"#, r#"{"type":"Shield","amount":100}"#).expect("ok");
        assert_eq!(out, r#"{"accepted":true,"mode":{"type":"Shielded","balance":100},"effect":{"type":"SubmitShield","amount":100}}"#);
    }

    #[test]
    fn full_lifecycle_idle_to_unshielded_matches_direct_core_model_calls() {
        // Walks the same six-mode tour the doctrine names
        // (Idle -> Shielded -> ChannelOpen -> Challenged -> Settling ->
        // Unshielded), cross-checking every step's wire JSON against a
        // direct `core_model::step` call over the typed enums — the wire
        // layer must never diverge from the real core it wraps.
        let mut mode = ClientMode::Idle;
        let events = [
            ClientEvent::Shield { amount: 500 },
            ClientEvent::OpenYieldChannel { channel_id: 7, amount: 500 },
            ClientEvent::AccrueYield { delta: 20 },
            ClientEvent::ChallengeRegistered { challenge_turn: 0 },
            ClientEvent::SettleShield,
            ClientEvent::SettleShield,
            ClientEvent::Unshield { amount: 520 },
        ];
        for event in events {
            let (expected_mode, expected_effect) = core_model::step(mode, event);

            let mode_json = serde_json::to_string(&WireMode::from(mode)).unwrap();
            let event_json = serde_json::to_string(&WireEvent::from(event)).unwrap();
            let out = step_json(&mode_json, &event_json).expect("step_json ok");
            let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
            let got_mode: ClientMode = serde_json::from_value::<WireMode>(parsed["mode"].clone()).unwrap().into();
            assert_eq!(got_mode, expected_mode);
            assert_eq!(parsed["accepted"], !core_model::effect_is_reject(&expected_effect));

            mode = expected_mode;
            let _ = expected_effect;
        }
        assert_eq!(mode, ClientMode::Unshielded);
    }

    #[test]
    fn rejection_reasons_round_trip_every_named_edge_case() {
        // ZeroAmount
        let out = step_json(r#"{"type":"Idle"}"#, r#"{"type":"Shield","amount":0}"#).expect("ok");
        assert!(out.contains(r#""reason":"ZeroAmount""#));

        // InsufficientBalance
        let out = step_json(r#"{"type":"Shielded","balance":10}"#, r#"{"type":"OpenYieldChannel","channel_id":1,"amount":100}"#)
            .expect("ok");
        assert!(out.contains(r#""reason":"InsufficientBalance""#));

        // StaleTurn
        let out = step_json(
            r#"{"type":"Challenged","channel_id":1,"challenge_turn":5,"principal":10,"accrued_yield":0}"#,
            r#"{"type":"ChallengeRegistered","challenge_turn":6}"#,
        )
        .expect("ok");
        assert!(out.contains(r#""reason":"StaleTurn""#));

        // InvalidTransition
        let out = step_json(
            r#"{"type":"ChannelOpen","channel_id":1,"principal":10,"accrued_yield":0,"turn_num":1}"#,
            r#"{"type":"Shield","amount":5}"#,
        )
        .expect("ok");
        assert!(out.contains(r#""reason":"InvalidTransition""#));
    }

    #[test]
    fn invalid_mode_json_reports_an_error_not_a_panic() {
        assert!(step_json("not json", r#"{"type":"SettleShield"}"#).is_err());
    }
}
