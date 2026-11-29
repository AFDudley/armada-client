//! HTTP/SQLite-boundary typed DTOs: the ONLY place in `crates/daemon` that
//! parses untrusted JSON into `core_model::ClientEvent`, and the only place
//! that encodes `core_model::ClientMode`/`ClientEffect` back out — every
//! other module moves `core_model` values around already typed (docs/process.md
//! "Parse, don't validate"). Each encode/decode pair matches exhaustively
//! over every variant (no wildcard arm), so an unhandled `core_model` variant
//! is a compile error here, the same discipline `generated.rs` itself uses.

use core_model::{ClientEffect, ClientEvent, ClientMode, RejectionReason};

use crate::json::Value;

#[derive(Debug)]
pub struct DtoError(pub String);

impl core::fmt::Display for DtoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

fn required_u64(value: &Value, field: &str) -> Result<u64, DtoError> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| DtoError(format!("missing or invalid field '{field}'")))
}

fn required_type(value: &Value) -> Result<&str, DtoError> {
    value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| DtoError("missing 'type' field".to_string()))
}

// -- RejectionReason ---------------------------------------------------

pub fn encode_reason(reason: &RejectionReason) -> &'static str {
    match reason {
        RejectionReason::ZeroAmount => "ZeroAmount",
        RejectionReason::InsufficientBalance => "InsufficientBalance",
        RejectionReason::ChannelAlreadyOpen => "ChannelAlreadyOpen",
        RejectionReason::NoActiveChannel => "NoActiveChannel",
        RejectionReason::StaleTurn => "StaleTurn",
        RejectionReason::InvalidTransition => "InvalidTransition",
    }
}

fn parse_reason(s: &str) -> Result<RejectionReason, DtoError> {
    match s {
        "ZeroAmount" => Ok(RejectionReason::ZeroAmount),
        "InsufficientBalance" => Ok(RejectionReason::InsufficientBalance),
        "ChannelAlreadyOpen" => Ok(RejectionReason::ChannelAlreadyOpen),
        "NoActiveChannel" => Ok(RejectionReason::NoActiveChannel),
        "StaleTurn" => Ok(RejectionReason::StaleTurn),
        "InvalidTransition" => Ok(RejectionReason::InvalidTransition),
        other => Err(DtoError(format!("unknown rejection reason '{other}'"))),
    }
}

// -- ClientMode ----------------------------------------------------------

pub fn encode_mode(mode: &ClientMode) -> Value {
    match *mode {
        ClientMode::Idle => Value::obj(vec![("type", Value::String("Idle".to_string()))]),
        ClientMode::Shielded { balance } => Value::obj(vec![
            ("type", Value::String("Shielded".to_string())),
            ("balance", Value::Number(balance as i64)),
        ]),
        ClientMode::ChannelOpen { channel_id, principal, accrued_yield, turn_num } => Value::obj(vec![
            ("type", Value::String("ChannelOpen".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("principal", Value::Number(principal as i64)),
            ("accrued_yield", Value::Number(accrued_yield as i64)),
            ("turn_num", Value::Number(turn_num as i64)),
        ]),
        ClientMode::Challenged { channel_id, challenge_turn, principal, accrued_yield } => Value::obj(vec![
            ("type", Value::String("Challenged".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("challenge_turn", Value::Number(challenge_turn as i64)),
            ("principal", Value::Number(principal as i64)),
            ("accrued_yield", Value::Number(accrued_yield as i64)),
        ]),
        ClientMode::Settling { channel_id, total } => Value::obj(vec![
            ("type", Value::String("Settling".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("total", Value::Number(total as i64)),
        ]),
        ClientMode::Unshielded => Value::obj(vec![("type", Value::String("Unshielded".to_string()))]),
    }
}

pub fn parse_mode(value: &Value) -> Result<ClientMode, DtoError> {
    match required_type(value)? {
        "Idle" => Ok(ClientMode::Idle),
        "Shielded" => Ok(ClientMode::Shielded { balance: required_u64(value, "balance")? }),
        "ChannelOpen" => Ok(ClientMode::ChannelOpen {
            channel_id: required_u64(value, "channel_id")?,
            principal: required_u64(value, "principal")?,
            accrued_yield: required_u64(value, "accrued_yield")?,
            turn_num: required_u64(value, "turn_num")?,
        }),
        "Challenged" => Ok(ClientMode::Challenged {
            channel_id: required_u64(value, "channel_id")?,
            challenge_turn: required_u64(value, "challenge_turn")?,
            principal: required_u64(value, "principal")?,
            accrued_yield: required_u64(value, "accrued_yield")?,
        }),
        "Settling" => Ok(ClientMode::Settling {
            channel_id: required_u64(value, "channel_id")?,
            total: required_u64(value, "total")?,
        }),
        "Unshielded" => Ok(ClientMode::Unshielded),
        other => Err(DtoError(format!("unknown mode type '{other}'"))),
    }
}

// -- ClientEvent -----------------------------------------------------------

pub fn encode_event(event: &ClientEvent) -> Value {
    match *event {
        ClientEvent::Shield { amount } => Value::obj(vec![
            ("type", Value::String("Shield".to_string())),
            ("amount", Value::Number(amount as i64)),
        ]),
        ClientEvent::OpenYieldChannel { channel_id, amount } => Value::obj(vec![
            ("type", Value::String("OpenYieldChannel".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("amount", Value::Number(amount as i64)),
        ]),
        ClientEvent::AccrueYield { delta } => Value::obj(vec![
            ("type", Value::String("AccrueYield".to_string())),
            ("delta", Value::Number(delta as i64)),
        ]),
        ClientEvent::ChallengeRegistered { challenge_turn } => Value::obj(vec![
            ("type", Value::String("ChallengeRegistered".to_string())),
            ("challenge_turn", Value::Number(challenge_turn as i64)),
        ]),
        ClientEvent::SettleShield => Value::obj(vec![("type", Value::String("SettleShield".to_string()))]),
        ClientEvent::Unshield { amount } => Value::obj(vec![
            ("type", Value::String("Unshield".to_string())),
            ("amount", Value::Number(amount as i64)),
        ]),
    }
}

/// The single boundary that turns untrusted HTTP JSON into a typed
/// `core_model::ClientEvent` — called exactly once, at `POST /action`.
pub fn parse_event(value: &Value) -> Result<ClientEvent, DtoError> {
    match required_type(value)? {
        "Shield" => Ok(ClientEvent::Shield { amount: required_u64(value, "amount")? }),
        "OpenYieldChannel" => Ok(ClientEvent::OpenYieldChannel {
            channel_id: required_u64(value, "channel_id")?,
            amount: required_u64(value, "amount")?,
        }),
        "AccrueYield" => Ok(ClientEvent::AccrueYield { delta: required_u64(value, "delta")? }),
        "ChallengeRegistered" => {
            Ok(ClientEvent::ChallengeRegistered { challenge_turn: required_u64(value, "challenge_turn")? })
        }
        "SettleShield" => Ok(ClientEvent::SettleShield),
        "Unshield" => Ok(ClientEvent::Unshield { amount: required_u64(value, "amount")? }),
        other => Err(DtoError(format!("unknown event type '{other}'"))),
    }
}

// -- ClientEffect ----------------------------------------------------------

pub fn encode_effect(effect: &ClientEffect) -> Value {
    match *effect {
        ClientEffect::None => Value::obj(vec![("type", Value::String("None".to_string()))]),
        ClientEffect::SubmitShield { amount } => Value::obj(vec![
            ("type", Value::String("SubmitShield".to_string())),
            ("amount", Value::Number(amount as i64)),
        ]),
        ClientEffect::SubmitDepositFromNote { channel_id, amount } => Value::obj(vec![
            ("type", Value::String("SubmitDepositFromNote".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("amount", Value::Number(amount as i64)),
        ]),
        ClientEffect::SubmitCheckpoint { channel_id, held_turn } => Value::obj(vec![
            ("type", Value::String("SubmitCheckpoint".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("held_turn", Value::Number(held_turn as i64)),
        ]),
        ClientEffect::SubmitConcludeShield { channel_id, total } => Value::obj(vec![
            ("type", Value::String("SubmitConcludeShield".to_string())),
            ("channel_id", Value::Number(channel_id as i64)),
            ("total", Value::Number(total as i64)),
        ]),
        ClientEffect::SubmitUnshield { amount } => Value::obj(vec![
            ("type", Value::String("SubmitUnshield".to_string())),
            ("amount", Value::Number(amount as i64)),
        ]),
        ClientEffect::Reject { reason } => Value::obj(vec![
            ("type", Value::String("Reject".to_string())),
            ("reason", Value::String(encode_reason(&reason).to_string())),
        ]),
    }
}

#[allow(dead_code)] // round-trip is exercised by tests; not needed by the live routes yet.
pub fn parse_effect(value: &Value) -> Result<ClientEffect, DtoError> {
    match required_type(value)? {
        "None" => Ok(ClientEffect::None),
        "SubmitShield" => Ok(ClientEffect::SubmitShield { amount: required_u64(value, "amount")? }),
        "SubmitDepositFromNote" => Ok(ClientEffect::SubmitDepositFromNote {
            channel_id: required_u64(value, "channel_id")?,
            amount: required_u64(value, "amount")?,
        }),
        "SubmitCheckpoint" => Ok(ClientEffect::SubmitCheckpoint {
            channel_id: required_u64(value, "channel_id")?,
            held_turn: required_u64(value, "held_turn")?,
        }),
        "SubmitConcludeShield" => Ok(ClientEffect::SubmitConcludeShield {
            channel_id: required_u64(value, "channel_id")?,
            total: required_u64(value, "total")?,
        }),
        "SubmitUnshield" => Ok(ClientEffect::SubmitUnshield { amount: required_u64(value, "amount")? }),
        "Reject" => {
            let reason_str = value
                .get("reason")
                .and_then(Value::as_str)
                .ok_or_else(|| DtoError("missing 'reason' field".to_string()))?;
            Ok(ClientEffect::Reject { reason: parse_reason(reason_str)? })
        }
        other => Err(DtoError(format!("unknown effect type '{other}'"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_round_trips_every_variant() {
        let modes = [
            ClientMode::Idle,
            ClientMode::Shielded { balance: 100 },
            ClientMode::ChannelOpen { channel_id: 7, principal: 100, accrued_yield: 5, turn_num: 2 },
            ClientMode::Challenged { channel_id: 7, challenge_turn: 0, principal: 100, accrued_yield: 5 },
            ClientMode::Settling { channel_id: 7, total: 105 },
            ClientMode::Unshielded,
        ];
        for mode in modes {
            let decoded = parse_mode(&encode_mode(&mode)).expect("round trips");
            assert_eq!(decoded, mode);
        }
    }

    #[test]
    fn event_round_trips_every_variant() {
        let events = [
            ClientEvent::Shield { amount: 1 },
            ClientEvent::OpenYieldChannel { channel_id: 1, amount: 1 },
            ClientEvent::AccrueYield { delta: 1 },
            ClientEvent::ChallengeRegistered { challenge_turn: 1 },
            ClientEvent::SettleShield,
            ClientEvent::Unshield { amount: 1 },
        ];
        for event in events {
            let decoded = parse_event(&encode_event(&event)).expect("round trips");
            assert_eq!(decoded, event);
        }
    }

    #[test]
    fn effect_round_trips_every_variant_including_every_reject_reason() {
        let effects = [
            ClientEffect::None,
            ClientEffect::SubmitShield { amount: 1 },
            ClientEffect::SubmitDepositFromNote { channel_id: 1, amount: 1 },
            ClientEffect::SubmitCheckpoint { channel_id: 1, held_turn: 1 },
            ClientEffect::SubmitConcludeShield { channel_id: 1, total: 1 },
            ClientEffect::SubmitUnshield { amount: 1 },
            ClientEffect::Reject { reason: RejectionReason::ZeroAmount },
            ClientEffect::Reject { reason: RejectionReason::InsufficientBalance },
            ClientEffect::Reject { reason: RejectionReason::ChannelAlreadyOpen },
            ClientEffect::Reject { reason: RejectionReason::NoActiveChannel },
            ClientEffect::Reject { reason: RejectionReason::StaleTurn },
            ClientEffect::Reject { reason: RejectionReason::InvalidTransition },
        ];
        for effect in effects {
            let decoded = parse_effect(&encode_effect(&effect)).expect("round trips");
            assert_eq!(decoded, effect);
        }
    }

    #[test]
    fn parse_event_rejects_unknown_type_and_missing_field() {
        let unknown = Value::obj(vec![("type", Value::String("NotAnEvent".to_string()))]);
        assert!(parse_event(&unknown).is_err());
        let missing_amount = Value::obj(vec![("type", Value::String("Shield".to_string()))]);
        assert!(parse_event(&missing_amount).is_err());
    }
}
