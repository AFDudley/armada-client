//! AC-023: institutional spend policy evaluator.
//!
//! `SpendPolicy` carries the bounds an institutional co-signer enforces
//! (max amount, token/destination allowlists, minimum quorum), and
//! `evaluate_policy` deterministically rejects cap/allowlist/quorum
//! violations and reports a typed verdict.

use crate::intent::VerifiedIntent;

/// The spend policy bounds (AC-023):
/// - `max_tx_amount`: maximum spend amount in base units.
/// - `allowed_tokens`: allowlist of token ids.
/// - `allowed_destinations`: allowlist of destination addresses.
/// - `min_quorum`: minimum number of co-signers required to release a
///   partial signature.
pub struct SpendPolicy {
    pub max_tx_amount: u64,
    pub allowed_tokens: Vec<u32>,
    pub allowed_destinations: Vec<String>,
    pub min_quorum: usize,
}

/// The typed reason a spend-intent failed the policy (AC-023).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFailReason {
    /// `intent.amount > policy.max_tx_amount`.
    CapExceeded,
    /// The intent's token id is not in `allowed_tokens`.
    TokenNotAllowed,
    /// The intent's destination is not in `allowed_destinations`.
    DestinationNotAllowed,
    /// `intent.co_signers < policy.min_quorum`.
    QuorumBelowMinimum,
}

/// The result of a policy evaluation: `approved` plus an optional typed
/// failure reason (AC-023).
pub struct PolicyVerdict {
    pub approved: bool,
    pub fail_reason: Option<PolicyFailReason>,
}

/// Deterministically evaluate a verified spend-intent against the policy
/// (AC-023): rejects cap, allowlist, and quorum violations.
pub fn evaluate_policy(policy: &SpendPolicy, intent: &VerifiedIntent) -> PolicyVerdict {
    if intent.amount > policy.max_tx_amount {
        return PolicyVerdict {
            approved: false,
            fail_reason: Some(PolicyFailReason::CapExceeded),
        };
    }
    if !policy.allowed_tokens.contains(&intent.token_id) {
        return PolicyVerdict {
            approved: false,
            fail_reason: Some(PolicyFailReason::TokenNotAllowed),
        };
    }
    if !policy.allowed_destinations.contains(&intent.destination) {
        return PolicyVerdict {
            approved: false,
            fail_reason: Some(PolicyFailReason::DestinationNotAllowed),
        };
    }
    if intent.co_signers < policy.min_quorum {
        return PolicyVerdict {
            approved: false,
            fail_reason: Some(PolicyFailReason::QuorumBelowMinimum),
        };
    }
    PolicyVerdict {
        approved: true,
        fail_reason: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent::VerifiedIntent;

    fn policy() -> SpendPolicy {
        SpendPolicy {
            max_tx_amount: 1000,
            allowed_tokens: vec![1, 2],
            allowed_destinations: vec!["0xabc".into(), "0xdef".into()],
            min_quorum: 3,
        }
    }

    fn intent() -> VerifiedIntent {
        VerifiedIntent {
            amount: 500,
            token_id: 1,
            destination: "0xabc".into(),
            co_signers: 3,
        }
    }

    #[test]
    fn evaluate_reports_approved() {
        let v = evaluate_policy(&policy(), &intent());
        assert!(v.approved);
        assert_eq!(v.fail_reason, None);
    }

    #[test]
    fn evaluate_rejects_cap() {
        let i = VerifiedIntent { amount: 1001, ..intent() };
        let v = evaluate_policy(&policy(), &i);
        assert_eq!(v.fail_reason, Some(PolicyFailReason::CapExceeded));
    }

    #[test]
    fn evaluate_rejects_token() {
        let i = VerifiedIntent { token_id: 99, ..intent() };
        let v = evaluate_policy(&policy(), &i);
        assert_eq!(v.fail_reason, Some(PolicyFailReason::TokenNotAllowed));
    }

    #[test]
    fn evaluate_rejects_destination() {
        let i = VerifiedIntent { destination: "0x999".into(), ..intent() };
        let v = evaluate_policy(&policy(), &i);
        assert_eq!(v.fail_reason, Some(PolicyFailReason::DestinationNotAllowed));
    }

    #[test]
    fn evaluate_rejects_quorum() {
        let i = VerifiedIntent { co_signers: 2, ..intent() };
        let v = evaluate_policy(&policy(), &i);
        assert_eq!(v.fail_reason, Some(PolicyFailReason::QuorumBelowMinimum));
    }
}
