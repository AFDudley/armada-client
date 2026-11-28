//! AC-021 / AC-027: institutional dual-curve threshold quorum.
//!
//! - `ThresholdQuorum`: dual-curve (0zk/BabyJubJub + HubCustodian
//!   secp256k1) group public keys, threshold t-of-n, and a share epoch.
//! - `aggregate_partial_signatures`: validates each partial signature
//!   comes from a current member at the current share epoch, then
//!   aggregates them into a single digest.
//! - `quorum_change`: replaces the member set, preserves the identical
//!   group public keys, and increments the share epoch so old-epoch or
//!   evicted co-signers' partials are rejected (AC-021, AC-027).

use crate::crypto;

/// A dual-curve institutional quorum (AC-021, AC-027): the 0zk/BabyJubJub
/// and HubCustodian (secp256k1) group public keys, a t-of-n threshold, and
/// a share epoch.
pub struct ThresholdQuorum {
    /// Co-signer identities.
    pub members: Vec<String>,
    /// 0zk / BabyJubJub group public keys (32-byte digests).
    pub baby_jubjub_keys: Vec<[u8; 32]>,
    /// HubCustodian secp256k1 group public keys (32-byte digests).
    pub hub_custodian_keys: Vec<[u8; 32]>,
    /// Minimum number of partial signatures required to release.
    pub threshold: usize,
    /// The current share epoch (incremented by quorum_change).
    pub share_epoch: u32,
}

/// A partial signature from a co-signer (AC-021, AC-027).
pub struct PartialSignature {
    /// The co-signer that produced this partial signature.
    pub member: String,
    /// The share epoch the partial was produced under.
    pub share_epoch: u32,
    /// The partial signature bytes (aggregated into a group digest).
    pub payload: Vec<u8>,
}

/// The typed reason partial-signature aggregation failed (AC-021, AC-027).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuorumError {
    /// The partial signature is not from a current quorum member (evicted
    /// co-signer, AC-021).
    NotMember,
    /// The partial signature was produced under an old share epoch (AC-021,
    /// AC-027).
    OldEpoch,
    /// Fewer than the threshold number of valid partial signatures.
    BelowThreshold,
}

/// Aggregate partial signatures from the current members of the quorum
/// (AC-021, AC-027): each partial must come from a current member at the
/// current share epoch; the result is a SHA-256 digest with domain
/// separation.
pub fn aggregate_partial_signatures(
    quorum: &ThresholdQuorum,
    sigs: &[PartialSignature],
) -> Result<[u8; 32], QuorumError> {
    let mut valid = Vec::with_capacity(sigs.len());
    for sig in sigs {
        if !quorum.members.contains(&sig.member) {
            return Err(QuorumError::NotMember);
        }
        if sig.share_epoch != quorum.share_epoch {
            return Err(QuorumError::OldEpoch);
        }
        valid.push(sig);
    }
    if valid.len() < quorum.threshold {
        return Err(QuorumError::BelowThreshold);
    }
    // Deterministic aggregation: sort by (member, payload) and hash the
    // concatenation with domain separation.
    valid.sort_by(|a, b| a.member.cmp(&b.member).then_with(|| a.payload.cmp(&b.payload)));
    let mut buf = Vec::new();
    buf.extend_from_slice(b"mpc-agg-v1");
    for sig in &valid {
        buf.extend_from_slice(sig.member.as_bytes());
        buf.extend_from_slice(&sig.payload);
    }
    Ok(crypto::sha256(&buf))
}

/// Replace the quorum member set (AC-021, AC-027): preserves the identical
/// 0zk/BabyJubJub and HubCustodian group public keys while incrementing the
/// share epoch, so any partial signature from an evicted co-signer or an
/// old epoch is rejected.
pub fn quorum_change(quorum: &ThresholdQuorum, new_members: &[String]) -> ThresholdQuorum {
    let n = new_members.len();
    ThresholdQuorum {
        members: new_members.to_vec(),
        baby_jubjub_keys: quorum.baby_jubjub_keys.clone(),
        hub_custodian_keys: quorum.hub_custodian_keys.clone(),
        threshold: quorum.threshold.min(n),
        share_epoch: quorum.share_epoch + 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quorum() -> ThresholdQuorum {
        ThresholdQuorum {
            members: vec!["alice".into(), "bob".into(), "carol".into(), "dave".into()],
            baby_jubjub_keys: vec![[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]],
            hub_custodian_keys: vec![[5u8; 32], [6u8; 32], [7u8; 32], [8u8; 32]],
            threshold: 3,
            share_epoch: 1,
        }
    }

    fn sig(member: &str, payload: u8) -> PartialSignature {
        PartialSignature {
            member: member.to_string(),
            share_epoch: 1,
            payload: vec![payload],
        }
    }

    #[test]
    fn aggregate_reports_digest() {
        let q = quorum();
        let sigs = vec![sig("alice", 1), sig("bob", 2), sig("carol", 3)];
        let d = aggregate_partial_signatures(&q, &sigs);
        assert!(d.is_ok());
        // Re-run: deterministic digest.
        let d2 = aggregate_partial_signatures(&q, &sigs);
        assert_eq!(d.unwrap(), d2.unwrap());
    }

    #[test]
    fn aggregate_rejects_evicted_or_old_epoch() {
        let q = quorum();
        let sigs = vec![
            sig("alice", 1),
            sig("bob", 2),
            sig("carol", 3),
            sig("eve", 4),
        ];
        let r = aggregate_partial_signatures(&q, &sigs);
        assert_eq!(r.unwrap_err(), QuorumError::NotMember);
    }

    #[test]
    fn quorum_change_preserves_keys_and_increments_epoch() {
        let q = quorum();
        let next = quorum_change(&q, &["x".into(), "y".into(), "z".into(), "w".into()]);
        assert_eq!(next.baby_jubjub_keys, q.baby_jubjub_keys);
        assert_eq!(next.hub_custodian_keys, q.hub_custodian_keys);
        assert_eq!(next.share_epoch, q.share_epoch + 1);
        assert_eq!(next.threshold, 3); // min(3, 4)
        // A partial from an old epoch (1) is rejected under the new epoch (2).
        let sigs = vec![
            PartialSignature {
                member: "x".to_string(),
                share_epoch: 1,
                payload: vec![9],
            },
            PartialSignature {
                member: "y".to_string(),
                share_epoch: 1,
                payload: vec![9],
            },
            PartialSignature {
                member: "z".to_string(),
                share_epoch: 1,
                payload: vec![9],
            },
        ];
        let r = aggregate_partial_signatures(&next, &sigs);
        assert_eq!(r.unwrap_err(), QuorumError::OldEpoch);
    }

    #[test]
    fn quorum_change_threshold_clamped_to_member_count() {
        let q = quorum();
        let next = quorum_change(&q, &["a".into(), "b".into()]);
        // threshold min(3, 2) == 2
        assert_eq!(next.threshold, 2);
    }
}
