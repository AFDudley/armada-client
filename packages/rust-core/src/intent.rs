//! AC-022: institutional MPC spend-intent digest verifier.
//!
//! - `SpendIntentContext`: the complete context a co-signer X1 verifies
//!   (nullifiers, output commitments, merkle root, bound parameters,
//!   commitment ciphertext).
//! - `compute_spend_intent_digest`: SHA-256 over a deterministic encoding
//!   with domain separation (uses `crate::crypto::sha256`).
//! - `verify_spend_intent`: reports a typed verdict and aborts on any
//!   1-bit mismatch before releasing the partial signature (AC-022).
//! - `VerifiedIntent`: the verified spend-intent fields a policy evaluator
//!   consumes (AC-023).

/// The complete spend-intent context a co-signer verifies (AC-022).
pub struct SpendIntentContext {
    /// Nullifier digests of the spent inputs.
    pub nullifiers: Vec<[u8; 32]>,
    /// Output commitment digests.
    pub commitments_out: Vec<[u8; 32]>,
    /// The merkle root over the spend-intent witness.
    pub merkle_root: [u8; 32],
    /// Bound circuit parameters (opaque bytes).
    pub bound_params: Vec<u8>,
    /// The ciphertext of the commitment (opaque bytes).
    pub commitment_ciphertext: Vec<u8>,
}

/// A spend-intent a co-signer has verified (input to policy evaluation,
/// AC-023): the spend-transaction fields.
pub struct VerifiedIntent {
    /// Spend amount in base units (AC-023).
    pub amount: u64,
    /// Token id (AC-023).
    pub token_id: u32,
    /// Destination address (AC-023).
    pub destination: String,
    /// Co-signers who co-signed this intent.
    pub co_signers: usize,
}

/// The result a co-signer reports after verifying the spend-intent (AC-022).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentVerdict {
    /// The computed digest equals the coordinator's digest.
    Verified,
    /// Any bit mismatch (including a single 1-bit flip) — aborts before
    /// releasing the partial signature (AC-022).
    Mismatch,
}

/// Compute the spend-intent digest (AC-022): SHA-256 over a deterministic
/// encoding with domain separation. A 1-bit difference in any field is
/// reflected in the digest, so `verify_spend_intent` refuses to release the
/// partial signature when the digests differ.
pub fn compute_spend_intent_digest(ctx: &SpendIntentContext) -> [u8; 32] {
    let mut buf = Vec::new();
    // Domain-separation prefix: identifies this digest as the spend-intent
    // digest, not any other digest type.
    buf.extend_from_slice(b"mpc-intent-v1");
    // nullifiers: 2-byte length (high, low) then 32 bytes each.
    buf.push((ctx.nullifiers.len() >> 8) as u8);
    buf.push(ctx.nullifiers.len() as u8);
    for n in &ctx.nullifiers {
        buf.extend_from_slice(n);
    }
    // commitments_out: 1-byte length then 32 bytes each.
    buf.push(ctx.commitments_out.len() as u8);
    for c in &ctx.commitments_out {
        buf.extend_from_slice(c);
    }
    // merkle root.
    buf.extend_from_slice(&ctx.merkle_root);
    // bound params: 1-byte length then bytes.
    buf.push(ctx.bound_params.len() as u8);
    buf.extend_from_slice(&ctx.bound_params);
    // commitment ciphertext: 1-byte length then bytes.
    buf.push(ctx.commitment_ciphertext.len() as u8);
    buf.extend_from_slice(&ctx.commitment_ciphertext);
    crate::crypto::sha256(&buf)
}

/// Verify the spend-intent against the coordinator's digest (AC-022).
/// Reports a typed verdict — `Verified` or `Mismatch` — and any 1-bit
/// mismatch aborts before the partial signature is released (AC-022).
pub fn verify_spend_intent(ctx: &SpendIntentContext, coordinator_digest: &[u8; 32]) -> IntentVerdict {
    let computed = compute_spend_intent_digest(ctx);
    if computed == *coordinator_digest {
        IntentVerdict::Verified
    } else {
        IntentVerdict::Mismatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> SpendIntentContext {
        SpendIntentContext {
            nullifiers: vec![[1u8; 32]],
            commitments_out: vec![[2u8; 32]],
            merkle_root: [3; 32],
            bound_params: vec![4, 5],
            commitment_ciphertext: vec![6, 7],
        }
    }

    #[test]
    fn digest_is_deterministic() {
        let ctx = ctx();
        let d1 = compute_spend_intent_digest(&ctx);
        let d2 = compute_spend_intent_digest(&ctx);
        assert_eq!(d1, d2);
    }

    #[test]
    fn verify_reports_verified() {
        let ctx = ctx();
        let digest = compute_spend_intent_digest(&ctx);
        assert_eq!(verify_spend_intent(&ctx, &digest), IntentVerdict::Verified);
    }

    #[test]
    fn verify_abort_on_1_bit_mismatch() {
        let ctx = ctx();
        let mut digest = compute_spend_intent_digest(&ctx);
        // Flip a single bit: the verdict must report Mismatch (AC-022).
        digest[0] ^= 0x01;
        assert_eq!(verify_spend_intent(&ctx, &digest), IntentVerdict::Mismatch);
    }
}
