//! AC-013 / AC-017: `ConsumerSignerBoundary` — the zeroizing spend-key
//! unwrap / sign / drop seam with batch atomicity and an abort flag.

use crate::zeroize::ZeroizingBytes;

/// Thrown when a signer batch is aborted before release (AC-017).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbortedError {
    pub reason: String,
}
impl std::fmt::Display for AbortedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "signBatch aborted: {}", self.reason)
    }
}
impl std::error::Error for AbortedError {}

/// A request for the consumer signer to sign (spend transaction).
#[derive(Debug, Clone)]
pub struct SpendSignRequest {
    pub target: String,
    pub data: Vec<u8>,
}

/// Result of a signed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendSignature {
    pub signature: Vec<u8>,
}

/// The zeroizing consumer-signer boundary (AC-013, AC-017):
/// - Unwraps a spend key into a `ZeroizingBytes` buffer.
/// - Signs a batch atomically (all-or-nothing): `sign_batch` either signs
///   every request or (on `abort`) signs none.
/// - Supports an abort flag: aborting before release rejects with
///   `AbortedError` and returns zero signatures.
/// - On drop, the spend-key buffer is zeroed deterministically
///   (delegates to `ZeroizingBytes::drop`).
pub struct ConsumerSignerBoundary {
    pub key: ZeroizingBytes,
}

impl ConsumerSignerBoundary {
    /// Unwraps `spend_key` into a zeroizing buffer.
    pub fn new(spend_key: &[u8]) -> Self {
        ConsumerSignerBoundary {
            key: ZeroizingBytes::new(spend_key.to_vec()),
        }
    }

    /// Signs a batch of requests atomically. On abort before release,
    /// rejects with `AbortedError` and returns zero signatures (AC-017).
    ///
    /// The spend key never leaves this boundary: each signature is a
    /// deterministic HMAC-SHA-256 of the target and data, keyed by the
    /// zeroizing spend-key buffer — a real native signer would instead
    /// produce an ECDSA/secp256k1 signature over the same seam.
    pub fn sign_batch(
        &self,
        requests: &[SpendSignRequest],
        abort: bool,
    ) -> Result<Vec<SpendSignature>, AbortedError> {
        if abort {
            return Err(AbortedError {
                reason: "aborted-before-release".into(),
            });
        }
        let key_bytes = self.key.as_slice();
        let mut out = Vec::with_capacity(requests.len());
        for req in requests {
            let mut msg = Vec::with_capacity(req.target.len() + req.data.len());
            msg.extend_from_slice(req.target.as_bytes());
            msg.extend_from_slice(&req.data);
            out.push(SpendSignature {
                signature: crate::crypto::hmac_sha256(key_bytes, &msg).to_vec(),
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reqs() -> Vec<SpendSignRequest> {
        vec![
            SpendSignRequest {
                target: "0x0000000000000000000000000000000000000001".into(),
                data: vec![0x04],
            },
            SpendSignRequest {
                target: "0x0000000000000000000000000000000000000002".into(),
                data: vec![0x05],
            },
        ]
    }

    /// Atomic success: all requests in the batch are signed, each with a
    /// distinct 32-byte signature.
    #[test]
    fn batch_signs_all_atomically() {
        let signer = ConsumerSignerBoundary::new(&[7u8; 32]);
        let sigs = signer.sign_batch(&reqs(), false).expect("must sign");
        assert_eq!(sigs.len(), 2);
        assert_eq!(sigs[0].signature.len(), 32);
        assert_ne!(sigs[0].signature, sigs[1].signature);
    }

    /// AC-017: a batch abort before release rejects with `AbortedError` and
    /// zero signatures.
    #[test]
    fn batch_abort_rejects() {
        let signer = ConsumerSignerBoundary::new(&[7u8; 32]);
        let r = signer.sign_batch(&reqs(), true);
        assert!(r.is_err());
        assert_eq!(
            r.unwrap_err(),
            AbortedError {
                reason: "aborted-before-release".into()
            }
        );
    }

    /// AC-013: dropping the signer deterministically zeroes the spend-key
    /// buffer (delegates to `ZeroizingBytes` Drop).
    #[test]
    fn drop_zeroes_spend_key() {
        let signer = ConsumerSignerBoundary::new(&[7u8; 32]);
        let p = signer.key.as_ptr();
        let n = signer.key.len();
        drop(signer);
        assert!(
            (0..n).all(|i| unsafe { *p.add(i) == 0u8 }),
            "dropping the signer did not zero the spend-key buffer"
        );
    }
}
