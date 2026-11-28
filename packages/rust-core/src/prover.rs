//! AC-028: Artifact manifest verifier + Groth16 proof types + DeterministicProverBoundary.
//!
//! - `ArtifactManifest`: SHA-256 verifier that rejects missing or tampered
//!   artifacts with `ArtifactIntegrityError`.
//! - `Groth16Proof`, `ProverInput`, and the `ProverAdapter` trait.
//! - `DeterministicProverBoundary`: enforces an RSS budget (< 3 GB) and
//!   verifies the manifest before proving.

use crate::crypto;
use std::collections::HashMap;

// --- ArtifactManifest ---------------------------------------------------------

/// SHA-256 digest of a committed circuit artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactEntry {
    pub path: String,
    pub sha256: [u8; 32],
}

/// A set of circuit artifacts (wasm / zkey / vkey) each carrying its SHA-256
/// digest. The verifier compares the observed bytes to the committed digest.
pub struct ArtifactManifest {
    entries: HashMap<String, [u8; 32]>,
}

/// Why an artifact failed integrity verification (AC-028).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactIntegrityReason {
    /// No manifest entry names this artifact.
    Missing,
    /// A manifest entry exists but the observed digest does not match.
    Tampered,
}

/// Thrown when a manifest artifact is missing or its bytes do not match the
/// committed SHA-256 digest (AC-028).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactIntegrityError {
    pub path: String,
    pub observed: [u8; 32],
    pub expected: Option<[u8; 32]>,
    pub reason: ArtifactIntegrityReason,
}

impl std::fmt::Display for ArtifactIntegrityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "artifact integrity failure for '{}': {:?}",
            self.path, self.reason
        )
    }
}
impl std::error::Error for ArtifactIntegrityError {}

impl ArtifactManifest {
    /// Builds a manifest from a list of (path, digest) entries.
    pub fn new(entries: Vec<ArtifactEntry>) -> Self {
        ArtifactManifest {
            entries: entries.into_iter().map(|e| (e.path, e.sha256)).collect(),
        }
    }

    /// Verifies `bytes` against the digest recorded for `path`. Returns
    /// `Ok` if the digests match, or `Err(ArtifactIntegrityError)` on a
    /// missing artifact or digest mismatch (AC-028).
    pub fn verify(&self, path: &str, bytes: &[u8]) -> Result<(), ArtifactIntegrityError> {
        let expected = match self.entries.get(path) {
            Some(d) => *d,
            None => {
                return Err(ArtifactIntegrityError {
                    path: path.to_string(),
                    observed: crypto::sha256(bytes),
                    expected: None,
                    reason: ArtifactIntegrityReason::Missing,
                });
            }
        };
        let observed = crypto::sha256(bytes);
        if observed == expected {
            Ok(())
        } else {
            Err(ArtifactIntegrityError {
                path: path.to_string(),
                observed,
                expected: Some(expected),
                reason: ArtifactIntegrityReason::Tampered,
            })
        }
    }
}

// --- Prover types --------------------------------------------------------------

/// A Groth16 proof: the serialized proof bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Groth16Proof {
    pub data: Vec<u8>,
}

/// The input a native prover consumes to prove a circuit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProverInput {
    pub circuit: String,
    pub inputs: Vec<u8>,
}

/// Adapter seam for a native prover: proves `input` and reports a result.
pub trait ProverAdapter {
    fn prove(&self, input: &ProverInput) -> Groth16Proof;
}

// --- DeterministicProverBoundary -----------------------------------------------

/// Why `DeterministicProverBoundary::prove` refused to call the adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProveRefusal {
    /// The circuit's artifact failed manifest verification.
    Integrity(ArtifactIntegrityError),
    /// The configured RSS budget exceeds the 3 GB deterministic-prover cap.
    RssBudgetExceeded { budget_bytes: u64 },
}

/// Enforces an RSS budget (< 3 GB) and verifies the artifact manifest before
/// proving (AC-028).
pub struct DeterministicProverBoundary {
    pub manifest: ArtifactManifest,
    pub rss_budget_bytes: u64,
}

const RSS_BUDGET_CAP_BYTES: u64 = 3 * 1024 * 1024 * 1024;

impl DeterministicProverBoundary {
    pub fn new(manifest: ArtifactManifest, rss_budget_bytes: u64) -> Self {
        DeterministicProverBoundary {
            manifest,
            rss_budget_bytes,
        }
    }

    /// Verifies the manifest and checks the RSS budget before delegating to
    /// the native prover. Returns the `Groth16Proof` on success, or a
    /// `ProveRefusal` if the artifact is missing/tampered or the budget
    /// exceeds the 3 GB cap.
    pub fn prove(
        &self,
        input: &ProverInput,
        adapter: &dyn ProverAdapter,
    ) -> Result<Groth16Proof, ProveRefusal> {
        if self.rss_budget_bytes >= RSS_BUDGET_CAP_BYTES {
            return Err(ProveRefusal::RssBudgetExceeded {
                budget_bytes: self.rss_budget_bytes,
            });
        }
        self.manifest
            .verify(&input.circuit, &input.inputs)
            .map_err(ProveRefusal::Integrity)?;
        Ok(adapter.prove(input))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct EchoProver;
    impl ProverAdapter for EchoProver {
        fn prove(&self, input: &ProverInput) -> Groth16Proof {
            Groth16Proof {
                data: input.inputs.clone(),
            }
        }
    }

    /// AC-028: manifest verification rejects a tampered artifact.
    #[test]
    fn manifest_rejects_tamper() {
        let good = [1u8, 2, 3, 4];
        let digest = crypto::sha256(&good);
        let manifest = ArtifactManifest::new(vec![ArtifactEntry {
            path: "join.wasm".into(),
            sha256: digest,
        }]);
        assert_eq!(manifest.verify("join.wasm", &good), Ok(()));

        let mut tampered = good;
        tampered[0] ^= 0x01;
        let err = manifest.verify("join.wasm", &tampered).unwrap_err();
        assert_eq!(err.reason, ArtifactIntegrityReason::Tampered);
    }

    /// AC-028: a missing artifact must be rejected.
    #[test]
    fn manifest_rejects_missing() {
        let manifest = ArtifactManifest::new(vec![ArtifactEntry {
            path: "join.wasm".into(),
            sha256: crypto::sha256(&[1u8, 2, 3, 4]),
        }]);
        let err = manifest.verify("absent.wasm", &[9u8, 8]).unwrap_err();
        assert_eq!(err.reason, ArtifactIntegrityReason::Missing);
    }

    /// If a native-prover proves a circuit then the native-prover reports a
    /// result (this pebble's top-level invariant): a verified circuit with a
    /// budget under the cap reports a `Groth16Proof`.
    #[test]
    fn prove_reports_result_when_verified_and_in_budget() {
        let inputs = vec![5u8, 6, 7];
        let manifest = ArtifactManifest::new(vec![ArtifactEntry {
            path: "join.wasm".into(),
            sha256: crypto::sha256(&inputs),
        }]);
        let boundary = DeterministicProverBoundary::new(manifest, 1024);
        let input = ProverInput {
            circuit: "join.wasm".into(),
            inputs,
        };
        let proof = boundary.prove(&input, &EchoProver).expect("must prove");
        assert_eq!(proof.data, vec![5u8, 6, 7]);
    }

    /// A tampered artifact refuses to prove, surfacing the integrity error.
    #[test]
    fn prove_refuses_tampered_artifact() {
        let manifest = ArtifactManifest::new(vec![ArtifactEntry {
            path: "join.wasm".into(),
            sha256: crypto::sha256(&[1u8, 2, 3]),
        }]);
        let boundary = DeterministicProverBoundary::new(manifest, 1024);
        let input = ProverInput {
            circuit: "join.wasm".into(),
            inputs: vec![9u8, 9, 9],
        };
        let err = boundary.prove(&input, &EchoProver).unwrap_err();
        assert_eq!(
            err,
            ProveRefusal::Integrity(ArtifactIntegrityError {
                path: "join.wasm".into(),
                observed: crypto::sha256(&[9u8, 9, 9]),
                expected: Some(crypto::sha256(&[1u8, 2, 3])),
                reason: ArtifactIntegrityReason::Tampered,
            })
        );
    }

    /// An RSS budget at/over the 3 GB cap refuses to prove.
    #[test]
    fn prove_refuses_over_budget() {
        let manifest = ArtifactManifest::new(vec![ArtifactEntry {
            path: "join.wasm".into(),
            sha256: crypto::sha256(&[1u8]),
        }]);
        let boundary = DeterministicProverBoundary::new(manifest, 3 * 1024 * 1024 * 1024);
        let input = ProverInput {
            circuit: "join.wasm".into(),
            inputs: vec![1u8],
        };
        let err = boundary.prove(&input, &EchoProver).unwrap_err();
        assert_eq!(
            err,
            ProveRefusal::RssBudgetExceeded {
                budget_bytes: 3 * 1024 * 1024 * 1024
            }
        );
    }
}
