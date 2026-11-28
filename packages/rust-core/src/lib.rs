//! `armada-mobile-core`: offline pure-Rust core (AC-013, AC-028).
//!
//! Modules:
//! - `zeroize` — ZeroizingBytes buffer (AC-013)
//! - `crypto`  — SHA-256, HMAC-SHA256, HKDF-SHA256 (RFC 4231/5869 vectors)
//! - `prover`  — ArtifactManifest SHA-256 verifier, Groth16Proof / ProverInput /
//!   ProverAdapter, DeterministicProverBoundary (RSS budget + manifest check)
//! - `signer`  — ConsumerSignerBoundary (zeroizing spend-key unwrap/sign/drop seam,
//!   batch atomicity + abort flag)

pub mod crypto;
pub mod prover;
pub mod signer;
pub mod zeroize;
