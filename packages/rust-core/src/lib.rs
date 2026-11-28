//! `armada-mobile-core`: offline pure-Rust core (AC-013, AC-028).
//!
//! Modules:
//! - `zeroize` — ZeroizingBytes buffer (AC-013)
//! - `crypto`  — SHA-256, HMAC-SHA256, HKDF-SHA256 (RFC 4231/5869 vectors)
//! - `prover`  — ArtifactManifest SHA-256 verifier, Groth16Proof / ProverInput /
//!   ProverAdapter, DeterministicProverBoundary (RSS budget + manifest check)
//! - `signer`  — ConsumerSignerBoundary (zeroizing spend-key unwrap/sign/drop seam,
//!   batch atomicity + abort flag)
//! - `intent`  — SpendIntentContext + compute_spend_intent_digest /
//!   verify_spend_intent (AC-022)
//! - `policy`  — SpendPolicy + evaluate_policy (AC-023)
//! - `nonce_wal` — crash-safe file-backed monotonic NonceWal (AC-024)
//! - `attestation` — GrapheneOS Pixel Titan M2 attestation verifier (AC-025)
//! - `mpc`     — ThresholdQuorum (dual-curve) + aggregate_partial_signatures /
//!   quorum_change (AC-021, AC-027)
//! - `channel` — PeerChannel with versioned CipherSuiteId (AC-029)

pub mod attestation;
pub mod channel;
pub mod crypto;
pub mod intent;
pub mod mpc;
pub mod nonce_wal;
pub mod policy;
pub mod prover;
pub mod signer;
pub mod zeroize;
