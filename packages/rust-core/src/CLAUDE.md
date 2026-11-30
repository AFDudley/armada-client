# packages/rust-core/src — offline Rust core sources

Stage 2 (S2-0): every module here binds its crypto to the single
authoritative `crates/armada-crypto` audited core (one path dependency,
`Cargo.toml`) instead of a hand-rolled implementation.

- `lib.rs`: module declarations.
- `zeroize.rs`: `ZeroizingBytes` (AC-013) — zeroed on Drop via
  `armada_crypto::Zeroize`.
- `crypto.rs`: thin wrappers over `armada_crypto`'s SHA-256, HMAC-SHA-256,
  HKDF-SHA-256, `derive_root_secret`, `anti_phish_checksum` (mirrors
  `packages/core/src/crypto/backup.ts`).
- `prover.rs`: `ArtifactManifest` verifier (AC-028), Groth16 proof types,
  `DeterministicProverBoundary`.
- `signer.rs`: `ConsumerSignerBoundary` (AC-013, AC-017).
