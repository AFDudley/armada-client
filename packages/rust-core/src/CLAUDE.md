# packages/rust-core/src — offline Rust core sources

Pure-Rust (std only) modules. No external crates.

- `lib.rs`: module declarations.
- `zeroize.rs`: `ZeroizingBytes` (AC-013).
- `crypto.rs`: SHA-256, HMAC-SHA-256, HKDF-SHA-256, `derive_root_secret`,
  `anti_phish_checksum` (mirrors `packages/core/src/crypto/backup.ts`).
- `prover.rs`: `ArtifactManifest` verifier (AC-028), Groth16 proof types,
  `DeterministicProverBoundary`.
- `signer.rs`: `ConsumerSignerBoundary` (AC-013, AC-017).
