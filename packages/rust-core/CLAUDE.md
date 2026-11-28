# packages/rust-core — offline Rust core (`armada-mobile-core`)

Pure-Rust (std only, zero crates.io deps) offline crate for the mobile
armada interfaces. It backs the 16 KB Android ELF linker config (AC-028) and
the native spend-key isolation (AC-013).

- `Cargo.toml`: package `armada-mobile-core`, edition 2021, zero external
  dependencies (Rust 1.86 std only) so `cargo test` runs hermetically offline.
- `.cargo/config.toml`: `aarch64-linux-android` rustflags with
  `link-arg=-Wl,-z,max-page-size=16384` — forces 16 KB ELF PT_LOAD alignment
  (AC-028).
- `src/zeroize.rs`: `ZeroizingBytes` — zeroed on Drop via
  `write_volatile` + `compiler_fence(SeqCst)` (AC-013).
- `src/crypto.rs`: pure-Rust SHA-256 / HMAC-SHA-256 / HKDF-SHA-256 (RFC 4231 &
  RFC 5869 vectors), `derive_root_secret` (salt='armada-v1', info='root'),
  `anti_phish_checksum` — byte-identical to `packages/core/src/crypto/backup.ts`.
- `src/prover.rs`: `ArtifactManifest` SHA-256 verifier (`ArtifactIntegrityError`
  on missing/tampered, AC-028), `Groth16Proof` / `ProverInput` / `ProverAdapter`,
  and `DeterministicProverBoundary` (RSS budget < 3 GB + manifest check before
  proving).
- `src/signer.rs`: `ConsumerSignerBoundary` — zeroizing spend-key unwrap/sign/
  drop seam with batch atomicity and an abort flag (AC-013, AC-017).

`target/` is gitignored — `cargo test` must never leave untracked build
artifacts in the worktree.

Run: `cargo test --manifest-path packages/rust-core/Cargo.toml`.
Verification: `node scripts/test.mjs --verify-rust-core` (JSON: `ok`,
`cargo_test_ok`, `elf_config_ok`, `zeroize_ok`, `manifest_ok`).
