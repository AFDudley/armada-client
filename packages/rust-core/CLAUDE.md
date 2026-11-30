# packages/rust-core — offline Rust core (`armada-mobile-core`)

Rust crate for the mobile armada interfaces. Backs the 16 KB Android ELF
linker config (AC-028) and the native spend-key isolation (AC-013). Stage 2
(S2-0) unified its crypto onto the single authoritative audited
`crates/armada-crypto` core — it is no longer a zero-crates.io-dependency
crate (see `Cargo.toml`'s comment for the vendoring story), and it is now a
member of the root workspace (`Cargo.toml`'s `members`), sharing that
workspace's single `Cargo.lock`.

- `Cargo.toml`: package `armada-mobile-core`, edition 2021, ONE dependency —
  `armada-crypto` (a path dependency on `crates/armada-crypto`, already a
  member of this same workspace — zero new registry entries).
- `.cargo/config.toml`: `aarch64-linux-android` rustflags with
  `link-arg=-Wl,-z,max-page-size=16384` — forces 16 KB ELF PT_LOAD alignment
  (AC-028). Untouched by Stage 2; still resolved from this directory
  whenever `cargo` is invoked with it as the working/manifest directory.
- `src/zeroize.rs`: `ZeroizingBytes` — zeroed on Drop via
  `armada_crypto::Zeroize` (RustCrypto's audited `zeroize` crate, AC-013).
- `src/crypto.rs`: thin wrappers over `armada_crypto::{sha256, hmac_sha256,
  hkdf_extract_sha256, hkdf_expand_sha256, anti_phish_checksum}` —
  `derive_root_secret` (salt='armada-v1', info='root') and
  `anti_phish_checksum` stay byte-identical to
  `packages/core/src/crypto/backup.ts`; the actual FIPS 180-4 / RFC 4231 /
  RFC 5869 logic now lives in `crates/armada-crypto/src/primitives.rs`.
- `src/prover.rs`: `ArtifactManifest` SHA-256 verifier (`ArtifactIntegrityError`
  on missing/tampered, AC-028), `Groth16Proof` / `ProverInput` / `ProverAdapter`,
  and `DeterministicProverBoundary` (RSS budget < 3 GB + manifest check before
  proving).
- `src/signer.rs`: `ConsumerSignerBoundary` — zeroizing spend-key unwrap/sign/
  drop seam with batch atomicity and an abort flag (AC-013, AC-017).

`target/` is gitignored — `cargo test` must never leave untracked build
artifacts in the worktree.

Run: `cargo test --manifest-path packages/rust-core/Cargo.toml` (also
exercised via the root workspace's `cargo test --workspace`, now that this
crate is a member).
Verification: `node scripts/test.mjs --verify-rust-core` (JSON: `ok`,
`cargo_test_ok`, `elf_config_ok`, `zeroize_ok`, `manifest_ok`) and
`node scripts/test.mjs --verify-stage2-channels` (crypto-core unification +
Phase 2 MessageTransport + HubCustodian 21-path matrix).
