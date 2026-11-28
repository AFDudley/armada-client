# packages/core — Cross-platform wallet/channel orchestration (`@armada-client/core`)

Typed ESM package, zero external dependencies (Node 18 `node:crypto` only).
Ports and implementations shared by the Linux daemon and the mobile/web
clients (SPEC D8, `docs/mobile-framework-plan.md` §3):

- `storage/`: the `StorageAdapter` port matching `@armada/sdk`'s own contract,
  a `SqlExecutor` port an `expo-sqlite` database satisfies directly, and
  `NamespacedStorageAdapter` — a chain-state-only reset on `StorageNamespace`
  mismatch, preserving custody/identity records (AC-007).
- `prover/`: `VerifiedArtifactSource`, wrapping any `ArtifactSource` with a
  SHA-256 check against `circuits.manifest.json` digests before returning
  circuit bytes (AC-028).
- `crypto/backup.ts`: `armada-interface`-compatible HKDF key derivation and
  AES-256-GCM backup envelope encrypt/decrypt (AC-019, AC-020).

`node scripts/test.mjs --verify-core` builds this package and exercises all
three (storage reset, artifact tamper rejection, backup round-trip + tamper
rejection), printing `{ ok, storage_ok, artifacts_ok, backup_ok }`.
