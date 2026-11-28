# packages/core/src — storage, prover, and backup functional cores

- `storage/types.ts` — `StorageAdapter`, `StorageNamespace`, `SqlExecutor` ports.
- `storage/namespaced-adapter.ts` — `NamespacedStorageAdapter`: resets ONLY
  the `merkle:`/`scan:`/`txo:` key prefixes on a `StorageNamespace` mismatch;
  every other key (custody, identity) survives untouched (AC-007).
- `storage/in-memory-sql.ts` — `InMemorySqlExecutor`: a `SqlExecutor` for
  non-mobile hosts and tests. Not a general SQL engine — it recognizes only
  the exact statement shapes `NamespacedStorageAdapter` issues and throws on
  anything else, so drift between the two is caught immediately.
- `prover/types.ts` — `ArtifactManifest`, `ArtifactSource`,
  `ArtifactIntegrityError` (`"missing-entry"` | `"digest-mismatch"`).
- `prover/verified-artifact-source.ts` — `VerifiedArtifactSource`: SHA-256(s)
  every fetched artifact against the manifest before returning it (AC-028).
- `crypto/backup.ts` — `armada-interface`-compatible HKDF-SHA-256 root-secret
  and wallet-id derivation, anti-phishing checksum, entropy floor, and
  AES-256-GCM `armada-backup-v2` encrypt/decrypt (plus read-only
  `armada-backup-v1` legacy decode). PBKDF2-SHA-256 keys the AEAD; iteration
  count is capped at `PBKDF2_ITERATIONS_MAX` on both encrypt and decrypt.
