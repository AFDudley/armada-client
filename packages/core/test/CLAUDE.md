# packages/core/test — `node:test` suite for `@armada-client/core`

`core.test.ts` covers every positive and negative security case named by the
task: chain-ID namespace mismatch resets ONLY chain-derived state while
custody/identity records survive (AC-007), same-namespace reopen is a no-op,
batch atomicity under a fault-injected write failure, `VerifiedArtifactSource`
missing-entry and 1-bit digest-mismatch rejection (AC-028), and the full
`armada-interface` backup surface — HKDF root-secret/wallet-id derivation,
anti-phishing checksum display, entropy floor, `armada-backup-v2` round-trip,
read-only `armada-backup-v1` legacy decode, fail-closed decryption on wrong
passphrase or any 1-bit ciphertext/tag tamper, and PBKDF2 iteration-cap
enforcement on both encrypt and decrypt (AC-019, AC-020). Run under
`npm run check` (via `node scripts/test.mjs`).
