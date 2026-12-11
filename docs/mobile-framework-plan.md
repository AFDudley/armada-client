# Unified Mobile & Web Framework Plan

This document specifies the unified mobile and web architecture for `armada-client`, replacing `nodejs-mobile-react-native`
and `leveldown-nodejs-mobile` across all client surfaces (`apps/consumer`, `apps/institutional`, and `apps/web`).

## 1. Architectural Shift: Dropping `nodejs-mobile`

`nodejs-mobile-react-native` lacks a released Android 16 KB ELF page-size alignment fix and embeds a duplicate Node
runtime alongside Hermes. In the unified framework:

- **`crates/daemon`**: Post-Wave-7 consolidation replaced the Phase 1 Node
  `apps/daemon` reference implementation with the standalone Rust daemon
  (MSRV `1.86.0`); no Node pin applies to it.
- **`apps/web`**: Targets modern browsers via `@armada/sdk`, `packages/core`, `packages/custody`, and `packages/ui`.
- **`apps/consumer` & `apps/institutional`**: Run `@armada/sdk` directly inside **Expo 54 / React Native 0.81 (Hermes)**
  with `expo-sqlite` (`StorageAdapter`), `packages/enclave-module`, and `packages/rust-core`. There are **zero**
  `nodejs-mobile` or `leveldown-nodejs-mobile` dependencies anywhere in the workspace (`AC-001`, `AC-028`).

## 2. Workspace Packages

| Package / App | Role |
|---|---|
| `packages/core` | `@armada-client/core` — cross-platform wallet/channel orchestration and `expo-sqlite` `StorageAdapter` |
| `packages/custody` | `@armada-client/custody` — hardware-wrapped local custody, `signBatch`, wipe, AES-256-GCM backup parity |
| `packages/enclave-module` | `@armada-client/enclave-module` — Expo native module for StrongBox / Titan M2, Secure Enclave, biometrics |
| `packages/rust-core` | `@armada-client/rust-core` — Rust native Groth16 prover, dual-curve MPC, `nonce-wal`, Noise/X25519 peer channel |
| `packages/ui` | `@armada-client/ui` — shared UI primitives for `apps/web`, `apps/consumer`, and `apps/institutional` |
| `apps/web` | `@armada-client/web` — browser client with backup schema parity against `armada-interface` |
| `apps/consumer` | `@armada-client/consumer` — single-device mobile consumer wallet (Expo 54 / RN 0.81 Hermes) |
| `apps/institutional` | `@armada-client/institutional` — Operator / Co-Signer threshold MPC mobile app (GrapheneOS Pixel Titan M2) |

## 3. Storage & Namespace Isolation (SPEC D8, `AC-007`)

- **Linux Daemon**: `abstract-level` over `classic-level` in isolated per-role directories (avoiding exclusive file lock
  collisions).
- **Mobile (`expo-sqlite`)**: Implements `@armada/sdk` `StorageAdapter` over SQLite with explicit namespace versioning
  (chain ID, pool address, schema version). On namespace mismatch, the adapter performs a **chain-state-only reset**
  (clearing Merkle tree / commitment / sync caches) while **preserving** wrapped custody keys, MPC share epochs,
  `nonce-wal` state, and nullifier reservations.

## 4. Custody & Key Isolation (`AC-013..AC-018`)

- **No Spend Key in SDK or JS (`AC-013`)**: Raw spend keys and mnemonic entropy never enter `@armada/sdk` or JS/TS heap
  memory. All spend signing executes strictly inside the `custody-provider` / `spend-signer` boundary.
- **Fail-Closed Auth (`AC-014`)**: Every custody unlock, backup decryption, and signing invocation fails closed when
  biometric or hardware authorization is missing, expired, cancelled, or invalid.
- **Hardware KEK Wrapping (`AC-015`)**: Local custody seals spend keys and MPC shares under a non-exportable hardware
  Key Encryption Key (Android StrongBox / Keystore, iOS Secure Enclave, or Web platform keystore) before persisting.
- **Complete Wipe (`AC-016`)**: Wallet deletion or reset destroys wrapped key blobs, hardware KEK aliases, reservation
  stores, SQLite state, and native session caches without leaving recoverable secrets.
- **`signBatch` Atomicity + `AbortSignal` (`AC-017`)**: Batch signing executes all requested signatures atomically or
  aborts cleanly when `AbortSignal` fires, returning zero partial signatures and zeroing ephemeral buffers.
- **Zero Secret Telemetry (`AC-018`)**: Logs, structured errors, crash reports, and diagnostics never emit spend keys,
  MPC shares, nonces, plaintext backups, or unredacted secrets.

## 5. Recovery & Portability (`AC-019..AC-021`)

- **Web–Mobile Backup Parity (`AC-019`)**: Cloud backup envelopes, KDF parameters, and payload schemas are byte-for-byte
  compatible between `apps/web` (`armada-interface`) and mobile apps (`apps/consumer`, `apps/institutional`).
- **AES-256-GCM AEAD (`AC-020`)**: Every `encrypted-backup` uses AES-256-GCM AEAD carrying a versioned `CipherSuiteId`
  header and rejects any payload with an invalid authentication tag, truncated AAD, or unrecognized `CipherSuiteId`.
- **Quorum-Change Resharing (`AC-021`)**: Institutional `quorum-change` resharing preserves both the user's `0zk`
  shielded address and the `HubCustodian` secp256k1 public key while cryptographically evicting the prior share epoch.

## 6. Institutional MPC & GrapheneOS Pixel Titan M2 Attestation (`AC-022..AC-027`)

- **Dual Threshold MPC (`AC-027`)**:
  - Shielded `0zk` spend authority: BabyJubJub Schnorr threshold signing via `ship-armada/multi-party-schnorr@1a63ab7`.
  - EVM `HubCustodian` EIP-1271 authority: secp256k1 FROST threshold signing via `frost-secp256k1-evm` `3.0.0`.
- **Independent Spend Intent Verification (`AC-022`)**: Every `co-signer` independently recomputes
  `computeSpendIntentDigest` from canonical transaction inputs and rejects any request whose digest mismatches.
- **Local Policy Check (`AC-023`)**: Prior to entering any MPC round, the `co-signer` evaluates local policy rules
  (destination allowlists, per-transaction caps, epoch velocity limits) against the verified spend intent.
- **Crash-Safe Monotonic `nonce-wal` (`AC-024`)**: MPC signing persists and `fsync`s a monotonic `nonce-wal` entry before
  emitting round-1 commitments or round-2 signature shares, refusing any nonce reuse across crashes or restarts.
- **GrapheneOS Pixel Titan M2 Attestation (`AC-025`)**: Peer verification validates Android KeyStore / StrongBox (Titan
  M2) attestation chains in **`SELF_SIGNED`** mode (matching GrapheneOS Verified Boot), checking:
  1. Pinned `verifiedBootKey` (SHA-256 digest of the GrapheneOS AVB root public key),
  2. `deviceLocked === true` (Verified Boot locked state),
  3. Pinned APK signing certificate digest (`packageCertificateDigests`).
- **Operator / Co-Signer Role Separation (`AC-026`)**: Institutional deployments enforce strict role separation across
  distinct attested devices so no single device holds a signing quorum or combines Operator and Co-Signer privileges.

## 7. Mobile Runtime & Authenticated Peer Channel (`AC-028`, `AC-029`)

- **Mobile Runtime Budgets (`AC-028`)**:
  - SHA-256 verified `ArtifactSource` manifest (`circuits.manifest.json`) before loading any circuit artifact.
  - Zero `nodejs-mobile` references in `package.json`, native build scripts, or APK/IPA bundles.
  - 16 KB ELF page-size alignment (`-Wl,-z,max-page-size=16384`) for all `arm64-v8a` native shared libraries.
  - Peak RSS strictly `< 3 GB` during native Groth16 proving in `packages/rust-core`.
- **Authenticated Peer Channel (`AC-029`)**: Operator ↔ Co-Signer communication uses a Noise/X25519 transport channel
  whose static identity is pinned to the device's attested StrongBox P-256 key, framed with a versioned `CipherSuiteId`
  header. Version 1 ships **zero runtime PQ code**; post-quantum migration is deferred to [pq-roadmap.md](pq-roadmap.md).
