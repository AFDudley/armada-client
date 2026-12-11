# armada-client Domain Glossary

Canonical domain vocabulary shared across `docs/SPEC.md`, `docs/mobile-framework-plan.md`, `docs/exophial-plan.md`,
`docs/pq-roadmap.md`, `.exophial/invariants.ir.json`, and `.exophial/lkb/glossary.txt`.

| Term | Definition |
|---|---|
| `adjudicator` | `ArmadaNitroAdjudicator` on-chain contract handling `depositFromNote`, challenges, and state channel settlement (`SPEC D10`). |
| `artifact-source` | Component loading Groth16 circuit artifacts (`.wasm`, `.zkey`, `.vkey`) verified by SHA-256 against `circuits.manifest.json` (`AC-028`). |
| `broadcaster` | Shielded transaction relayer identity (`broadcasterRailgunAddress`) receiving static relayer fees. |
| `calldata` | ABI-encoded EVM transaction payload validated by the relayer pipeline (`AC-004`, `AC-012`). |
| `channel-deposit` | Relayer-compatible `ArmadaNitroAdjudicator.depositFromNote` call funding a state channel from shielded notes (`AC-004`). |
| `CipherSuiteId` | Explicit versioned cryptographic suite identifier in peer channel frames and backup headers providing a v1 PQ agility seam (`AC-020`, `AC-029`). |
| `co-signer` | Institutional MPC participant device (attested GrapheneOS Pixel Titan M2) that independently recomputes `computeSpendIntentDigest` and enforces local policy before signing (`AC-022`, `AC-023`, `AC-026`). |
| `config` | Typed runtime configuration derived from network deployment manifests and validated at startup (`AC-005`, `AC-009`). |
| `custodian` | `HubCustodian` smart contract validating EIP-1271 signatures from the institutional secp256k1 FROST threshold key (`AC-021`, `AC-027`). |
| `custody-provider` | Isolated key custody boundary (`packages/custody`) ensuring raw spend keys and MPC shares never cross into `@armada/sdk` or JS/TS memory (`AC-013..AC-018`). |
| `daemon` | Standalone native Linux daemon (`crates/daemon`) serving `armada-core-model::step` over HTTP/1.1 with SQLite persistence via `rusqlite` (`SPEC D1`, `D8`). |
| `device-attestation` | Hardware key attestation verification for GrapheneOS Pixel Titan M2 StrongBox in `SELF_SIGNED` mode checking pinned `verifiedBootKey`, `deviceLocked`, and pinned APK digest (`AC-025`). |
| `encrypted-backup` | AES-256-GCM AEAD encrypted wallet backup payload with versioned `CipherSuiteId` header and web–mobile parity with `armada-interface` (`AC-019`, `AC-020`). |
| `fee-schedule` | Static raw-USDC per-operation fee table loaded from config without dynamic price feeds (`AC-005`). |
| `invariant` | Formal architectural constraint (`AC-000..AC-029`) tracked in `.exophial/invariants.ir.json` and emitted to `packages/invariants/src/invariants_gen.ts`. |
| `key-share` | Threshold MPC secret share (BabyJubJub Schnorr or secp256k1 FROST) wrapped under a hardware KEK (`AC-015`, `AC-021`). |
| `manifest` | Deployment or circuit artifact manifest (`circuits.manifest.json`) pinning addresses or SHA-256 digests (`AC-028`). |
| `native-prover` | Rust native Groth16 prover in `packages/rust-core` operating under `< 3 GB` RSS and 16 KB `arm64-v8a` ELF alignment (`AC-028`). |
| `nonce-wal` | Crash-safe, `fsync`ed monotonic write-ahead log recording MPC nonces before round-1 commitments or round-2 shares to prevent nonce reuse (`AC-024`). |
| `note-reservation` | Persistent record locking committed note nullifiers across restarts until mined or explicitly released (`AC-011`). |
| `nullifier` | Unique cryptographic spend tag of a shielded note preventing double-spends (`AC-011`). |
| `peer-channel` | Authenticated Noise/X25519 transport channel pinned to attested StrongBox P-256 device keys with a `CipherSuiteId` header (`AC-029`). |
| `quorum-change` | Threshold MPC resharing protocol preserving the `0zk` shielded address and `HubCustodian` key while cryptographically evicting the prior share epoch (`AC-021`). |
| `registry` | Canonical invariant registry (`@armada-client/invariants`) validating the acyclic tree rooted at `AC-000`. |
| `relayer` | Service validating and submitting `pool.transact` and `depositFromNote` transactions (`AC-003`, `AC-004`, `AC-009`). |
| `shielded-wallet` | `@armada/sdk`-backed wallet managing shielded balances, note selection, reservations, and backups (`AC-002`, `AC-011`). |
| `spend-intent` | Canonical transaction input payload hashed via `computeSpendIntentDigest` and independently verified by every `co-signer` (`AC-022`). |
| `spend-signer` | Isolated signing component inside `custody-provider` enforcing fail-closed auth and atomic `signBatch` with `AbortSignal` (`AC-014`, `AC-017`). |
| `watchtower` | Channel monitoring role answering `ChallengeRegistered` events within the challenge window (`SPEC` Phase 2). |
| `block-progress` | Parent-hash block-progress lineage from `mobymask-v2` that the standalone `rust-watcher` consumes for proof-carrying chain event indexing and Nitro watchtower dispute response (`AC-030`). |
| `core-model` | The single authoritative `#![no_std] + alloc` Rust functional core (`crates/core-model`), anchored on `AFDudley/armada-lean` and translation-validated via `Lean -> Rust -> Lean` with Charon+Aeneas, with zero skipped checks (`AC-000`). |
| `gluing-invariant` | An invariant gluing two adjacent architecture layers together; refined by fixing the construction, never repaired by a periodic sweeper (`docs/process.md`). |
| `hub-custodian` | `HubCustodian` smart contract validating EIP-1271 signatures from the institutional secp256k1 FROST threshold key; the browser end-goal is `shield -> HubCustodian yield -> shield out` (`AC-001`, `AC-021`, `AC-027`). |
| `rust-watcher` | The standalone Rust crate consuming the mobymask-v2 parent-hash `block-progress` lineage for chain event indexing and Nitro watchtower dispute response, deprecating `watcher-v2`, `watcher-ts`, and `Ponder` (`AC-030`). |
| `translation-validation` | The `Lean -> Rust -> Lean` round-trip (Charon + Aeneas) proving the emitted `crates/core-model` Rust matches the Lean specification, so no unverified translator sits in the TCB. |
