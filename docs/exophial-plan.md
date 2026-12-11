# Exophial Wave Plan (Linear Peak-Context Sizing)

This plan organizes `armada-client` delivery into waves W0–W5 executed by isolated `exophial` workers.

## Sizing Model

- **Unit**: **1 pt = 10,000 peak tokens** of linear worker context budget (code + spec + tests + verification output
  held simultaneously within a single pebble execution).
- **MVP Scope (W0–W4)**: **195 pts** (delivers daemon, web, consumer mobile, hardware custody, native prover, and core
  institutional MPC/attestation foundation).
- **Total Program (W0–W5)**: **232 pts** (adds full institutional UX, multi-device quorum-change flows, and 21-path
  channel/watchtower release hardening in W5).

## Wave Summary

| Wave | Scope | Points | Cumulative |
|---|---|---:|---:|
| **W0** | Spec D1/D8 amendment, mobile/exophial/PQ plan docs, glossary, LKB, canonical IR `AC-000..AC-029` | 15 | 15 |
| **W1** | Daemon core (`config`, `contracts`, `armada-sdk`, `wallet`, `relay`, `daemon`) + `core` `expo-sqlite` `StorageAdapter` & SHA-256 `ArtifactSource` | 45 | 60 |
| **W2** | Custody & native runtime (`packages/custody`, `packages/enclave-module`, `packages/rust-core` native prover `<3 GB` RSS & 16 KB ELF) | 45 | 105 |
| **W3** | Institutional MPC (`ship-armada/multi-party-schnorr@1a63ab7`, `frost-secp256k1-evm` 3.0.0, `nonce-wal`, `computeSpendIntentDigest`, policy check, quorum-change), GrapheneOS Titan M2 attestation, Noise/X25519 + StrongBox P-256 `CipherSuiteId` channel | 50 | 155 |
| **W4** | Client UI & MVP (`packages/ui`, `apps/web`, `apps/consumer`, web-mobile AES-256-GCM backup parity, MVP e2e gates) | 40 | **195 (MVP)** |
| **W5** | Full institutional release (`apps/institutional`, Operator/Co-Signer UX, channels/watchtower 21-path hardening) | 37 | **232 (Total)** |

## Wave Breakdown

### W0 — Specification, Invariants & LKB (15 pts)
- `arc-0ec` (15 pts): Amend `docs/SPEC.md` (D1, D8, Layout, Phase 3); land `docs/mobile-framework-plan.md`,
  `docs/exophial-plan.md`, `docs/pq-roadmap.md`, `glossary.md`; expand `.exophial/invariants.ir.json` to 30 invariants
  (`AC-000..AC-029`); regenerate `packages/invariants/src/invariants_gen.ts`; extend `.exophial/lkb/glossary.txt` and
  `lexicon.ulex`; add `--verify-registry` to `scripts/test.mjs`.

### W1 — Core SDK, Daemon & SQLite Storage Adapter (45 pts)
- `P1-02..P1-10` daemon pipeline (`packages/config`, `vendor/armada-sdk`, `packages/contracts`, `packages/wallet`,
  `packages/relay`, `crates/daemon`, fixturenet e2e relay gate) — 33 pts.
- `packages/core` `expo-sqlite` `StorageAdapter` with chain-state-only reset on namespace mismatch (`AC-007`) and
  SHA-256 verified `ArtifactSource` manifest loader (`AC-028`) — 12 pts.

### W2 — Hardware Custody, Enclave Bridge & Native Prover (45 pts)
- `packages/enclave-module` native bridge for Android StrongBox/Keystore, iOS Secure Enclave, and Web keystore — 12 pts.
- `packages/custody` hardware KEK wrapping, fail-closed auth, complete wipe, `signBatch` atomicity + `AbortSignal`,
  zero secret telemetry (`AC-013..AC-018`) — 15 pts.
- `packages/rust-core` native Groth16 prover (`< 3 GB` RSS, 16 KB `arm64-v8a` ELF alignment, zero `nodejs-mobile`) — 18 pts.

### W3 — Dual-Curve Institutional MPC, Titan M2 Attestation & Peer Channel (50 pts)
- BabyJubJub Schnorr MPC (`ship-armada/multi-party-schnorr@1a63ab7`) + `HubCustodian` secp256k1 FROST
  (`frost-secp256k1-evm` 3.0.0) (`AC-027`) — 16 pts.
- Crash-safe monotonic `nonce-wal`, `computeSpendIntentDigest`, local policy verification, and `quorum-change` preserving
  0zk + `HubCustodian` key while evicting prior share epoch (`AC-021..AC-024`) — 16 pts.
- GrapheneOS Pixel Titan M2 `SELF_SIGNED` attestation (pinned `verifiedBootKey`, `deviceLocked`, pinned APK digest) and
  Operator/Co-Signer role separation (`AC-025`, `AC-026`) — 10 pts.
- Authenticated Noise/X25519 peer channel pinned to attested StrongBox P-256 with versioned `CipherSuiteId` header and
  zero runtime PQ code (`AC-029`) — 8 pts.

### W4 — Shared UI, Web & Consumer Mobile MVP (40 pts → 195 pts cumulative)
- `packages/ui` shared design system and shielded transaction components — 12 pts.
- `apps/web` browser client + AES-256-GCM cloud backup parity with `armada-interface` (`AC-019`, `AC-020`) — 14 pts.
- `apps/consumer` Expo 54 / RN 0.81 mobile app + full MVP verification across daemon, web, and mobile — 14 pts.

### W5 — Institutional App & Channel Release Hardening (37 pts → 232 pts cumulative)
- `apps/institutional` Operator and Co-Signer flows, onboarding/attestation UX, and `quorum-change` workflows — 19 pts.
- Phase 2 Waku/watchtower integration and 21-path `AFDudley/armada-nitro` adjudicator e2e verification on mobile and
  daemon — 18 pts.
