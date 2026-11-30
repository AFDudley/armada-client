# armada-client

Client suite for the **Armada** shielded pool and **Nitro** yield state channels — delivering the end-to-end flow:

> **Shield USDC → Earn interest via `HubCustodian` Nitro channel → Automatic watchtower dispute protection → Settle via `AllocationType.SHIELD` → Unshield**

Built around a single formally verified **`#![no_std]` + `alloc`** Rust state-machine core emitted from **Lean 4.35.0**, shipping as a **standalone zero-Node Linux daemon** (`crates/daemon`), a **zero-Node browser client** (`apps/web`), and **Expo 54 / React Native 0.81 (Hermes)** consumer and institutional MPC mobile apps (`apps/consumer`, `apps/institutional`).

---

## Architecture

- **Formal Specification (`lean/`):** Lean 4.35.0 state-machine specification (`ArmadaClient.Spec.{Types,Invariant,Machine,Theorems}`) with `Invariant.lean` isolated from `Machine.lean`, conservation and reachability proofs with zero `sorry`, and an executable differential conformance harness (`lean_exe conformance`).
- **Single Pure Core (`crates/core-model`):** `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` Rust crate deterministically emitted from Lean (`scripts/emit_core_model.py --check`) and checked step-for-step against the compiled Lean executable over 100+ multi-step traces.
- **Audited Cryptography (`crates/armada-crypto` + `packages/rust-core`):** Pure-Rust, `#![forbid(unsafe_code)]` cryptography over RustCrypto (`aes-gcm`, `pbkdf2`, `sha2`, `hmac`, `hkdf`, `zeroize`) and `alloy-primitives` (`depositBinding` verified against `cast` ground-truth vectors). `packages/rust-core` (`armada-mobile-core`) shares `crates/armada-crypto` directly inside the root Cargo workspace (zero hand-rolled SHA-256/HMAC/HKDF) and adds the mobile Groth16 prover boundary, `SpendIntentContext`, local policy evaluator, crash-safe monotonic `NonceWal`, GrapheneOS Titan M2 `SELF_SIGNED` attestation verifier, dual-curve MPC quorum (`quorum_change` epoch eviction), and versioned `CipherSuiteId` peer channel with 16 KB `arm64-v8a` ELF alignment.
- **Standalone Rust Daemon (`crates/daemon`):** Zero Node.js in production. Uses unified **SQLite (`rusqlite`, WAL + `PRAGMA foreign_keys = ON` + `ON DELETE CASCADE`)** persistence, unified chain watcher & watchtower (`/watcher/ingest-block`, `/v1/logs`, `/watchtower/responses`), native 9-step transaction relayer (**disabled by default**, enabled only with `--enable-relayer`), Phase 2 `MessageTransport` (`/transport/send`, `/transport/messages`), and `HubCustodian` EIP-1271 21-path adjudicator/channel verification.
- **Web & Mobile Shells:**
  - `apps/web` — strict ESM TypeScript browser client with zero `node:*` imports.
  - `apps/consumer` — Expo 54 / RN 0.81 Hermes consumer wallet (`android.allowBackup = false`, zero `nodejs-mobile`, encrypted AES-256-GCM backup parity).
  - `apps/institutional` — Expo 54 / RN 0.81 Hermes institutional MPC client enforcing strict Operator vs. Hardened Pixel Co-Signer separation, Titan M2 attestation gating, and `SpendIntentContext` approval queues.

---

## Repository Layout

| Path | Description |
|---|---|
| `lean/` | Lean 4.35.0 formal specification, theorems, and `conformance` executable |
| `crates/core-model/` | `#![no_std]` + `alloc` pure Rust state machine emitted from Lean |
| `crates/armada-crypto/` | Audited AES-256-GCM backup envelopes, HKDF/SHA-256, and `alloy-primitives` `depositBinding` |
| `crates/daemon/` | Standalone native Rust daemon (`armada-daemon`) — SQLite WAL, watcher/watchtower, 9-step relayer, Phase 2 channels |
| `packages/rust-core/` | Mobile/institutional Rust crate (`armada-mobile-core`) unified onto `crates/armada-crypto` |
| `packages/invariants/` | Emitted invariant registry (`AC-000`–`AC-030`) generated from `.exophial/invariants.ir.json` |
| `packages/ui/` | Shared pure TypeScript UI view-models and formatters (`@armada-client/ui`) |
| `packages/custody/` | Hardware-wrapped local custody, web wallet backup parity, and `MpcQuorumCustody` |
| `packages/enclave-module/` | Expo native module bridge for iOS Secure Enclave & Android StrongBox / Titan M2 |
| `packages/config/`, `contracts/`, `core/`, `wallet/`, `relay/` | TypeScript SDK, ABI encoders (`AFDudley/armada-nitro`), config loaders, and Phase 1 reference packages |
| `apps/web/` | Zero-Node browser client driving `armada-daemon` |
| `apps/consumer/` | Expo 54 / RN 0.81 consumer mobile app shell |
| `apps/institutional/` | Expo 54 / RN 0.81 institutional MPC mobile app shell |
| `apps/daemon/` | Phase 1 Node reference daemon (deprecated in production in favor of `crates/daemon`) |
| `e2e/maestro/` | Maestro mobile E2E flows for consumer and institutional apps |
| `stack/` | Multi-stage zero-Node Rust container (`Dockerfile.rust`) and laconic stack-orchestrator integration |
| `scripts/` | Verification orchestrator (`test.mjs`, `verify-mobile.mjs`), Lean emitter (`emit_core_model.py`), and zero-Node Linux release packager (`package-rust-linux.mjs`) |
| `docs/` | [SPEC.md](docs/SPEC.md), [process.md](docs/process.md), [mobile-framework-plan.md](docs/mobile-framework-plan.md), [pq-roadmap.md](docs/pq-roadmap.md) |

---

## Prerequisites

- **Recommended (reproducible hermetic environment):** [Nix](https://nixos.org/) with flakes enabled — `flake.nix` pins Rust 1.86, Lean 4.35.0, Aeneas, Node 22.20.0, SQLite, and offline Cargo vendoring (`importCargoLock`).
- **Native host toolchain:** Rust 1.86+ (`cargo`, `rustc`), `libsqlite3-dev` + `pkg-config`, Node 22.20.0+ (`npm`), Lean 4.35.0 (`lake`, `lean`), and Python 3.12+.

---

## Quickstart

### 1. Build the Rust workspace and TypeScript packages

```bash
git clone https://github.com/AFDudley/armada-client.git -b integrated
cd armada-client

# Build Rust crates (core-model, armada-crypto, armada-daemon, armada-mobile-core)
cargo build

# Install dev dependencies and build TypeScript packages + apps/web
npm ci
npm run build
```

### 2. Run the standalone Rust daemon + Browser UI

Terminal 1 — start `armada-daemon` (pass `--enable-relayer` to expose `/fees`, `/relay`, `/status/:txHash`; disabled by default per `AC-009`):

```bash
./target/debug/armada-daemon --listen 127.0.0.1:8080 --db ./data/armada.sqlite3 --enable-relayer
```

Terminal 2 — serve `apps/web` over HTTP:

```bash
python3 -m http.server 8090 --directory apps/web
```

Open `http://127.0.0.1:8090`, click **Connect**, and step through **Shield USDC → Open HubCustodian Yield Channel → Accrue Interest → Watchtower Dispute Protection → Settle via SHIELD → Unshield**, encrypted **Backup Export/Restore**, **Logs**, **Watchtower**, and **Relayer fees**.

### 3. Build a zero-Node Linux release tarball or container

```bash
# Produces a self-contained tarball (bin/armada-daemon + static web assets + SHA256SUMS, zero Node runtime)
node scripts/package-rust-linux.mjs --out-dir dist-release

# Or build the multi-stage zero-Node container image
./stack/container-build/cerc-armada-client/build.sh --rust
```

---

## Testing & Verification

Run the full build + default unit/workspace check:

```bash
npm run check
cargo test
(cd lean && lake build)
```

Individual end-to-end verification suites in `scripts/test.mjs` emit flat JSON verdicts and exit non-zero on failure:

| Command | What it verifies |
|---|---|
| `node scripts/test.mjs --verify-core-model` | Lean 4.35 build, zero `sorry`, `Invariant.lean` isolation, emitter drift, Stratum 5 non-exhaustive-match mutation gate, minimal transition tour |
| `node scripts/test.mjs --verify-stage0-e2e` | Live `armada-daemon` + `apps/web/dist/api.js` full shield→yield→watchtower→settle→unshield loop, restart persistence, `AC-009` relayer disabled by default, zero `node:*` in `apps/web` |
| `node scripts/test.mjs --verify-stage1-rust` | Real `rusqlite` WAL persistence, AES-256-GCM backup parity, and `alloy-primitives` `depositBinding` against `cast` vectors |
| `node scripts/test.mjs --verify-stage1-unified` | Executable Lean-vs-Rust differential conformance (100+ traces), watcher `ON DELETE CASCADE` reorg rollback + auto-checkpoint, native 9-step relayer, and web backup/logs UI |
| `node scripts/test.mjs --verify-stage2-channels` | Hand-rolled crypto deletion check, unified Rust workspace tests, Phase 2 `MessageTransport`, `HubCustodian` EIP-1271, and 21-path adjudicator matrix |
| `node scripts/test.mjs verify-mobile` | `@armada-client/ui`, `MpcQuorumCustody`, `apps/consumer` & `apps/institutional` manifests (`allowBackup=false`, zero `nodejs-mobile`), and Maestro flow specs |
| `node scripts/test.mjs --verify-production-pack` | Builds, extracts, SHA-256-verifies, and live-tests the zero-Node Rust release tarball and validates `Dockerfile.rust` |

---

## Related Repositories

| Repository | Role |
|---|---|
| [`AFDudley/rust-watcher`](https://github.com/AFDudley/rust-watcher) | Standalone protocol-agnostic Rust chain watcher crate (`Lean -> Rust -> Lean`, SQLite cascade reorgs, Ethereum storage & receipt-trie MPT proofs, Ponder-compatible `/v1/logs`); supersedes `watcher-v2`, `watcher-ts`, and Ponder |
| [`AFDudley/armada-nitro`](https://github.com/AFDudley/armada-nitro) | `ArmadaNitroAdjudicator` (`depositFromNote`, `AllocationType.SHIELD = 3`) and `HubCustodian` FROST/EIP-1271 contracts + fixturenet |
| [`AFDudley/armada-lean`](https://github.com/AFDudley/armada-lean) | Lean 4 formal proofs of the Armada shielded pool, yield vault, and Nitro state-channel adjudicator |
| [`AFDudley/armada-sdk`](https://github.com/AFDudley/armada-sdk) | Shielded-pool TypeScript SDK and Railgun-parity crypto vectors |
| [`ship-armada/armada-relayer`](https://github.com/ship-armada/armada-relayer) | Reference 9-step relayer-v2 HTTP/Waku pipeline |
| `cerc-io/watcher-v2` *(deprecated)* | Superseded by [`AFDudley/rust-watcher`](https://github.com/AFDudley/rust-watcher) |

---

## Documentation

- [docs/SPEC.md](docs/SPEC.md) — Architecture decisions, external pins, verification policy, and phased plan
- [docs/process.md](docs/process.md) — Correct-by-construction Strata 0–9 engineering workflow
- [docs/mobile-framework-plan.md](docs/mobile-framework-plan.md) — Consumer & institutional mobile architecture, hardware custody, and GrapheneOS Titan M2 attestation
- [docs/pq-roadmap.md](docs/pq-roadmap.md) — Post-quantum `CipherSuiteId` agility seam
- [glossary.md](glossary.md) — Canonical domain vocabulary
