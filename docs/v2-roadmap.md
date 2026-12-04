# Armada Client — v2 Roadmap (Invariant-First: Lean-Proved Browser & Mobile)

In v1, Lean proofs (`lean/ArmadaClient/Spec/`) and deterministic Lean → Rust codegen (`scripts/emit_core_model.py` → `crates/core-model/src/generated.rs`) cover the daemon/watchtower state machine (`ClientMode`, `step`, `watchtowerDecide`), while mobile apps (`apps/consumer`, `apps/institutional`) execute hand-written TypeScript reducers/policy logic (`packages/ui/src/workflow.ts`, `apps/consumer/src/onboarding.ts`, `apps/institutional/src/dkg.ts`, `packages/custody/src/mpc-quorum.ts`) and an in-app JS signer shim.

**v2 closes that proof gap invariant-first:** Lean becomes the single authoritative source for all pure state machines and policy/epoch rules across daemon, browser, and mobile (emitted via deterministic Lean → Rust and Lean → TS backends), while compiled Rust (`packages/rust-core`, `crates/web-wasm`) + native hardware enclaves (`packages/enclave-module`) own the entire secret-bearing crypto boundary.

---

## 1. Mandatory Design Check (Correctness by Construction)

1. **General class of illegal state made impossible by construction (and structural mechanism):**
   - **Eliminated class:** Semantic drift between the formally proved Lean specification and browser/mobile client execution — including unproved state transitions, stale-epoch or evicted-member quorum acceptance, policy/attestation ordering bypasses, or plaintext secret material on the JS/Hermes heap.
   - **Structural mechanisms (zero drift):**
     - **Single Lean source + deterministic emitters (`--check` gate):** `lean/ArmadaClient/Spec/` defines and proves the client/mobile/MPC state machines and policy rules once; the build-time emitter outputs both `crates/core-model/src/generated.rs` and hash-verified generated TypeScript modules (`packages/ui/src/generated/`, `packages/custody/src/generated/`), with `--check` failing the commit-boundary gate on any hand-edit or drift.
     - **Single native/WASM crypto core:** Compiled Rust artifacts (`packages/rust-core` XCFramework/JNI `.so` for mobile; `crates/web-wasm` for browser) bound directly to native hardware enclaves (`SEKeyWrap.swift`, `StrongBoxKeyWrap.kt`) enforce that private keys never cross into the JS/Hermes heap.
2. **Superseded implementations, fallbacks, and defensive checks deleted atomically:**
   - **V2-1 (Lean → TS cutover):** Delete hand-written `packages/ui/src/workflow.ts`, `apps/consumer/src/onboarding.ts`, `apps/institutional/src/dkg.ts`, and hand-written policy/attestation/epoch-eviction functions in `packages/custody/src/mpc-quorum.ts` in the same atomic commit that wires the generated TS modules — zero shadow reducers, zero coexistence, zero mirror tests re-testing proved Lean theorems.
   - **V2-2 (Native Rust FFI + WASM cutover):** Delete the JS `ethers.Wallet` signer shim in `apps/consumer/src/App.tsx`, the TypeScript SHA-256 digest re-implementation in `packages/custody/src/mpc-quorum.ts`, and production fallback paths through `InMemoryDriver` (`node:crypto`) once native `ENAVEnclaveModule` + `packages/rust-core` FFI and `crates/web-wasm` are wired.

---

## 2. v2 Invariants (First-Class Gate Anchors, `AC-032`..`AC-035`)

Before any v2 implementation pebble is dispatched, these invariants are registered in `.exophial/invariants.ir.json` and emitted to `packages/invariants/src/invariants_gen.ts` (Wave **V2-0**):

| ID | Parent | Rung | Invariant (ACE) | Structural Enforcement |
|---|---|---|---|---|
| **AC-032** | `AC-000` | `proof` | Every pure client state machine and policy/quorum rule executed in browser (`apps/web`) and mobile (`apps/consumer`, `apps/institutional`) — onboarding, shield/yield/unshield workflow, DKG rounds, local spend policy, `quorum_change` epoch eviction, and attestation policy verdict — is formally specified and proved in `lean/ArmadaClient/Spec/`. | `lake build` zero-`sorry` Lean 4.35.0 proofs in commit-boundary gate |
| **AC-033** | `AC-032` | `construction` | Browser and mobile TypeScript state-machine and policy modules are deterministically emitted from `lean/ArmadaClient/Spec/` by the Lean → TS emitter with `--check` drift verification in the commit-boundary gate; zero hand-written parallel TypeScript reducers or policy evaluators coexist. | Emitter `--check` + atomic deletion of hand-written TS reducers |
| **AC-034** | `AC-013`, `AC-021` | `construction` | All secret-bearing cryptography, spend-intent digest computation, MPC threshold signing, and enclave key wrapping on mobile execute in compiled native `packages/rust-core` + `packages/enclave-module` over FFI, and in browser via `crates/web-wasm` / `crates/daemon`; zero JavaScript/Hermes fallback crypto or raw secret bytes exist on the JS heap. | Static import/symbol gate + native XCFramework/JNI/WASM build graph |
| **AC-035** | `AC-033`, `AC-034` | `check` | End-to-end verification executes the emitted TS state machines and native Rust/enclave bindings live across browser (Playwright against `apps/web` + `crates/web-wasm` + `crates/daemon`) and mobile (live Maestro E2E on iOS Simulator `.app` and Android 16 KB `arm64-v8a`) with zero mocks in the path. | Live Playwright + Maestro E2E gates |

---

## 3. v2 Execution Waves

| Wave | Scope | Depends On | Atomic Cutover / Deletion |
|---|---|---|---|
| **V2-0** | Register `AC-032`..`AC-035` in `.exophial/invariants.ir.json` + regenerate `packages/invariants/src/invariants_gen.ts`. | v1 complete | — |
| **V2-1** | Extend `lean/ArmadaClient/Spec/` with formal ADTs, transition functions, and zero-`sorry` proofs for onboarding, consumer workflow, DKG rounds, spend-policy evaluation, attestation verdict, and `quorum_change` epoch eviction (`AC-032`). | V2-0 | — |
| **V2-2** | Add deterministic Lean → TS emitter backend (alongside `scripts/emit_core_model.py`, with `--check` enforced in `npm run check`) emitting typed TS modules for `packages/ui` and `packages/custody`; wire `apps/consumer`, `apps/institutional`, and `apps/web` to emitted modules (`AC-033`). | V2-1 | Delete hand-written `workflow.ts`, `onboarding.ts`, `dkg.ts`, and hand-written TS policy/epoch/attestation evaluators in the same commit. |
| **V2-3** | Bind `packages/rust-core` into `packages/enclave-module` (iOS XCFramework + Android 16 KB `arm64-v8a` JNI) and `crates/web-wasm` into `apps/web` (`AC-034`). | V2-2 | Delete `apps/consumer/src/App.tsx` JS `ethers.Wallet` signer shim and TypeScript SHA-256 digest re-implementation in `mpc-quorum.ts` in the same commit. |
| **V2-4** | Live E2E acceptance across browser (Playwright) and iOS/Android mobile (live Maestro `.app` + APK) proving `AC-035` with zero mocks. | V2-3 | — |
