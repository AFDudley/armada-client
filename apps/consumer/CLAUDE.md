# apps/consumer — Consumer mobile wallet shell (`@armada-client/consumer`)

Strict-TS ESM package: the Expo 54 / React Native 0.81 (Hermes) single-device
consumer wallet shell. Zero `node:*` imports in `src/`, zero `nodejs-mobile`
dependency, `app.json` sets `expo.android.allowBackup = false` (AC-018).

- `onboarding.ts` — `transitionOnboarding`: pure onboarding state machine
  (welcome -> creating -> backup-prompt -> ready, or restoring ->
  ready/failed). Never carries the root secret or mnemonic.
- `backup-parity.ts` — `createMobileBackup` / `restoreMobileBackup`: thin
  named entrypoints over `packages/core`'s AES-256-GCM envelope, so the
  mobile backup is byte-for-byte compatible with `apps/web` /
  `armada-interface` (AC-019, AC-020). Holds zero crypto logic of its own.
- `storage-reset.ts` — `openMobileChainStorage`: wires a real `expo-sqlite`
  (or `InMemorySqlExecutor` in tests) `SqlExecutor` to
  `packages/core`'s `NamespacedStorageAdapter`, which resets ONLY
  chain-derived state on a namespace mismatch (SPEC D8) — custody keys are
  preserved because they never live under its chain-state key prefixes.
- `screen-controller.ts` — `dispatchWorkflowEvent`: the imperative shell
  around `@armada-client/ui`'s pure `transitionWorkflow`; the only place
  that calls `@armada-client/custody` to sign, folding the signing outcome
  back through the reducer as a typed `*-confirmed`/`*-failed` event.
- `spend-requests.ts` — `buildConsumerSpendRequest(state, ctx)` (pebble
  arc-016): the real, non-placeholder `SpendSignRequest` builder for the
  shield/yield/unshield flows, replacing `App.tsx`'s deleted dummy
  `buildSpendRequest` stub (`{ to: "0x...0001", data: "0x" }`). Shielding
  targets `ctx.contracts.pool`, unshielding targets `.adjudicator` — both
  return real non-0x ABI-encoded calldata, never the dummy placeholder.
  Yielding targets `.hubCustodian` with the real, non-deleted
  `operationHash(nonce,target,value,data)` view selector
  (`HUB_CUSTODIAN_OPERATION_HASH_SELECTOR`,
  `packages/contracts/src/hub-custodian.ts`): pebble arc-b15 deleted the
  `authorizeDelegate` self-registration call this flow used to build
  (HubCustodian authorization is FROST-only now — `execute`/
  `rotateGroupKey` both require a real FROST `GroupSignature` this
  single-device wallet can never produce), so Yield's remaining real
  HubCustodian interaction is this view-only operationHash read over the
  wallet's own address and its real deposit-binding hash, never a
  fabricated signature. `ConsumerSpendContext.contracts` is required
  (pebble arc-ef7 removed the hardcoded `DEFAULT_CONSUMER_CONTRACTS`
  fallback): a caller that omits deployment addresses gets a thrown
  error, never a silent default. Hermes-safe: imports only
  `../../../packages/contracts/dist/hub-custodian.js` (never `dist/
  index.js`/`encoders.js`, both `node:fs`-backed through `abi.ts`), the
  frozen custody/ui types, and `ethers`.
- `App.tsx` — the Expo screen shell (pebble arc-583), wired directly to
  `transitionOnboarding`, `dispatchWorkflowEvent`, `INITIAL_WORKFLOW_STATE`,
  `usdcMicros`, and `buildConsumerSpendRequest`. Renders every onboarding
  and shield/yield/unshield label
  `e2e/maestro/consumer-shield-yield-unshield.yaml` drives. Stores the
  wallet's real EVM address as `ownerAddress` on wallet creation and
  passes it, plus this file's own `CONSUMER_DEPLOYMENT_CONTRACTS` (the
  real local anvil deployment addresses, explicit here rather than a
  default inside the builder), to `buildConsumerSpendRequest` for every
  `onConfirmShield`/`onConfirmYield`/`onConfirmUnshield` call — never the
  deleted dummy stub. NOT re-exported from `src/index.ts`, so the
  `node:test` suite never loads `react-native`. Its demo wallet custody is
  a Hermes-safe inline `CustodyProvider` built directly over an
  `ethers.Wallet` (`App.tsx`'s own `buildCustodyProvider`) — NOT
  `LocalEnclaveCustody`/`@armada-client/enclave-module`'s in-memory KEK
  driver, both of which transitively import `node:crypto` and crash
  Metro/Hermes bundling on iOS. Only `CustodyProvider`/`SpendSignRequest`'s
  frozen *types* come from `packages/custody`. This stays the same signing
  surface the native `ENAVEnclaveModule` Secure Enclave bridge will
  eventually back.

`index.js` (Expo entrypoint, resolved via `package.json`'s `main`),
`babel.config.cjs`, and `metro.config.cjs` (CommonJS — Metro/Babel `require`
them directly, never through this package's `"type": "module"` loader; the
Metro config watches the monorepo root and resolves `node_modules` from
both this app and the workspace root) complete the Expo 54 / RN 0.81 app
shell.

This package imports `packages/core` and `packages/ui` via their relative
`dist/index.js` paths (the repo's convention — see those packages'
`CLAUDE.md`), `packages/custody` via its relative `dist/types.js` path
(types only, so no `node:crypto`-importing custody module ever bundles
into this Hermes app), `packages/contracts` via its relative
`dist/hub-custodian.js` path (`spend-requests.ts` only — the pure,
`node:fs`-free subpath), and never `packages/enclave-module` (`App.tsx`'s
demo custody is the Hermes-safe inline provider above). Never by workspace
package-name resolution.

`node scripts/verify-mobile.mjs` builds this app (`tsc -b`), runs its
`node:test` suite, and validates `app.json` (`allowBackup=false`, zero
`nodejs-mobile`) as part of `consumer_app_ok`. `node scripts/test.mjs
--verify-ios-app-wiring` additionally type-checks `App.tsx`, resolves this
app's Expo entrypoint and config (enclave plugin included) via
`@expo/config`, and scans `App.tsx` for every Maestro label, as part of
that oracle's `consumer_expo_ok`. `node scripts/test.mjs
--verify-hub-custodian-contracts` additionally verifies
`buildConsumerSpendRequest`'s real calldata for all three flows, that the
dummy stub stays deleted, and Hermes-safety (zero `node:*`/Buffer) across
every file in this directory's `src/`. `node scripts/test.mjs
--verify-consumer-config` asserts `DEFAULT_CONSUMER_CONTRACTS` is absent
from this directory's `src/` and that `buildConsumerSpendRequest` fails
closed (throws) when `ctx.contracts` is omitted (pebble arc-ef7).

