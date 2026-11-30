# apps/institutional — Institutional MPC mobile shell (`@armada-client/institutional`)

Strict-TS ESM package: the Expo 54 / React Native 0.81 (Hermes) institutional
threshold-MPC app shell (GrapheneOS Pixel Titan M2). Zero `node:*` imports in
`src/`, zero `nodejs-mobile` dependency, `app.json` sets
`expo.android.allowBackup = false`.

Two explicit device roles, matching `@armada-client/custody`'s
`MpcQuorumCustody` role separation (AC-026):

- `operator.ts` — **Operator mode**: `proposeSpendIntent` builds the
  spend-intent digest (AC-022) and a local policy preview (AC-023) to
  broadcast to co-signers. Holds zero key shares; never touches a
  `PartialSignature`.
- `dkg.ts` — `transitionDkg`: a pure, total Distributed Key Generation round
  state machine (idle -> round1 -> round2 -> complete/aborted), carrying
  only participant ids and the resulting group public key / EVM address —
  never a key share.
- `co-signer.ts` — **Hardened Co-Signer mode**:
  `HardenedCoSignerController` gates every approval behind the Titan M2
  attestation (`gateAttestation`, AC-025), drives the DKG lifecycle, and
  manages the pending spend-intent approval queue
  (`@armada-client/ui`'s `InstitutionalApprovalCard`). `approve` releases a
  signature only once `MpcQuorumCustody.signSpendIntent` reports success —
  independently re-verifying the digest (AC-022), the local policy
  (AC-023), and a full fresh-epoch quorum (AC-021). `applyQuorumChange`
  evicts stale-epoch partials for any card still pending (AC-027).
- `App.tsx` — the Expo screen shell (pebble arc-583), wired directly to
  `MpcQuorumCustody` (imported from
  `../../../packages/custody/dist/mpc-quorum.js` — never `dist/index.js`,
  which also loads `local-enclave.js`/`web-wallet.js` and their
  `node:crypto` imports), `HardenedCoSignerController`, and
  `proposeSpendIntent`. Walks enrollment, Titan M2 attestation, the DKG
  round lifecycle, the approval queue, and a `quorum_change` epoch
  eviction (a second queued card's epoch-1 partials are rejected by the
  real `signSpendIntent` after the change) — every label
  `e2e/maestro/institutional-mpc-quorum.yaml` drives. Every top-level
  screen `View` carries `styles.screen`'s top padding so controls sit
  below the iPhone 16 Pro Dynamic Island during Maestro E2E. NOT
  re-exported from `src/index.ts`, so the `node:test` suite never loads
  `react-native`.

`index.js` (Expo entrypoint, resolved via `package.json`'s `main`),
`babel.config.cjs`, and `metro.config.cjs` (CommonJS — Metro/Babel `require`
them directly, never through this package's `"type": "module"` loader; the
Metro config watches the monorepo root and resolves `node_modules` from
both this app and the workspace root) complete the Expo 54 / RN 0.81 app
shell.

This package imports `packages/core`, `packages/ui`, and `packages/custody`
via their relative `dist/index.js` paths, never by workspace package-name
resolution.

`node scripts/verify-mobile.mjs` builds this app (`tsc -b`), runs its
`node:test` suite, and validates `app.json` (`allowBackup=false`, zero
`nodejs-mobile`) as part of `institutional_app_ok`. `node scripts/test.mjs
--verify-ios-app-wiring` additionally type-checks `App.tsx`, resolves this
app's Expo entrypoint and config (enclave plugin included) via
`@expo/config`, and scans `App.tsx` for every Maestro label, as part of
that oracle's `institutional_expo_ok`.
