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

This package imports `packages/core`, `packages/ui`, and `packages/custody`
via their relative `dist/index.js` paths (the repo's convention — see those
packages' `CLAUDE.md`), never by workspace package-name resolution.

`node scripts/verify-mobile.mjs` builds this app (`tsc -b`), runs its
`node:test` suite, and validates `app.json` (`allowBackup=false`, zero
`nodejs-mobile`) as part of `consumer_app_ok`.
