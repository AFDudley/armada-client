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

This package imports `packages/core`, `packages/ui`, and `packages/custody`
via their relative `dist/index.js` paths, never by workspace package-name
resolution.

`node scripts/verify-mobile.mjs` builds this app (`tsc -b`), runs its
`node:test` suite, and validates `app.json` (`allowBackup=false`, zero
`nodejs-mobile`) as part of `institutional_app_ok`.
