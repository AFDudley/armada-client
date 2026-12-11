# apps/web/test

`node:test` suite for `../src/api.ts` and `../src/browser-chain.ts`, run
against the compiled `../dist/*.js` output (`tsc -b apps/web` must have run
first — `npm run build` from `apps/web/`, or the repo-root `npm run build`).

- `web.test.ts` — every test mocks only the real system boundary
  (`global.fetch`, via the `withFakeFetch` helper) and never an internal
  function; `verifyArtifactSha256`/`fetchVerifiedCircuitArtifacts`'s tamper
  rejection and `proveWithSnarkjs`'s EIP-197 G2 swap are checked against an
  independently computed oracle (`node:crypto`'s own SHA-256, and a
  hand-derived swapped coordinate order), never a value produced by
  calling the code under test. Pre-existing `api.ts` exports
  (`getHealth`/`postAction`/backup/logs/watchtower/fees/MetaLeX) are
  already covered end-to-end by `scripts/test.mjs --verify-stage0-e2e`
  against a real `armada-daemon`; this suite adds coverage only for the
  new routes and for all of `browser-chain.ts` (which that oracle does not
  touch).
- DOM-controller behavior (`../src/app.ts`'s mode toggle, status badges)
  is NOT unit-tested here with a DOM-simulation library — per
  `.claude/doctrine/testing-typescript.md` that stands in for a real
  user's experience rather than proving it. It is instead verified by
  driving the real compiled page in a real browser (`/usr/bin/
google-chrome --headless=new` against a local static server), confirmed
  manually during development; see this app's `CLAUDE.md` for the daemon
  mode / standalone mode split those controls switch between.

Run directly: `npx tsx --test apps/web/test/web.test.ts` (or `npm test`
from `apps/web/`, or let the repo's default `npm test` sweep pick it up
automatically via `apps/*/test/*.test.ts`).
