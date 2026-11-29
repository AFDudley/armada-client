# apps/daemon — @armada-client/daemon

The `armada-client` executable: a daemon that serves the relayer over HTTP
(relayer-v2 wire-compatible) plus a wallet CLI.

## Layout
- `src/main.ts` → `dist/main.js` (the `bin` entry; shebang + CLI dispatch)
- `src/cli.ts` — CLI argument parsing and command dispatch (daemon / wallet)
- `src/daemon.ts` — `startDaemon(config, deps?)` (AC-009, AC-007)
- `src/http-server.ts` — pure `node:http` server (AC-012)
- `src/index.ts` — library re-export
- `e2e/relay.ts` — P1-09 8-step fixturenet/Sepolia relay check
- `test/daemon.test.ts` — node:test red→green suite

## Boundaries
- Cross-package imports use relative dist paths: `../../packages/<pkg>/dist/index.js`.
- The daemon's `tsconfig.json` references `packages/config`, `packages/contracts`,
  `packages/wallet`, `packages/relay`.
- Wallet CLI uses the isolated `<dataDir>/wallets/wallet` directory; the daemon's
  relayer wallet uses `<dataDir>/wallets/relayer` (AC-007) so the exclusive
  `classic-level` locks never collide.

## Do not
- Do not add a new npm dependency (hermetic gate).
- Do not modify `package-lock.json`, `flake.nix`, `nix/gate.nix`, or
  `.exophial/invariants.ir.json`.
- Do not open PR; commit directly to the worker branch.
