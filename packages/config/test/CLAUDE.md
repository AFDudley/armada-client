# packages/config/test — `node:test` suites for `@armada-client/config`

Each test observes the real behavior it judges: valid round-trip (checksummed
addresses, absolute `dataDir`), `ConfigError.path` naming for unknown/missing
keys and bad addresses, relayer disabled-by-default (SPEC D11), static-decimal
fee validation (AC-005), and `readSecretFile` 32-byte hex parsing. Run under
`npm run check` (via `node scripts/test.mjs`).
