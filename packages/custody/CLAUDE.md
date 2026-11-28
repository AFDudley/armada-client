# packages/custody — Custody provider surface (`@armada-client/custody`)

Strict-TS ESM package. Frozen `CustodyProvider` contract and the two ports
it depends on, plus the `LocalEnclaveCustody` and `WebWalletCustody`
implementations, typed errors, and telemetry redaction.

- `types.ts`: `CustodyProvider`, `CustodyMode`, `SpendSignRequest`,
  `SpendSigner` (`signBatch(requests, signal?)`), `EnclaveKeyWrapPort`
  (wrap/unwrap/destroyKey), `NativeSignerPort`.
- `errors.ts`: `CustodyAuthError` (AC-014), `CustodyWipedError` (AC-016),
  `AbortedError` (AC-017).
- `local-enclave.ts`: `LocalEnclaveCustody` — wraps a 32-byte root secret via
  `EnclaveKeyWrapPort` (AC-013, AC-015), boots view-only state
  (shareableViewingKey + creationBlock), fails closed on KEK auth (AC-014),
  enforces atomic `signBatch` with `AbortSignal` (AC-017), and implements a
  complete `wipe()` (AC-016).
- `web-wallet.ts`: `WebWalletCustody` — implements `CustodyProvider` over
  packages/core `backup.ts`; derives byte-identical wallet id, anti-phish
  checksum, and EVM address (AC-019, AC-020).
- `telemetry.ts`: `redactCustodyTelemetry` and `formatCustodyError` — zero
  secret or identifying material in logs or error strings (AC-018).

The package imports core via relative path `../../core/dist/index.js` and
references `../core` in its tsconfig; it uses `ethers` (a root dep) for
secp256k1 / EVM address derivation.

`node scripts/test.mjs --verify-custody` builds the package and exercises all
six checks, printing
`{ ok, isolation_ok, auth_ok, wipe_ok, batch_ok, telemetry_ok }`.
