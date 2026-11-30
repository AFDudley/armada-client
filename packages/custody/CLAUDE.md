# packages/custody — Custody provider surface (`@armada-client/custody`)

Strict-TS ESM package. Frozen `CustodyProvider` contract and the two ports
it depends on, plus the `LocalEnclaveCustody`, `WebWalletCustody`, and
`MpcQuorumCustody` implementations, typed errors, and telemetry redaction.

- `types.ts`: `CustodyProvider`, `CustodyMode`, `SpendSignRequest`,
  `SpendSigner` (`signBatch(requests, signal?)`), `EnclaveKeyWrapPort`
  (wrap/unwrap/destroyKey), `NativeSignerPort`.
- `errors.ts`: `CustodyAuthError` (AC-014), `CustodyWipedError` (AC-016),
  `AbortedError` (AC-017), `OperatorRoleViolationError` (AC-026),
  `SpendIntentDigestMismatchError` (AC-022), `PolicyRejectedError` (AC-023),
  `AttestationRejectedError` (AC-025), `QuorumThresholdError` (AC-021),
  `StaleShareEpochError` / `EvictedMemberShareError` (AC-027).
- `local-enclave.ts`: `LocalEnclaveCustody` — wraps a 32-byte root secret via
  `EnclaveKeyWrapPort` (AC-013, AC-015), boots view-only state
  (shareableViewingKey + creationBlock), fails closed on KEK auth (AC-014),
  enforces atomic `signBatch` with `AbortSignal` (AC-017), and implements a
  complete `wipe()` (AC-016).
- `web-wallet.ts`: `WebWalletCustody` — implements `CustodyProvider` over
  packages/core `backup.ts`; derives byte-identical wallet id, anti-phish
  checksum, and EVM address (AC-019, AC-020).
- `mpc-quorum.ts`: `MpcQuorumCustody` (`mode: "mpc-quorum"`) — the
  institutional dual-curve threshold-quorum provider. Enforces t-of-n quorum
  (AC-021) and byte-identical spend-intent digest verification against
  `packages/rust-core/src/intent.rs` (AC-022), local policy checks (AC-023),
  GrapheneOS Pixel Titan M2 attestation pinning on `verifiedBootKey` +
  `deviceLocked` + `apkDigest` (AC-025), strict Operator (zero key shares) vs
  Hardened Co-Signer role separation (AC-026), `quorumChange` epoch eviction
  of stale-epoch or evicted-member partials (AC-027), and versioned
  `CipherSuiteId` peer-channel negotiation (AC-029). A solo device can never
  produce a signature outside `signSpendIntent`'s full-quorum release path —
  that is what "quorum" means.
- `telemetry.ts`: `redactCustodyTelemetry` and `formatCustodyError` — zero
  secret or identifying material in logs or error strings (AC-018).

The package imports core via relative path `../../core/dist/index.js` and
references `../core` in its tsconfig. `local-enclave.ts`/`web-wallet.ts` use
`ethers` (a root dep) for secp256k1 / EVM address derivation and
`node:crypto` for SHA-256/HKDF; `mpc-quorum.ts` is Hermes-safe (iOS mobile
wiring, pebble arc-583) — it computes every SHA-256 digest via `ethers`'s
`sha256`/`concat`/`getBytes`/`toUtf8Bytes`, zero `node:*` imports, so the
institutional app can import it directly (`./dist/mpc-quorum.js`, also
exported as the `./mpc-quorum` subpath) without pulling `node:crypto` into
the Hermes bundle through `index.js`.

`node scripts/test.mjs --verify-custody` builds the package and exercises all
six checks, printing
`{ ok, isolation_ok, auth_ok, wipe_ok, batch_ok, telemetry_ok }`.
`node scripts/verify-mobile.mjs` additionally builds and tests `mpc-quorum.ts`
as part of the `mpc_quorum_custody_ok` mobile verification check.

