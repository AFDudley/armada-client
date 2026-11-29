# packages/relay — Relayer-v2 validation pipeline (`@armada-client/relay`)

Strict-TypeScript ESM package. The relayer-v2 validation pipeline, ported without
Express/Postgres (AC-012): a strict 9-step order — chain → target allowlist
{pool, adjudicator} → fee cache → selector allowlist {transact, depositFromNote} →
`verifyFee` (fail-closed, AC-004) → lock (RELAYER_BUSY) → estimateGas
(GAS_ESTIMATION_FAILED) → dedup (DUPLICATE_TX embedding the prior txHash) → submit
with `gasLimit = gasEstimate * 1.2` (SUBMISSION_FAILED), always releasing the lock
in `finally`.

## Modules

- `errors.ts` — `RelayErrorCode`, `HTTP_STATUS_OF` (the exact 11-code→status map),
  and `RelayError` (carries the code and, for `DUPLICATE_TX`, the prior `txHash`).
- `fee-schedule.ts` — `StaticFeeSchedule` issuing `{cacheId, expiresAt, chainId,
  broadcasterRailgunAddress, fees}`; `cacheId` is `fee-<chainId>-<ms>-<counter>`;
  one-deep previous retention; `resolve(chainId, cacheId, nowMs?)` enforces the
  grace window `expiresAt + feeTtlSeconds * feeBufferBps / 10000` ms (AC-005);
  `StaticFeeSchedule.advertisedFee(schedule)` is `min(BigInt(transfer),
  BigInt(unshield))`.
- `verify-fee.ts` — `verifyFee(ctx, to, data, advertised)`; accepts exactly the
  `pool.transact` and `adjudicator.depositFromNote` shapes (AC-003: the
  `depositFromNote` calldata is converted via the contracts package's
  `depositFromNoteToTransact`); validates the fee output's token == USDC, the
  relayer identity match, and `value >= advertised`, failing closed with
  `RelayError('FEE_INSUFFICIENT')` on any mismatch or decode error (AC-004).
- `dedup-cache.ts` — `DedupCache` keyed by `(chainId, to.toLowerCase(),
  sha256(data))` with TTL eviction.
- `pipeline.ts` — `Relay`, `RelayRequest`, `RelayResult`, `RelaySubmitter`.
- `submitter.ts` — `EthersSubmitter` implementing `RelaySubmitter` over ethers
  `Wallet` + `JsonRpcProvider` (per-chain lock, `estimateGas`, `submit`).

## Tests

`test/relay.test.ts` (node:test) covers the strict step order, grace-window
expiry and one-deep retention, real ABI-encoded `depositFromNote` fee checks
(advertised 5000 passes, 5001 → `FEE_INSUFFICIENT`, wrong relayer identity →
`FEE_INSUFFICIENT`, malformed calldata fails closed), the 1.2x gas buffer,
`RELAYER_BUSY`, and `DUPLICATE_TX`.
