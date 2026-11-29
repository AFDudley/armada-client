# packages/wallet — Shielded `ClientWallet` (`@armada-client/wallet`)

Strict-TypeScript ESM package. A shielded USDC wallet over a `ShieldedSdkPort`
(AC-002, the unmodified `@armada/sdk` boundary). `openWallet(config, rootSecret, name, options?)`
opens a per-role role directory under `<dataDir>/wallets/<name>` with an exclusive
OS file lock (AC-007) and a persistent committed-note reservation store under
`<dataDir>/wallets/<name>/reserved` (AC-011). `buildChannelDeposit` reserves the
spent nullifiers, unshields to the `adjudicator`, and encodes a relayer-ready
`depositFromNote` call. `release(callId)` drops an abandoned reservation.
