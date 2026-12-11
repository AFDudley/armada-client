# packages/wallet — Shielded `ClientWallet` (`@armada-client/wallet`)

Strict-TypeScript ESM package. A shielded USDC wallet over a `ShieldedSdkPort`
(AC-002, the unmodified `@armada/sdk` boundary). `RealArmadaSdkAdapter`
(`sdk-adapter.ts`) is the production port: real key derivation, real PoolSol
Merkle-tree sync (`@armada/sdk/internal`'s `WalletScanState`/`RpcEventSource`),
and real Groth16 proving (`@armada/sdk/internal`'s `prove`/`proveOwnedTransaction`
against `@armada/sdk`'s own `createSnarkjsProver` + `HttpArtifactSource`).
`openWallet(config, rootSecret, name, options?)` opens a per-role role directory
under `<dataDir>/wallets/<name>` with an exclusive OS file lock (AC-007) and a
persistent committed-note reservation store under `<dataDir>/wallets/<name>/reserved`
(AC-011). `buildChannelDeposit` reserves the spent nullifiers and encodes a
relayer-ready `depositFromNote` call: `held==0` proves a plain `transact()` whose
output is a CONTRACT-OWNED note (`owner = adjudicator`, stays shielded, never an
unshield payout — Ruling 6's SDK gap, see `sdk-adapter.ts`'s module doc comment);
`held>0` additionally proves a `transactOwned()` merge of the channel's prior
deposit note with the new one (`ChannelDepositNoteTracker` resolves the prior
note's on-chain position across `sync()`s). `release(callId)` drops an abandoned
reservation.
