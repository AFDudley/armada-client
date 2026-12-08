# packages/contracts/abi

Exported Solidity ABI JSON (and, where the deployed bytecode is needed, forge/solc-style
artifacts) for every contract this workspace drives on-chain. Provenance is per-file, not
uniform across the directory:

- `ArmadaNitroAdjudicator.json`: the real Charter-emitted `AdjudicatorSol` from
  `AFDudley/armada-laconic-mono` (see directory-wide `SOURCE.json`) — a flat
  `ChallengeRegistered(bytes32 indexed channelId, uint256 turnNumRecord, uint256 finalizesAt,
  address challenger)` (never the legacy Opus `armada-nitro` nested-tuple shape), plus
  `ChallengeCleared`/`Concluded`/`AllocationUpdated`/`Deposited`.
- `PoolSol.json`: the real Charter-emitted `PoolSol` from `AFDudley/armada-laconic-mono` (same
  `SOURCE.json` commit) — `Shield`/`Transact`/`Nullified`/`Unshield`/`TransactOwned`/
  `PreimageRecorded`/`FeeRatioSet`.
- `HubCustodian.json` / `HubCustodian.artifact.json`: the real Charter-emitted, Blanc-verified
  `HubCustodianSol` from `AFDudley/armada-laconic-mono` — FROST-only (no delegate ECDSA, no
  `revocationDelay`). Its own top-level `"source"` field is the ground truth, not `SOURCE.json`.
  `execute`'s FROST check is an externally-linked `library FROST` (public visibility ⇒
  `DELEGATECALL`): `bytecode.linkReferences`/`deployedBytecode.linkReferences` mark the 20-byte
  placeholder(s) a deployer must link to a real `FROSTExternal` deployment before use.
- `FROSTExternal.artifact.json`: `AFDudley/armada-nitro`'s `FROSTExternal.sol` wrapper around
  `frost-secp256k1-evm` 3.0.0 — the deployable library `HubCustodian.artifact.json` links
  against (matching selectors `isValidPublicKey`/`verifySignature`). Own `"source"` field.

`scripts/sync-abis.mjs` targets the legacy single-repo `armada-nitro` copy case; now that
`ArmadaNitroAdjudicator.json`/`PoolSol.json` are both the real Charter contracts from
`armada-laconic-mono` (compiled directly via `solc 0.8.31 --abi --via-ir --optimize
--optimize-runs 200`, `shanghai`/`osaka` respectively — see `SOURCE.json`), it does not
regenerate either of them, nor `HubCustodian.*`/`FROSTExternal.artifact.json` — see its own
header comment.
