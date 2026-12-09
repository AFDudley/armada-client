# packages/contracts/abi

Exported Solidity ABI JSON (and, where the deployed bytecode is needed, forge/solc-style
artifacts) for every contract this workspace drives on-chain. Provenance is per-file, not
uniform across the directory:

- `ArmadaNitroAdjudicator.json`: the real Charter-emitted, full-Nitro-parity `AdjudicatorSol`
  from `AFDudley/armada-laconic-mono` (see directory-wide `SOURCE.json`) — `channelNonce`,
  multi-asset `SingleAssetExit[]` + `assetIndex`, `appDefinition` + `IForceMoveApp`,
  `respond(...)`, ForceMove `proof ++ [candidate]` via `SignedVariablePart` /
  `RecoveredVariablePart.signedBy` bitmask, `"forceMove"` challenger domain separation,
  `held > 0` incremental top-ups, `Guarantee`/`reclaim`, `AllocationType.SHIELD = 3`. Nested
  dynamic struct arrays throughout (`ChallengeRegistered`'s `SignedVariablePart[]`), not the
  legacy flat single-asset shape.
- `PoolSol.json`: the real Charter-emitted `PoolSol` from `AFDudley/armada-laconic-mono` (same
  `SOURCE.json` commit) — `Shield`/`Transact`/`Nullified`/`Unshield`/`TransactOwned`/
  `PreimageRecorded`/`FeeRatioSet`, shielded shield-fee notes, explicit revert on
  `UnshieldType.redirect`.
- `HubCustodianSol.json` / `HubCustodian.artifact.json`: the real Charter-emitted, Blanc-verified
  `HubCustodianSol` from `AFDudley/armada-laconic-mono` — FROST-only (no delegate ECDSA, no
  `revocationDelay`). Its own top-level `"source"` field is the ground truth, not `SOURCE.json`.
  `execute`'s FROST check is an externally-linked `library FROST` (public visibility ⇒
  `DELEGATECALL`): `bytecode.linkReferences`/`deployedBytecode.linkReferences` mark the 20-byte
  placeholder(s) a deployer must link to a real `FROSTExternal` deployment before use.
- `ConsensusAppSol.json`: the real Charter-emitted `ConsensusAppSol` from
  `AFDudley/armada-laconic-mono` — `IForceMoveApp.stateIsSupported`, the `appDefinition`
  `ArmadaNitroAdjudicator.json`'s full-Nitro channels reference, bound to
  `ArmadaLean.Nitro.ConsensusApp`.
- `FROSTExternal.artifact.json`: `AFDudley/armada-nitro`'s `FROSTExternal.sol` wrapper around
  `frost-secp256k1-evm` 3.0.0 — the deployable library `HubCustodian.artifact.json` links
  against (matching selectors `isValidPublicKey`/`verifySignature`). Own `"source"` field.

`scripts/sync-abis.mjs` targets the legacy single-repo `armada-nitro` copy case; now that all
four plain-ABI JSONs above are the real Charter contracts from `armada-laconic-mono` (compiled
directly via `solc 0.8.31 --abi --via-ir --optimize --optimize-runs 200 --evm-version
shanghai` — see `SOURCE.json`), it does not regenerate any of them, nor
`HubCustodian.artifact.json`/`FROSTExternal.artifact.json` — see its own header comment.
`scripts/sync-charter-abi.mjs` is the generator that derives Rust/TS topic0/selector bindings
from all four (zero hand-transcribed hex, labbook Ruling 2).
