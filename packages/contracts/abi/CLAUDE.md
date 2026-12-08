# packages/contracts/abi

Exported Solidity ABI JSON (and, where the deployed bytecode is needed, forge/solc-style
artifacts) for every contract this workspace drives on-chain. Provenance is per-file, not
uniform across the directory:

- `ArmadaNitroAdjudicator.json`: `AFDudley/armada-nitro` (see directory-wide `SOURCE.json`).
- `HubCustodian.json` / `HubCustodian.artifact.json`: the real Charter-emitted, Blanc-verified
  `HubCustodianSol` from `AFDudley/armada-laconic-mono` — FROST-only (no delegate ECDSA, no
  `revocationDelay`). Its own top-level `"source"` field is the ground truth, not `SOURCE.json`.
  `execute`'s FROST check is an externally-linked `library FROST` (public visibility ⇒
  `DELEGATECALL`): `bytecode.linkReferences`/`deployedBytecode.linkReferences` mark the 20-byte
  placeholder(s) a deployer must link to a real `FROSTExternal` deployment before use.
- `FROSTExternal.artifact.json`: `AFDudley/armada-nitro`'s `FROSTExternal.sol` wrapper around
  `frost-secp256k1-evm` 3.0.0 — the deployable library `HubCustodian.artifact.json` links
  against (matching selectors `isValidPublicKey`/`verifySignature`). Own `"source"` field.

`scripts/sync-abis.mjs` only ever covered the single-repo, no-linking case
(`ArmadaNitroAdjudicator.json`); it does not regenerate `HubCustodian.*` or
`FROSTExternal.artifact.json` — see its own header comment.
