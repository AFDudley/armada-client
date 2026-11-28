# packages/contracts — armada-nitro contract access (`@armada-client/contracts`)

Strict-TS ESM package over the exported armada-nitro ABIs (see `abi/SOURCE.json`).

- `abi.ts` loads `adjudicatorAbi` / `custodianAbi` from `abi/*.json` via `import.meta.url`,
  so it resolves identically from `dist/` and `src/`.
- `encoders.ts` exposes typed exports:
  - `SHIELD_ALLOCATION_TYPE = 3` (armada-nitro `SHIELD()`).
  - `DEPOSIT_FROM_NOTE_SELECTOR` (cast sig `0x10a87540`), `TRANSACT_SELECTOR` (pool `transact`).
  - `depositBinding(channelId, expectedHeld)` — `keccak256(abi.encode(bytes32, uint256))`.
  - `encodeDepositFromNote(channelId, expectedHeld, transaction)` — `depositFromNote` calldata.
  - `depositFromNoteToTransact(calldata)` — decodes `depositFromNote` and re-encodes the
    embedded `Transaction[]` as pool `transact` calldata; throws on invalid selector/calldata.

`node scripts/test.mjs --verify-contracts` runs the cast ground-truth checks and prints
`{ ok, binding_ok, selector_ok, roundtrip_ok }`.
