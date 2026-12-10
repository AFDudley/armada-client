# packages/contracts — armada-nitro contract access (`@armada-client/contracts`)

Strict-TS ESM package over the exported armada-nitro ABIs (see `abi/SOURCE.json`).

- `abi.ts` loads `adjudicatorAbi` / `custodianAbi` from `abi/*.json` via `import.meta.url`,
  so it resolves identically from `dist/` and `src/`.
- `encoders.ts` exposes typed exports:
  - `SHIELD_ALLOCATION_TYPE = 3` (armada-nitro `SHIELD()`).
  - `DEPOSIT_FROM_NOTE_SELECTOR` (`depositFromNote`'s real compiled selector), `TRANSACT_SELECTOR` (pool `transact`).
  - `depositBinding(channelId, expectedHeld)` — `keccak256(abi.encode(bytes32, uint256))`.
  - `depositMergeBinding(channelId, oldCommitment, depositCommitment)` — `keccak256(abi.encode(bytes32, bytes32, bytes32))`
    (Wave 3 held>0 deposit-merge binding).
  - `encodeDepositFromNote(channelId, expectedHeld, depositRandom, mergedRandom, transaction, mergeTx)` —
    `depositFromNote` calldata.
  - `depositFromNoteToTransact(calldata)` — decodes `depositFromNote` and re-encodes the
    embedded `Transaction[]` as pool `transact` calldata; throws on invalid selector/calldata.
- `hub-custodian.ts` — pure, Hermes-safe `HubCustodian.sol` encoders (ZERO
  `node:*` imports, ZERO Node binary-buffer usage; only `ethers`'s
  `AbiCoder`/`Interface`/`keccak256`/`toUtf8Bytes`, with its own inline ABI
  fragments rather than `abi.ts`'s `node:fs`-backed loader), so a Hermes
  bundle (`apps/consumer/src/spend-requests.ts`) can import it directly:
  - `HUB_CUSTODIAN_OPERATION_TYPEHASH`, the pinned selector constants
    (`HUB_CUSTODIAN_EXECUTE_SELECTOR`, `..._ROTATE_GROUP_KEY_SELECTOR`,
    `..._OPERATION_HASH_SELECTOR`), and `EIP1271_MAGIC_VALUE`. Pebble
    arc-b15 atomically deleted `encodeAuthorizeDelegate`/
    `encodeRevokeDelegate` and their selector constants along with every
    other delegate-management encoder: HubCustodian authorization here is
    FROST-only.
  - `hubCustodianOperationHash(chainId, custodian, nonce, target, value, data)` —
    matches `HubCustodian.sol` and `crates/armada-crypto/src/hub_custodian.rs`
    byte-for-byte.
  - `encodeHubCustodianExecute`/`decodeHubCustodianExecute`,
    `encodeRotateGroupKey`, `encodeIsValidSignature`, and the pure
    `encodeDepositBinding(channelId, expectedHeld)` (the same formula as
    `encoders.ts`'s `depositBinding`, duplicated here because that file
    reaches `node:fs` through `abi.ts`).
- `abi.ts` also exports `hubCustodianBytecode` (the real Charter-emitted
  `HubCustodianSol` creation bytecode, from
  `abi/HubCustodian.artifact.json`'s `bytecode.object` — UNLINKED: zero
  delegate functions, zero `revocationDelay`, and `execute`'s FROST check
  is an externally-linked `library FROST`), `frostExternalBytecode` (the
  deployable `FROSTExternal` library, from
  `abi/FROSTExternal.artifact.json`), and `linkHubCustodianBytecode
  (frostExternalAddress)` — splices a deployed `FROSTExternal` address
  into `hubCustodianBytecode`'s placeholder(s), returning bytecode ready
  to deploy (mirrors `armada_crypto::hub_custodian::link_library` byte-
  for-byte; see `test/contracts.test.ts`'s own anvil-backed deploy test
  and `abi/CLAUDE.md`).

`node scripts/test.mjs --verify-contracts` runs the cast ground-truth checks and prints
`{ ok, binding_ok, selector_ok, roundtrip_ok }`. `node scripts/test.mjs
--verify-hub-custodian-contracts` builds this package and `apps/consumer`,
deploys the real `HubCustodian.sol` on a live `anvil`, and prints `{ ok,
hub_custodian_abi_parity_ok, anvil_operation_hash_parity_ok,
consumer_spend_builder_ok, consumer_dummy_stub_deleted_ok, hermes_safe_ok }`.
