// Pure, Hermes-safe `HubCustodian.sol` encoders (packages/contracts/abi/HubCustodian.artifact.json,
// crates/armada-crypto/src/hub_custodian.rs). ZERO `node:*` imports, ZERO
// Node binary-buffer usage — only `ethers`'s `AbiCoder`/`Interface`/`keccak256`/`toUtf8Bytes`,
// so this module can be imported directly into a Metro/Hermes bundle
// (apps/consumer/src/spend-requests.ts) without pulling in `node:fs`.
//
// Every selector below is a PINNED ground-truth constant (`cast sig`
// against the real compiled bytecode — see
// `packages/contracts/test/contracts.test.ts`'s anvil-backed parity test
// and `crates/armada-crypto/src/hub_custodian.rs`'s own `mod abi` and
// `#[cfg(test)]` vectors), never re-derived at runtime from a JSON ABI
// file: `./abi.ts` loads `abi/HubCustodian.json` via `node:fs`, which is
// exactly the dependency this module exists to avoid. The `Interface`
// below is instead built from an inline, hand-written ABI fragment list —
// selectors computed from it are verified against the pinned constants in
// `contracts.test.ts`, so the two can never silently drift apart.
//
// `hubCustodianOperationHash` duplicates `encodeDepositBinding`'s sibling
// formula, `./encoders.ts`'s `depositBinding` — intentionally: that file
// transitively imports `./abi.ts` (`node:fs`) through `adjudicatorAbi`,
// so a Hermes-safe caller cannot reach it. Keeping one pure, dependency-free
// copy here (rather than threading a conditional import through
// `encoders.ts`) is the smaller, more honest duplication given the two
// modules now have genuinely different Hermes-safety constraints.

import { AbiCoder, Interface, keccak256, toUtf8Bytes } from "ethers";

/**
 * `keccak256("HubCustodian.Operation(uint256 chainId,address custodian,uint256 nonce,address target,uint256 value,bytes32 dataHash)")`
 * — `HubCustodian.sol`'s `OPERATION_TYPEHASH()`, ground truth via `cast
 * call OPERATION_TYPEHASH()(bytes32)` against the real deployed contract.
 */
export const HUB_CUSTODIAN_OPERATION_TYPEHASH: `0x${string}` = keccak256(
  toUtf8Bytes(
    "HubCustodian.Operation(uint256 chainId,address custodian,uint256 nonce,address target,uint256 value,bytes32 dataHash)"
  )
) as `0x${string}`;

/** `execute(address,uint256,bytes,(uint256,uint256,uint256))` — `cast sig` ground truth. */
export const HUB_CUSTODIAN_EXECUTE_SELECTOR: `0x${string}` = "0x661402fa";
/** `authorizeDelegate(address)` — `cast sig` ground truth. */
export const HUB_CUSTODIAN_AUTHORIZE_DELEGATE_SELECTOR: `0x${string}` = "0x0cac139e";
/** `revokeDelegate(address)` — `cast sig` ground truth. */
export const HUB_CUSTODIAN_REVOKE_DELEGATE_SELECTOR: `0x${string}` = "0xfa352c00";
/** `rotateGroupKey(uint256,uint256)` — `cast sig` ground truth. */
export const HUB_CUSTODIAN_ROTATE_GROUP_KEY_SELECTOR: `0x${string}` = "0xef23921e";
/** `operationHash(uint256,address,uint256,bytes)` — `cast sig` ground truth. */
export const HUB_CUSTODIAN_OPERATION_HASH_SELECTOR: `0x${string}` = "0xc03a59f5";
/** EIP-1271 `isValidSignature` magic return value. */
export const EIP1271_MAGIC_VALUE: `0x${string}` = "0x1626ba7e";

/** `HubCustodian.sol`'s `GroupSignature` tuple: `(commitmentX, commitmentY, z)`, all `uint256`. */
export interface HubCustodianGroupSignature {
  readonly commitmentX: bigint;
  readonly commitmentY: bigint;
  readonly z: bigint;
}

// Inline ABI fragments — hand-written from `HubCustodian.sol`'s real
// public interface, never loaded from `abi/HubCustodian.json` (that read
// goes through `node:fs`). `contracts.test.ts` verifies every selector
// `Interface` derives from these fragments against the pinned constants
// above and the real compiled `HubCustodian.artifact.json` ABI.
const HUB_CUSTODIAN_INLINE_ABI = [
  "function execute(address target, uint256 value, bytes data, tuple(uint256 commitmentX, uint256 commitmentY, uint256 z) signature) returns (bytes)",
  "function authorizeDelegate(address delegate)",
  "function revokeDelegate(address delegate)",
  "function rotateGroupKey(uint256 newGroupKeyX, uint256 newGroupKeyY)",
  "function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)",
  "function operationHash(uint256 nonce, address target, uint256 value, bytes data) view returns (bytes32)",
];

const HUB_CUSTODIAN_IFACE = new Interface(HUB_CUSTODIAN_INLINE_ABI);
const ABI_CODER = AbiCoder.defaultAbiCoder();

/**
 * `keccak256(abi.encode(OPERATION_TYPEHASH, chainId, custodian, nonce,
 * target, value, keccak256(data)))` — matches `HubCustodian.sol`'s
 * `operationHash(uint256,address,uint256,bytes)` AND
 * `crates/armada-crypto/src/hub_custodian.rs`'s `hub_custodian_operation_hash`
 * byte-for-byte (the contract reads `chainId`/`custodian` from
 * `block.chainid`/`address(this)` itself, so those two never appear as
 * explicit Solidity function arguments even though they are part of the
 * digest).
 */
export function hubCustodianOperationHash(
  chainId: bigint,
  custodian: `0x${string}`,
  nonce: bigint,
  target: `0x${string}`,
  value: bigint,
  data: `0x${string}`
): `0x${string}` {
  const dataHash = keccak256(data);
  const encoded = ABI_CODER.encode(
    ["bytes32", "uint256", "address", "uint256", "address", "uint256", "bytes32"],
    [HUB_CUSTODIAN_OPERATION_TYPEHASH, chainId, custodian, nonce, target, value, dataHash]
  );
  return keccak256(encoded) as `0x${string}`;
}

/** Calldata for `execute(target, value, data, signature)` — `0x661402fa`. */
export function encodeHubCustodianExecute(
  target: `0x${string}`,
  value: bigint,
  data: `0x${string}`,
  signature: HubCustodianGroupSignature
): `0x${string}` {
  return HUB_CUSTODIAN_IFACE.encodeFunctionData("execute", [
    target,
    value,
    data,
    [signature.commitmentX, signature.commitmentY, signature.z],
  ]) as `0x${string}`;
}

/** Decodes `execute(target, value, data, signature)` calldata. Throws on an invalid selector/calldata (fails closed). */
export function decodeHubCustodianExecute(calldata: `0x${string}`): {
  readonly target: `0x${string}`;
  readonly value: bigint;
  readonly data: `0x${string}`;
  readonly signature: HubCustodianGroupSignature;
} {
  const result = HUB_CUSTODIAN_IFACE.decodeFunctionData("execute", calldata);
  const sig = result[3] as unknown as readonly [bigint, bigint, bigint];
  return {
    target: result[0] as `0x${string}`,
    value: result[1] as bigint,
    data: result[2] as `0x${string}`,
    signature: { commitmentX: sig[0], commitmentY: sig[1], z: sig[2] },
  };
}

/** Calldata for `authorizeDelegate(delegate)` — `0x0cac139e`. */
export function encodeAuthorizeDelegate(delegate: `0x${string}`): `0x${string}` {
  return HUB_CUSTODIAN_IFACE.encodeFunctionData("authorizeDelegate", [delegate]) as `0x${string}`;
}

/** Calldata for `revokeDelegate(delegate)` — `0xfa352c00`. */
export function encodeRevokeDelegate(delegate: `0x${string}`): `0x${string}` {
  return HUB_CUSTODIAN_IFACE.encodeFunctionData("revokeDelegate", [delegate]) as `0x${string}`;
}

/** Calldata for `rotateGroupKey(newGroupKeyX, newGroupKeyY)` — `0xef23921e`. */
export function encodeRotateGroupKey(newGroupKeyX: bigint, newGroupKeyY: bigint): `0x${string}` {
  return HUB_CUSTODIAN_IFACE.encodeFunctionData("rotateGroupKey", [newGroupKeyX, newGroupKeyY]) as `0x${string}`;
}

/** Calldata for `isValidSignature(hash, signature)` — `0x1626ba7e`. */
export function encodeIsValidSignature(hash: `0x${string}`, signature: `0x${string}`): `0x${string}` {
  return HUB_CUSTODIAN_IFACE.encodeFunctionData("isValidSignature", [hash, signature]) as `0x${string}`;
}

/**
 * `keccak256(abi.encode(bytes32 channelId, uint256 expectedHeld))` —
 * `ArmadaNitroAdjudicator.depositBinding`'s formula, duplicated here (see
 * module doc) as a pure, Hermes-safe primitive so a consumer that cannot
 * import `./abi.ts`/`./encoders.ts` (both reach `node:fs` through
 * `adjudicatorAbi`) can still compute the real binding hash.
 */
export function encodeDepositBinding(channelId: `0x${string}`, expectedHeld: bigint): `0x${string}` {
  const encoded = ABI_CODER.encode(["bytes32", "uint256"], [channelId, expectedHeld]);
  return keccak256(encoded) as `0x${string}`;
}
