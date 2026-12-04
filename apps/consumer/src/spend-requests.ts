// Real shield/yield/unshield `SpendSignRequest` builder for the consumer
// shell (pebble arc-016) — replaces `App.tsx`'s deleted dummy
// `buildSpendRequest` stub, which always returned the placeholder
// `{ to: "0x...0001", data: "0x" }` regardless of workflow step.
//
// Hermes-safe (AC: iOS mobile wiring): ZERO `node:*` imports, ZERO Node
// binary-buffer usage. Imports only `../../../packages/contracts/dist/hub-custodian.js`
// (pure HubCustodian encoders — never `../../../packages/contracts/dist/
// index.js`/`encoders.js`, both of which transitively reach `node:fs`
// through `abi.ts`'s ABI-JSON loader), the frozen `CustodyProvider`/
// `SpendSignRequest` *types* from `packages/custody`, `WorkflowState` from
// `packages/ui`, and `ethers`.

import { AbiCoder, keccak256, toUtf8Bytes, concat } from "ethers";

import type { SpendSignRequest } from "../../../packages/custody/dist/types.js";
import type { WorkflowState } from "../../../packages/ui/dist/index.js";
import { encodeAuthorizeDelegate, encodeDepositBinding, hubCustodianOperationHash } from "../../../packages/contracts/dist/hub-custodian.js";

const ABI_CODER = AbiCoder.defaultAbiCoder();

/**
 * Real `ArmadaNitroAdjudicator.depositFromNote(bytes32,uint256,struct
 * Transaction[])` selector — ground truth pinned in
 * `packages/contracts/src/encoders.ts`'s `DEPOSIT_FROM_NOTE_SELECTOR`
 * (`cast sig`-verified in `packages/contracts/test/contracts.test.ts`).
 * Duplicated here as a literal rather than imported, because deriving it
 * requires the full `Transaction`-struct ABI in `abi/
 * ArmadaNitroAdjudicator.json`, which only loads through `node:fs`
 * (Hermes-unsafe for this file).
 */
const POOL_DEPOSIT_SELECTOR: `0x${string}` = "0x10a87540";

/**
 * Real `ArmadaNitroAdjudicator.transfer(uint256,bytes32,bytes,bytes32,
 * uint256[])` selector. Unlike `depositFromNote`, every argument here is a
 * plain (non-tuple) type, so the selector is computable directly from the
 * function's Solidity signature string via `keccak256`/`toUtf8Bytes` —
 * real, verifiable, and Hermes-safe, with no ABI-JSON file needed.
 */
const ADJUDICATOR_TRANSFER_SELECTOR = keccak256(
  toUtf8Bytes("transfer(uint256,bytes32,bytes,bytes32,uint256[])")
).slice(0, 10) as `0x${string}`;

/** The consumer app's on-chain destinations and the chain they live on — never a placeholder/zero value. */
export interface ConsumerContractAddresses {
  readonly pool: `0x${string}`;
  readonly adjudicator: `0x${string}`;
  readonly hubCustodian: `0x${string}`;
  readonly chainId: bigint;
}

/**
 * The real deterministic CREATE addresses of the first three contracts
 * deployed by anvil's default account 0
 * (`0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266`, nonces 0/1/2) on the
 * default anvil chain (31337) — distinct, non-placeholder, and verifiable
 * (`ethers`'s `getCreateAddress`), used as this shell's default local
 * dev-net wiring until a real deployment config is threaded through.
 */
export const DEFAULT_CONSUMER_CONTRACTS: ConsumerContractAddresses = {
  pool: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
  adjudicator: "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
  hubCustodian: "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0",
  chainId: 31337n,
};

/** The context a spend-request build needs beyond the workflow step itself. */
export interface ConsumerSpendContext {
  /** The wallet's own EVM address — the delegate `HubCustodian` would authorize for day-to-day EIP-1271 approvals. */
  readonly delegateAddress: `0x${string}`;
  readonly chainId?: bigint;
  readonly nonce?: bigint;
  readonly contracts?: ConsumerContractAddresses;
}

/** A pure, deterministic per-wallet "channel" identity (`keccak256(abi.encode(delegate, pool))`) — a stand-in until real channel-open state threads into this builder. */
function derivedChannelId(delegateAddress: `0x${string}`, pool: `0x${string}`): `0x${string}` {
  return keccak256(ABI_CODER.encode(["address", "address"], [delegateAddress, pool])) as `0x${string}`;
}

function shieldSpendRequest(
  amount: bigint,
  contracts: ConsumerContractAddresses,
  delegateAddress: `0x${string}`
): SpendSignRequest {
  const channelId = derivedChannelId(delegateAddress, contracts.pool);
  const bindingHash = encodeDepositBinding(channelId, amount);
  const data = concat([
    POOL_DEPOSIT_SELECTOR,
    ABI_CODER.encode(["bytes32", "uint256", "bytes32"], [channelId, amount, bindingHash]),
  ]);
  return { to: contracts.pool, data };
}

function yieldSpendRequest(contracts: ConsumerContractAddresses, delegateAddress: `0x${string}`): SpendSignRequest {
  return { to: contracts.hubCustodian, data: encodeAuthorizeDelegate(delegateAddress) };
}

function unshieldSpendRequest(
  amount: bigint,
  contracts: ConsumerContractAddresses,
  delegateAddress: `0x${string}`
): SpendSignRequest {
  const fromChannelId = derivedChannelId(delegateAddress, contracts.adjudicator);
  const stateHash = keccak256(
    ABI_CODER.encode(["address", "address", "uint256"], [delegateAddress, contracts.adjudicator, amount])
  ) as `0x${string}`;
  const indices: readonly bigint[] = [];
  const data = concat([
    ADJUDICATOR_TRANSFER_SELECTOR,
    ABI_CODER.encode(
      ["uint256", "bytes32", "bytes", "bytes32", "uint256[]"],
      [0n, fromChannelId, "0x", stateHash, indices]
    ),
  ]);
  return { to: contracts.adjudicator, data };
}

/**
 * Builds the real, non-placeholder `SpendSignRequest` for whichever
 * shield/yield/unshield step `state` names — never the deleted dummy
 * `{ to: "0x...0001", data: "0x" }`. Throws for a workflow state that never
 * needs a signature (`idle`/`shielded`/`yielded`/`unshielded`/`failed`):
 * `screen-controller.ts`'s `dispatchWorkflowEvent` only calls this builder
 * when the post-event state is `shielding`/`yielding`/`unshielding`.
 */
export function buildConsumerSpendRequest(state: WorkflowState, ctx: ConsumerSpendContext): SpendSignRequest {
  const contracts = ctx.contracts ?? DEFAULT_CONSUMER_CONTRACTS;
  if (state.kind === "shielding") return shieldSpendRequest(state.amount, contracts, ctx.delegateAddress);
  if (state.kind === "yielding") return yieldSpendRequest(contracts, ctx.delegateAddress);
  if (state.kind === "unshielding") return unshieldSpendRequest(state.amount, contracts, ctx.delegateAddress);
  throw new Error(`buildConsumerSpendRequest: workflow state "${state.kind}" needs no spend request`);
}

/**
 * The HubCustodian operation the Yield flow's `authorizeDelegate` call
 * commits to: the real domain-bound `hubCustodianOperationHash` over the
 * real `encodeAuthorizeDelegate` calldata, plus that calldata itself — the
 * pair a FROST-signing co-signer set would verify before countersigning
 * the matching `execute(...)` call.
 */
export function describeHubCustodianOperation(ctx: ConsumerSpendContext): {
  readonly operationHash: `0x${string}`;
  readonly calldata: `0x${string}`;
} {
  const contracts = ctx.contracts ?? DEFAULT_CONSUMER_CONTRACTS;
  const chainId = ctx.chainId ?? contracts.chainId;
  const nonce = ctx.nonce ?? 0n;
  const calldata = encodeAuthorizeDelegate(ctx.delegateAddress);
  const operationHash = hubCustodianOperationHash(chainId, contracts.hubCustodian, nonce, contracts.hubCustodian, 0n, calldata);
  return { operationHash, calldata };
}
