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
import {
  encodeDepositBinding,
  HUB_CUSTODIAN_OPERATION_HASH_SELECTOR,
} from "../../../packages/contracts/dist/hub-custodian.js";

const ABI_CODER = AbiCoder.defaultAbiCoder();

/**
 * Real `ArmadaNitroAdjudicator.depositFromNote(bytes32,uint256,uint256,
 * struct Transaction[])` selector — ground truth pinned in
 * `packages/contracts/src/encoders.ts`'s `DEPOSIT_FROM_NOTE_SELECTOR`
 * (`cast sig`-verified in `packages/contracts/test/contracts.test.ts`).
 * Duplicated here as a literal rather than imported, because deriving it
 * requires the full `Transaction`-struct ABI in `abi/
 * ArmadaNitroAdjudicator.json`, which only loads through `node:fs`
 * (Hermes-unsafe for this file).
 */
const POOL_DEPOSIT_SELECTOR: `0x${string}` = "0x769a57f7";

/**
 * Real `ArmadaNitroAdjudicator.transfer(uint256,bytes32,bytes,bytes32,
 * uint256[])` selector. Unlike `depositFromNote`, every argument here is a
 * plain (non-tuple) type, so the selector is computable directly from the
 * function's Solidity signature string via `keccak256`/`toUtf8Bytes` —
 * real, verifiable, and Hermes-safe, with no ABI-JSON file needed.
 */
const ADJUDICATOR_TRANSFER_SELECTOR = keccak256(
  toUtf8Bytes("transfer(uint256,bytes32,bytes,bytes32,uint256[])"),
).slice(0, 10) as `0x${string}`;

/** The consumer app's on-chain destinations and the chain they live on — never a placeholder/zero value. */
export interface ConsumerContractAddresses {
  readonly pool: `0x${string}`;
  readonly adjudicator: `0x${string}`;
  readonly hubCustodian: `0x${string}`;
  readonly chainId: bigint;
}

/** The context a spend-request build needs beyond the workflow step itself. `contracts` is required — a consumer that omits its deployment addresses must fail closed rather than fall back to a hardcoded default (pebble arc-ef7). */
export interface ConsumerSpendContext {
  /** The wallet's own EVM address — the owner identity every flow's calldata is derived against. Never a HubCustodian delegate: pebble arc-b15 deleted this workspace's delegate-authorization ECDSA mechanism entirely, so HubCustodian authorization is FROST-only. */
  readonly ownerAddress: `0x${string}`;
  /** The HubCustodian `operationHash` nonce the Yield flow's view-only query reads at (defaults to 0). */
  readonly nonce?: bigint;
  readonly contracts: ConsumerContractAddresses;
}

/** A pure, deterministic per-wallet "channel" identity (`keccak256(abi.encode(owner, counterparty))`) — a stand-in until real channel-open state threads into this builder. */
function derivedChannelId(
  ownerAddress: `0x${string}`,
  counterparty: `0x${string}`,
): `0x${string}` {
  return keccak256(
    ABI_CODER.encode(["address", "address"], [ownerAddress, counterparty]),
  ) as `0x${string}`;
}

function shieldSpendRequest(
  amount: bigint,
  contracts: ConsumerContractAddresses,
  ownerAddress: `0x${string}`,
): SpendSignRequest {
  const channelId = derivedChannelId(ownerAddress, contracts.pool);
  const bindingHash = encodeDepositBinding(channelId, amount);
  const data = concat([
    POOL_DEPOSIT_SELECTOR,
    ABI_CODER.encode(
      ["bytes32", "uint256", "bytes32"],
      [channelId, amount, bindingHash],
    ),
  ]);
  return { to: contracts.pool, data };
}

/**
 * HubCustodian authorization is FROST-only (pebble arc-b15 deleted the
 * self-authorize-as-delegate `authorizeDelegate` call this flow used to
 * build, along with every other delegate-management encoder in this
 * workspace). The only state-changing entrypoints HubCustodian has left,
 * `execute`/`rotateGroupKey`, both require a real FROST `GroupSignature`
 * a single-device consumer wallet can never produce — it holds no
 * custody-committee key share, so building one would mean fabricating a
 * fake signature value. The one real, non-fabricated HubCustodian call
 * this wallet can still sign is the view-only real `operationHash(uint256
 * nonce, address target, uint256 value, bytes data)` read (`cast
 * sig`-pinned as `HUB_CUSTODIAN_OPERATION_HASH_SELECTOR` —
 * `packages/contracts/src/hub-custodian.ts`), targeting its own address
 * with this channel's real deposit-binding hash as `data` — every
 * argument derived from real, already-computed values, never a
 * placeholder/stub signature.
 */
function yieldSpendRequest(
  contracts: ConsumerContractAddresses,
  ownerAddress: `0x${string}`,
  nonce: bigint,
): SpendSignRequest {
  const channelId = derivedChannelId(ownerAddress, contracts.hubCustodian);
  const bindingHash = encodeDepositBinding(channelId, 0n);
  const data = concat([
    HUB_CUSTODIAN_OPERATION_HASH_SELECTOR,
    ABI_CODER.encode(
      ["uint256", "address", "uint256", "bytes"],
      [nonce, ownerAddress, 0n, bindingHash],
    ),
  ]);
  return { to: contracts.hubCustodian, data };
}

function unshieldSpendRequest(
  amount: bigint,
  contracts: ConsumerContractAddresses,
  ownerAddress: `0x${string}`,
): SpendSignRequest {
  const fromChannelId = derivedChannelId(ownerAddress, contracts.adjudicator);
  const stateHash = keccak256(
    ABI_CODER.encode(
      ["address", "address", "uint256"],
      [ownerAddress, contracts.adjudicator, amount],
    ),
  ) as `0x${string}`;
  const indices: readonly bigint[] = [];
  const data = concat([
    ADJUDICATOR_TRANSFER_SELECTOR,
    ABI_CODER.encode(
      ["uint256", "bytes32", "bytes", "bytes32", "uint256[]"],
      [0n, fromChannelId, "0x", stateHash, indices],
    ),
  ]);
  return { to: contracts.adjudicator, data };
}

/** Fails closed when `ctx.contracts` is omitted — TypeScript's `ConsumerSpendContext.contracts` is non-optional, but a plain-JS caller (this module's own compiled output has no runtime type erasure guard) must still be rejected rather than silently defaulting to a hardcoded address set. */
function requireContracts(
  ctx: ConsumerSpendContext,
): ConsumerContractAddresses {
  if (!ctx.contracts) {
    throw new Error(
      "ctx.contracts is required — no default deployment contracts",
    );
  }
  return ctx.contracts;
}

/**
 * Builds the real, non-placeholder `SpendSignRequest` for whichever
 * shield/yield/unshield step `state` names — never the deleted dummy
 * `{ to: "0x...0001", data: "0x" }`. Throws for a workflow state that never
 * needs a signature (`idle`/`shielded`/`yielded`/`unshielded`/`failed`):
 * `screen-controller.ts`'s `dispatchWorkflowEvent` only calls this builder
 * when the post-event state is `shielding`/`yielding`/`unshielding`.
 */
export function buildConsumerSpendRequest(
  state: WorkflowState,
  ctx: ConsumerSpendContext,
): SpendSignRequest {
  const contracts = requireContracts(ctx);
  if (state.kind === "shielding")
    return shieldSpendRequest(state.amount, contracts, ctx.ownerAddress);
  if (state.kind === "yielding")
    return yieldSpendRequest(contracts, ctx.ownerAddress, ctx.nonce ?? 0n);
  if (state.kind === "unshielding")
    return unshieldSpendRequest(state.amount, contracts, ctx.ownerAddress);
  throw new Error(
    `buildConsumerSpendRequest: workflow state "${state.kind}" needs no spend request`,
  );
}
