/**
 * ADR-0017 Option 2 — client-side USDC/waUSDC dual-asset settlement
 * channel primitives: pure multi-asset outcome construction (I2/I4), pure
 * atomic-swap balance arithmetic with conservation checks (I2), an
 * off-chain ERC-4626 `waUSDC` rate reader whose result never reaches the
 * settlement contract (I3/I4), and a per-asset `AdjudicatorSol.transfer(
 * assetIndex, ...)` builder generalizing `./wallet-flow.ts::
 * buildLiveConcludeAndTransferTxs` to either asset exiting independently
 * into `PoolSol` (I5/I7).
 *
 * Reuses `./wallet-flow.ts`'s own `AdjudicatorFixedPart`/
 * `AdjudicatorSingleAssetExit`/`AdjudicatorSignedVariablePart`/
 * `SpendableNote`/`BrowserWallet`/`LiveProver` types — a caller already
 * holding a `BrowserWallet` computes a final SHIELD-allocation
 * `destination` via `./wallet-flow.ts::computeSettleNpk` itself (this
 * module never re-derives that), and an intermediate Simple-allocation
 * `destination` via this module's own `addressToDestinationBytes32`
 * before passing either into `buildDualAssetOutcome`.
 *
 * `buildPerAssetShieldTransferTx` mirrors `buildLiveConcludeAndTransferTxs`
 * (`./wallet-flow.ts` lines 1120-1240) byte-for-byte except for
 * `assetAddress`/`assetIndex` becoming parameters instead of being
 * hardcoded to `usdcAddress`/`0n` — same `1x1_owned` `proveOwnedTransaction`
 * pipeline, same `transferBindingOf(channelId, asset, currentHolding,
 * outcomeHash, stateHash)` adapt binding, same `AdjudicatorSol.transfer`
 * calldata shape. `ownedCommitmentHex`/`adjudicatorStateHash`/`toBytes32`/
 * `hexToBigInt`/`abiCoder`/`SINGLE_ASSET_EXIT_ARRAY_TYPE` are re-derived
 * here (not imported) because `wallet-flow.ts` does not export them.
 *
 * ZERO `node:*` imports anywhere in this module.
 */
import { Interface, toBeHex, AbiCoder, keccak256 } from "ethers";
import {
  proveOwnedTransaction,
  ownedNpk,
  type BuildOwnedWitnessParams,
} from "@armada/sdk/internal";
import {
  TransactNote,
  getTokenDataERC20,
  getTokenDataHash,
} from "@armada/sdk/core";
import { ethCall } from "./browser-chain.js";
import type {
  AdjudicatorFixedPart,
  AdjudicatorSingleAssetExit,
  AdjudicatorAllocation,
  AdjudicatorSignedVariablePart,
  SpendableNote,
  BrowserWallet,
  LiveProver,
} from "./wallet-flow.js";
import adjudicatorAbi from "../../../packages/contracts/abi/ArmadaNitroAdjudicator.json" with { type: "json" };
import poolAbi from "../../../packages/contracts/abi/PoolSol.json" with { type: "json" };

/** Raised on every invariant this module enforces itself (never a daemon/RPC transport failure). */
export class Option2SwapError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "Option2SwapError";
  }
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface DualAssetChannelBalances {
  readonly userUsdc: bigint;
  readonly hubUsdc: bigint;
  readonly userWaUsdc: bigint;
  readonly hubWaUsdc: bigint;
}

export interface Option2SwapAssets {
  readonly usdc: string;
  readonly waUsdc: string;
}

export type Option2SwapDirection = "usdc_to_wausdc" | "wausdc_to_usdc";

export interface Option2SwapQuote {
  readonly direction: Option2SwapDirection;
  readonly amountIn: bigint;
  readonly amountOut: bigint;
  readonly rateAssetsPer1e18Shares: bigint;
  readonly expiresAtUnixSecs: number;
}

// ---------------------------------------------------------------------------
// I2/I4 — pure multi-asset outcome builders & validators
// ---------------------------------------------------------------------------

/** Zero-left-padded 32-byte `destination` for an EOA/contract allocation (`AllocationType.SIMPLE`) — matches `browser-chain.ts::encodeAddressParam`'s own 20-byte validation, `0x`-prefixed and bytes32-wide rather than a bare ABI param word. */
export function addressToDestinationBytes32(addr: string): string {
  const stripped = addr.toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(stripped)) {
    throw new Option2SwapError(`not a 20-byte address: ${addr}`);
  }
  return toBeHex(BigInt(`0x${stripped}`), 32);
}

export interface BuildDualAssetOutcomeParams {
  readonly assets: Option2SwapAssets;
  readonly userDest: string;
  readonly hubDest: string;
  readonly balances: DualAssetChannelBalances;
  readonly allocationType: number;
}

function dualAssetSingleExit(
  asset: string,
  userDest: string,
  hubDest: string,
  userAmount: bigint,
  hubAmount: bigint,
  allocationType: number,
): AdjudicatorSingleAssetExit {
  const allocations: readonly AdjudicatorAllocation[] = [
    {
      destination: userDest,
      amount: userAmount,
      allocationType,
      metadata: "0x",
    },
    { destination: hubDest, amount: hubAmount, allocationType, metadata: "0x" },
  ];
  return {
    asset,
    assetMetadata: { assetType: 0, metadata: "0x" },
    allocations,
  };
}

/** Builds the canonical 2-asset `[USDC exit, waUSDC exit]` outcome (I4) — `allocationType` `0` (Simple) for an intermediate turn, `3` (SHIELD) for the final settlement turn (matches `app.ts`'s own `AllocationType.SHIELD` literal). */
export function buildDualAssetOutcome(
  params: BuildDualAssetOutcomeParams,
): readonly AdjudicatorSingleAssetExit[] {
  return [
    dualAssetSingleExit(
      params.assets.usdc,
      params.userDest,
      params.hubDest,
      params.balances.userUsdc,
      params.balances.hubUsdc,
      params.allocationType,
    ),
    dualAssetSingleExit(
      params.assets.waUsdc,
      params.userDest,
      params.hubDest,
      params.balances.userWaUsdc,
      params.balances.hubWaUsdc,
      params.allocationType,
    ),
  ];
}

/** Asserts `userUsdc + hubUsdc` and `userWaUsdc + hubWaUsdc` are each unchanged across a transition (I2) — fails closed on any violation, never silently clamps. */
export function assertDualAssetConservation(
  before: DualAssetChannelBalances,
  after: DualAssetChannelBalances,
): void {
  const beforeUsdcTotal = before.userUsdc + before.hubUsdc;
  const afterUsdcTotal = after.userUsdc + after.hubUsdc;
  if (beforeUsdcTotal !== afterUsdcTotal) {
    throw new Option2SwapError(
      `USDC total conservation violated: before=${beforeUsdcTotal} after=${afterUsdcTotal}`,
    );
  }
  const beforeWaUsdcTotal = before.userWaUsdc + before.hubWaUsdc;
  const afterWaUsdcTotal = after.userWaUsdc + after.hubWaUsdc;
  if (beforeWaUsdcTotal !== afterWaUsdcTotal) {
    throw new Option2SwapError(
      `waUSDC total conservation violated: before=${beforeWaUsdcTotal} after=${afterWaUsdcTotal}`,
    );
  }
}

/** Pure atomic-swap balance transition: moves `amountIn` of one asset from user to hub and `amountOut` of the other from hub to user, fails closed on a non-positive amount, insufficient balance, or a conservation violation. */
export function applyAtomicSwapBalances(
  before: DualAssetChannelBalances,
  quote: Pick<Option2SwapQuote, "direction" | "amountIn" | "amountOut">,
): DualAssetChannelBalances {
  if (quote.amountIn <= 0n || quote.amountOut <= 0n) {
    throw new Option2SwapError(
      `amountIn/amountOut must be strictly positive, got amountIn=${quote.amountIn} amountOut=${quote.amountOut}`,
    );
  }
  let after: DualAssetChannelBalances;
  if (quote.direction === "usdc_to_wausdc") {
    if (before.userUsdc < quote.amountIn) {
      throw new Option2SwapError(
        `insufficient userUsdc balance: have ${before.userUsdc}, need ${quote.amountIn}`,
      );
    }
    if (before.hubWaUsdc < quote.amountOut) {
      throw new Option2SwapError(
        `insufficient hubWaUsdc balance: have ${before.hubWaUsdc}, need ${quote.amountOut}`,
      );
    }
    after = {
      userUsdc: before.userUsdc - quote.amountIn,
      hubUsdc: before.hubUsdc + quote.amountIn,
      userWaUsdc: before.userWaUsdc + quote.amountOut,
      hubWaUsdc: before.hubWaUsdc - quote.amountOut,
    };
  } else {
    if (before.userWaUsdc < quote.amountIn) {
      throw new Option2SwapError(
        `insufficient userWaUsdc balance: have ${before.userWaUsdc}, need ${quote.amountIn}`,
      );
    }
    if (before.hubUsdc < quote.amountOut) {
      throw new Option2SwapError(
        `insufficient hubUsdc balance: have ${before.hubUsdc}, need ${quote.amountOut}`,
      );
    }
    after = {
      userWaUsdc: before.userWaUsdc - quote.amountIn,
      hubWaUsdc: before.hubWaUsdc + quote.amountIn,
      userUsdc: before.userUsdc + quote.amountOut,
      hubUsdc: before.hubUsdc - quote.amountOut,
    };
  }
  assertDualAssetConservation(before, after);
  return after;
}

// ---------------------------------------------------------------------------
// I3/I4 — off-chain live `waUSDC` (ERC-4626) rate reader. The rate this
// reads is ONLY ever used to build an off-chain `Option2SwapQuote` with an
// explicit expiry — it never crosses into `transferBindingOf`/
// `AdjudicatorSol.transfer`'s on-chain binding (`buildPerAssetShieldTransferTx`
// below reads no rate at all).
// ---------------------------------------------------------------------------

/** `bytes4(keccak256("convertToAssets(uint256)"))` — cross-checked against a real `ethers.id` derivation. */
const WAUSDC_CONVERT_TO_ASSETS_SELECTOR = "0x07a2d13a";
/** `bytes4(keccak256("previewDeposit(uint256)"))` — cross-checked against a real `ethers.id` derivation. */
const WAUSDC_PREVIEW_DEPOSIT_SELECTOR = "0xef8b30f7";

function encodeUint256Param(value: bigint): string {
  if (value < 0n) {
    throw new Option2SwapError(
      `uint256 param must be non-negative, got ${value}`,
    );
  }
  return toBeHex(value, 32).slice(2);
}

/** Reads `waUSDC.convertToAssets(uint256 shares)` live — the ERC-4626 share→asset rate, off-chain only (I4). */
export async function readWaUsdcConvertToAssets(
  rpcUrl: string,
  waUsdcAddress: string,
  shares: bigint,
): Promise<bigint> {
  const data = `${WAUSDC_CONVERT_TO_ASSETS_SELECTOR}${encodeUint256Param(shares)}`;
  const result = await ethCall(rpcUrl, { to: waUsdcAddress, data });
  return BigInt(result);
}

/** Reads `waUSDC.previewDeposit(uint256 assets)` live — the ERC-4626 asset→share rate, off-chain only (I4). */
export async function readWaUsdcPreviewDeposit(
  rpcUrl: string,
  waUsdcAddress: string,
  assets: bigint,
): Promise<bigint> {
  const data = `${WAUSDC_PREVIEW_DEPOSIT_SELECTOR}${encodeUint256Param(assets)}`;
  const result = await ethCall(rpcUrl, { to: waUsdcAddress, data });
  return BigInt(result);
}

export interface QuoteFromOffchainRateParams {
  readonly direction: Option2SwapDirection;
  readonly amountIn: bigint;
  readonly expectedOut: bigint;
  readonly rateAssetsPer1e18Shares: bigint;
  readonly nowUnixSecs: number;
  readonly ttlSecs: number;
}

/** Pure quote constructor — `nowUnixSecs` is explicit so this stays a pure function of its inputs, never reading the live clock itself. */
export function quoteFromOffchainRate(
  params: QuoteFromOffchainRateParams,
): Option2SwapQuote {
  return {
    direction: params.direction,
    amountIn: params.amountIn,
    amountOut: params.expectedOut,
    rateAssetsPer1e18Shares: params.rateAssetsPer1e18Shares,
    expiresAtUnixSecs: params.nowUnixSecs + params.ttlSecs,
  };
}

/** Rejects an expired quote (I3) — fails closed, `nowUnixSecs` explicit. */
export function assertQuoteActive(
  quote: Option2SwapQuote,
  nowUnixSecs: number,
): void {
  if (nowUnixSecs >= quote.expiresAtUnixSecs) {
    throw new Option2SwapError(
      `quote expired at ${quote.expiresAtUnixSecs}, now is ${nowUnixSecs}`,
    );
  }
}

// ---------------------------------------------------------------------------
// I5/I7 — per-asset `AdjudicatorSol.transfer(assetIndex, ...)` builder,
// generalizing `./wallet-flow.ts::buildLiveConcludeAndTransferTxs` to any
// `assetIndex` (`0` = USDC, `1` = waUSDC) so either asset exits
// independently into `PoolSol`.
// ---------------------------------------------------------------------------

const abiCoder = AbiCoder.defaultAbiCoder();

const SINGLE_ASSET_EXIT_ARRAY_TYPE =
  "tuple(address asset, tuple(uint8 assetType, bytes metadata) assetMetadata, tuple(bytes32 destination, uint256 amount, uint8 allocationType, bytes metadata)[] allocations)[]";

function toBytes32(n: bigint): string {
  return toBeHex(n, 32);
}

/** `PoolSol`'s own `hashPreimage`/`TransactNote.getHash` 3-ary Poseidon commitment formula — re-derived from `./wallet-flow.ts::ownedCommitmentHex` (not exported there). */
function ownedCommitmentHex(
  owner: string,
  randomHex: string,
  tokenHash: string,
  value: bigint,
): string {
  const npk = ownedNpk(
    owner as `0x${string}`,
    BigInt(`0x${randomHex.replace(/^0x/, "")}`),
  );
  return toBytes32(TransactNote.getHash(npk, tokenHash, value));
}

/** `AdjudicatorSol.stateHashOf`: `keccak256(abi.encode(channelId, appData, outcome, turnNum, isFinal))` — re-derived from `./wallet-flow.ts::adjudicatorStateHash` (not exported there). */
function adjudicatorStateHash(
  channelId: string,
  variablePart: AdjudicatorSignedVariablePart["variablePart"],
): string {
  const encoded = abiCoder.encode(
    ["bytes32", "bytes", SINGLE_ASSET_EXIT_ARRAY_TYPE, "uint48", "bool"],
    [
      channelId,
      variablePart.appData,
      variablePart.outcome,
      variablePart.turnNum,
      variablePart.isFinal,
    ],
  );
  return keccak256(encoded);
}

export interface PerAssetShieldTransferParams {
  readonly fixedPart: AdjudicatorFixedPart;
  readonly finalSignedState: AdjudicatorSignedVariablePart;
  readonly channelId: string;
  readonly assetIndex: number;
  readonly assetAddress: string;
  readonly adjudicatorAddress: string;
  readonly poolAddress: string;
  readonly chainId: number;
  readonly heldNote: SpendableNote;
  readonly merkleRoot: bigint;
  readonly merkleProofElements: readonly bigint[];
  readonly treeNumber: number;
  readonly settleRandomHex: string;
}

export interface PerAssetShieldTransferPlan {
  readonly concludeCalldata: string;
  readonly transferCalldata: string;
  readonly assetIndex: number;
  readonly assetAddress: string;
  readonly settleCommitmentHex: string;
  readonly payoutAmount: bigint;
}

/**
 * `ArmadaNitroAdjudicator.conclude` calldata, plus a real Groth16-proved
 * `AdjudicatorSol.transfer(assetIndex, channelId, outcomeBytes, stateHash,
 * indices, remainderRandom, transactions)` settling ONE `assetIndex`'s
 * channel-held note into a new shielded note owned by `wallet`'s own
 * `masterPublicKey` — the exact same `1x1_owned` `proveOwnedTransaction`
 * pipeline as `./wallet-flow.ts::buildLiveConcludeAndTransferTxs`, with
 * `assetAddress`/`assetIndex` as parameters instead of hardcoded to USDC/
 * `0n`. Passes `indices: []` because `AdjudicatorSol.transfer` requires an
 * empty `indices` array and pays out all non-zero allocations of
 * `outcome[assetIndex]` (in Option 2 direct `waUSDC` exit, Alice holds the
 * sole non-zero `waUSDC` allocation and `remainder == 0`).
 */
export async function buildPerAssetShieldTransferTx(
  wallet: BrowserWallet,
  prover: LiveProver,
  params: PerAssetShieldTransferParams,
): Promise<PerAssetShieldTransferPlan> {
  const adjudicatorInterface = new Interface(adjudicatorAbi);
  const concludeCalldata = adjudicatorInterface.encodeFunctionData("conclude", [
    params.fixedPart,
    params.finalSignedState,
  ]);

  const outcome = params.finalSignedState.variablePart.outcome;
  const outcomeBytes = abiCoder.encode(
    [SINGLE_ASSET_EXIT_ARRAY_TYPE],
    [outcome],
  );
  const outcomeHash = keccak256(outcomeBytes);
  const stateHashHex = adjudicatorStateHash(
    params.channelId,
    params.finalSignedState.variablePart,
  );
  const tokenHash = getTokenDataHash(getTokenDataERC20(params.assetAddress));
  const currentHolding = ownedCommitmentHex(
    params.adjudicatorAddress,
    params.heldNote.random,
    tokenHash,
    params.heldNote.value,
  );
  const transferBinding = keccak256(
    abiCoder.encode(
      ["bytes32", "address", "bytes32", "bytes32", "bytes32"],
      [
        params.channelId,
        params.assetAddress,
        currentHolding,
        outcomeHash,
        stateHashHex,
      ],
    ),
  ) as `0x${string}`;

  const ownerField = toBytes32(wallet.keyset.masterPublicKey) as `0x${string}`;
  const witness: BuildOwnedWitnessParams = {
    inputs: [
      {
        random: params.heldNote.random,
        value: params.heldNote.value,
        position: params.heldNote.position,
        merkleProofElements: params.merkleProofElements.map((e) => BigInt(e)),
      },
    ],
    outputs: [
      {
        kind: "contractOwned",
        owner: ownerField,
        random: BigInt(`0x${params.settleRandomHex.replace(/^0x/, "")}`),
        value: params.heldNote.value,
      },
    ],
    tokenAddress: params.assetAddress as `0x${string}`,
    sender: wallet.senderContext,
    summary: {
      tokenAddress: params.assetAddress as `0x${string}`,
      inputTotal: params.heldNote.value,
      outputs: [],
      changeValue: 0n,
    },
    merkleRoot: params.merkleRoot,
    treeNumber: params.treeNumber,
    chainType: 0,
    chainId: params.chainId,
    adaptContract: params.adjudicatorAddress as `0x${string}`,
    adaptParams: transferBinding,
    ownerField: toBytes32(BigInt(params.adjudicatorAddress)) as `0x${string}`,
  };
  const handle = await proveOwnedTransaction({
    witness,
    artifacts: prover.artifacts,
    prover: prover.adapter,
    poolAddress: params.poolAddress as `0x${string}`,
  });
  const calldata = handle.toTransactCalldata();
  const poolInterface = new Interface(poolAbi);
  const decoded = poolInterface.decodeFunctionData(
    "transactOwned",
    calldata.data,
  );
  // ethers `Result` tuple decode — `.toArray(true)` recursively unwraps
  // nested `Result`s into plain arrays/objects.
  const decodedTransactions = decoded[0] as {
    toArray(deep: boolean): unknown[];
  };
  const transactions = decodedTransactions.toArray(true);

  const transferCalldata = adjudicatorInterface.encodeFunctionData("transfer", [
    BigInt(params.assetIndex),
    params.channelId,
    outcomeBytes,
    stateHashHex,
    [],
    0n,
    transactions,
  ]);

  const settleCommitmentHex = ownedCommitmentHex(
    ownerField,
    params.settleRandomHex,
    tokenHash,
    params.heldNote.value,
  );

  return {
    concludeCalldata,
    transferCalldata,
    assetIndex: params.assetIndex,
    assetAddress: params.assetAddress,
    settleCommitmentHex,
    payoutAmount: params.heldNote.value,
  };
}
