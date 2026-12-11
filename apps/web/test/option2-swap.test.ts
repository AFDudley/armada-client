import { test } from "node:test";
import assert from "node:assert";

import {
  Option2SwapError,
  addressToDestinationBytes32,
  buildDualAssetOutcome,
  applyAtomicSwapBalances,
  assertDualAssetConservation,
  quoteFromOffchainRate,
  assertQuoteActive,
  readWaUsdcConvertToAssets,
  readWaUsdcPreviewDeposit,
  computeOwnedNoteNpk,
  planPerAssetTransferOutputs,
  type DualAssetChannelBalances,
} from "../dist/option2-swap.js";

// ---------------------------------------------------------------------------
// test helpers — a tiny fake `fetch` recording every call and replaying a
// caller-supplied queue of responses, restored in `finally` every time so a
// failing assertion never leaks a stubbed global into the next test (same
// convention as `web.test.ts`'s own `withFakeFetch`).
// ---------------------------------------------------------------------------

interface FakeResponse {
  readonly ok: boolean;
  readonly status: number;
  json(): Promise<unknown>;
}

function jsonResponse(status: number, body: unknown): FakeResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => body,
  };
}

interface FetchCall {
  readonly url: string;
  readonly init: RequestInit | undefined;
}

async function withFakeFetch<T>(
  responses: readonly FakeResponse[],
  body: (calls: FetchCall[]) => Promise<T>,
): Promise<T> {
  const calls: FetchCall[] = [];
  let next = 0;
  const original = globalThis.fetch;
  globalThis.fetch = (async (
    url: string | URL | Request,
    init?: RequestInit,
  ) => {
    calls.push({ url: String(url), init });
    const response = responses[next];
    next += 1;
    if (response === undefined) {
      throw new Error(`withFakeFetch: no stubbed response for call #${next}`);
    }
    return response as unknown as Response;
  }) as typeof fetch;
  try {
    return await body(calls);
  } finally {
    globalThis.fetch = original;
  }
}

function ethCallData(call: FetchCall): string {
  const body = JSON.parse(String(call.init?.body)) as {
    params: readonly [{ readonly data: string }, string];
  };
  return body.params[0].data;
}

// ---------------------------------------------------------------------------
// applyAtomicSwapBalances / assertDualAssetConservation
// ---------------------------------------------------------------------------

const BASE_BALANCES: DualAssetChannelBalances = {
  userUsdc: 1_000n,
  hubUsdc: 500n,
  userWaUsdc: 200n,
  hubWaUsdc: 800n,
};

test("applyAtomicSwapBalances moves amountIn USDC user->hub and amountOut waUSDC hub->user", () => {
  const after = applyAtomicSwapBalances(BASE_BALANCES, {
    direction: "usdc_to_wausdc",
    amountIn: 100n,
    amountOut: 95n,
  });
  assert.deepStrictEqual(after, {
    userUsdc: 900n,
    hubUsdc: 600n,
    userWaUsdc: 295n,
    hubWaUsdc: 705n,
  });
  assertDualAssetConservation(BASE_BALANCES, after);
});

test("applyAtomicSwapBalances moves amountIn waUSDC user->hub and amountOut USDC hub->user", () => {
  const after = applyAtomicSwapBalances(BASE_BALANCES, {
    direction: "wausdc_to_usdc",
    amountIn: 50n,
    amountOut: 48n,
  });
  assert.deepStrictEqual(after, {
    userUsdc: 1_048n,
    hubUsdc: 452n,
    userWaUsdc: 150n,
    hubWaUsdc: 850n,
  });
  assertDualAssetConservation(BASE_BALANCES, after);
});

test("applyAtomicSwapBalances rejects a zero amountIn", () => {
  assert.throws(
    () =>
      applyAtomicSwapBalances(BASE_BALANCES, {
        direction: "usdc_to_wausdc",
        amountIn: 0n,
        amountOut: 10n,
      }),
    Option2SwapError,
  );
});

test("applyAtomicSwapBalances rejects a zero amountOut", () => {
  assert.throws(
    () =>
      applyAtomicSwapBalances(BASE_BALANCES, {
        direction: "usdc_to_wausdc",
        amountIn: 10n,
        amountOut: 0n,
      }),
    Option2SwapError,
  );
});

test("applyAtomicSwapBalances rejects insufficient userUsdc balance on usdc_to_wausdc", () => {
  assert.throws(
    () =>
      applyAtomicSwapBalances(BASE_BALANCES, {
        direction: "usdc_to_wausdc",
        amountIn: 10_000n,
        amountOut: 10n,
      }),
    Option2SwapError,
  );
});

test("applyAtomicSwapBalances rejects insufficient hubWaUsdc balance on usdc_to_wausdc", () => {
  assert.throws(
    () =>
      applyAtomicSwapBalances(BASE_BALANCES, {
        direction: "usdc_to_wausdc",
        amountIn: 10n,
        amountOut: 10_000n,
      }),
    Option2SwapError,
  );
});

test("applyAtomicSwapBalances rejects insufficient userWaUsdc balance on wausdc_to_usdc", () => {
  assert.throws(
    () =>
      applyAtomicSwapBalances(BASE_BALANCES, {
        direction: "wausdc_to_usdc",
        amountIn: 10_000n,
        amountOut: 10n,
      }),
    Option2SwapError,
  );
});

test("applyAtomicSwapBalances rejects insufficient hubUsdc balance on wausdc_to_usdc", () => {
  assert.throws(
    () =>
      applyAtomicSwapBalances(BASE_BALANCES, {
        direction: "wausdc_to_usdc",
        amountIn: 10n,
        amountOut: 10_000n,
      }),
    Option2SwapError,
  );
});

test("assertDualAssetConservation rejects a broken USDC total", () => {
  assert.throws(
    () =>
      assertDualAssetConservation(BASE_BALANCES, {
        ...BASE_BALANCES,
        userUsdc: BASE_BALANCES.userUsdc - 1n,
      }),
    Option2SwapError,
  );
});

test("assertDualAssetConservation rejects a broken waUSDC total", () => {
  assert.throws(
    () =>
      assertDualAssetConservation(BASE_BALANCES, {
        ...BASE_BALANCES,
        hubWaUsdc: BASE_BALANCES.hubWaUsdc + 1n,
      }),
    Option2SwapError,
  );
});

test("assertDualAssetConservation accepts an unchanged total even when the user/hub split moves", () => {
  assert.doesNotThrow(() =>
    assertDualAssetConservation(BASE_BALANCES, {
      userUsdc: BASE_BALANCES.userUsdc - 1n,
      hubUsdc: BASE_BALANCES.hubUsdc + 1n,
      userWaUsdc: BASE_BALANCES.userWaUsdc,
      hubWaUsdc: BASE_BALANCES.hubWaUsdc,
    }),
  );
});

// ---------------------------------------------------------------------------
// quoteFromOffchainRate / assertQuoteActive
// ---------------------------------------------------------------------------

test("quoteFromOffchainRate sets expiresAtUnixSecs to nowUnixSecs + ttlSecs", () => {
  const quote = quoteFromOffchainRate({
    direction: "usdc_to_wausdc",
    amountIn: 100n,
    expectedOut: 95n,
    rateAssetsPer1e18Shares: 1_050_000_000_000_000_000n,
    nowUnixSecs: 1_000,
    ttlSecs: 30,
  });
  assert.deepStrictEqual(quote, {
    direction: "usdc_to_wausdc",
    amountIn: 100n,
    amountOut: 95n,
    rateAssetsPer1e18Shares: 1_050_000_000_000_000_000n,
    expiresAtUnixSecs: 1_030,
  });
});

test("assertQuoteActive accepts a quote strictly before its expiry", () => {
  const quote = quoteFromOffchainRate({
    direction: "usdc_to_wausdc",
    amountIn: 1n,
    expectedOut: 1n,
    rateAssetsPer1e18Shares: 1n,
    nowUnixSecs: 1_000,
    ttlSecs: 30,
  });
  assert.doesNotThrow(() => assertQuoteActive(quote, 1_029));
});

test("assertQuoteActive rejects a quote at or after its expiry", () => {
  const quote = quoteFromOffchainRate({
    direction: "usdc_to_wausdc",
    amountIn: 1n,
    expectedOut: 1n,
    rateAssetsPer1e18Shares: 1n,
    nowUnixSecs: 1_000,
    ttlSecs: 30,
  });
  assert.throws(() => assertQuoteActive(quote, 1_030), Option2SwapError);
  assert.throws(() => assertQuoteActive(quote, 1_031), Option2SwapError);
});

// ---------------------------------------------------------------------------
// addressToDestinationBytes32 / buildDualAssetOutcome
// ---------------------------------------------------------------------------

test("addressToDestinationBytes32 zero-left-pads a 20-byte address into a bytes32 destination", () => {
  assert.strictEqual(
    addressToDestinationBytes32(`0x${"aB".repeat(20)}`),
    `0x${"0".repeat(24)}${"ab".repeat(20)}`,
  );
});

test("addressToDestinationBytes32 rejects an address that is not exactly 20 bytes", () => {
  assert.throws(
    () => addressToDestinationBytes32(`0x${"ab".repeat(19)}`),
    Option2SwapError,
  );
});

test("buildDualAssetOutcome emits [USDC exit, waUSDC exit] with exact amounts, destinations, and allocationType", () => {
  const usdcAddress = `0x${"11".repeat(20)}`;
  const waUsdcAddress = `0x${"22".repeat(20)}`;
  const userDest = addressToDestinationBytes32(`0x${"33".repeat(20)}`);
  const hubDest = addressToDestinationBytes32(`0x${"44".repeat(20)}`);
  const balances: DualAssetChannelBalances = {
    userUsdc: 1_000n,
    hubUsdc: 2_000n,
    userWaUsdc: 300n,
    hubWaUsdc: 400n,
  };

  const outcome = buildDualAssetOutcome({
    assets: { usdc: usdcAddress, waUsdc: waUsdcAddress },
    userDest,
    hubDest,
    balances,
    allocationType: 0,
  });

  assert.strictEqual(outcome.length, 2);
  assert.strictEqual(outcome[0].asset, usdcAddress);
  assert.strictEqual(outcome[1].asset, waUsdcAddress);
  assert.deepStrictEqual(
    outcome[0].allocations.map((a) => a.amount),
    [1_000n, 2_000n],
  );
  assert.deepStrictEqual(
    outcome[1].allocations.map((a) => a.amount),
    [300n, 400n],
  );
  assert.strictEqual(outcome[0].allocations[0].destination, userDest);
  assert.strictEqual(outcome[0].allocations[1].destination, hubDest);
  assert.strictEqual(outcome[1].allocations[0].destination, userDest);
  assert.strictEqual(outcome[1].allocations[1].destination, hubDest);
  for (const exit of outcome) {
    for (const allocation of exit.allocations) {
      assert.strictEqual(allocation.allocationType, 0);
    }
  }
});

test("buildDualAssetOutcome uses allocationType 3 (SHIELD) for a final settlement turn", () => {
  const outcome = buildDualAssetOutcome({
    assets: { usdc: `0x${"11".repeat(20)}`, waUsdc: `0x${"22".repeat(20)}` },
    userDest: addressToDestinationBytes32(`0x${"33".repeat(20)}`),
    hubDest: `0x${"0".repeat(64)}`,
    balances: { userUsdc: 500n, hubUsdc: 0n, userWaUsdc: 10n, hubWaUsdc: 0n },
    allocationType: 3,
  });
  for (const exit of outcome) {
    for (const allocation of exit.allocations) {
      assert.strictEqual(allocation.allocationType, 3);
    }
  }
});

// ---------------------------------------------------------------------------
// readWaUsdcConvertToAssets / readWaUsdcPreviewDeposit — exact selector +
// ABI calldata encoding, against a mocked `fetch` JSON-RPC responder.
// ---------------------------------------------------------------------------

test("readWaUsdcConvertToAssets ABI-encodes the real convertToAssets(uint256) selector and decodes the result", async () => {
  const waUsdcAddress = `0x${"77".repeat(20)}`;
  const shares = 1_000_000_000_000_000_000n;
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0x3b9aca00" })],
    async (calls) => {
      const assets = await readWaUsdcConvertToAssets(
        "http://rpc.local",
        waUsdcAddress,
        shares,
      );
      assert.strictEqual(assets, 1_000_000_000n);
      assert.strictEqual(
        ethCallData(calls[0]),
        `0x07a2d13a${shares.toString(16).padStart(64, "0")}`,
      );
    },
  );
});

test("readWaUsdcPreviewDeposit ABI-encodes the real previewDeposit(uint256) selector and decodes the result", async () => {
  const waUsdcAddress = `0x${"88".repeat(20)}`;
  const assets = 1_000_000n;
  await withFakeFetch(
    [jsonResponse(200, { jsonrpc: "2.0", id: 1, result: "0xf4240" })],
    async (calls) => {
      const shares = await readWaUsdcPreviewDeposit(
        "http://rpc.local",
        waUsdcAddress,
        assets,
      );
      assert.strictEqual(shares, 1_000_000n);
      assert.strictEqual(
        ethCallData(calls[0]),
        `0xef8b30f7${assets.toString(16).padStart(64, "0")}`,
      );
    },
  );
});

// ---------------------------------------------------------------------------
// computeOwnedNoteNpk / planPerAssetTransferOutputs — generalizing
// `buildPerAssetShieldTransferTx`'s `proveOwnedTransaction` outputs to BOTH
// the `1x1_owned` shape (single nonzero allocation) and a `1x2_owned` shape
// (user+hub split, or user+remainder sweep), mirroring `AdjudicatorSol.sol`'s
// `TransferFoldState` fold over `outcome[assetIndex].allocations` exactly.
// ---------------------------------------------------------------------------

const USER_OWNER = `0x${"11".repeat(20)}`;
const HUB_OWNER = `0x${"22".repeat(20)}`;
const ADJUDICATOR_ADDRESS = `0x${"33".repeat(20)}`;
const USER_RANDOM = "aa".repeat(16);
const HUB_RANDOM = "bb".repeat(16);
const REMAINDER_RANDOM = "cc".repeat(16);
const WAUSDC_ADDRESS = `0x${"44".repeat(20)}`;
const USDC_ADDRESS = `0x${"55".repeat(20)}`;
const ZERO_NPK = `0x${"0".repeat(64)}`;

interface AllocationFixture {
  readonly destination: string;
  readonly amount: bigint;
  readonly allocationType?: number;
}

function singleAssetExit(
  asset: string,
  allocations: readonly AllocationFixture[],
) {
  return {
    asset,
    assetMetadata: { assetType: 0, metadata: "0x" },
    allocations: allocations.map((a) => ({
      destination: a.destination,
      amount: a.amount,
      allocationType: a.allocationType ?? 3, // AllocationType.SHIELD
      metadata: "0x",
    })),
  };
}

test("computeOwnedNoteNpk is deterministic and produces a bytes32-hex npk", () => {
  const npk1 = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const npk2 = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  assert.strictEqual(npk1, npk2);
  assert.match(npk1, /^0x[0-9a-f]{64}$/);
});

test("computeOwnedNoteNpk differs for a different owner or a different random", () => {
  const base = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  assert.notStrictEqual(computeOwnedNoteNpk(HUB_OWNER, USER_RANDOM), base);
  assert.notStrictEqual(computeOwnedNoteNpk(USER_OWNER, HUB_RANDOM), base);
});

test("planPerAssetTransferOutputs produces a 1x1_owned plan for a direct waUSDC exit (user>0, hub==0, remainder==0)", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: userNpk, amount: 20_000_000n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  const plan = planPerAssetTransferOutputs(exit, 20_000_000n, {
    userOwnerField: USER_OWNER,
    userRandomHex: USER_RANDOM,
    adjudicatorAddress: ADJUDICATOR_ADDRESS,
  });
  assert.strictEqual(plan.shape, "1x1_owned");
  assert.strictEqual(plan.userPayout, 20_000_000n);
  assert.strictEqual(plan.hubPayout, 0n);
  assert.strictEqual(plan.remainder, 0n);
  assert.strictEqual(plan.remainderRandom, 0n);
  assert.strictEqual(plan.outputs.length, 1);
  assert.deepStrictEqual(plan.outputs[0], {
    kind: "contractOwned",
    owner: addressToDestinationBytes32(USER_OWNER),
    random: BigInt(`0x${USER_RANDOM}`),
    value: 20_000_000n,
  });
});

test("planPerAssetTransferOutputs produces a 1x1_owned plan for an in-channel USDC principal+yield exit (user>0, hub==0, remainder==0)", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const exit = singleAssetExit(USDC_ADDRESS, [
    { destination: userNpk, amount: 1_050_000n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  const plan = planPerAssetTransferOutputs(exit, 1_050_000n, {
    userOwnerField: USER_OWNER,
    userRandomHex: USER_RANDOM,
    adjudicatorAddress: ADJUDICATOR_ADDRESS,
  });
  assert.strictEqual(plan.shape, "1x1_owned");
  assert.strictEqual(plan.userPayout, 1_050_000n);
  assert.strictEqual(plan.hubPayout, 0n);
  assert.strictEqual(plan.remainder, 0n);
  assert.strictEqual(plan.outputs.length, 1);
});

test("planPerAssetTransferOutputs produces a 1x2_owned plan splitting a waUSDC exit between user and hub (user>0, hub>0, remainder==0)", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const hubNpk = computeOwnedNoteNpk(HUB_OWNER, HUB_RANDOM);
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: userNpk, amount: 19_899_998n },
    { destination: hubNpk, amount: 2n },
  ]);
  const plan = planPerAssetTransferOutputs(exit, 19_900_000n, {
    userOwnerField: USER_OWNER,
    userRandomHex: USER_RANDOM,
    hubOwnerField: HUB_OWNER,
    hubRandomHex: HUB_RANDOM,
    adjudicatorAddress: ADJUDICATOR_ADDRESS,
  });
  assert.strictEqual(plan.shape, "1x2_owned");
  assert.strictEqual(plan.userPayout, 19_899_998n);
  assert.strictEqual(plan.hubPayout, 2n);
  assert.strictEqual(plan.remainder, 0n);
  assert.strictEqual(plan.remainderRandom, 0n);
  assert.strictEqual(plan.outputs.length, 2);
  assert.deepStrictEqual(plan.outputs[0], {
    kind: "contractOwned",
    owner: addressToDestinationBytes32(USER_OWNER),
    random: BigInt(`0x${USER_RANDOM}`),
    value: 19_899_998n,
  });
  assert.deepStrictEqual(plan.outputs[1], {
    kind: "contractOwned",
    owner: addressToDestinationBytes32(HUB_OWNER),
    random: BigInt(`0x${HUB_RANDOM}`),
    value: 2n,
  });
});

test("planPerAssetTransferOutputs produces a 1x2_owned plan sweeping a nonzero remainder to an AdjudicatorSol-owned note (user>0, hub==0, remainder>0)", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const exit = singleAssetExit(USDC_ADDRESS, [
    { destination: userNpk, amount: 700n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  const plan = planPerAssetTransferOutputs(exit, 1_000n, {
    userOwnerField: USER_OWNER,
    userRandomHex: USER_RANDOM,
    adjudicatorAddress: ADJUDICATOR_ADDRESS,
    remainderRandomHex: REMAINDER_RANDOM,
  });
  assert.strictEqual(plan.shape, "1x2_owned");
  assert.strictEqual(plan.userPayout, 700n);
  assert.strictEqual(plan.hubPayout, 0n);
  assert.strictEqual(plan.remainder, 300n);
  assert.strictEqual(plan.remainderRandom, BigInt(`0x${REMAINDER_RANDOM}`));
  assert.strictEqual(plan.outputs.length, 2);
  assert.deepStrictEqual(plan.outputs[1], {
    kind: "contractOwned",
    owner: addressToDestinationBytes32(ADJUDICATOR_ADDRESS),
    random: BigInt(`0x${REMAINDER_RANDOM}`),
    value: 300n,
  });
});

test("planPerAssetTransferOutputs rejects a mismatched allocation destination", () => {
  const wrongNpk = computeOwnedNoteNpk(HUB_OWNER, USER_RANDOM);
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: wrongNpk, amount: 1_000n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 1_000n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
      }),
    Option2SwapError,
  );
});

test("planPerAssetTransferOutputs rejects zero computed outputs", () => {
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: ZERO_NPK, amount: 0n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 0n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
      }),
    Option2SwapError,
  );
});

test("planPerAssetTransferOutputs rejects more than 2 computed outputs (user + hub + a nonzero remainder all at once)", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const hubNpk = computeOwnedNoteNpk(HUB_OWNER, HUB_RANDOM);
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: userNpk, amount: 500n },
    { destination: hubNpk, amount: 400n },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 1_000n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        hubOwnerField: HUB_OWNER,
        hubRandomHex: HUB_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
        remainderRandomHex: REMAINDER_RANDOM,
      }),
    Option2SwapError,
  );
});

test("planPerAssetTransferOutputs rejects more than 2 allocations outright", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: userNpk, amount: 100n },
    { destination: ZERO_NPK, amount: 0n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 100n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
      }),
    Option2SwapError,
  );
});

test("planPerAssetTransferOutputs rejects a nonzero hub allocation with no hub owner/random supplied", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: userNpk, amount: 500n },
    { destination: ZERO_NPK, amount: 400n },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 900n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
      }),
    Option2SwapError,
  );
});

test("planPerAssetTransferOutputs rejects a nonzero remainder with no remainderRandomHex supplied", () => {
  const userNpk = computeOwnedNoteNpk(USER_OWNER, USER_RANDOM);
  const exit = singleAssetExit(USDC_ADDRESS, [
    { destination: userNpk, amount: 700n },
    { destination: ZERO_NPK, amount: 0n },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 1_000n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
      }),
    Option2SwapError,
  );
});

test("planPerAssetTransferOutputs affords nothing for a GUARANTEE allocation even with a positive amount", () => {
  const exit = singleAssetExit(WAUSDC_ADDRESS, [
    { destination: ZERO_NPK, amount: 1_000n, allocationType: 2 },
  ]);
  assert.throws(
    () =>
      planPerAssetTransferOutputs(exit, 1_000n, {
        userOwnerField: USER_OWNER,
        userRandomHex: USER_RANDOM,
        adjudicatorAddress: ADJUDICATOR_ADDRESS,
      }),
    Option2SwapError,
  );
});
