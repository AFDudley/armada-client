import * as assert from "node:assert/strict";
import { describe, it } from "node:test";
import { AbiCoder } from "ethers";
import {
  computeSafeBorrowAmount,
  openAaveUsdcBorrow,
  readWaUsdcExchangeRate,
  repayAaveUsdcBorrow,
  waitForRealWaUsdcYield,
} from "./aave-live-borrower.mjs";

const COLLATERAL = 1_000_000_000n; // 1,000 USDC (6 decimals)
const POOL_ADDRESS = "0x1111111111111111111111111111111111111111";
const USDC_ADDRESS = "0x2222222222222222222222222222222222222222";
const WA_USDC_ADDRESS = "0x3333333333333333333333333333333333333333";
const BORROWER = "0x4444444444444444444444444444444444444444";

const ABI_CODER = AbiCoder.defaultAbiCoder();

// A fake `ethers` Signer: captures every `sendTransaction` call (real ABI-
// encoded calldata, produced by the real `ethers.Contract` machinery under
// test — nothing about the calldata itself is mocked). Its `.provider`
// answers `getTransactionReceipt` with `receiptStatus` (real ethers
// `ContractTransactionResponse.wait()` plumbing then either resolves the
// receipt for `status === 1`, or throws its own `CALL_EXCEPTION` for
// `status === 0` — the same path a real reverted mainnet-parameterized
// Aave v3 transaction takes).
function makeFakeWallet({ receiptStatus = 1 } = {}) {
  const sent = [];
  let txCount = 0;
  const provider = {
    async getTransactionReceipt(hash) {
      return {
        status: receiptStatus,
        hash,
        blockNumber: 1,
        from: BORROWER,
        to: BORROWER,
        data: "0x",
        logs: [],
      };
    },
  };
  return {
    address: BORROWER,
    provider,
    sent,
    async sendTransaction(tx) {
      txCount += 1;
      const hash = `0xhash${txCount}`;
      sent.push({ ...tx, hash });
      return { hash, ...tx };
    },
  };
}

// A fake `ethers` Provider: answers `convertToAssets` reads with
// successive entries of `rates` (clamped to the last entry once exhausted)
// — real ABI-encoded return data, decoded by the real `ethers.Contract`
// under test.
function makeFakeProvider(rates, { blockNumber = 42 } = {}) {
  const calls = [];
  let callCount = 0;
  return {
    calls,
    async call(tx) {
      calls.push(tx);
      const rate = rates[Math.min(callCount, rates.length - 1)];
      callCount += 1;
      return ABI_CODER.encode(["uint256"], [rate]);
    },
    async getBlockNumber() {
      return blockNumber;
    },
  };
}

describe("computeSafeBorrowAmount", () => {
  it("computes 70% of collateral by default", () => {
    assert.equal(computeSafeBorrowAmount(COLLATERAL), 700_000_000n);
  });

  it("computes the requested ltvBps fraction of collateral", () => {
    assert.equal(computeSafeBorrowAmount(COLLATERAL, 5000), 500_000_000n);
    assert.equal(computeSafeBorrowAmount(COLLATERAL, 1), 100_000n);
  });

  it("rejects a non-positive collateralAmount", () => {
    assert.throws(() => computeSafeBorrowAmount(0n), /positive BigInt/);
    assert.throws(() => computeSafeBorrowAmount(-1n), /positive BigInt/);
  });

  it("rejects a non-BigInt collateralAmount", () => {
    assert.throws(() => computeSafeBorrowAmount(1_000_000), /positive BigInt/);
  });

  it("rejects ltvBps at or above live Aave v3's 75% USDC LTV ceiling", () => {
    assert.throws(() => computeSafeBorrowAmount(COLLATERAL, 7500), /ltvBps/);
    assert.throws(() => computeSafeBorrowAmount(COLLATERAL, 9999), /ltvBps/);
  });

  it("rejects a non-positive ltvBps", () => {
    assert.throws(() => computeSafeBorrowAmount(COLLATERAL, 0), /ltvBps/);
    assert.throws(() => computeSafeBorrowAmount(COLLATERAL, -1), /ltvBps/);
  });
});

describe("readWaUsdcExchangeRate ABI selector encoding", () => {
  it("encodes convertToAssets(uint256) with selector 0x07a2d13a", async () => {
    const provider = makeFakeProvider([123_456_789n]);
    const rate = await readWaUsdcExchangeRate(
      provider,
      WA_USDC_ADDRESS,
      10n ** 18n,
    );
    assert.equal(rate, 123_456_789n);
    assert.equal(provider.calls.length, 1);
    assert.equal(provider.calls[0].data.slice(0, 10), "0x07a2d13a");
  });
});

describe("waitForRealWaUsdcYield", () => {
  it("resolves once convertToAssets rises by >= minDelta across real polls", async () => {
    const provider = makeFakeProvider([100n, 100n, 104n, 109n], {
      blockNumber: 777,
    });
    const result = await waitForRealWaUsdcYield({
      provider,
      waUsdcAddress: WA_USDC_ADDRESS,
      initialRate: 100n,
      minDelta: 5n,
      timeoutMs: 2_000,
      pollMs: 5,
    });
    assert.equal(result.initialRate, 100n);
    assert.equal(result.finalRate, 109n);
    assert.equal(result.delta, 9n);
    assert.equal(result.blockNumber, 777);
    assert.ok(result.elapsedMs >= 0);
  });

  it("fails closed with a timeout when the rate never rises", async () => {
    const provider = makeFakeProvider([100n]);
    await assert.rejects(
      waitForRealWaUsdcYield({
        provider,
        waUsdcAddress: WA_USDC_ADDRESS,
        initialRate: 100n,
        minDelta: 1n,
        timeoutMs: 40,
        pollMs: 10,
      }),
      /timed out/,
    );
  });
});

describe("openAaveUsdcBorrow ABI selector encoding", () => {
  it("drives approve -> supply -> borrow with the correct selectors and returns tx hashes", async () => {
    const wallet = makeFakeWallet();
    const borrowAmount = computeSafeBorrowAmount(COLLATERAL);

    const result = await openAaveUsdcBorrow({
      wallet,
      poolAddress: POOL_ADDRESS,
      usdcAddress: USDC_ADDRESS,
      collateralAmount: COLLATERAL,
      borrowAmount,
    });

    assert.equal(wallet.sent.length, 3);
    const [approveTx, supplyTx, borrowTx] = wallet.sent;
    assert.equal(approveTx.to, USDC_ADDRESS);
    assert.equal(approveTx.data.slice(0, 10), "0x095ea7b3");
    assert.equal(supplyTx.to, POOL_ADDRESS);
    assert.equal(supplyTx.data.slice(0, 10), "0x617ba037");
    assert.equal(borrowTx.to, POOL_ADDRESS);
    assert.equal(borrowTx.data.slice(0, 10), "0xa415bcad");

    assert.equal(result.approveTxHash, approveTx.hash);
    assert.equal(result.supplyTxHash, supplyTx.hash);
    assert.equal(result.borrowTxHash, borrowTx.hash);
    assert.equal(result.collateralAmount, COLLATERAL);
    assert.equal(result.borrowAmount, borrowAmount);
  });

  it("fails closed when a transaction's receipt reports a revert", async () => {
    const wallet = makeFakeWallet({ receiptStatus: 0 });

    await assert.rejects(
      openAaveUsdcBorrow({
        wallet,
        poolAddress: POOL_ADDRESS,
        usdcAddress: USDC_ADDRESS,
        collateralAmount: COLLATERAL,
        borrowAmount: 1n,
      }),
      /CALL_EXCEPTION|reverted/,
    );
  });
});

describe("repayAaveUsdcBorrow ABI selector encoding", () => {
  it("drives approve -> repay with the correct selector and returns tx hashes", async () => {
    const wallet = makeFakeWallet();
    const amount = 500_000_000n;

    const result = await repayAaveUsdcBorrow({
      wallet,
      poolAddress: POOL_ADDRESS,
      usdcAddress: USDC_ADDRESS,
      amount,
    });

    assert.equal(wallet.sent.length, 2);
    const [approveTx, repayTx] = wallet.sent;
    assert.equal(approveTx.to, USDC_ADDRESS);
    assert.equal(approveTx.data.slice(0, 10), "0x095ea7b3");
    assert.equal(repayTx.to, POOL_ADDRESS);
    assert.equal(repayTx.data.slice(0, 10), "0x573ade81");

    assert.equal(result.approveTxHash, approveTx.hash);
    assert.equal(result.repayTxHash, repayTx.hash);
    assert.equal(result.amount, amount);
  });
});
