// Wave A5: drives a real on-chain borrower against live PoS Aave v3.
//
// armada-nitro's fixturenet (`env/aave/mainnet-usdc-reserve.json`) deploys
// exactly one reserve on the real Aave v3 `Pool` — USDC (6 decimals) —
// parameterized to match mainnet: `ltv = 7500` (75%),
// `liquidationThreshold = 7800` (78%), `borrowingEnabled = true`,
// `optimalUsageRatio = 9400` (94%), `variableRateSlope1 = 440` (4.4%),
// `variableRateSlope2 = 1000` (10%). A funded EOA can therefore
// `IPool.supply(usdc, collateralAmount, borrower, 0)` then
// `IPool.borrow(usdc, borrowAmount, 2, 0, borrower)` (`interestRateMode = 2`
// = variable rate) and, so long as `borrowAmount` stays under ~70% of
// `collateralAmount` (safely under the real 75% LTV), raise live pool
// utilization. Rising utilization raises Aave's `liquidityIndex`, which
// raises `waUSDC.convertToAssets(probeShares)` (the `StataToken` wrapper,
// 6 decimals matching USDC) on every confirmed PoS block (12s slots) —
// this module NEVER calls `evm_increaseTime`/`evm_mine`; every yield tick
// it observes is real elapsed wall-clock time on a real chain.
//
// Functional core / imperative shell (.claude/doctrine/codebase.md):
// `computeSafeBorrowAmount` is the pure core (no I/O, no chain state); every
// other export is shell — real `ethers` calls against a real provider/
// signer, nothing mocked internally.

import { Contract } from "ethers";

// Aave v3 `IPool`, the 3 methods this module drives. Selectors (verified
// against `keccak256(signature)` in this module's own test file):
// `supply` = `0x617ba037`, `borrow` = `0xa415bcad`, `repay` = `0x573ade81`.
const POOL_ABI = [
  "function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode)",
  "function borrow(address asset, uint256 amount, uint256 interestRateMode, uint16 referralCode, address onBehalfOf)",
  "function repay(address asset, uint256 amount, uint256 interestRateMode, address onBehalfOf) returns (uint256)",
];

// Plain ERC-20 `approve`, used against the live Aave v3 USDC reserve asset.
const ERC20_ABI = [
  "function approve(address spender, uint256 amount) returns (bool)",
];

// `StataToken` (`waUSDC`)'s ERC-4626 `convertToAssets`. Selector:
// `0x07a2d13a`.
const WA_USDC_ABI = [
  "function convertToAssets(uint256 shares) view returns (uint256)",
];

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Pure core: the maximum USDC a borrower may safely draw against
 * `collateralAmount` at `ltvBps` basis points. Fails closed (throws)
 * rather than returning a value that could push a real borrow over or
 * near live Aave v3's real 75% (`7500`) LTV ceiling for the USDC reserve —
 * `ltvBps` must stay strictly below that ceiling, and `collateralAmount`
 * must be a positive `BigInt`.
 */
export function computeSafeBorrowAmount(collateralAmount, ltvBps = 7000) {
  if (typeof collateralAmount !== "bigint" || collateralAmount <= 0n) {
    throw new Error(
      `computeSafeBorrowAmount: collateralAmount must be a positive BigInt, got ${collateralAmount}`,
    );
  }
  if (!Number.isInteger(ltvBps) || ltvBps <= 0 || ltvBps >= 7500) {
    throw new Error(
      `computeSafeBorrowAmount: ltvBps must be an integer in (0, 7500) — strictly under live Aave v3's real 75% USDC LTV ceiling — got ${ltvBps}`,
    );
  }
  return (collateralAmount * BigInt(ltvBps)) / 10000n;
}

/**
 * Reads `waUSDC.convertToAssets(probeShares)` from a live (or injected)
 * `provider`, returning the raw 6-decimal USDC base-unit `BigInt` the
 * `StataToken` wrapper reports for `probeShares` shares at the pool's
 * current `liquidityIndex`.
 */
export async function readWaUsdcExchangeRate(
  provider,
  waUsdcAddress,
  probeShares = 10n ** 18n,
) {
  const waUsdc = new Contract(waUsdcAddress, WA_USDC_ABI, provider);
  const assets = await waUsdc.convertToAssets(probeShares);
  return BigInt(assets);
}

function assertMined(receipt, step) {
  if (receipt === null || receipt.status !== 1) {
    throw new Error(
      `openAaveUsdcBorrow: ${step} transaction failed (status=${receipt === null ? "null" : receipt.status})`,
    );
  }
}

/**
 * Opens a real borrow position against the live PoS Aave v3 USDC reserve:
 * approve -> supply -> borrow, each a real signed transaction mined on
 * chain (receipt `status === 1` asserted after every step, fail-closed on
 * the first revert). `wallet` must be a funded `ethers` `Signer`.
 */
export async function openAaveUsdcBorrow({
  wallet,
  poolAddress,
  usdcAddress,
  collateralAmount,
  borrowAmount,
}) {
  const usdc = new Contract(usdcAddress, ERC20_ABI, wallet);
  const pool = new Contract(poolAddress, POOL_ABI, wallet);

  const approveTx = await usdc.approve(poolAddress, collateralAmount);
  assertMined(await approveTx.wait(), "approve");

  const supplyTx = await pool.supply(
    usdcAddress,
    collateralAmount,
    wallet.address,
    0,
  );
  assertMined(await supplyTx.wait(), "supply");

  const borrowTx = await pool.borrow(
    usdcAddress,
    borrowAmount,
    2,
    0,
    wallet.address,
  );
  assertMined(await borrowTx.wait(), "borrow");

  return {
    approveTxHash: approveTx.hash,
    supplyTxHash: supplyTx.hash,
    borrowTxHash: borrowTx.hash,
    collateralAmount,
    borrowAmount,
  };
}

/**
 * Polls `readWaUsdcExchangeRate` across real PoS slots — NEVER
 * `evm_increaseTime`/`evm_mine` — until `convertToAssets` has risen by at
 * least `minDelta` relative to `initialRate`. Fails closed (throws) if
 * `timeoutMs` elapses first, rather than returning a flat/fabricated
 * delta.
 */
export async function waitForRealWaUsdcYield({
  provider,
  waUsdcAddress,
  probeShares = 10n ** 18n,
  initialRate,
  minDelta = 1n,
  timeoutMs = 120_000,
  pollMs = 3_000,
}) {
  if (typeof initialRate !== "bigint") {
    throw new Error("waitForRealWaUsdcYield: initialRate must be a BigInt");
  }
  const startedAt = Date.now();
  for (;;) {
    const currentRate = await readWaUsdcExchangeRate(
      provider,
      waUsdcAddress,
      probeShares,
    );
    const delta = currentRate - initialRate;
    const elapsedMs = Date.now() - startedAt;
    if (delta >= minDelta) {
      const blockNumber = await provider.getBlockNumber();
      return {
        initialRate,
        finalRate: currentRate,
        delta,
        elapsedMs,
        blockNumber,
      };
    }
    if (elapsedMs >= timeoutMs) {
      throw new Error(
        `waitForRealWaUsdcYield: timed out after ${elapsedMs}ms waiting for waUSDC.convertToAssets to rise by >= ${minDelta} (initialRate=${initialRate}, currentRate=${currentRate})`,
      );
    }
    await sleep(Math.min(pollMs, timeoutMs - elapsedMs));
  }
}

/**
 * Unwinds a real borrow position opened by `openAaveUsdcBorrow`: approves
 * `amount` to the pool and calls `IPool.repay(usdc, amount, 2, borrower)`,
 * a real signed transaction (receipt `status === 1` asserted).
 */
export async function repayAaveUsdcBorrow({
  wallet,
  poolAddress,
  usdcAddress,
  amount,
}) {
  const usdc = new Contract(usdcAddress, ERC20_ABI, wallet);
  const pool = new Contract(poolAddress, POOL_ABI, wallet);

  const approveTx = await usdc.approve(poolAddress, amount);
  assertMined(await approveTx.wait(), "approve");

  const repayTx = await pool.repay(usdcAddress, amount, 2, wallet.address);
  const repayReceipt = await repayTx.wait();
  assertMined(repayReceipt, "repay");

  return { approveTxHash: approveTx.hash, repayTxHash: repayTx.hash, amount };
}
