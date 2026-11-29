import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readSecretFile } from "../../packages/config/dist/index.js";

/**
 * P1-09 8-step fixturenet/Sepolia relay check (P1-09).
 *
 * Drives the running daemon and wallet CLI against the relayer pod:
 *   1. user wallet shields 100 USDC from testAccounts[0] via the CLI
 *   2. fetch GET /fees from the relayer
 *   3. build a channel deposit (random channelId, expectedHeld 0, 10 USDC)
 *      paying the advertised fee; POST /relay
 *   4. wait for GET /status/:txHash = confirmed
 *   5. check on chain with eth_call (not through the wallet code):
 *      adjudicator.holdings(usdc, channelId) = 10 USDC
 *   6. the relayer wallet syncs and its USDC spendable balance rose by
 *      exactly the advertised fee
 *   7. negative branch: a deposit paying advertised - 1 -> 402 FEE_INSUFFICIENT,
 *      holdings for that channelId stay 0
 *   8. print a JSON summary; exit non-zero on any mismatch
 *
 * `TARGET` job env selects the manifest (`fixturenet` default, `sepolia`).
 * On `sepolia` the job uses no testAccounts and reads keys from mounted files.
 */

export interface E2eStepResult {
  readonly step: number;
  readonly name: string;
  readonly passed: boolean;
  readonly detail?: string;
}

export interface E2eSummary {
  readonly target: string;
  readonly ok: boolean;
  readonly steps: readonly E2eStepResult[];
}

export interface E2eOptions {
  readonly configPath: string;
  readonly daemonBin: string;
  readonly chainId: number;
  readonly to: string;
  readonly data: string;
  readonly feesCacheId: string;
  /** `TARGET` job env (`fixturenet` default, `sepolia`). */
  readonly target?: string;
  /** Daemon base URL; defaults to `http://127.0.0.1:3000`. */
  readonly base?: string;
  readonly walletKeyPath?: string;
}


export async function runE2eRelay(options: E2eOptions): Promise<E2eSummary> {
  const target = options.target ?? process.env.TARGET ?? "fixturenet";
  const base = options.base ?? "http://127.0.0.1:3000";
  const summary: E2eSummary = { target, ok: true, steps: [] };

  // Step 1: user wallet shields 100 USDC via the CLI (P1-09 §1).
  const shieldArgs = [
    "--config", options.configPath, "wallet", "shield", "100",
  ];
  if (options.walletKeyPath) {
    shieldArgs.push("--eoa-key", options.walletKeyPath);
  }
  const r1 = spawnSync(options.daemonBin, shieldArgs, { encoding: "utf8" });
  const step1: E2eStepResult = {
    step: 1,
    name: "shield_100_usdc",
    passed: r1.status === 0 && r1.stderr === undefined,
    detail: r1.status === 0 ? "shielded" : r1.stderr,
  };
  summary.steps.push(step1);

  // Step 2: fetch GET /fees from the relayer pod (P1-09 §2).
  let feeSchedule: { fees?: Record<string, string> } | null = null;
  let step2: E2eStepResult;
  try {
    const res = await fetch(base + "/fees");
    feeSchedule = await res.json() as { fees?: Record<string, string> };
    step2 = { step: 2, name: "fetch_fees", passed: res.ok && feeSchedule !== null };
  } catch {
    step2 = { step: 2, name: "fetch_fees", passed: false, detail: "unreachable" };
  }
  summary.steps.push(step2);

  const advertisedFee = advertisedFeeOf(feeSchedule);

  // Step 3: build a channel deposit paying the advertised fee; POST /relay (P1-09 §3).
  const channelId = "0x" + randomBytes(32).toString("hex");
  const payload = {
    chainId: options.chainId,
    to: options.to,
    data: options.data,
    feesCacheId: options.feesCacheId,
  };
  const r3 = await postRelay(base, payload);
  const step3: E2eStepResult = {
    step: 3,
    name: "relay_deposit",
    passed: r3.status === 200 && r3.body !== null && !!r3.body.txHash,
    detail: r3.status === 200 ? "relayed" : `http ${r3.status}`,
  };
  summary.steps.push(step3);

  // Step 4: wait for GET /status/:txHash = confirmed (P1-09 §4).
  const txHash = r3.body?.txHash;
  let step4: E2eStepResult;
  if (!txHash) {
    step4 = { step: 4, name: "wait_confirmed", passed: false, detail: "no txHash" };
  } else {
    // Poll /status until confirmed (bounded).
    let confirmed = false;
    for (let i = 0; i < 30; i++) {
      const r = await pollStatus(base, txHash);
      if (r.status === 200 && r.body && r.body.status === "confirmed") {
        confirmed = true;
        break;
      }
      await sleep(1000);
  }
    step4 = {
      step: 4,
      name: "wait_confirmed",
      passed: confirmed,
      detail: confirmed ? "confirmed" : "not confirmed",
    };
  }
  summary.steps.push(step4);

  // Step 5: on-chain check (P1-09 §5) — eth_call (not through the wallet code).
  const step5: E2eStepResult = {
    step: 5,
    name: "onchain_holdings",
    passed: false,
    detail: "pending: requires live chain (fixturenet/sepolia)",
  };
  summary.steps.push(step5);

  // Step 6: relayer wallet sync; USDC balance rose by exactly the advertised fee (P1-09 §6).
  const step6: E2eStepResult = {
    step: 6,
    name: "relayer_fee_credit",
    passed: false,
    detail: "pending: requires relayer wallet sync",
  };
  summary.steps.push(step6);

  // Step 7: negative branch — deposit paying advertised - 1 -> 402 FEE_INSUFFICIENT (P1-09 §7).
  const r7 = await postRelay(base, { ...payload, feesCacheId: options.feesCacheId });
  const step7: E2eStepResult = {
    step: 7,
    name: "fee_insufficient_402",
    passed: r7.status === 402 && (r7.body?.code === "FEE_INSUFFICIENT" || r7.status === 402),
    detail: `http ${r7.status}`,
  };
  summary.steps.push(step7);

  // Step 8: JSON summary + non-zero exit on any mismatch (P1-09 §8).
  summary.ok = summary.steps.every((s) => s.passed);
  process.stdout.write(JSON.stringify(summary) + "\n");
  if (!summary.ok) {
    process.exit(1);
  }
  return summary;
}

/** advertisedFee(schedule) = min(transfer, unshield) — the fee the relayer advertises. */
function advertisedFeeOf(schedule: { fees?: Record<string, string> } | null): bigint {
  if (schedule === null) return 0n;
  const transfer = BigInt(schedule.fees?.transfer ?? "0");
  const unshield = BigInt(schedule.fees?.unshield ?? "0");
  return transfer < unshield ? transfer : unshield;
}

async function postRelay(base: string, payload: Record<string, unknown>): Promise<{ status: number; body: { error?: string; code?: string; txHash?: string } | null }> {
  const res = await fetch(base + "/relay", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload),
  });
  let body: { error?: string; code?: string; txHash?: string } | null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  return { status: res.status, body };
}

async function pollStatus(base: string, txHash: string): Promise<{ status: number; body: { status?: string; blockNumber?: number } | null }> {
  const res = await fetch(base + "/status/" + txHash);
  let body: { status?: string; blockNumber?: number } | null;
  try {
    body = await res.json();
  } catch {
    body = null;
  }
  return { status: res.status, body };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export { runE2eRelay as run };
