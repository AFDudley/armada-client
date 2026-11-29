import type { RelayerFeeQuote as FeeSchedule } from "../../wallet/dist/index.js";

/**
 * The set of relayer-v2 fee keys. `StaticFeeSchedule` issues a fee schedule
 * whose `fees` carries `transfer` and `unshield` from the provided values and
 * every other relayer-v2 fee key as `"0"`.
 */
export const RELAYER_V2_FEE_KEYS = [
  "transfer",
  "unshield",
  "yield",
  "gas",
  "gasless",
  "cross_chain",
] as const;

export interface StaticFeeScheduleOptions {
  readonly chainId: number;
  readonly broadcasterRailgunAddress: string;
  readonly transferFee: string;
  readonly unshieldFee: string;
  readonly feeTtlSeconds: number;
  readonly feeBufferBps: number;
}

/**
 * A static (not dynamic) fee schedule that issues `FeeSchedule` quotes.
 *
 * The `cacheId` format is `fee-<chainId>-<ms>-<counter>` (AC-005). A
 * `resolve(chainId, cacheId, nowMs?)` enforces the grace rule: a schedule is
 * valid while `nowMs <= expiresAt + feeTtlSeconds * feeBufferBps / 10000` ms;
 * the grace window extends `expiresAt` by the buffer so callers have a window
 * to submit before `FEE_EXPIRED`.
 */
export class StaticFeeSchedule {
  readonly opts: StaticFeeScheduleOptions;

  constructor(opts: StaticFeeScheduleOptions) {
    this.opts = opts;
  }

  /** Per-instance issue counter (deterministic for tests). */
  counter = 0;

  /** Issue a fresh fee schedule (the wire shape the wallet's `buildChannelDeposit` expects). */
  issue(nowMs: number = Date.now()): FeeSchedule {
    const scheduled: FeeSchedule = {
      cacheId: `fee-${this.opts.chainId}-${nowMs}-${this.counter}`,
      expiresAt: nowMs + this.opts.feeTtlSeconds * 1000,
      chainId: this.opts.chainId,
      broadcasterRailgunAddress: this.opts.broadcasterRailgunAddress,
      fees: issueFees(this.opts.transferFee, this.opts.unshieldFee),
    };
    this.counter += 1;
    this.previous = this.current;
    this.current = scheduled;
    return scheduled;
  }

  /**
   * Grace window (AC-005). Returns true if the schedule identified by
   * `cacheId` (matched against the most recently issued one, or the
   * one-deep previous) is still valid at `nowMs`. Fails closed with
   * `RelayError('FEE_EXPIRED')` when the grace window has elapsed.
   */
  resolve(chainId: number, cacheId: string, nowMs: number = Date.now()): boolean {
    if (chainId !== this.opts.chainId) {
      throw new RelayError("INVALID_CHAIN", `chainId mismatch: expected ${this.opts.chainId}, got ${chainId}`);
    }

    // One-deep retention: the most recently issued schedule, or the previous.
    const match =
      this.current?.cacheId === cacheId
        ? this.current
        : this.previous?.cacheId === cacheId
          ? this.previous
          : undefined;

    if (match === undefined) {
      throw new RelayError("FEE_EXPIRED", `fee schedule ${cacheId} not found or evicted`);
    }

    const graceMs = (this.opts.feeTtlSeconds * this.opts.feeBufferBps) / 10000;
    const valid = nowMs <= match.expiresAt + graceMs;
    if (!valid) {
      throw new RelayError("FEE_EXPIRED", `fee schedule ${cacheId} past grace window`);
    }
    return true;
  }

  /** `advertisedFee(schedule) = min(transfer, unshield)` — the fee the relayer advertises. */
  static advertisedFee(schedule: FeeSchedule): bigint {
    const transfer = BigInt(schedule.fees.transfer ?? "0");
    const unshield = BigInt(schedule.fees.unshield ?? "0");
    return transfer < unshield ? transfer : unshield;
  }

  /** One-deep retention: the current schedule and the one-deep previous. */
  current?: FeeSchedule;
  previous?: FeeSchedule;
}

/** Build the fees map: transfer and unshield from values, all other relayer-v2 fee keys as "0". */
function issueFees(transfer: string, unshield: string): Record<string, string> {
  const fees: Record<string, string> = {};
  for (const key of RELAYER_V2_FEE_KEYS) {
    if (key === "transfer") fees[key] = transfer;
    else if (key === "unshield") fees[key] = unshield;
    else fees[key] = "0";
  }
  return fees;
}

import { RelayError } from "./errors.js";
