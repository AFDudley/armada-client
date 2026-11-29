import { DEPOSIT_FROM_NOTE_SELECTOR, TRANSACT_SELECTOR } from "../../contracts/dist/index.js";

import { DedupCache } from "./dedup-cache.js";
import { RelayError } from "./errors.js";
import { StaticFeeSchedule } from "./fee-schedule.js";
import { Addr } from "./types.js";
import { verifyFee } from "./verify-fee.js";

/** A relay request: which chain, target, caldata, and fee cache id. */
export interface RelayRequest {
  readonly chainId: number;
  readonly to: Addr;
  readonly data: Addr;
  readonly feesCacheId: string;
}

/** The result of a relayed call. */
export interface RelayResult {
  readonly txHash: Addr;
  readonly gasLimit: bigint;
}

/**
 * Per-chain submitter interface: lock/unlock, gas estimation, and submission.
 * The pipeline calls `lock` before estimation and always releases in `finally`.
 */
export interface RelaySubmitter {
  /** Acquire the per-chain lock. Returns `false` if another relay holds it. */
  lock(chainId: number): Promise<boolean>;
  /** Release the per-chain lock. */
  unlock(chainId: number): Promise<void>;
  /** Estimate gas for a relayed call. */
  estimateGas(chainId: number, to: Addr, data: Addr): Promise<bigint>;
  /** Submit the call; returns the transaction hash. */
  submit(chainId: number, to: Addr, data: Addr, gasLimit: bigint): Promise<Addr>;
}

export interface RelayConfig {
  readonly chainId: number;
  readonly pool: Addr;
  readonly adjudicator: Addr;
  readonly usdc: Addr;
  readonly relayerIdentity: string;
  readonly feeTtlSeconds: number;
  readonly feeBufferBps: number;
  readonly transferFee: string;
  readonly unshieldFee: string;
}

/**
 * The relayer-v2 validation pipeline (AC-012). Enforces the exact 9-step
 * order:
 *   1. chain
 *   2. target allowlist {pool, adjudicator}
 *   3. fee cache
 *   4. selector allowlist {transact, depositFromNote}
 *   5. verifyFee (fail-closed, AC-004)
 *   6. lock (RELAYER_BUSY)
 *   7. estimateGas (GAS_ESTIMATION_FAILED)
 *   8. dedup (DUPLICATE_TX embedding the prior txHash)
 *   9. submit with gasLimit = gasEstimate * 1.2 (SUBMISSION_FAILED),
 *      always releasing the lock in `finally`.
 */
export class Relay {
  readonly cfg: RelayConfig;
  readonly submitter: RelaySubmitter;
  readonly feeSchedule: StaticFeeSchedule;
  readonly dedup: DedupCache;

  constructor(cfg: RelayConfig, submitter: RelaySubmitter, feeSchedule: StaticFeeSchedule, dedup: DedupCache) {
    this.cfg = cfg;
    this.submitter = submitter;
    this.feeSchedule = feeSchedule;
    this.dedup = dedup;
  }

  /** The advertised fee from the current fee schedule (AC-004). */
  advertisedFee(): bigint {
    if (this.feeSchedule.current === undefined) return 0n;
    return StaticFeeSchedule.advertisedFee(this.feeSchedule.current);
  }

  async relay(req: RelayRequest, advertised?: bigint): Promise<RelayResult> {
    const cfg = this.cfg;

    // 1. chain
    if (req.chainId !== cfg.chainId) {
      throw new RelayError("INVALID_CHAIN", `chainId ${req.chainId} does not match relayer ${cfg.chainId}`);
    }

    // 2. target allowlist {pool, adjudicator}
    const allowed = new Set([cfg.pool.toLowerCase(), cfg.adjudicator.toLowerCase()]);
    if (!allowed.has(req.to.toLowerCase())) {
      throw new RelayError("INVALID_TARGET", `target ${req.to} is not pool or adjudicator`);
    }

    // 3. fee cache — resolve enforces the grace window (AC-005); FEE_EXPIRED if past.
    this.feeSchedule.resolve(req.chainId, req.feesCacheId);

    // 4. selector allowlist {transact, depositNote}
    const selector = req.data.slice(0, 10) as Addr;
    if (selector !== TRANSACT_SELECTOR && selector !== DEPOSIT_FROM_NOTE_SELECTOR) {
      throw new RelayError("INVALID_DATA", `selector ${selector} not allowlisted`);
    }

    // 5. verifyFee (AC-004, fail-closed)
    const advertisedFee = advertised ?? this.advertisedFee();
    const ctx = { usdc: cfg.usdc, relayerIdentity: cfg.relayerIdentity };
    verifyFee(ctx, req.to, req.data, advertisedFee);

    // 6. lock (RELAYER_BUSY if another relay holds the per-chain lock)
    const gotLock = await this.submitter.lock(req.chainId);
    if (!gotLock) {
      throw new RelayError("RELAYER_BUSY", "per-chain lock already held");
    }

    try {
      // 7. estimateGas (GAS_ESTIMATION_FAILED)
      let gasEstimate: bigint;
      try {
        gasEstimate = await this.submitter.estimateGas(req.chainId, req.to, req.data);
      } catch {
        throw new RelayError("GAS_ESTIMATION_FAILED", "gas estimation failed");
      }

      // 8. dedup (DUPLICATE_TX embedding prior txHash)
      const priorTxHash = this.dedup.lookup(req.chainId, req.to, req.data);
      if (priorTxHash !== null) {
        throw new RelayError("DUPLICATE_TX", "duplicate relayed call", priorTxHash);
      }

      // 9. submit with gasLimit = gasEstimate * 1.2 (SUBMISSION_FAILED)
      const gasLimit = (gasEstimate * 120n) / 100n;
      let txHash: Addr;
      try {
        txHash = await this.submitter.submit(req.chainId, req.to, req.data, gasLimit);
      } catch {
        throw new RelayError("SUBMISSION_FAILED", "transaction submission failed");
      }
      this.dedup.record(req.chainId, req.to, req.data, txHash);
      return { txHash, gasLimit };
    } finally {
      await this.submitter.unlock(req.chainId);
    }
  }
}

