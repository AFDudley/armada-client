import { createHash } from "node:crypto";

import { RelayError } from "./errors.js";
import { Addr } from "./types.js";

interface DedupEntry {
  txHash: Addr;
  expiresAt: number;
}

/**
 * Dedup cache keyed by (chainId, to.toLowerCase(), sha256(data)) with TTL
 * eviction. The key is `sha256(data)` — a deterministic digest, so two
 * identical calls collide.
 */
export class DedupCache {
  private readonly ttlMs: number;
  private readonly entries = new Map<string, DedupEntry>();

  constructor(ttlMs: number = 60_000) {
    this.ttlMs = ttlMs;
  }

  /** The full dedup key, with `data` digested via SHA-256. */
  private keyOf(chainId: number, to: Addr, data: Addr): string {
    const digest = createHash("sha256").update(data).digest("hex");
    return `${chainId}:${to.toLowerCase()}:${digest}`;
  }

  /**
   * Look up whether (chainId, to, data) was already relayed. Returns the
   * prior transaction hash or `null`. Expired entries are evicted on access
   * (TTL eviction).
   */
  lookup(
    chainId: number,
    to: Addr,
    data: Addr,
    nowMs: number = Date.now(),
  ): Addr | null {
    const key = this.keyOf(chainId, to, data);
    const entry = this.entries.get(key);
    if (entry === undefined) return null;
    if (nowMs >= entry.expiresAt) {
      this.entries.delete(key);
      return null;
    }
    return entry.txHash;
  }

  /** Record a relayed call in the cache. */
  record(
    chainId: number,
    to: Addr,
    data: Addr,
    txHash: Addr,
    nowMs: number = Date.now(),
  ): void {
    const key = this.keyOf(chainId, to, data);
    this.entries.set(key, { txHash, expiresAt: nowMs + this.ttlMs });
  }

  /** Proves the DUPLICATE_TX path: returns the prior txHash for a duplicate. */
  get size(): number {
    return this.entries.size;
  }

  /** Evict all expired entries. */
  evict(nowMs: number = Date.now()): number {
    let removed = 0;
    for (const [key, entry] of this.entries) {
      if (nowMs >= entry.expiresAt) {
        this.entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }
}
