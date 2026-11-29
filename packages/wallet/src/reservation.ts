import { existsSync, mkdirSync, readFileSync, readdirSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

/**
 * Persistent committed-note reservation store (AC-011). Reservations survive
 * `close()` + reopen (restarts) under `<dataDir>/wallets/<name>/reserved/`,
 * one JSON file per `callId` holding the nullifiers that built-but-not-mined
 * transaction spends. Reserving a nullifier reports (persists) the result.
 */
export class FileReservationStore {
  private readonly dir: string;

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true });
    this.dir = dir;
  }

  /** Read the nullifiers reserved under a `callId`; `undefined` if none. */
  async get(callId: string): Promise<readonly string[] | undefined> {
    const p = join(this.dir, callId);
    if (!existsSync(p)) return undefined;
    return JSON.parse(readFileSync(p, "utf8")) as readonly string[];
  }

  /** Persist the nullifiers a built call spent, keyed by `callId`. */
  async put(callId: string, nullifiers: readonly string[]): Promise<void> {
    writeFileSync(join(this.dir, callId), JSON.stringify(nullifiers));
  }

  /** Drop a single reservation (abandoned call). */
  async del(callId: string): Promise<void> {
    const p = join(this.dir, callId);
    if (existsSync(p)) unlinkSync(p);
  }

  /** Every nullifier reserved across all reservations. */
  async toSet(): Promise<Set<string>> {
    const set = new Set<string>();
    for (const f of readdirSync(this.dir)) {
      const nullifiers: readonly string[] = JSON.parse(readFileSync(join(this.dir, f), "utf8"));
      for (const n of nullifiers) set.add(n);
    }
    return set;
  }

  /** Release reservations whose nullifier has appeared spent on-chain. */
  async releaseSpent(spent: ReadonlySet<string>): Promise<void> {
    for (const f of readdirSync(this.dir)) {
      const p = join(this.dir, f);
      const nullifiers: readonly string[] = JSON.parse(readFileSync(p, "utf8"));
      const kept = nullifiers.filter((n) => !spent.has(n));
      if (kept.length === 0) {
        unlinkSync(p);
      } else if (kept.length !== nullifiers.length) {
        writeFileSync(p, JSON.stringify(kept));
      }
    }
  }
}
