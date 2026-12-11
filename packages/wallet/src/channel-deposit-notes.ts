import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

/** A channel's contract-owned deposit note once its on-chain tree position is known. */
export interface ResolvedDepositNote {
  /** Hex, no `0x` prefix — the raw field element `ownedNpk`/`TransactNote.getHash` expect. */
  readonly random: string;
  readonly value: bigint;
  readonly tree: number;
  readonly position: number;
}

interface PendingRecord {
  readonly random: string;
  readonly value: string;
}

interface ResolvedRecord extends PendingRecord {
  readonly tree: number;
  readonly position: number;
}

/**
 * Persists, per channelId, the wallet's own contract-owned deposit note across `held==0` → `held>0`
 * top-up calls (`ClientWalletImpl.buildChannelDeposit`'s real path, `sdk-adapter.ts`). The note's
 * `(random, value)` are known the instant `buildDeposit` proves the deposit output; its `(tree,
 * position)` are known only once a later `sync()` observes the matching leaf on-chain (the deposit's
 * own transaction hasn't mined yet when `buildDeposit` returns calldata for the caller to submit). A
 * fresh `recordPending` always supersedes whatever was resolved before — a channel holds at most one
 * live contract-owned note, and a successful merge's own `recordPending` replaces the one it just
 * spent with the merged note.
 */
export class ChannelDepositNoteTracker {
  private readonly dir: string;

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true });
    this.dir = dir;
  }

  private pendingPath(channelId: string): string {
    return join(this.dir, `${channelId}.pending.json`);
  }

  private resolvedPath(channelId: string): string {
    return join(this.dir, `${channelId}.resolved.json`);
  }

  recordPending(channelId: string, random: bigint, value: bigint): void {
    const record: PendingRecord = {
      random: random.toString(16),
      value: value.toString(),
    };
    writeFileSync(this.pendingPath(channelId), JSON.stringify(record));
    if (existsSync(this.resolvedPath(channelId)))
      unlinkSync(this.resolvedPath(channelId));
  }

  pending(channelId: string): { random: bigint; value: bigint } | undefined {
    const p = this.pendingPath(channelId);
    if (!existsSync(p)) return undefined;
    const record = JSON.parse(readFileSync(p, "utf8")) as PendingRecord;
    return {
      random: BigInt(`0x${record.random}`),
      value: BigInt(record.value),
    };
  }

  resolved(channelId: string): ResolvedDepositNote | undefined {
    const p = this.resolvedPath(channelId);
    if (!existsSync(p)) return undefined;
    const record = JSON.parse(readFileSync(p, "utf8")) as ResolvedRecord;
    return {
      random: record.random,
      value: BigInt(record.value),
      tree: record.tree,
      position: record.position,
    };
  }

  /** Marks the channel's pending note resolved at `(tree, position)`; a no-op if nothing is pending. */
  resolve(channelId: string, tree: number, position: number): void {
    const pending = this.pending(channelId);
    if (pending === undefined) return;
    const record: ResolvedRecord = {
      random: pending.random.toString(16),
      value: pending.value.toString(),
      tree,
      position,
    };
    writeFileSync(this.resolvedPath(channelId), JSON.stringify(record));
    unlinkSync(this.pendingPath(channelId));
  }

  /** Every channelId with a note still awaiting on-chain resolution. */
  listPendingChannelIds(): string[] {
    return readdirSync(this.dir)
      .filter((f) => f.endsWith(".pending.json"))
      .map((f) => f.slice(0, -".pending.json".length));
  }
}
