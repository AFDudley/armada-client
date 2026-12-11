import {
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

import type { StorageAdapter, StorageNamespace, StorageOp } from "@armada/sdk";

// A key is an opaque string (e.g. `chain/scan-state`); flatten it into a safe filename.
function fileNameFor(key: string): string {
  return Buffer.from(key, "utf8").toString("base64url") + ".bin";
}

/**
 * Minimal Node filesystem `StorageAdapter` (SPEC §4.3 shape) — one file per key under `<dir>/`,
 * the SAME flat-file-per-record convention `FileReservationStore`/`acquireDirLock` already use in
 * this package. Backs `@armada/sdk`'s scan-state persistence (`saveScanState`/`loadScanState`) so
 * `sync()` resumes from the last synced block across restarts instead of rescanning from the pool's
 * deploy block every time. Deployment-namespace reset (a redeploy under a preserved rootSecret) is
 * NOT auto-detected here — this adapter always reports `reset: false` on open; a genuine redeploy
 * instead shows up as a `RootMismatchError` on the next sync, same as any other persisted-root
 * mismatch, which is survivable (a fresh `dataDir` or an explicit wipe resolves it).
 */
export class FileStorageAdapter implements StorageAdapter {
  private readonly dir: string;
  private closed = false;

  constructor(dir: string) {
    mkdirSync(dir, { recursive: true });
    this.dir = dir;
  }

  private assertOpen(): void {
    if (this.closed) throw new Error("FileStorageAdapter: used after close()");
  }

  async open(_namespace: StorageNamespace): Promise<{ reset: boolean }> {
    this.closed = false;
    return { reset: false };
  }

  async get(key: string): Promise<Uint8Array | undefined> {
    this.assertOpen();
    const p = join(this.dir, fileNameFor(key));
    if (!existsSync(p)) return undefined;
    return new Uint8Array(readFileSync(p));
  }

  async put(key: string, value: Uint8Array): Promise<void> {
    this.assertOpen();
    writeFileSync(join(this.dir, fileNameFor(key)), Buffer.from(value));
  }

  async del(key: string): Promise<void> {
    this.assertOpen();
    const p = join(this.dir, fileNameFor(key));
    if (existsSync(p)) unlinkSync(p);
  }

  async update(
    key: string,
    fn: (current: Uint8Array | undefined) => Uint8Array | undefined,
  ): Promise<Uint8Array | undefined> {
    this.assertOpen();
    const current = await this.get(key);
    const next = fn(current);
    if (next === undefined) {
      await this.del(key);
    } else {
      await this.put(key, next);
    }
    return next;
  }

  async batch(ops: readonly StorageOp[]): Promise<void> {
    this.assertOpen();
    for (const op of ops) {
      if (op.type === "put") {
        await this.put(op.key, op.value);
      } else {
        await this.del(op.key);
      }
    }
  }

  async *list(
    prefix: string,
  ): AsyncIterable<{ key: string; value: Uint8Array }> {
    this.assertOpen();
    // Filenames are base64url, not key-order-preserving; decode + sort by the original key (matches
    // the interface's documented key-order contract without needing a parallel key index).
    const entries = readdirSync(this.dir)
      .map((f) => ({
        f,
        key: Buffer.from(f.replace(/\.bin$/, ""), "base64url").toString("utf8"),
      }))
      .filter((e) => e.key.startsWith(prefix))
      .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
    for (const e of entries) {
      yield {
        key: e.key,
        value: new Uint8Array(readFileSync(join(this.dir, e.f))),
      };
    }
  }

  async resetChainState(): Promise<void> {
    this.assertOpen();
    for (const f of readdirSync(this.dir)) unlinkSync(join(this.dir, f));
  }

  async close(): Promise<void> {
    this.closed = true;
  }
}
