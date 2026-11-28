import type { SqlExecutor, SqlRunResult } from "./types.js";

// In-memory `SqlExecutor` for non-mobile hosts and tests. It is NOT a
// general-purpose SQL engine — building one would be unneeded complexity for
// a port with exactly one real caller shape. It recognizes precisely the
// statement forms `NamespacedStorageAdapter` issues (see its doc comments for
// the schema) and throws on anything else, so a drift between the two is
// caught immediately rather than silently mis-executed.

const CREATE_TABLE = /^CREATE TABLE IF NOT EXISTS \w+ \(/i;
const INSERT_KV = /^INSERT OR REPLACE INTO kv \(key, value\) VALUES \(\?, \?\)$/i;
const DELETE_KV_KEY = /^DELETE FROM kv WHERE key = \?$/i;
const DELETE_KV_LIKE = /^DELETE FROM kv WHERE key LIKE \?$/i;
const INSERT_META =
  /^INSERT OR REPLACE INTO meta \(id, schemaVersion, chainId, poolAddress, deployBlock\) VALUES \(0, \?, \?, \?, \?\)$/i;
const SELECT_VALUE_BY_KEY = /^SELECT value FROM kv WHERE key = \?$/i;
const SELECT_META =
  /^SELECT schemaVersion, chainId, poolAddress, deployBlock FROM meta WHERE id = 0$/i;

interface MetaRow {
  readonly schemaVersion: number;
  readonly chainId: number;
  readonly poolAddress: string;
  readonly deployBlock: number;
}

/** Strips the trailing `%` a `LIKE` pattern of the form `prefix:%` carries. */
function likePrefixOf(pattern: string): string {
  if (!pattern.endsWith("%")) {
    throw new Error(`InMemorySqlExecutor: unsupported LIKE pattern: ${pattern}`);
  }
  return pattern.slice(0, -1);
}

export class InMemorySqlExecutor implements SqlExecutor {
  private kv = new Map<string, Uint8Array>();
  private meta: MetaRow | undefined;

  async runAsync(sql: string, params: readonly unknown[] = []): Promise<SqlRunResult> {
    const stmt = sql.trim();
    if (CREATE_TABLE.test(stmt)) {
      return { changes: 0 };
    }
    if (INSERT_KV.test(stmt)) {
      const [key, value] = params as [string, Uint8Array];
      this.kv.set(key, value);
      return { changes: 1 };
    }
    if (DELETE_KV_KEY.test(stmt)) {
      const [key] = params as [string];
      return { changes: this.kv.delete(key) ? 1 : 0 };
    }
    if (DELETE_KV_LIKE.test(stmt)) {
      const [pattern] = params as [string];
      const prefix = likePrefixOf(pattern);
      let changes = 0;
      for (const key of [...this.kv.keys()]) {
        if (key.startsWith(prefix)) {
          this.kv.delete(key);
          changes++;
        }
      }
      return { changes };
    }
    if (INSERT_META.test(stmt)) {
      const [schemaVersion, chainId, poolAddress, deployBlock] = params as [
        number,
        number,
        string,
        number,
      ];
      this.meta = { schemaVersion, chainId, poolAddress, deployBlock };
      return { changes: 1 };
    }
    throw new Error(`InMemorySqlExecutor: unsupported statement: ${stmt}`);
  }

  async getFirstAsync<T>(sql: string, params: readonly unknown[] = []): Promise<T | undefined> {
    const stmt = sql.trim();
    if (SELECT_VALUE_BY_KEY.test(stmt)) {
      const [key] = params as [string];
      const value = this.kv.get(key);
      return value === undefined ? undefined : ({ value } as unknown as T);
    }
    if (SELECT_META.test(stmt)) {
      return this.meta === undefined ? undefined : ({ ...this.meta } as unknown as T);
    }
    throw new Error(`InMemorySqlExecutor: unsupported statement: ${stmt}`);
  }

  async getAllAsync<T>(sql: string): Promise<T[]> {
    throw new Error(`InMemorySqlExecutor: unsupported statement: ${sql.trim()}`);
  }

  async withTransactionAsync(fn: () => Promise<void>): Promise<void> {
    const kvSnapshot = new Map(this.kv);
    const metaSnapshot = this.meta;
    try {
      await fn();
    } catch (err) {
      this.kv = kvSnapshot;
      this.meta = metaSnapshot;
      throw err;
    }
  }
}
