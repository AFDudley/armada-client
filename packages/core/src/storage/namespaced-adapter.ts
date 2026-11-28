import {
  namespaceEquals,
  type SqlExecutor,
  type StorageAdapter,
  type StorageBatchOp,
  type StorageKey,
  type StorageNamespace,
} from "./types.js";

/**
 * Chain-derived key prefixes: Merkle tree nodes, chain-scan cursors, and
 * spent-txo caches. Everything outside these prefixes (custody key blobs,
 * identity records, note reservations) is chain-INdependent and survives a
 * namespace reset untouched (AC-007).
 */
const CHAIN_STATE_PREFIXES = ["merkle:", "scan:", "txo:"] as const;

interface MetaRow {
  readonly schemaVersion: number;
  readonly chainId: number;
  readonly poolAddress: string;
  readonly deployBlock: number;
}

/**
 * `StorageAdapter` over a `SqlExecutor` (a real `expo-sqlite` database on
 * mobile, `InMemorySqlExecutor` elsewhere). Schema:
 *
 * ```sql
 * CREATE TABLE kv   (key TEXT PRIMARY KEY, value BLOB NOT NULL)
 * CREATE TABLE meta (id INTEGER PRIMARY KEY, schemaVersion INTEGER NOT NULL,
 *                     chainId INTEGER NOT NULL, poolAddress TEXT NOT NULL,
 *                     deployBlock INTEGER NOT NULL)
 * ```
 *
 * `open` compares the single `meta` row (id = 0) against the namespace it is
 * given; on first use or any field mismatch it resets chain-derived state
 * (`CHAIN_STATE_PREFIXES`) before recording the new namespace. Custody and
 * identity records outside those prefixes are never touched by a reset
 * (AC-007).
 */
export class NamespacedStorageAdapter implements StorageAdapter {
  private constructor(private readonly sql: SqlExecutor) {}

  static async open(
    sql: SqlExecutor,
    namespace: StorageNamespace,
  ): Promise<NamespacedStorageAdapter> {
    await sql.runAsync("CREATE TABLE IF NOT EXISTS kv (key TEXT PRIMARY KEY, value BLOB NOT NULL)");
    await sql.runAsync(
      "CREATE TABLE IF NOT EXISTS meta (id INTEGER PRIMARY KEY, schemaVersion INTEGER NOT NULL, chainId INTEGER NOT NULL, poolAddress TEXT NOT NULL, deployBlock INTEGER NOT NULL)",
    );
    const adapter = new NamespacedStorageAdapter(sql);
    const stored = await sql.getFirstAsync<MetaRow>(
      "SELECT schemaVersion, chainId, poolAddress, deployBlock FROM meta WHERE id = 0",
    );
    if (stored === undefined || !namespaceEquals(stored, namespace)) {
      await adapter.clearChainState();
      await sql.runAsync(
        "INSERT OR REPLACE INTO meta (id, schemaVersion, chainId, poolAddress, deployBlock) VALUES (0, ?, ?, ?, ?)",
        [namespace.schemaVersion, namespace.chainId, namespace.poolAddress, namespace.deployBlock],
      );
    }
    return adapter;
  }

  async get(key: StorageKey): Promise<Uint8Array | undefined> {
    const row = await this.sql.getFirstAsync<{ value: Uint8Array }>(
      "SELECT value FROM kv WHERE key = ?",
      [key],
    );
    return row?.value;
  }

  async put(key: StorageKey, value: Uint8Array): Promise<void> {
    await this.sql.runAsync("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", [key, value]);
  }

  async del(key: StorageKey): Promise<void> {
    await this.sql.runAsync("DELETE FROM kv WHERE key = ?", [key]);
  }

  async batch(ops: readonly StorageBatchOp[]): Promise<void> {
    await this.sql.withTransactionAsync(async () => {
      for (const op of ops) {
        if (op.kind === "put") {
          await this.put(op.key, op.value);
        } else {
          await this.del(op.key);
        }
      }
    });
  }

  async clearChainState(): Promise<void> {
    for (const prefix of CHAIN_STATE_PREFIXES) {
      await this.sql.runAsync("DELETE FROM kv WHERE key LIKE ?", [`${prefix}%`]);
    }
  }
}
