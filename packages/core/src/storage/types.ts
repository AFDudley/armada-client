// Typed domain model (functional core): a flat async key-value port matching
// `@armada/sdk`'s own `StorageAdapter` contract, plus the namespace and SQL
// ports `NamespacedStorageAdapter` composes to implement it (SPEC D8, AC-007).

/** A flat key in the `StorageAdapter`'s key-value namespace. */
export type StorageKey = string;

/** One operation in an atomic `StorageAdapter.batch` call. */
export type StorageBatchOp =
  | { readonly kind: "put"; readonly key: StorageKey; readonly value: Uint8Array }
  | { readonly kind: "del"; readonly key: StorageKey };

/**
 * Port matching `@armada/sdk`'s storage contract: a flat async key-value
 * store, atomic batch application (all ops apply or none do), and an
 * explicit chain-state-only reset.
 */
export interface StorageAdapter {
  get(key: StorageKey): Promise<Uint8Array | undefined>;
  put(key: StorageKey, value: Uint8Array): Promise<void>;
  del(key: StorageKey): Promise<void>;
  /** Applies every op or none: a failure mid-batch leaves prior state untouched. */
  batch(ops: readonly StorageBatchOp[]): Promise<void>;
  /** Deletes ONLY chain-derived state (merkle/scan/txo), preserving every other record (AC-007). */
  clearChainState(): Promise<void>;
}

/**
 * Identifies which chain deployment an adapter's chain-derived state belongs
 * to. A mismatch against the previously stored namespace (any field) is the
 * mobile `expo-sqlite` reset trigger (SPEC D8).
 */
export interface StorageNamespace {
  readonly schemaVersion: number;
  readonly chainId: number;
  readonly poolAddress: string;
  readonly deployBlock: number;
}

export function namespaceEquals(a: StorageNamespace, b: StorageNamespace): boolean {
  return (
    a.schemaVersion === b.schemaVersion &&
    a.chainId === b.chainId &&
    a.poolAddress === b.poolAddress &&
    a.deployBlock === b.deployBlock
  );
}

export interface SqlRunResult {
  readonly changes: number;
}

/**
 * Minimal async SQL port an `expo-sqlite` `SQLiteDatabase` satisfies
 * directly — its `runAsync` / `getFirstAsync` / `getAllAsync` /
 * `withTransactionAsync` match this shape 1:1, so a real mobile
 * implementation wraps that object with no adaptation layer.
 * `InMemorySqlExecutor` implements the same port for non-mobile hosts
 * and tests.
 */
export interface SqlExecutor {
  runAsync(sql: string, params?: readonly unknown[]): Promise<SqlRunResult>;
  getFirstAsync<T>(sql: string, params?: readonly unknown[]): Promise<T | undefined>;
  getAllAsync<T>(sql: string, params?: readonly unknown[]): Promise<T[]>;
  /** Commits on success; on a thrown error, rolls back to the pre-call state and rethrows. */
  withTransactionAsync(fn: () => Promise<void>): Promise<void>;
}
