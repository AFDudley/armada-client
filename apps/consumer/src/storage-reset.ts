// Chain-state-only SQLite reset hook (SPEC D8): on a storage-namespace
// mismatch (chain id, pool address, deploy block, or schema version change),
// a mobile `expo-sqlite` database must clear ONLY chain-derived caches
// (Merkle tree nodes, scan cursors, spent-txo cache) and preserve every
// other record — wrapped custody key blobs, MPC share epochs, `nonce-wal`
// state, and nullifier reservations never live under the `merkle:`/`scan:`/
// `txo:` prefixes `NamespacedStorageAdapter` resets, so they survive a reset
// untouched by construction, not by a second check here.

import {
  NamespacedStorageAdapter,
  type SqlExecutor,
  type StorageAdapter,
  type StorageNamespace,
} from "../../../packages/core/dist/index.js";

/**
 * Opens mobile chain-state storage over `sql` (a real `expo-sqlite`
 * `SQLiteDatabase` on-device; `InMemorySqlExecutor` in tests). Resets
 * chain-derived state exactly when `namespace` differs from the previously
 * recorded one; custody keys and identity records are untouched either way.
 */
export async function openMobileChainStorage(
  sql: SqlExecutor,
  namespace: StorageNamespace,
): Promise<StorageAdapter> {
  return NamespacedStorageAdapter.open(sql, namespace);
}
