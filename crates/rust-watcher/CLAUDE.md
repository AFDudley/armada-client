# crates/rust-watcher, crates/rust-watcher-core-model

Vendored verbatim from `AFDudley/rust-watcher` @ `db98be5a85d006bd67ac0db782a82c58658c2f02`
(`.worktrees/feat-charter-adjudicator-parity`) — 256-bit `BlockHash`, fail-closed
`JsonRpcBlockSource`, real Ethereum receipt-trie Merkle-Patricia inclusion proof
verification (`alloy_trie::proof::verify_proof`), and `SqliteWatcherStore` (`ON DELETE
CASCADE` real `rusqlite` persistence). Source files are copied as-is from that commit's
`crates/core-model/src/` and `crates/watcher/src/`; only each crate's own `Cargo.toml` was
rewritten here (see its own header comment) to relax dependency-version pins to match this
workspace's `Cargo.lock`.

`crates/daemon/src/watcher.rs` wires `rust_watcher::engine::WatcherEngine` +
`rust_watcher::rpc::JsonRpcBlockSource` + `rust_watcher::sqlite::SqliteWatcherStore` in as
the authoritative chain/event watcher engine: it owns header sync, the reorg-cursor
(`rust_watcher_core_model::step`), and MPT receipt-trie proof verification. Armada's own
protocol-specific decoding (`PoolSol`/`AdjudicatorSol` event layouts) stays entirely in
`crates/daemon`, plugged in through this crate's protocol-agnostic
`rust_watcher::traits::ContractWatcher` seam — this crate itself never branches on an
Armada-specific event shape (RW-005 in its own module docs).

Known deviations from upstream (reapply these on any future resync, alongside the two
`Cargo.toml` version relaxations):

- `src/rpc.rs::JsonRpcBlockSource::try_next_header`: upstream's live-reorg recheck refetches
  the last-delivered height unconditionally, assuming it still exists. A real shrink reorg
  (`evm_snapshot`/`evm_revert` past that height, exercised by
  `crates/daemon/tests/poller_cbc_anvil.rs`'s `real_anvil_reorg_rolls_back_pool_event_and_watchtower_response_atomically`)
  makes that `eth_getBlockByNumber` call return `null`, which upstream's `fetch_header` cannot
  parse a hash out of — a permanent `Err` on every subsequent tick, since `next_block` never
  advances on that path. The patched version strips every `delivered` entry taller than the
  current real tip first, and resumes `next_block` from that tip if stripping empties
  `delivered` entirely.
- `src/rpc.rs::JsonRpcBlockSource::try_logs_for`: upstream fetched
  `debug_getRawReceipts`/`receiptsRoot` for every block in multi-contract mode
  unconditionally, even one whose `eth_getLogs` came back empty (nothing to build a
  receipt-trie proof for) — the dominant cost of a long empty-range catch-up scan over a
  sparse-event chain. The patched version returns early on `raw_logs.is_empty()`.
