# crates/rust-watcher, crates/rust-watcher-core-model

Vendored verbatim from `AFDudley/rust-watcher` @ `a2e08afc38bfdd38b8bb2e3240995814d660e715`
(`.worktrees/w3-rust-watcher-full-nitro-topics`) — 256-bit `BlockHash` Lean→Rust, fail-closed
`JsonRpcBlockSource`, real Ethereum receipt-trie Merkle-Patricia inclusion proof verification
(`alloy_trie::proof::verify_proof`), `SqliteWatcherStore` (`ON DELETE CASCADE` real `rusqlite`
persistence), and `generated_topics` (`ADJUDICATOR_EVENT_TOPIC0S`/`HUB_CUSTODIAN_EVENT_TOPIC0S`/
`POOL_EVENT_TOPIC0S`/`CONSENSUS_APP_EVENT_TOPIC0S`, mechanically derived by that repo's own
`scripts/sync_charter_topics.py` from a vendored Charter-ABI snapshot it keeps in its own
`contracts/charter_abi/` — NOT copied into this workspace, since `generated_topics.rs` is
plain string-literal data with no `include_str!` of that directory; this workspace's own
equivalent pipeline is `scripts/sync-charter-abi.mjs` over `packages/contracts/abi/`, feeding
`crates/armada-crypto/src/generated/charter_abi.rs` instead — this crate's own
`generated_topics` module is unused dead weight here and kept only because it is part of the
verbatim source copy; `crates/daemon` never imports it). Source files are copied as-is from
that commit's `crates/core-model/src/` and `crates/watcher/src/` (plus
`crates/watcher/tests/anvil_watcher_fixes_e2e.rs`); only each crate's own `Cargo.toml` was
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

**Zero known deviations from upstream** (Wave 3 resync): the two fixes this file previously
documented as local patches (`JsonRpcBlockSource::try_next_header`'s shrink-reorg stripping,
`try_logs_for`'s empty-log-block `debug_getRawReceipts` skip) are now upstream's own code,
ported verbatim from this very repo's prior divergence by upstream commit `a2e08afc38`
("regenerate Charter event topic0s, upstream armada-client anvil fixes") — this vendor copy
and upstream are now byte-identical source, nothing to reapply on the next resync unless
upstream itself regresses. `crates/rust-watcher/tests/anvil_watcher_fixes_e2e.rs` (vendored
alongside, from upstream's `crates/watcher/tests/`) is upstream's own real-anvil regression
coverage for both fixes; `crates/daemon/tests/poller_cbc_anvil.rs`'s
`real_anvil_reorg_rolls_back_pool_event_and_watchtower_response_atomically` additionally
exercises the shrink-reorg fix through this workspace's own `EvmPoller`.
