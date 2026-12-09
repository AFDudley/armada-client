# crates/rust-watcher/tests

Vendored verbatim alongside the library/binary from `AFDudley/rust-watcher` @
`a2e08afc38bfdd38b8bb2e3240995814d660e715` (`crates/watcher/tests/`) — see
[`../CLAUDE.md`](../CLAUDE.md) for full provenance. `anvil_watcher_fixes_e2e.rs`
is upstream's own real-`anvil` regression coverage for the two fixes
(`JsonRpcBlockSource::try_next_header`'s shrink-reorg stripping,
`try_logs_for`'s empty-log-block `debug_getRawReceipts` skip) that this crate's
`CLAUDE.md` previously tracked as local divergences from upstream — they are
now upstream's own code, and this is upstream's own test proving them. Skipped
(not failed) when `anvil`/`cast` are not on `PATH`.
