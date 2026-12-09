# crates/rust-watcher/src/bin

The upstream `rust-watcher` CLI binary (`watch-contract`/`index-block`/
`export-state`/`import-state`/`serve` subcommands), vendored verbatim
alongside the library — see [`../CLAUDE.md`](../CLAUDE.md). `armada-client`
does not invoke this binary directly; it drives the library crate's
`WatcherEngine` from `crates/daemon/src/watcher.rs` instead.
