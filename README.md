# armada-client

`armada-client` is the multi-surface client monorepo for Armada, a shielded
Ethereum privacy pool paired with a Nitro state-channel yield architecture.
Every client — the native daemon, the browser app, the WebAssembly core, and
the mobile FFI core — is built on top of a single formally verified Lean 4
state machine (`lean/`) that is deterministically compiled into a
`#![no_std]` Rust core (`crates/core-model`), so every surface shares the
same verified transition logic instead of re-implementing it.

For the full architectural overview and the production deployment addendum,
see
[the live write-up](https://afdudley.github.io/armada-laconic/armada-client-option2-e2e-demo.html).

## Core components

- **`armada-daemon`** (`crates/daemon`) — a native Rust daemon that runs a
  local Groth16 prover, a SQLite-backed pool scanner, an autonomous
  watchtower, and a 2-of-3 FROST Hub Custodian peer, and serves `apps/web`'s
  static assets itself. No Node.js runtime is required to run it.
- **`armada-wasm`** (`crates/armada-wasm`) — the WebAssembly build of the
  core state machine, used by the browser app's standalone (daemon-free)
  mode.
- **`armada-mobile-core`** (`packages/rust-core`) — the mobile FFI build of
  the core, shared by the consumer and institutional mobile apps
  (`apps/consumer`, `apps/institutional`).
- **`apps/web`** — the Armada browser interface. It supports both a
  daemon-backed mode (talking to a running `armada-daemon`) and a
  zero-daemon standalone mode (talking to the chain directly through
  `armada-wasm` and the user's own wallet).

## Repository layout

| Path                                    | Contents                                                  |
| --------------------------------------- | --------------------------------------------------------- |
| `lean/`                                 | The formally verified Lean 4 state-machine specification. |
| `crates/core-model/`                    | The `#![no_std]` Rust core, generated from `lean/`.       |
| `crates/daemon/`                        | `armada-daemon`, the native Rust daemon.                  |
| `crates/armada-wasm/`                   | The WebAssembly build of the core.                        |
| `packages/rust-core/`                   | `armada-mobile-core`, the mobile FFI build of the core.   |
| `apps/web/`                             | The browser client.                                       |
| `apps/consumer/`, `apps/institutional/` | The consumer and institutional mobile apps.               |
| `scripts/`                              | Build, release, and end-to-end test scripts.              |
| `docs/`                                 | Design and process documentation.                         |

## Prerequisites

- Rust (stable toolchain, via `cargo`)
- Node.js
- Lean 4 (`lake`) — optional, only needed to re-check the formal proofs

## Building and running offline tests

```bash
npm run check                                  # build + unit tests
(cd lean && lake build)                        # check the Lean proofs
python3 scripts/emit_core_model.py --check      # verify the Lean -> Rust core is in sync
node scripts/e2e-linux-release.mjs              # build and verify a zero-Node Linux release
```

## Running the local demo

```bash
npm run demo
```

This launches an interactive local Proof-of-Stake demo: it boots (or attaches
to) a fixturenet, builds `armada-daemon` and `apps/web`, and opens a real
browser session you click through by hand.

## Running the live Proof-of-Stake test suites

These suites drive a real headless browser against a live Proof-of-Stake
fixturenet and are not part of `npm run check`:

```bash
node scripts/e2e-browser-chrome.mjs
node scripts/e2e-browser-standalone-pos.mjs
cargo test -p armada-daemon --test fixturenet_e2e -- --ignored --test-threads=1
```

## About the local demo topology

`npm run demo` runs two daemons locally (one for each side of a channel) so
a single operator can drive and verify the whole flow end to end. That
two-daemon setup is a verification harness, not the production topology.
In production, the surfaces are used independently: retail users run the
mobile app with delegated watchtowers, zero-install desktop users use the
hosted static web app, institutions and self-hosters run the Linux daemon,
and Hub operators run multi-node FROST servers.
