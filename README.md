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

## Getting the code

The current shielded yield work lives on linear feature branches under `github.com/AFDudley`. Clone `armada-client` and `armada-nitro` as sibling directories:

```bash
git clone -b feat/w3-client-full-nitro-abi-linear https://github.com/AFDudley/armada-client.git
git clone -b feat/w3-nitro-charter-cutover-linear https://github.com/AFDudley/armada-nitro.git
cd armada-client && npm ci
```

The matching circuit and SDK branches are `feat/w1-circuits-owned-shapes` on [AFDudley/armada-circuits](https://github.com/AFDudley/armada-circuits) and `feat/w3-sdk-32-shapes-and-shielded-fees` on [AFDudley/armada-sdk](https://github.com/AFDudley/armada-sdk).

## Prerequisites

- Rust (stable toolchain, via `cargo`)
- Node.js (v20+)
- Docker and `laconic-so` (only needed to boot the local Proof-of-Stake Ethereum network)
- Lean 4 (`lake`) — optional, only needed to re-check the formal proofs

## Building and running offline tests

```bash
npm run check                                  # build + TypeScript & Rust unit tests
(cd lean && lake build)                        # re-check the Lean 4 proofs
python3 scripts/emit_core_model.py --check     # verify the Lean -> Rust core has zero drift
node scripts/e2e-linux-release.mjs             # package and verify the Linux release tarball
```

## Running the interactive local demo

If this is your first time booting the Proof-of-Stake network from `armada-nitro`, build its warm base snapshot once:

```bash
(cd ../armada-nitro && stack/scripts/fixturenet-base-build demo-base && stack/scripts/fixturenet-teardown --reap demo-base)
```

Then launch the interactive demo from `armada-client`:

```bash
npm run demo
```

`npm run demo` locates `../armada-nitro` automatically (override with `ARMADA_NITRO_DIR=/path/to/armada-nitro`), boots a fresh local Proof-of-Stake Ethereum network, extracts its deployment manifest and Groth16 circuit artifacts, builds `armada-daemon` and `apps/web`, starts both the user client daemon and the simulated Hub Custodian daemon, opens an active Aave v3 USDC borrow so yield accrues continuously, and prints `http://127.0.0.1:8080/` for you to open in Chrome. Press `Ctrl-C` to stop both daemons and tear down the network cleanly.

To attach to an already-running network instead of booting a new one:

```bash
node scripts/run-demo.mjs \
  --manifest <env-dir>/manifest.json \
  --rpc http://127.0.0.1:<port> \
  --circuits-dir <circuits-dir>
```

## Running the live Proof-of-Stake test suites

Against a booted local Proof-of-Stake network (with its extracted `<env-dir>` and `<circuits-dir>`):

```bash
node scripts/e2e-browser-chrome.mjs \
  --manifest <env-dir>/manifest.json \
  --rpc http://127.0.0.1:<port> \
  --circuits-dir <circuits-dir>

node scripts/e2e-browser-standalone-pos.mjs \
  --manifest <env-dir>/manifest.json \
  --rpc http://127.0.0.1:<port> \
  --circuits-dir <circuits-dir>

ARMADA_FIXTURENET_RPC=http://127.0.0.1:<port> \
ARMADA_FIXTURENET_MANIFEST=<env-dir>/manifest.json \
ARMADA_FIXTURENET_FROST_SHARES=<env-dir>/share-1,<env-dir>/share-2 \
ARMADA_PROVER_CIRCUITS_DIR=<circuits-dir> \
  cargo test -p armada-daemon --test fixturenet_e2e -- --ignored --test-threads=1 --nocapture
```

## About the local demo topology

`npm run demo` runs two daemons locally (one for each side of a channel) so
a single operator can drive and verify the whole flow end to end. That
two-daemon setup is a verification harness, not the production topology.
In production, the surfaces are used independently: retail users run the
mobile app with delegated watchtowers, zero-install desktop users use the
hosted static web app, institutions and self-hosters run the Linux daemon,
and Hub operators run multi-node FROST servers.
