#!/usr/bin/env bash
# Real PoS fixturenet E2E harness runner for armada-client's Rust daemon
# (crates/daemon/tests/fixturenet_e2e.rs) -- NEVER Foundry anvil, NEVER
# tests/mock_rpc. Drives the live armada-nitro PoS fixturenet manifest
# this script is given, over real JSON-RPC and a real spawned
# armada-daemon subprocess (see fixturenet_e2e.rs's own module doc
# comment for exactly what each test proves).
#
# Usage:
#   scripts/run-fixturenet-e2e.sh <manifest.json> [rpc-url]
#   MANIFEST_PATH=<manifest.json> [HUB_RPC=<rpc-url>] scripts/run-fixturenet-e2e.sh
#
# <manifest.json> is armada-nitro's own reconciler manifest (the target
# state env/targets/fixturenet.json describes, as written to the
# armada-nitro `armada_env` volume -- see
# docs/tasks/P1-05-armada-nitro-environment.md). [rpc-url]/HUB_RPC
# overrides the manifest's own network.hostRpcUrl/rpcUrl -- give it when
# this script runs outside the fixturenet's own Docker network, where
# hostRpcUrl's recorded hostname is not reachable.
#
# A judge never fails open: an unset/missing manifest is a loud failure
# (message on stderr, nonzero exit), never a silent skip and never an
# Anvil fallback.
set -euo pipefail

manifest_path="${1:-${MANIFEST_PATH:-${ARMADA_FIXTURENET_MANIFEST:-}}}"
rpc_url="${2:-${HUB_RPC:-${ARMADA_FIXTURENET_RPC:-}}}"

if [[ -z "$manifest_path" ]]; then
  echo "run-fixturenet-e2e.sh: no manifest given -- pass <manifest.json> as \$1, or set MANIFEST_PATH/ARMADA_FIXTURENET_MANIFEST" >&2
  exit 1
fi
if [[ ! -f "$manifest_path" ]]; then
  echo "run-fixturenet-e2e.sh: manifest '$manifest_path' does not exist" >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
manifest_dir="$(cd "$(dirname "$manifest_path")" && pwd)"
export ARMADA_FIXTURENET_MANIFEST="$manifest_dir/$(basename "$manifest_path")"
if [[ -n "$rpc_url" ]]; then
  export ARMADA_FIXTURENET_RPC="$rpc_url"
fi

echo "run-fixturenet-e2e.sh: ARMADA_FIXTURENET_MANIFEST=$ARMADA_FIXTURENET_MANIFEST" >&2
echo "run-fixturenet-e2e.sh: ARMADA_FIXTURENET_RPC=${ARMADA_FIXTURENET_RPC:-<unset, manifest network.hostRpcUrl/rpcUrl>}" >&2

cd "$repo_root"
exec cargo test --test fixturenet_e2e -- --ignored --nocapture
