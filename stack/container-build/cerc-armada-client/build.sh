#!/usr/bin/env bash
# S2-2: builds the zero-Node production `cerc-armada-client` image
# (`Dockerfile.rust`) — the sole production artifact since the Phase 1
# Node image (`apps/daemon`-based `Dockerfile`) was deleted.
set -euo pipefail

IMAGE="cerc-armada-client"
VERSION="${1:-latest}"

dir="$(dirname "$0")"
docker build -f "${dir}/Dockerfile.rust" -t "${IMAGE}:${VERSION}" "${dir}"
echo "Built ${IMAGE}:${VERSION}"
