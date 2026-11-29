#!/usr/bin/env bash
# P1-09: build the cerc-armada-client image (Node 18.20.4).
set -euo pipefail

IMAGE="cerc-armada-client"
VERSION="${1:-latest}"

docker build -t "${IMAGE}:${VERSION}" "$(dirname "$0")"
echo "Built ${IMAGE}:${VERSION}"
