#!/usr/bin/env bash
# P1-09: build the cerc-armada-client image (Node 22.20.0).
# S2-2: `--rust` builds the zero-Node production image instead
# (`Dockerfile.rust`, image tag suffixed `-rust`).
set -euo pipefail

IMAGE="cerc-armada-client"
DOCKERFILE="Dockerfile"
TAG_SUFFIX=""
VERSION="latest"

for arg in "$@"; do
  case "$arg" in
    --rust)
      DOCKERFILE="Dockerfile.rust"
      TAG_SUFFIX="-rust"
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

dir="$(dirname "$0")"
docker build -f "${dir}/${DOCKERFILE}" -t "${IMAGE}${TAG_SUFFIX}:${VERSION}" "${dir}"
echo "Built ${IMAGE}${TAG_SUFFIX}:${VERSION}"
