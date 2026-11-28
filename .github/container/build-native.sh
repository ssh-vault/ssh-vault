#!/usr/bin/env bash
set -euo pipefail
source .github/container/context.sh

arch=$1
binary=$2
image=$3
engine=${CONTAINER_ENGINE:-docker}
context=$(mktemp -d)
trap 'rm -rf -- "$context"' EXIT

add_binary "$context" "$arch" "$binary"
add_ca_bundle "$context"
"$engine" build --platform "linux/$arch" --build-arg "TARGETARCH=$arch" \
  --file .github/container/Dockerfile --tag "$image" "$context"
