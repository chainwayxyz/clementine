#!/usr/bin/env bash
set -euo pipefail

# Packages the binaries in dist/ into the Clementine Docker image reproducibly
# and prints the image digest. <output> is a `docker buildx build --output`
# value, such as `type=image,push=false` to only compute the digest. Other
# arguments go to `docker buildx build`. See "Reproducible Builds" in
# docs/usage.md.

if [[ $# -lt 1 ]]; then
  echo "Usage: $0 <output> [<buildx-arg>...]" >&2
  exit 1
fi

output="$1"
shift

# BuildKit assembles the image, so its version is part of the build environment.
buildkit_version="v0.35.1"
buildkit_image="moby/buildkit:${buildkit_version}@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c"
builder="clementine-buildkit-${buildkit_version}"

cd "$(git rev-parse --show-toplevel)"

if ! docker buildx inspect "${builder}" > /dev/null 2>&1; then
  docker buildx create --name "${builder}" --driver docker-container \
    --driver-opt "image=${buildkit_image}" > /dev/null
fi

metadata=$(mktemp)
trap 'rm -f "${metadata}"' EXIT

# SOURCE_DATE_EPOCH and rewrite-timestamp fix the times in the image config and
# layers. Attestations record the build time and runner, so they are off.
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH
docker buildx build \
  --builder "${builder}" \
  --platform linux/amd64 \
  --file scripts/docker/Dockerfile \
  --build-context binaries=dist \
  --provenance=false \
  --sbom=false \
  --output "${output},rewrite-timestamp=true" \
  --metadata-file "${metadata}" \
  "$@" \
  . >&2

jq -er '."containerimage.digest"' "${metadata}"
