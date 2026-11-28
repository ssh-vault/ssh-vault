#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh
source .github/container/context.sh

mode=$1
image="ghcr.io/${GITHUB_REPOSITORY,,}"
stable_version "$VERSION" || fail 'Expected a stable image version'

version_digest() {
  local result
  if result=$(docker buildx imagetools inspect "$image:$VERSION" --format '{{json .Manifest}}' 2>&1); then
    jq -er '.digest | select(test("^sha256:[a-f0-9]{64}$"))' <<< "$result"
  elif [[ "$result" != *"$image:$VERSION: not found" && "$result" != *'manifest unknown'* ]]; then
    printf '%s\n' "$result" >&2
    return 1
  fi
}

verify_version() {
  existing=$(version_digest) || fail "Unable to resolve $image:$VERSION"
  [[ -z "$existing" || "$existing" == "$digest" ]] ||
    fail "$image:$VERSION points to $existing, expected $digest"
}

if [[ "$mode" == publish ]]; then
  digest=${DIGEST:?Expected an attested OCI index digest}
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || fail 'Invalid image index digest'
  verify_version
  if [[ -z "$existing" ]]; then
    docker buildx imagetools create --tag "$image:$VERSION" "$image@$digest"
  fi
  [[ "$(version_digest)" == "$digest" ]] || fail "Failed to verify $image:$VERSION"
  printf "## Container image\n\n\`%s:%s\`\n\nDigest-pinned reference \`%s@%s\`\n" \
    "$image" "$VERSION" "$image" "$digest" >> "$GITHUB_STEP_SUMMARY"
  exit 0
fi
[[ "$mode" == stage ]] || fail 'Expected stage or publish'
if ! current_release; then exit 0; fi

(cd dist && sha256sum --check --strict SHA256SUMS)
context=$(mktemp -d)
trap 'rm -rf -- "$context"' EXIT
for pair in amd64:x86_64 arm64:aarch64; do
  arch=${pair%%:*}
  directory="ssh-vault-$VERSION-${pair#*:}-unknown-linux-musl"
  tar -xOzf "dist/$directory.tar.gz" "$directory/ssh-vault" > "$context/ssh-vault"
  add_binary "$context" "$arch" "$context/ssh-vault"
done
rm -- "$context/ssh-vault"
add_ca_bundle "$context"

SOURCE_DATE_EPOCH=$(git show -s --format=%ct "$GITHUB_SHA")
export SOURCE_DATE_EPOCH
buildkit=docker.io/moby/buildkit:v0.35.1@sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c
docker buildx create --driver docker-container --driver-opt "image=$buildkit" --use
docker buildx build --platform linux/amd64,linux/arm64 \
  --file .github/container/Dockerfile --provenance=false --sbom=false \
  --label "org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --label "org.opencontainers.image.version=$VERSION" \
  --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  --annotation "index:org.opencontainers.image.source=https://github.com/$GITHUB_REPOSITORY" \
  --metadata-file "$context/build.json" \
  --output "type=image,name=$image,push=true,push-by-digest=true,name-canonical=true,oci-mediatypes=true,rewrite-timestamp=true" \
  "$context"
digest=$(jq -er '."containerimage.digest" | select(test("^sha256:[a-f0-9]{64}$"))' "$context/build.json")
verify_version

index=$(docker buildx imagetools inspect --raw "$image@$digest")
jq -e '
  .mediaType == "application/vnd.oci.image.index.v1+json" and
  ([.manifests[].platform | "\(.os)/\(.architecture)"] | sort == ["linux/amd64", "linux/arm64"]) and
  all(.manifests[]; .mediaType == "application/vnd.oci.image.manifest.v1+json" and
    (.digest | test("^sha256:[a-f0-9]{64}$")))
' <<< "$index" >/dev/null

for arch in amd64 arm64; do
  child=$(jq -er --arg arch "$arch" '.manifests[] | select(.platform.architecture == $arch) | .digest' <<< "$index")
  variant="$image@$child"
  docker pull --quiet --platform "linux/$arch" "$variant"
  docker image inspect "$variant" | jq -e --arg arch "$arch" --arg sha "$GITHUB_SHA" --arg version "$VERSION" '
    length == 1 and (.[0] |
      .Os == "linux" and .Architecture == $arch and
      .Config.User == "65532:65532" and .Config.Entrypoint == ["/ssh-vault"] and
      .Config.Labels["org.opencontainers.image.revision"] == $sha and
      .Config.Labels["org.opencontainers.image.version"] == $version)
  ' >/dev/null
  container=$(docker create --platform "linux/$arch" "$variant")
  if ! docker cp "$container:/ssh-vault" "$context/check-binary" ||
     ! docker cp "$container:/etc/ssl/certs/ca-certificates.crt" "$context/check-ca"; then
    docker rm "$container" >/dev/null
    fail "Unable to extract linux/$arch image files"
  fi
  docker rm "$container" >/dev/null
  cmp "$context/linux/$arch/ssh-vault" "$context/check-binary"
  cmp "$context/ca-certificates.crt" "$context/check-ca"
done
printf 'image=%s\ndigest=%s\n' "$image" "$digest" >> "$GITHUB_OUTPUT"
