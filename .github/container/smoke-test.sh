#!/usr/bin/env bash
set -euo pipefail

arch=$1
image=$2
version=$3
engine=${CONTAINER_ENGINE:-docker}
options=(--rm --read-only --network=none --cap-drop=ALL --security-opt=no-new-privileges)
mount_options=ro
if [[ "${engine##*/}" == podman ]]; then
  options+=(--read-only-tmpfs=false)
  mount_options=ro,Z
fi

config=$("$engine" image inspect --format '{{.Os}}/{{.Architecture}} {{.Config.User}} {{json .Config.Entrypoint}}' "$image")
[[ "$config" == "linux/$arch 65532:65532 [\"/ssh-vault\"]" ]] || {
  printf 'Unexpected container platform, user, or entrypoint: %s\n' "$config" >&2
  exit 1
}
actual=$("$engine" run "${options[@]}" "$image" -V)
[[ "$actual" == "ssh-vault $version" ]] || {
  printf 'Unexpected container version: %s\n' "$actual" >&2
  exit 1
}

fixture=$(mktemp)
trap 'rm -f -- "$fixture"' EXIT
install -m 0644 -- test_data/ed25519.pub "$fixture"
fingerprint=$("$engine" run "${options[@]}" \
  -v "$fixture:/input/key.pub:$mount_options" "$image" fingerprint -k /input/key.pub)
grep -Eq '^[[:space:]]+SHA256:hgIL5fEHz5zuOWY1CDlUuotdaUl4MvYG7vAgE4q4TzM$' <<< "$fingerprint"
printf '%s fingerprinted a mounted key as UID/GID 65532 on linux/%s\n' "$actual" "$arch"
