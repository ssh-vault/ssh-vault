#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh

mkdir dist
shopt -s nullglob
for file in incoming/files-*/*; do
  name=${file##*/}
  [[ -f "$file" && ! -L "$file" && ! -e "dist/$name" ]] || fail "Invalid or duplicate asset: $file"
  cp -- "$file" "dist/$name"
done

expected=$(printf '%s\n' \
  "ssh-vault-${VERSION}-x86_64-unknown-linux-musl.tar.gz" \
  "ssh-vault-${VERSION}-aarch64-unknown-linux-musl.tar.gz" \
  "ssh-vault-${VERSION}-x86_64-apple-darwin.tar.gz" \
  "ssh-vault-${VERSION}-x86_64-pc-windows-msvc.zip" \
  "ssh-vault_${VERSION}-1_amd64.deb" \
  "ssh-vault_${VERSION}-1_arm64.deb" \
  "ssh-vault-${VERSION}-1.x86_64.rpm" \
  "ssh-vault-${VERSION}-1.aarch64.rpm" \
  "ssh-vault-${VERSION}.crate" | LC_ALL=C sort)
actual=$(find dist -mindepth 1 -maxdepth 1 -printf '%f\n' | LC_ALL=C sort)
diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") ||
  fail 'The release files do not match the expected set'

cd dist
sha256sum -- * > ../SHA256SUMS
mv ../SHA256SUMS .
sha256sum --check --strict SHA256SUMS
