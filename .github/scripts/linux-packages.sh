#!/usr/bin/env bash
set -euo pipefail

cargo build --release --locked
test "$(target/release/ssh-vault --version)" = "ssh-vault ${VERSION}"
cargo deb --no-build
cargo generate-rpm --arch "$RPM_ARCH"

deb="target/debian/ssh-vault_${VERSION}-1_${DEB_ARCH}.deb"
rpm="target/generate-rpm/ssh-vault-${VERSION}-1.${RPM_ARCH}.rpm"
test "$(dpkg-deb -f "$deb" Version)" = "${VERSION}-1"
test "$(dpkg-deb -f "$deb" Package)" = ssh-vault
test "$(dpkg-deb -f "$deb" Architecture)" = "$DEB_ARCH"
dpkg-deb -c "$deb" | awk '$NF == "./usr/bin/ssh-vault" {found=1} END {exit !found}'
test "$(rpm -qp --qf '%{NAME} %{VERSION}-%{RELEASE} %{ARCH}' "$rpm")" = "ssh-vault ${VERSION}-1 ${RPM_ARCH}"
rpm -qlp "$rpm" | awk '$0 == "/usr/bin/ssh-vault" {found=1} END {exit !found}'
cp "$deb" "$rpm" dist/
