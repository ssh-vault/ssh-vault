#!/usr/bin/env bash

add_binary() {
  local context=$1 arch=$2 binary=$3 machine description
  case "$arch" in
    amd64) machine=x86-64 ;;
    arm64) machine=aarch64 ;;
    *) printf 'Unsupported image architecture %s\n' "$arch" >&2; return 1 ;;
  esac
  description=$(LC_ALL=C file -b -- "$binary")
  if [[ "$description" != "ELF 64-bit "*"$machine"* ||
        "$description" != *" stripped" ||
        ( "$description" != *" statically linked"* && "$description" != *" static-pie linked"* ) ]]; then
    printf 'Expected a stripped static %s binary at %s, got %s\n' "$arch" "$binary" "$description" >&2
    return 1
  fi
  install -D -m 0555 -- "$binary" "$context/linux/$arch/ssh-vault"
}

add_ca_bundle() {
  local context=$1 bundle=${CA_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}
  grep -Fxq -- '-----BEGIN CERTIFICATE-----' "$bundle"
  install -m 0444 -- "$bundle" "$context/ca-certificates.crt"
}
