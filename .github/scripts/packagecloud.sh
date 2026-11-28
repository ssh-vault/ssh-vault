#!/usr/bin/env bash
set -euo pipefail
source .github/scripts/release-common.sh
if ! current_release; then exit 0; fi
: "${PACKAGECLOUD_TOKEN:?Set PACKAGECLOUD_TOKEN in the release environment}"

deb="ssh-vault_${VERSION}-1_amd64.deb"
rpm="ssh-vault-${VERSION}-1.x86_64.rpm"
download_dir="${RUNNER_TEMP:?}/ssh-vault-downloads"
download_assets "$download_dir" "$deb" "$rpm"

api=https://packagecloud.io/api/v1
repo="$api/repos/nbari/ssh-vault"
request=(curl --silent --show-error --max-time 60 --user "${PACKAGECLOUD_TOKEN}:")
catalog=$("${request[@]}" --fail --retry 2 "$api/distributions.json")
response=$(mktemp)
trap 'rm -f -- "$response"' EXIT

distribution_id() {
  jq -r --arg type "$1" --arg distro "$2" --arg codename "$3" '
    .[$type][] | select(.index_name == $distro) | .versions[] |
    select(.index_name == $codename).id
  ' <<< "$catalog"
}

publish_package() {
  local type=$1 distro=$2 codename=$3 arch=$4 file=$5
  local id digest url status
  id=$(distribution_id "$type" "$distro" "$codename")
  [[ "$id" =~ ^[0-9]+$ ]] || fail "Unsupported PackageCloud destination $distro/$codename"
  digest=$(sha256sum "$download_dir/$file" | cut -d ' ' -f 1)
  url="$repo/package/$type/$distro/$codename/ssh-vault/$arch"
  if [[ "$type" == deb ]]; then
    url+="/$VERSION-1.json"
  else
    url+="/$VERSION/1.json"
  fi

  status=$("${request[@]}" --retry 2 --output "$response" --write-out '%{http_code}' "$url")
  if [[ "$status" == 404 ]]; then
    # A request can fail after PackageCloud has accepted the upload. Read back the
    # package either way and require the expected checksum.
    if ! status=$("${request[@]}" --output "$response" --write-out '%{http_code}' \
      --form "package[distro_version_id]=$id" \
      --form "package[package_file]=@$download_dir/$file" "$repo/packages.json"); then
      echo "Connection failed during upload to $distro/$codename; checking the result" >&2
    else
      echo "Upload to $distro/$codename returned HTTP $status"
    fi
    status=$("${request[@]}" --retry 2 --output "$response" --write-out '%{http_code}' "$url")
  fi
  [[ "$status" == 200 ]] || fail "Unable to verify PackageCloud upload for $distro/$codename (HTTP $status)"
  jq -e --arg digest "$digest" '.sha256sum == $digest' "$response" >/dev/null ||
    fail "Unexpected checksum for $file at $distro/$codename"
  echo "Verified $file at $distro/$codename"
}

publish_distribution() {
  local type=$1 distro=$2 arch=$3 file=$4 codename
  shift 4
  for codename in "$@"; do
    publish_package "$type" "$distro" "$codename" "$arch" "$file"
  done
}

publish_distribution deb debian amd64 "$deb" squeeze wheezy jessie stretch buster bullseye bookworm trixie
publish_distribution deb ubuntu amd64 "$deb" bionic focal jammy noble questing resolute
publish_distribution deb raspbian amd64 "$deb" stretch buster bullseye bookworm trixie
publish_distribution deb elementaryos amd64 "$deb" odin jolnir horus circe
publish_distribution deb linuxmint amd64 "$deb" vanessa vera victoria virginia wilma xia
publish_distribution rpm el x86_64 "$rpm" 7 8 9 10
publish_distribution rpm fedora x86_64 "$rpm" 38 39 40 41 42 43 44
publish_distribution rpm opensuse x86_64 "$rpm" 15.4 15.5 15.6 16.0
publish_distribution rpm poky x86_64 "$rpm" mickledore nanbield scarthgap styhead walnascar whinlatter
if [[ -n "$(distribution_id rpm poky wrynose)" ]]; then
  publish_package rpm poky wrynose x86_64 "$rpm"
else
  echo 'PackageCloud does not yet support poky/wrynose'
fi
