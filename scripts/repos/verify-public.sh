#!/usr/bin/env bash
set -euo pipefail
[[ $# == 2 ]]
url=${1%/}
version=$2
authority=${url%/PAM-Manager}
[[ ${authority,,} == https://denisgraffdencorp.github.io && $url == "$authority/PAM-Manager" ]]
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
root=$(cd "$(dirname "$0")/../.." && pwd)
fetch() {
  curl -fsS --proto '=https' --max-time 20 --retry 3 "$url/$1" -o "$2"
}
for _ in {1..12}; do
  if fetch version.txt "$tmp/version" && [[ $(cat "$tmp/version") == "$version" ]]; then break; fi
  sleep 5
done
[[ $(cat "$tmp/version") == "$version" ]]
for kind in apt arch; do
  fetch "keys/$kind.asc" "$tmp/$kind.asc"
  cmp "$tmp/$kind.asc" "$root/packaging/keys/$kind.asc"
  gpg --batch --dearmor --output "$tmp/$kind.gpg" "$tmp/$kind.asc"
done
fetch apt/dists/preview/InRelease "$tmp/InRelease"
fetch apt/dists/preview/Release "$tmp/Release"
fetch apt/dists/preview/Release.gpg "$tmp/Release.gpg"
gpgv --keyring "$tmp/apt.gpg" --output "$tmp/signed-release" "$tmp/InRelease"
gpgv --keyring "$tmp/apt.gpg" "$tmp/Release.gpg" "$tmp/Release"
cmp "$tmp/signed-release" "$tmp/Release"
issued=$(sed -n 's/^Date: //p' "$tmp/Release")
expires=$(sed -n 's/^Valid-Until: //p' "$tmp/Release")
[[ -n $issued && -n $expires ]]
issued=$(date -u -d "$issued" +%s)
expires=$(date -u -d "$expires" +%s)
[[ $((expires - issued)) -eq $((30 * 86400)) && $expires -gt $(date +%s) ]]
index=main/binary-amd64
index_hash=$(awk -v name="$index/Packages.gz" '
  /^[^[:space:]]/ { sha256 = ($0 == "SHA256:") }
  sha256 && $3 == name { print $1 }
' "$tmp/Release")
[[ $index_hash =~ ^[0-9a-f]{64}$ ]]
fetch "apt/dists/preview/$index/by-hash/SHA256/$index_hash" "$tmp/Packages.gz"
(cd "$tmp"; printf '%s  Packages.gz\n' "$index_hash" | sha256sum --check)
gzip -dc "$tmp/Packages.gz" > "$tmp/Packages"
deb_version=$(sed -e 's/^v//' -e 's/-rc\./~rc/' <<<"$version")-1
grep -Fxq 'Package: pam-manager' "$tmp/Packages"
grep -Fxq 'Architecture: amd64' "$tmp/Packages"
grep -Fxq "Version: $deb_version" "$tmp/Packages"
deb_file=$(sed -n 's/^Filename: //p' "$tmp/Packages")
deb_hash=$(sed -n 's/^SHA256: //p' "$tmp/Packages")
[[ $deb_file == "pool/main/p/pam-manager/pam-manager_${deb_version/\~/}_amd64.deb" ]]
[[ $deb_hash =~ ^[0-9a-f]{64}$ ]]
fetch "apt/$deb_file" "$tmp/pam-manager.deb"
(cd "$tmp"; printf '%s  pam-manager.deb\n' "$deb_hash" | sha256sum --check)
fetch arch/x86_64/pam-manager.db "$tmp/pam-manager.db"
fetch arch/x86_64/pam-manager.db.sig "$tmp/pam-manager.db.sig"
gpgv --keyring "$tmp/arch.gpg" "$tmp/pam-manager.db.sig" "$tmp/pam-manager.db"
pkg=pam-manager-$(sed -e 's/^v//' -e 's/-rc\./rc/' <<<"$version")-1-x86_64.pkg.tar.zst
fetch "arch/x86_64/$pkg" "$tmp/$pkg"
fetch "arch/x86_64/$pkg.sig" "$tmp/$pkg.sig"
gpgv --keyring "$tmp/arch.gpg" "$tmp/$pkg.sig" "$tmp/$pkg"
