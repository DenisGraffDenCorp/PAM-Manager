#!/usr/bin/env bash
set -euo pipefail
[[ $# == 2 ]]
url=${1%/}
version=$2
[[ $url == https://denisgraffdencorp.github.io/PAM-Manager ]]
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
gpgv --keyring "$tmp/apt.gpg" "$tmp/InRelease"
gpgv --keyring "$tmp/apt.gpg" "$tmp/Release.gpg" "$tmp/Release"
fetch arch/x86_64/pam-manager.db "$tmp/pam-manager.db"
fetch arch/x86_64/pam-manager.db.sig "$tmp/pam-manager.db.sig"
gpgv --keyring "$tmp/arch.gpg" "$tmp/pam-manager.db.sig" "$tmp/pam-manager.db"
pkg=pam-manager-$(sed -e 's/^v//' -e 's/-rc\./rc/' <<<"$version")-1-x86_64.pkg.tar.zst
fetch "arch/x86_64/$pkg" "$tmp/$pkg"
fetch "arch/x86_64/$pkg.sig" "$tmp/$pkg.sig"
gpgv --keyring "$tmp/arch.gpg" "$tmp/$pkg.sig" "$tmp/$pkg"
