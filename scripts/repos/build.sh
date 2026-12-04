#!/usr/bin/env bash
# Build a new Pages snapshot from the two verified release packages.
set -euo pipefail
export LC_ALL=C
[[ $# == 4 ]] || { echo 'Usage: build.sh DEB ARCH_PKG SITE VERSION' >&2; exit 2; }
deb=$(realpath "$1")
pkg=$(realpath "$2")
site=$(realpath -m "$3")
version=$4
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]]
[[ ! -e $site ]]
root=$(cd "$(dirname "$0")/../.." && pwd)
apt_key=$(cat "$root/packaging/keys/apt.fingerprint")
arch_key=$(cat "$root/packaging/keys/arch.fingerprint")
[[ $apt_key =~ ^[0-9A-F]{40}$ && $arch_key =~ ^[0-9A-F]{40}$ && $apt_key != "$arch_key" ]]
[[ -n ${APT_SIGNING_PASSPHRASE:-} && -n ${ARCH_SIGNING_PASSPHRASE:-} ]]
[[ $(dpkg-deb -f "$deb" Package) == pam-manager && $(dpkg-deb -f "$deb" Architecture) == amd64 ]]
expected_deb=$(sed -e 's/^v//' -e 's/-rc\./~rc/' <<<"$version")-1
[[ $(dpkg-deb -f "$deb" Version) == "$expected_deb" ]]
expected_arch=$(sed -e 's/^v//' -e 's/-rc\./rc/' <<<"$version")-1
[[ $(basename "$pkg") == "pam-manager-$expected_arch-x86_64.pkg.tar.zst" ]]
meta=$(bsdtar -xOf "$pkg" .PKGINFO)
grep -qx 'pkgname = pam-manager' <<<"$meta"
grep -qx "pkgver = $expected_arch" <<<"$meta"
grep -qx 'arch = x86_64' <<<"$meta"

mkdir -p "$site/keys" "$site/apt/pool/main/p/pam-manager" \
  "$site/apt/dists/preview/main/binary-amd64" "$site/arch/x86_64"
for kind in apt arch; do
  install -m644 "$root/packaging/keys/$kind.asc" "$site/keys/$kind.asc"
  install -m644 "$root/packaging/keys/$kind.fingerprint" "$site/keys/$kind.fingerprint"
done
install -m644 "$deb" "$site/apt/pool/main/p/pam-manager/"
install -m644 "$pkg" "$site/arch/x86_64/"
gpg_sign() {
  local key=$1 pass=$2
  shift 2
  gpg --batch --no-tty --pinentry-mode loopback --passphrase-fd 0 \
    --local-user "$key" --digest-algo SHA256 "$@" <<<"$pass"
}
(
  cd "$site/apt"
  suite=dists/preview
  index=$suite/main/binary-amd64
  apt-ftparchive packages pool > "$index/Packages"
  gzip -n -c "$index/Packages" > "$index/Packages.gz"
  release_time=$(date +%s)
  apt-ftparchive -o APT::FTPArchive::Release::Origin=PAM-Manager \
    -o "APT::FTPArchive::Release::Date=$(date -Ru -d "@$release_time")" \
    -o APT::FTPArchive::Release::Label=PAM-Manager \
    -o APT::FTPArchive::Release::Suite=preview \
    -o APT::FTPArchive::Release::Codename=preview \
    -o APT::FTPArchive::Release::Architectures=amd64 \
    -o APT::FTPArchive::Release::Components=main \
    -o APT::FTPArchive::Release::Acquire-By-Hash=yes \
    release "$suite" > release.unsigned
  {
    printf 'Valid-Until: %s\n' "$(date -Ru -d "@$((release_time + 30 * 86400))")"
    cat release.unsigned
  } > "$suite/Release"
  rm -- release.unsigned
  mkdir -p "$index/by-hash/SHA256" "$index/by-hash/SHA512"
  for file in Packages Packages.gz; do
    install -m644 "$index/$file" "$index/by-hash/SHA256/$(sha256sum "$index/$file" | cut -d' ' -f1)"
    install -m644 "$index/$file" "$index/by-hash/SHA512/$(sha512sum "$index/$file" | cut -d' ' -f1)"
  done
  gpg_sign "$apt_key" "$APT_SIGNING_PASSPHRASE" --output "$suite/InRelease" --clearsign "$suite/Release"
  gpg_sign "$apt_key" "$APT_SIGNING_PASSPHRASE" --output "$suite/Release.gpg" --armor --detach-sign "$suite/Release"
)
arch="$site/arch/x86_64"
name=$(basename "$pkg")
gpg_sign "$arch_key" "$ARCH_SIGNING_PASSPHRASE" --output "$arch/$name.sig" --detach-sign "$arch/$name"
# The pinned Arch image supplies repo-add. Its container never receives signing keys.
docker run --rm --network none --user "$(id -u):$(id -g)" \
  --mount "type=bind,src=$arch,dst=/repo" --workdir /repo \
  "$ARCH_IMAGE" repo-add pam-manager.db.tar.gz "$name"
for kind in db files; do
  rm -- "$arch/pam-manager.$kind"
  cp -- "$arch/pam-manager.$kind.tar.gz" "$arch/pam-manager.$kind"
  gpg_sign "$arch_key" "$ARCH_SIGNING_PASSPHRASE" --output "$arch/pam-manager.$kind.sig" \
    --detach-sign "$arch/pam-manager.$kind"
done
printf '%s\n' "$version" > "$site/version.txt"
printf 'PAM Manager %s. See the GitHub repository for setup instructions.\n' "$version" > "$site/index.html"
touch "$site/.nojekyll"
