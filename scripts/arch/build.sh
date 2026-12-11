#!/usr/bin/env bash
# Run as an unprivileged user inside Arch with base-devel, rust and rust-musl.
set -euo pipefail
export LC_ALL=C

if [[ ${1:-} == --help || $# != 2 ]]; then
  printf 'Usage: bash scripts/arch/build.sh SOURCE_DIR OUTPUT_DIR\n'
  [[ ${1:-} == --help ]]
  exit
fi
if (( EUID == 0 )) || [[ $(uname -m) != x86_64 ]] || ! grep -qx 'ID=arch' /etc/os-release; then
  printf '%s\n' 'Use an unprivileged Arch Linux x86_64 build user.' >&2
  exit 1
fi

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
source_dir=$(cd -- "$1" && pwd)
mkdir -p -- "$2"
output=$(cd -- "$2" && pwd)
version=$(sed -n 's/\r$//; s/^version = "\([^"]*\)"$/\1/p' "$source_dir/Cargo.toml")
if [[ ! $version =~ ^([0-9]+\.[0-9]+\.[0-9]+)(-rc\.([0-9]+))?$ ]]; then
  printf '%s\n' 'Unsupported Cargo version for Arch packaging.' >&2
  exit 1
fi
pkgver=${BASH_REMATCH[1]}
if [[ -n ${BASH_REMATCH[3]} ]]; then
  pkgver+=rc${BASH_REMATCH[3]}
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
archive=$work/pam-manager-source.tar.gz
# Release builds provide a git archive of the reviewed commit as SOURCE_DIR.
# Only build inputs and package documentation enter this local source archive.
license_file=$source_dir/LICENSE
if [[ ! -f $license_file ]]; then
  license_file=$root/LICENSE
fi
mkdir "$work/input"
cp -- "$source_dir"/{Cargo.toml,Cargo.lock,README.md,ARCHITECTURE.md} "$work/input/"
cp -- "$license_file" "$work/input/LICENSE"
cp -- "$root/packaging/pam-probe.c" "$work/input/"
cp -r -- "$source_dir"/{src,docs,examples} "$work/input/"
if [[ -f "$source_dir/src/package_update.rs" ]]; then
  install -Dm644 "$source_dir/packaging/keys/arch.asc" "$work/input/packaging/keys/arch.asc"
fi
gui_build_deps=''
if [[ -f "$source_dir/packaging/org.pam-manager.update.policy" ]]; then
  gui_build_deps="'gtk4' 'pkgconf'"
  mkdir "$work/input/gui"
  cp -- "$source_dir/gui/"{Cargo.toml,Cargo.lock,io.github.denisgraffdencorp.PamManager.desktop} "$work/input/gui/"
  cp -r -- "$source_dir/gui/src" "$work/input/gui/"
  cp -- "$source_dir/packaging/org.pam-manager.update.policy" "$work/input/"
fi
if [[ -f "$source_dir/packaging/arch/90-pam-manager-ssh-guard.hook" ]]; then
  mkdir -p "$work/input/packaging/arch" "$work/input/ssh-packaging"
  hook=90-pam-manager-ssh-guard.hook
  cp -- "$source_dir/packaging/arch/$hook" "$work/input/packaging/arch/"
  cp -- "$source_dir/packaging/arch/$hook" "$source_dir/packaging/debian/"pam-manager-ssh-recovery.{service,conf} \
    "$work/input/ssh-packaging/"
fi
# Windows source archives may mark directories as read-only.
find "$work/input" -type d -exec chmod u+rwx {} +
tar --sort=name --owner=0 --group=0 --numeric-owner \
  --exclude='*WORK-REPORT*.md' --exclude='[Dd]esktop.ini' \
  --transform='s|^\./|pam-manager/|;s|^\.$|pam-manager|' \
  -C "$work/input" -cf - . | gzip -n > "$archive"
read -r digest _ < <(sha256sum -- "$archive")
sed -e "s/@PKGVER@/$pkgver/" -e "s/@SOURCE_SHA256@/$digest/" \
  -e "s/@GUI_BUILD_DEPS@/$gui_build_deps/" \
  "$root/packaging/arch/PKGBUILD" > "$work/PKGBUILD"

(
  cd "$work"
  export PKGDEST="$work" SRCDEST="$work"
  makepkg --cleanbuild --check --noconfirm
)
package=pam-manager-$pkgver-1-x86_64.pkg.tar.zst
binary=pam-manager-v$version-x86_64-linux
install -m644 "$work/$package" "$output/$package"
bsdtar -xOf "$work/$package" usr/bin/pam-manager > "$output/$binary"
chmod 0755 "$output/$binary"
(
  cd "$output"
  sha256sum -- "$package" "$binary" > SHA256SUMS
  sha256sum --strict --check SHA256SUMS
)
