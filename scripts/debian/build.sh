#!/usr/bin/env bash
# Build from a reviewed source tree as an unprivileged Debian amd64 user.
set -euo pipefail
export LC_ALL=C
[[ $# == 2 && $(dpkg --print-architecture) == amd64 && $EUID != 0 ]]
recipe=$(cd "$(dirname "$0")/../.." && pwd)
source=$(realpath -- "$1")
mkdir -p -- "$2"
output=$(realpath -- "$2")
version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$source/Cargo.toml")
[[ $version =~ ^([0-9]+\.[0-9]+\.[0-9]+)(-rc\.([0-9]+))?$ ]]
debversion=$(sed 's/-rc\./~rc/' <<<"$version")-1
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
stage=$scratch/package
mkdir -p "$stage/DEBIAN" "$scratch/debian"
asset_name=pam-manager
description='Linux PAM inspection, authentication events and scoped policy tools'
develop_build=${PAM_MANAGER_DEVELOP_BUILD:-}
if [[ -n $develop_build ]]; then
  [[ $develop_build =~ ^[1-9][0-9]*\.[1-9][0-9]*$ ]]
  if [[ $version == *-rc.* ]]; then
    experimental_version="$version.develop.$develop_build"
  else
    experimental_version="$version-develop.$develop_build"
  fi
  mkdir "$scratch/source"
  cp -a -- "$source/." "$scratch/source/"
  source=$scratch/source
  sed -i -E "s/^version = \"[^\"]+\"$/version = \"$experimental_version\"/" "$source/Cargo.toml"
  sed -i "/^name = \"pam-manager\"$/{n;s/^version = .*/version = \"$experimental_version\"/;}" "$source/Cargo.lock"
  if [[ -f $source/gui/Cargo.toml ]]; then
    sed -i -E "s/^version = \"[^\"]+\"$/version = \"$experimental_version\"/" "$source/gui/Cargo.toml"
    sed -i -E "/^name = \"pam-manager(-gui)?\"$/{n;s/^version = .*/version = \"$experimental_version\"/;}" "$source/gui/Cargo.lock"
  fi
  debversion="${debversion%-1}~develop.$develop_build-1"
  asset_name=pam-manager-experimental
  description="EXPERIMENTAL develop build of PAM Manager"
fi
features=()
if grep -q '^system-package = ' "$source/Cargo.toml"; then
  features=(--features system-package)
fi
target=x86_64-unknown-linux-musl
export CARGO_TARGET_DIR="$scratch/target"
(
  cd "$source"
  cargo fetch --locked --target "$target"
  RUSTFLAGS='-C target-feature=+crt-static' CARGO_PROFILE_RELEASE_STRIP=symbols \
    cargo build --frozen --release --target "$target" "${features[@]}"
)
binary="$CARGO_TARGET_DIR/$target/release/pam-manager"
headers=$(readelf -lW "$binary")
dynamic=$(readelf -dW "$binary")
[[ $headers != *INTERP* && $dynamic != *NEEDED* ]]
install -Dm755 "$binary" "$stage/usr/bin/pam-manager"
install -Dm755 "$binary" "$stage/usr/lib/pam-manager/pam-manager-usb"
if [[ -f "$source/packaging/debian/guard" ]]; then
  debian="$source/packaging/debian"
  for script in preinst prerm; do
    install -m755 "$debian/guard" "$stage/DEBIAN/$script"
  done
  install -m755 "$debian/"{postinst,postrm} "$stage/DEBIAN/"
  install -Dm644 "$debian/pam-manager-ssh-recovery.service" "$stage/usr/lib/systemd/system/pam-manager-ssh-recovery.service"
  install -Dm644 "$debian/pam-manager-ssh-recovery.conf" "$stage/usr/lib/systemd/system/ssh.service.d/pam-manager-ssh-recovery.conf"
fi
cc -O2 -Wall -Wextra -Werror "$recipe/packaging/pam-probe.c" -lpam -o "$scratch/pam-probe"
install -Dm755 "$scratch/pam-probe" "$stage/usr/lib/pam-manager/pam-manager-pam-probe"

# Resolve the dynamic probe's dependencies using Debian package metadata.
printf 'Source: pam-manager\n\nPackage: pam-manager\nArchitecture: amd64\n' > "$scratch/debian/control"
deps=$(cd "$scratch" && dpkg-shlibdeps -O -e ./pam-probe)
[[ $deps == shlibs:Depends=?* ]]
deps=${deps#shlibs:Depends=}
recommendations=
replaces=
if [[ -f $source/packaging/org.pam-manager.update.policy ]]; then
  (
    cd "$source"
    CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --locked --release --manifest-path gui/Cargo.toml
  )
  install -Dm755 "$CARGO_TARGET_DIR/release/pam-manager-gui" "$stage/usr/bin/pam-manager-gui"
  install -Dm755 "$CARGO_TARGET_DIR/$target/release/pam-manager-update" "$stage/usr/lib/pam-manager/pam-manager-update"
  install -Dm644 "$source/packaging/org.pam-manager.update.policy" "$stage/usr/share/polkit-1/actions/org.pam-manager.update.policy"
  install -Dm644 "$source/gui/io.github.denisgraffdencorp.PamManager.desktop" "$stage/usr/share/applications/io.github.denisgraffdencorp.PamManager.desktop"
  gui_deps=$(cd "$scratch" && dpkg-shlibdeps -O -e "$stage/usr/bin/pam-manager-gui")
  [[ $gui_deps == shlibs:Depends=?* && $gui_deps == *libgtk-4-1* ]]
  recommendations="Recommends: ${gui_deps#shlibs:Depends=}, pkexec, polkitd, adwaita-icon-theme"
  replaces='Replaces: pam-manager-gui (<< 0.3.0~rc6)'
fi
docs="$stage/usr/share/doc/pam-manager"
install -d "$docs/examples"
install -m644 "$source"/{README.md,ARCHITECTURE.md} "$docs/"
find "$source/docs" -maxdepth 1 -type f -name '*.md' ! -name '*WORK-REPORT*' -exec install -m644 -t "$docs" {} +
install -m644 "$source"/examples/*.{toml,pam} "$docs/examples/"
install -m644 "$recipe/LICENSE" "$docs/copyright"
install -m644 /usr/share/doc/musl/copyright "$docs/copyright.musl"
{
  cat <<EOF
Package: pam-manager
Version: $debversion
Section: admin
Priority: optional
Architecture: amd64
Maintainer: PAM Manager contributors <noreply@github.com>
Installed-Size: $(du -sk "$stage/usr" | cut -f1)
Depends: $deps, libpam-modules, curl, ca-certificates
Suggests: systemd, openssh-client, util-linux
Homepage: https://github.com/DenisGraffDenCorp/PAM-Manager
Description: $description
 Examine Linux sign-in configuration and activity. USB and isolated PAM
 policy operations require explicit administrator action.
EOF
  if [[ -n $recommendations ]]; then printf '%s\n' "$recommendations" "$replaces"; fi
} > "$stage/DEBIAN/control"
# Keep the release asset name URL-safe. The control version retains Debian's
# tilde ordering, so an eventual stable 0.3.0 is newer than the candidates.
asset_version=${debversion/\~/}
asset_version=${asset_version/\~/-}
deb="${asset_name}_${asset_version}_amd64.deb"
dpkg-deb --root-owner-group --build "$stage" "$output/$deb"
(cd "$output" && sha256sum "$deb" > SHA256SUMS.debian)
