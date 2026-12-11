#!/usr/bin/env bash
# Build the isolated experimental GUI package from the checked-out source.
set -euo pipefail
export LC_ALL=C
[[ $# == 2 && $1 =~ ^[1-9][0-9]*\.[1-9][0-9]*$ && $(dpkg --print-architecture) == amd64 ]]
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$2"
output=$(realpath -- "$2")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$root"
version=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\.[0-9]*\)"$/\1/p' gui/Cargo.toml)
[[ -n $version ]]
package_version="$version~develop.$1-1"
cargo build --manifest-path gui/Cargo.toml --target-dir "$root/gui/target" --locked -j 2
stage="$work/package"
install -Dm755 gui/target/debug/pam-manager-gui "$stage/usr/bin/pam-manager-gui"
strip --strip-unneeded "$stage/usr/bin/pam-manager-gui"
install -Dm644 gui/io.github.denisgraffdencorp.PamManager.desktop "$stage/usr/share/applications/io.github.denisgraffdencorp.PamManager.desktop"
install -Dm644 LICENSE "$stage/usr/share/doc/pam-manager-gui/copyright"
install -Dm644 gui/README.md "$stage/usr/share/doc/pam-manager-gui/README.md"
mkdir -p "$work/debian" "$stage/DEBIAN"
printf 'Source: pam-manager-gui\n\nPackage: pam-manager-gui\nArchitecture: amd64\n' > "$work/debian/control"
deps=$(cd "$work" && dpkg-shlibdeps -O -e"$stage/usr/bin/pam-manager-gui")
[[ $deps == shlibs:Depends=?* && $deps == *libgtk-4-1* ]]
cat > "$stage/DEBIAN/control" <<EOF
Package: pam-manager-gui
Version: $package_version
Section: admin
Priority: optional
Architecture: amd64
Maintainer: PAM Manager contributors <noreply@github.com>
Installed-Size: $(du -sk "$stage/usr" | cut -f1)
Depends: ${deps#shlibs:Depends=}
Recommends: adwaita-icon-theme
Suggests: pam-manager (>= 0.3.0~rc5-1)
Description: EXPERIMENTAL GTK4 interface for PAM Manager
 Inspect PAM configurations, users, devices and authentication events.
EOF
name="pam-manager-gui_${package_version}_amd64.deb"
dpkg-deb --root-owner-group --build "$stage" "$output/$name"
(cd "$output" && sha256sum "$name" > SHA256SUMS.gui)
