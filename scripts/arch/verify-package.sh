#!/usr/bin/env bash
# This installs and removes test packages. Run only in a disposable Arch root.
set -euo pipefail
export LC_ALL=C
if [[ ${PAM_MANAGER_DISPOSABLE_ARCH:-} != 1 || $(uname -m) != x86_64 || $EUID != 0 || $# != 2 ]]; then
  printf 'Usage: PAM_MANAGER_DISPOSABLE_ARCH=1 bash verify-package.sh OLD.pkg.tar.zst NEW.pkg.tar.zst\n' >&2
  exit 1
fi
if ! grep -qx 'ID=arch' /etc/os-release || pacman -Q pam-manager >/dev/null 2>&1; then
  printf '%s\n' 'Use a fresh Arch environment with no installed PAM Manager.' >&2
  exit 1
fi
old=$(realpath -- "$1")
new=$(realpath -- "$2")
work=$(mktemp -d /root/pam-manager-package-test.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT

# Inspect the complete payload before passing either artifact to pacman.
check_payload() {
  local package=$1 listing entry
  listing=$(bsdtar -tf "$package")
  while IFS= read -r entry; do
    case "$entry" in
      .BUILDINFO|.MTREE|.PKGINFO|usr/|usr/bin/|usr/lib/|usr/share/|usr/share/doc/|usr/share/licenses/|\
      usr/bin/pam-manager|usr/lib/pam-manager/|usr/lib/pam-manager/pam-manager-usb|\
      usr/bin/pam-manager-gui|usr/lib/pam-manager/pam-manager-update|\
      usr/share/applications/|usr/share/applications/io.github.denisgraffdencorp.PamManager.desktop|\
      usr/share/polkit-1/|usr/share/polkit-1/actions/|usr/share/polkit-1/actions/org.pam-manager.update.policy|\
      usr/lib/pam-manager/pam-manager-pam-probe|\
      usr/lib/systemd/|usr/lib/systemd/system/|usr/lib/systemd/system/sshd.service.d/|\
      usr/lib/systemd/system/pam-manager-ssh-recovery.service|\
      usr/lib/systemd/system/sshd.service.d/pam-manager-ssh-recovery.conf|\
      usr/share/libalpm/|usr/share/libalpm/hooks/|usr/share/libalpm/hooks/90-pam-manager-ssh-guard.hook|\
      usr/share/licenses/pam-manager/|usr/share/licenses/pam-manager/LICENSE|\
      usr/share/licenses/pam-manager/musl-COPYRIGHT|\
      usr/share/doc/pam-manager/|usr/share/doc/pam-manager/*.md|\
      usr/share/doc/pam-manager/examples/|usr/share/doc/pam-manager/examples/*.toml|\
      usr/share/doc/pam-manager/examples/*.pam) ;;
      *) printf 'Unexpected package entry: %s\n' "$entry" >&2; return 1 ;;
    esac
  done <<< "$listing"
  if [[ $package == "$new" ]]; then
    grep -Fxq 'usr/lib/systemd/system/pam-manager-ssh-recovery.service' <<<"$listing"
    grep -Fxq 'usr/lib/systemd/system/sshd.service.d/pam-manager-ssh-recovery.conf' <<<"$listing"
    grep -Fxq 'usr/share/libalpm/hooks/90-pam-manager-ssh-guard.hook' <<<"$listing"
  fi
}

snapshot() {
  local path
  for path in /etc/pam.conf /etc/pam.d /etc/security /etc/login.defs /etc/sudoers /etc/sudoers.d /etc/ssh /etc/pam-manager /var/lib/pam-manager; do
    if [[ -e $path || -L $path ]]; then
      # Include contents, mode, ownership, symlink target and tree structure.
      tar --sort=name --format=gnu -cf - -C / "${path#/}" | sha256sum
    else
      printf 'absent %s\n' "$path"
    fi
  done
}

verify_install() {
  local package=$1 version=$2
  pacman -Q pam-manager
  pacman -Qkk pam-manager
  [[ $(pacman -Qqo /usr/bin/pam-manager) == pam-manager ]]
  [[ $(pacman -Qqo /usr/lib/pam-manager/pam-manager-usb) == pam-manager ]]
  [[ $(stat -c '%a %u %g' /usr/lib/pam-manager/pam-manager-usb) == '755 0 0' ]]
  [[ $(stat -c '%a %u %g' /usr/lib/pam-manager/pam-manager-pam-probe) == '755 0 0' ]]
  cmp /usr/bin/pam-manager /usr/lib/pam-manager/pam-manager-usb
  bsdtar -xOf "$package" usr/bin/pam-manager | cmp - /usr/bin/pam-manager
  [[ $(/usr/bin/pam-manager --version) == "pam-manager $version" ]]
  /usr/bin/pam-manager --help > "$work/help"
  /usr/bin/pam-manager --lang en --no-color status > "$work/status"
  [[ -s $work/status ]]
  # The package entry point must be usable without root and without Cargo or Rust.
  runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color status > "$work/status-user"
  [[ -s $work/status-user ]]
  snapshot | cmp - "$work/security.before"
}

check_payload "$old"
check_payload "$new"
snapshot > "$work/security.before"
old_pkgver=$(pacman -Qp "$old" | cut -d' ' -f2)
new_pkgver=$(pacman -Qp "$new" | cut -d' ' -f2)
[[ $(vercmp "$new_pkgver" "$old_pkgver") == 1 ]]
old_version=${old_pkgver%-*}
new_version=${new_pkgver%-*}
old_version=${old_version/rc/-rc.}
new_version=${new_version/rc/-rc.}

pacman -U --noconfirm -- "$old"
verify_install "$old" "$old_version"

# A previously installed user Cargo binary can shadow the package. The
# documented transition removes it with cargo, then the shell resolves /usr/bin.
mkdir -p "$work/cargo/bin"
install -m755 /usr/bin/pam-manager "$work/cargo/bin/pam-manager"
[[ $(PATH="$work/cargo/bin:/usr/bin" command -v pam-manager) == "$work/cargo/bin/pam-manager" ]]

pacman -U --noconfirm -- "$new"
verify_install "$new" "$new_version"
[[ $(PATH="$work/cargo/bin:/usr/bin" pam-manager --version) == "pam-manager $old_version" ]]
rm -- "$work/cargo/bin/pam-manager"
[[ $(PATH="$work/cargo/bin:/usr/bin" command -v pam-manager) == /usr/bin/pam-manager ]]

printf '0\n' | runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color > "$work/main"
if grep -q 'Manage PAM' "$work/main"; then
  keys='6\n6\n0\n0\n5\n0\n4\n2\n0\n0\n0\n'
else
  keys='5\n4\nb\nb\n8\nb\n9\nb\n0\n'
fi
printf '%b' "$keys" | \
  runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color > "$work/menus"
for label in 'Transactions and recovery status' 'SSH notifications' 'USB tokens [root]'; do
  grep -Fq -- "$label" "$work/menus"
done
/usr/bin/pam-manager --lang en pam plan --json \
  --policy /usr/share/doc/pam-manager/examples/pam-manager-test-policy.toml > "$work/preview"
grep -Fq '/usr/lib/pam-manager/pam-manager-usb' "$work/preview"
snapshot | cmp - "$work/security.before"

if [[ ${PAM_MANAGER_VERIFY_ONLINE_UPDATE:-} == 1 ]]; then
  /usr/bin/pam-manager --lang en update | tee "$work/update"
  grep -Fxq 'Installed via: pacman' "$work/update"
  bsdtar -xOf "$new" usr/bin/pam-manager | cmp - /usr/bin/pam-manager
  snapshot | cmp - "$work/security.before"
fi

pacman -U --noconfirm -- "$new"
verify_install "$new" "$new_version"
pacman -R --noconfirm pam-manager
[[ ! -e /usr/bin/pam-manager && ! -e /usr/lib/pam-manager/pam-manager-usb ]]
[[ ! -e /usr/lib/pam-manager/pam-manager-pam-probe ]]
if pacman -Q pam-manager >/dev/null 2>&1; then
  exit 1
fi
snapshot | cmp - "$work/security.before"
printf '%s\n' 'Arch install, package upgrade, reinstall, PATH collision and removal verified.'
