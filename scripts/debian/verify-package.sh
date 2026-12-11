#!/usr/bin/env bash
# Run only in disposable Kali/Debian roots provisioned by CI.
set -euo pipefail
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
[[ ${PAM_MANAGER_DISPOSABLE_DEBIAN:-} == 1 && $EUID == 0 && $# == 2 ]]
[[ $(dpkg --print-architecture) == amd64 ]]
! command -v cargo
! command -v rustc
old=$(realpath -- "$1")
new=$(realpath -- "$2")
tmp=$(mktemp -d)
policy_dir=$(mktemp -d /root/pam-package-test.XXXXXX)
trap 'rm -rf -- "$tmp" "$policy_dir"' EXIT
trap 'printf "Debian package smoke failed at line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
export HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/config" XDG_STATE_HOME="$tmp/state"
export NO_COLOR=1 COLUMNS=42
chmod 0755 "$tmp"
mkdir -m 0755 "$HOME" "$XDG_CONFIG_HOME" "$XDG_STATE_HOME"
mkdir -m 0700 "$XDG_CONFIG_HOME/pam-manager" "$XDG_STATE_HOME/pam-manager"
printf 'language=en\n' > "$XDG_CONFIG_HOME/pam-manager/config"
printf 'retained user data\n' > "$XDG_STATE_HOME/pam-manager/retained"
snapshot() {
  local path
  for path in /etc/pam.d /etc/pam.conf /etc/security /etc/ssh /etc/sudoers /etc/sudoers.d \
    /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/pam-manager /var/lib/pam-manager \
    "$XDG_CONFIG_HOME" "$XDG_STATE_HOME"; do
    if [[ -e $path ]]; then
      tar --sort=name --format=gnu -cf - -C / "${path#/}" | sha256sum
    else
      printf 'absent %s\n' "$path"
    fi
  done
}
for package in "$old" "$new"; do
  [[ $(dpkg-deb -f "$package" Package) == pam-manager ]]
  [[ $(dpkg-deb -f "$package" Architecture) == amd64 ]]
  mkdir "$tmp/control"
  dpkg-deb -e "$package" "$tmp/control"
  controls=$(find "$tmp/control" -mindepth 1 -printf '%P
' | sort)
  if [[ $package == "$old" ]]; then
    [[ $controls == control ]]
  else
    [[ $controls == "$(printf '%s
' control postinst postrm preinst prerm)" ]]
    for script in postinst postrm preinst prerm; do
      [[ -f $tmp/control/$script && -x $tmp/control/$script ]]
      dash -n "$tmp/control/$script"
    done
  fi
  rm -- "$tmp/control/"*
  rmdir "$tmp/control"
  listing=$(dpkg-deb --fsys-tarfile "$package" | tar -tf -)
  while IFS= read -r path; do
    case "$path" in
      ./|./usr/|./usr/bin/|./usr/lib/|./usr/share/|./usr/share/doc/|\
      ./usr/bin/pam-manager|./usr/lib/pam-manager/|./usr/lib/pam-manager/pam-manager-usb|\
      ./usr/bin/pam-manager-gui|./usr/lib/pam-manager/pam-manager-update|\
      ./usr/share/applications/|./usr/share/applications/io.github.denisgraffdencorp.PamManager.desktop|\
      ./usr/share/polkit-1/|./usr/share/polkit-1/actions/|./usr/share/polkit-1/actions/org.pam-manager.update.policy|\
      ./usr/lib/pam-manager/pam-manager-pam-probe|./usr/share/doc/pam-manager/*|\
      ./usr/lib/systemd/|./usr/lib/systemd/system/|./usr/lib/systemd/system/ssh.service.d/|\
      ./usr/lib/systemd/system/pam-manager-ssh-recovery.service|\
      ./usr/lib/systemd/system/ssh.service.d/pam-manager-ssh-recovery.conf) ;;
      *) printf 'Unexpected package entry: %s\n' "$path" >&2; exit 1 ;;
    esac
  done <<<"$listing"
  if [[ $package == "$new" ]]; then
    grep -Fxq './usr/lib/systemd/system/pam-manager-ssh-recovery.service' <<<"$listing"
    grep -Fxq './usr/lib/systemd/system/ssh.service.d/pam-manager-ssh-recovery.conf' <<<"$listing"
  fi
done
dpkg --compare-versions "$(dpkg-deb -f "$old" Version)" lt "$(dpkg-deb -f "$new" Version)"
snapshot > "$tmp/before"
apt-get install -y --no-install-recommends "$old"
[[ $(/usr/bin/pam-manager --version) == "pam-manager 0.2.0" ]]
snapshot | cmp - "$tmp/before"
apt-get install -y --no-install-recommends "$new"
version=$(dpkg-deb -f "$new" Version)
[[ $(dpkg-query -W -f='${Version}' pam-manager) == "$version" ]]
[[ $(dpkg-query -S /usr/bin/pam-manager) == 'pam-manager: /usr/bin/pam-manager' ]]
for helper in pam-manager-usb pam-manager-pam-probe; do
  [[ $(stat -c '%a %u %g' "/usr/lib/pam-manager/$helper") == '755 0 0' ]]
  dpkg-query -S "/usr/lib/pam-manager/$helper"
done
cmp /usr/bin/pam-manager /usr/lib/pam-manager/pam-manager-usb
dpkg-deb --fsys-tarfile "$new" | tar -xOf - ./usr/bin/pam-manager | cmp - /usr/bin/pam-manager
[[ $(/usr/bin/pam-manager --version) == "pam-manager $(sed -e 's/~rc/-rc./' -e 's/-1$//' <<<"$version")" ]]
for command in status users access services modules usb; do
  runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color "$command" > "$tmp/$command"
  [[ -s "$tmp/$command" ]]
done
grep -qi "$(. /etc/os-release; printf '%s' "$ID")" "$tmp/status"
for service in common-auth common-account common-session sshd sudo; do
  runuser -u nobody -- /usr/bin/pam-manager --lang en service "$service" > "$tmp/service"
  grep -q "$service" "$tmp/service"
done
grep -q pam_unix.so "$tmp/modules"
# Inspect a real display manager PAM file from the distribution without installing
# or starting its graphical stack.
(
  cd "$tmp"
  apt-get download lightdm
  dpkg-deb -x ./lightdm_*.deb "$tmp/display"
)
install -m644 /etc/passwd /etc/group "$tmp/display/etc/"
install -m644 /etc/pam.d/common-* "$tmp/display/etc/pam.d/"
multiarch=/usr/lib/x86_64-linux-gnu
install -d "$tmp/display$multiarch"
cp -a "$multiarch/security" "$tmp/display$multiarch/"
runuser -u nobody -- /usr/bin/pam-manager --root "$tmp/display" --lang en service lightdm > "$tmp/lightdm"
grep -q lightdm "$tmp/lightdm"
printf '0\n' | runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color > "$tmp/main"
if grep -q 'Manage PAM' "$tmp/main"; then
  keys='5\n0\n4\n2\n0\n0\n6\n6\n0\n0\n0\n'
else
  keys='8\nb\n9\nb\n5\n4\nb\nb\nq\n'
fi
printf '%b' "$keys" |
  runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color > "$tmp/menu"
grep -q 'Live events' "$tmp/menu"
grep -q 'USB tokens' "$tmp/menu"
grep -q 'Manage PAM policy' "$tmp/menu"
runuser -u nobody -- /usr/bin/pam-manager --lang en rules validate /usr/share/doc/pam-manager/examples/rules.toml
runuser -u nobody -- /usr/bin/pam-manager --lang en --no-color events --json > "$tmp/events"
grep -q '"events":' "$tmp/events"
install -d -m0700 -o nobody "$tmp/inbox"
printf '%s' '{"rule_id":"package-smoke","event_type":"authentication_success","result":"success"}' |
  runuser -u nobody -- env XDG_STATE_HOME="$tmp/inbox" /usr/bin/pam-manager notify receive |
  grep -x received
grep -q '"rule_id":"package-smoke"' "$tmp/inbox/pam-manager/notifications.jsonl"
# Installing the package does not create an isolated PAM service.
probe_status=0
/usr/lib/pam-manager/pam-manager-pam-probe nobody || probe_status=$?
[[ $probe_status == 2 ]]
install -m600 /usr/share/doc/pam-manager/examples/pam-manager-test-policy.toml "$policy_dir/test.toml"
/usr/bin/pam-manager --lang en pam plan --policy "$policy_dir/test.toml" --json > "$tmp/plan"
grep -q '/usr/lib/pam-manager/pam-manager-usb' "$tmp/plan"
[[ ! -e /etc/pam.d/pam-manager-test ]]
for attempt in 1 2 3; do
  if runuser -u nobody -- /usr/bin/pam-manager --lang en update > "$tmp/update" 2>&1; then
    break
  fi
  cat "$tmp/update"
  if ! grep -Fq 'GitHub HTTPS request failed' "$tmp/update" || [[ $attempt == 3 ]]; then
    exit 1
  fi
  sleep "$((attempt * 2))"
done
cat "$tmp/update"
grep -q 'Installed via: apt/dpkg' "$tmp/update"
snapshot | cmp - "$tmp/before"
apt-get install -y --reinstall --no-install-recommends "$new"
snapshot | cmp - "$tmp/before"
apt-get purge -y pam-manager
[[ ! -e /usr/bin/pam-manager && ! -e /usr/lib/pam-manager/pam-manager-usb ]]
[[ ! -e /usr/lib/pam-manager/pam-manager-pam-probe ]]
snapshot | cmp - "$tmp/before"
echo 'Install, upgrade, reinstall and purge verified. Security files and user data retained.'
