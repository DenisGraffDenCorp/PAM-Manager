#!/usr/bin/env bash
# Use inside disposable Linux containers only. Keys in /checks come from checkout.
set -euo pipefail
[[ ${PAM_MANAGER_DISPOSABLE_REPO_TEST:-} == 1 && $EUID == 0 && $# == 3 ]]
platform=$1
url=$2
tag=$3
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-rc\.[0-9]+)?$ ]]
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
if [[ ${PUBLIC_REPO_TEST:-} == 1 ]]; then
  [[ $url == https://denisgraffdencorp.github.io/PAM-Manager && -d /baseline && $tag != v0.2.0 ]]
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export XDG_CONFIG_HOME="$tmp/config" XDG_STATE_HOME="$tmp/state"
mkdir -p "$XDG_CONFIG_HOME/pam-manager" "$XDG_STATE_HOME/pam-manager"
printf 'language=en\n' > "$XDG_CONFIG_HOME/pam-manager/config"
printf 'preserve this\n' > "$XDG_STATE_HOME/pam-manager/marker"
snapshot() {
  local path digest
  for path in /etc/pam.d /etc/ssh /etc/sudoers /etc/sudoers.d /etc/passwd /etc/group \
    /etc/shadow /etc/gshadow /etc/pam-manager /var/lib/pam-manager \
    "$XDG_CONFIG_HOME" "$XDG_STATE_HOME"; do
    if [[ -e $path ]]; then
      digest=$(tar --format=gnu --sort=name -cf - -C / "${path#/}" | sha256sum)
      printf '%s %s\n' "${digest%% *}" "$path"
    else
      printf 'absent %s\n' "$path"
    fi
  done
}
app() {
  [[ $(/usr/bin/pam-manager --version) == "pam-manager ${1#v}" ]]
  /usr/bin/pam-manager --lang en status > "$tmp/status"
  grep -q 'Status' "$tmp/status"
  [[ $1 != v0.2.0 ]] || return 0
  printf '0\n' | /usr/bin/pam-manager --lang en --no-color > "$tmp/main"
  if grep -q 'Manage PAM' "$tmp/main"; then
    printf '5\n0\n0\n'
  else
    printf '8\nb\nq\n'
  fi | /usr/bin/pam-manager --lang en --no-color > "$tmp/menu"
  grep -q 'Live events' "$tmp/menu"
}
expected_failure() {
  local output=$1 pattern=$2
  shift 2
  if "$@" > "$output" 2>&1; then
    echo "Expected failure from $1" >&2; exit 1
  fi
  grep -Eiq "$pattern" "$output" || { cat "$output" >&2; exit 1; }
}
switch_snapshot() {
  [[ $url == http://127.0.0.1:17342/live && -L /snapshots/live ]]
  ln -s new /snapshots/next
  mv -Tf /snapshots/next /snapshots/live
}

case "$platform" in
  apt)
    apt-get -q update
    # Bring system packages up to date before comparing security files.
    # apt-get upgrade can also upgrade unrelated packages from system sources.
    apt-get -qy full-upgrade
    apt-get -qy --no-install-recommends install ca-certificates curl gnupg libpam-modules
    install -d -m755 /etc/apt/keyrings
    curl -fsSL "$url/keys/apt.asc" -o /etc/apt/keyrings/pam-manager.asc
    cmp /etc/apt/keyrings/pam-manager.asc /checks/apt.asc
    cat > /etc/apt/sources.list.d/pam-manager.sources <<EOF
Types: deb
URIs: $url/apt
Suites: preview
Components: main
Architectures: amd64
Signed-By: /etc/apt/keyrings/pam-manager.asc
EOF
    origin=${url#*://}
    origin=${origin%%[:/]*}
    cat > /etc/apt/preferences.d/pam-manager <<EOF
Package: pam-manager
Pin: origin "$origin"
Pin-Priority: 500

Package: *
Pin: origin "$origin"
Pin-Priority: -1
EOF
    apt-get -q update -o APT::Update::Error-Mode=any
    snapshot > "$tmp/before"
    if [[ ${PUBLIC_REPO_TEST:-} == 1 ]]; then
      apt-get -qy --no-install-recommends install /baseline/*.deb
      app v0.2.0
      apt-get -qy upgrade
    else
      apt-get -qy --no-install-recommends install pam-manager
    fi
    app "$tag"
    if [[ -n ${NEXT_REPO_TAG:-} ]]; then
      switch_snapshot
      apt-get -q update -o APT::Update::Error-Mode=any
      apt-get -qy upgrade
      app "$NEXT_REPO_TAG"
    fi
    apt-get -q update -o APT::Update::Error-Mode=any
    apt-get -qs upgrade > "$tmp/upgrade"
    ! grep -q '^Inst pam-manager ' "$tmp/upgrade"
    expected_failure "$tmp/arch" 'unable to locate|no installation candidate' apt-get -s install pam-manager:arm64
    apt-get -qy purge pam-manager
    [[ ! -e /usr/bin/pam-manager ]]
    snapshot > "$tmp/after"
    diff -u "$tmp/before" "$tmp/after"
    if [[ ${PUBLIC_REPO_TEST:-} == 1 ]]; then
      apt-get -qy --no-install-recommends install pam-manager
      app "$tag"
      apt-get -qy purge pam-manager
      printf 'Public APT install and upgrade passed for %s\n' "$tag"
      exit 0
    fi
    sed -i "s|^URIs: .*|URIs: ${url%/live}/missing/apt|" /etc/apt/sources.list.d/pam-manager.sources
    expected_failure "$tmp/network" '404|does not have a Release|no longer has a Release' apt-get -q update -o APT::Update::Error-Mode=any
    if [[ ${CHECK_BAD_SIGNATURE:-} == 1 ]]; then
      sed -i "s|^URIs: .*|URIs: ${url%/live}/bad/apt|" /etc/apt/sources.list.d/pam-manager.sources
      expected_failure "$tmp/sig" 'signature|does not verify|not signed|clearsigned|NOSPLIT' apt-get -q update -o APT::Update::Error-Mode=any
    fi
    ;;
  arch)
    pacman -Syu --noconfirm --needed ca-certificates curl pam
    pacman-key --init
    curl -fsSL "$url/keys/arch.asc" -o "$tmp/arch.asc"
    cmp "$tmp/arch.asc" /checks/arch.asc
    pacman-key --add "$tmp/arch.asc"
    pacman-key --lsign-key "$(cat /checks/arch.fingerprint)"
    cat >> /etc/pacman.conf <<EOF

[pam-manager]
SigLevel = Required TrustedOnly
Server = $url/arch/\$arch
EOF
    pacman -Sy --noconfirm
    snapshot > "$tmp/before"
    if [[ ${PUBLIC_REPO_TEST:-} == 1 ]]; then
      pacman -U --noconfirm /baseline/*.pkg.tar.zst
      app v0.2.0
      pacman -Syu --noconfirm
    else
      pacman -S --noconfirm pam-manager
    fi
    app "$tag"
    if [[ -n ${NEXT_REPO_TAG:-} ]]; then
      switch_snapshot
      pacman -Syu --noconfirm
      app "$NEXT_REPO_TAG"
    fi
    pacman -Syu --noconfirm
    [[ -z $(pacman -Qu pam-manager) ]]
    pacman -R --noconfirm pam-manager
    [[ ! -e /usr/bin/pam-manager ]]
    snapshot > "$tmp/after"
    diff -u "$tmp/before" "$tmp/after"
    if [[ ${PUBLIC_REPO_TEST:-} == 1 ]]; then
      pacman -S --noconfirm pam-manager
      app "$tag"
      pacman -R --noconfirm pam-manager
      printf 'Public Pacman install and upgrade passed for %s\n' "$tag"
      exit 0
    fi
    mkdir "$tmp/other-arch-db"
    cat > "$tmp/other-arch.conf" <<EOF
[options]
Architecture = aarch64

[pam-manager]
SigLevel = Required TrustedOnly
Server = $url/arch/\$arch
EOF
    expected_failure "$tmp/arch" '404|failed to synchronize' pacman --config "$tmp/other-arch.conf" \
      --dbpath "$tmp/other-arch-db" -Sy --noconfirm

    sed -i '\|^Server = .*\/arch/|d' /etc/pacman.conf
    printf 'Server = %s/missing/arch/$arch\n' "${url%/live}" >> /etc/pacman.conf
    expected_failure "$tmp/network" '404|failed to synchronize' pacman -Syy --noconfirm
    if [[ ${CHECK_BAD_SIGNATURE:-} == 1 ]]; then
      sed -i '\|^Server = .*\/arch/|d' /etc/pacman.conf
      printf 'Server = %s/bad/arch/$arch\n' "${url%/live}" >> /etc/pacman.conf
      rm -f /var/lib/pacman/sync/pam-manager.db /var/lib/pacman/sync/pam-manager.db.sig
      expected_failure "$tmp/sig" 'invalid|signature|corrupted' pacman -Syy --noconfirm
    fi
    ;;
  *) exit 2 ;;
esac
printf '%s package manager tests passed for %s\n' "$platform" "$tag"
