#!/usr/bin/env bash
# Test an HTTP snapshot and a corrupted copy in isolated clients before deployment.
set -euo pipefail
[[ $# == 2 || $# == 4 ]]
site=$(realpath "$1")
root=$(cd "$(dirname "$0")/../.." && pwd)
case "$2" in v[0-9]*-rc.[0-9]*) ;; *) exit 2;; esac
web=$(mktemp -d)
pid=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid"; fi
  rm -rf -- "$web"
}
trap cleanup EXIT
cp -a "$site" "$web/new"
if [[ $# == 4 ]]; then
  cp -a "$(realpath "$3")" "$web/old"
fi
chmod 755 "$web"
ln -s new "$web/live"
mkdir "$web/bad"
cp -a "$site"/{apt,arch} "$web/bad/"
printf '\ncorrupted\n' > "$web/bad/apt/dists/preview/InRelease"
printf 'corrupted\n' > "$web/bad/arch/x86_64/pam-manager.db.sig"
python3 -m http.server 17342 --bind 127.0.0.1 --directory "$web" > "$web/server.log" 2>&1 &
pid=$!
for _ in {1..15}; do
  if curl -fsS http://127.0.0.1:17342/live/version.txt >/dev/null; then break; fi
  sleep 1
done
run() {
  local start=$tag next=
  if [[ -d $web/old ]]; then
    ln -snf old "$web/live"
    start=$old_tag
    next=$tag
  fi
  docker run --rm --platform linux/amd64 --network host \
    -e PAM_MANAGER_DISPOSABLE_REPO_TEST=1 -e CHECK_BAD_SIGNATURE=1 -e "NEXT_REPO_TAG=$next" \
    --mount "type=bind,src=$web,dst=/snapshots" \
    --mount "type=bind,src=$root/packaging/keys,dst=/checks,readonly" \
    --mount "type=bind,src=$root/scripts/repos/test-client.sh,dst=/verify.sh,readonly" \
    "$1" bash /verify.sh "$2" http://127.0.0.1:17342/live "$start"
}
tag=$2
old_tag=${4:-}
run docker.io/kalilinux/kali-rolling apt
run docker.io/library/debian:trixie-slim apt
run "$ARCH_IMAGE" arch
