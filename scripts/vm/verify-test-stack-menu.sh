#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${PAM_MANAGER_TEST_VM:-} == 1 && $# == 1 && $EUID != 0 ]]
binary=$(realpath "$1")
test_service=/etc/pam.d/pam-manager-test
helper=/usr/local/libexec/pam-manager-usb
[[ -x $binary && ! -e $test_service && ! -e /etc/pam-manager && ! -e $helper ]]
sudo apt-get update
sudo apt-get install -y --no-install-recommends pamtester e2fsprogs libpam-modules

tmp=$(mktemp -d)
medium=$(sudo mktemp -d /mnt/pam-ui-test.XXXXXXXX)
mount_cleanup() {
  if mountpoint -q "$medium"; then sudo umount "$medium"; fi
}
trap mount_cleanup EXIT
truncate -s 32M "$tmp/medium.img"
mkfs.ext4 -q "$tmp/medium.img"
sudo mount -o loop,nodev,nosuid,noexec "$tmp/medium.img" "$medium"
sudo chmod 755 "$medium"
sudo install -D -m 755 "$binary" "$helper"

snapshot() {
  sudo find /etc/pam.d -maxdepth 1 -type f ! -name pam-manager-test -exec sha256sum {} + | sort
  sudo sha256sum /etc/sudoers
}
snapshot > "$tmp/before"

cli() {
  "$binary" --lang en --no-color "$@"
}
root_cli() {
  sudo "$binary" --lang en --no-color "$@"
}
user=$(id -un)
root_cli usb enroll --path "$medium" --user "$user" --test-medium
create=$(cli services | wc -l)
create=$((create + 1))

# Проверьте предпросмотр без прав записи, затем создание обязательного правила.
printf '1\n%s\n1\n1\n1\n%s\n0\n0\n0\n0\n' "$create" "$user" | cli > "$tmp/preview"
grep -Fq 'This action requires root.' "$tmp/preview"
[[ ! -e $test_service ]]
printf '1\n%s\n1\n1\n1\n%s\nAPPLY\n0\n0\n0\n0\n' "$create" "$user" | root_cli > "$tmp/created"
grep -Fq 'Transaction ' "$tmp/created"
grep -Fq 'auth required pam_exec.so seteuid ' "$test_service"

number=$(cli services | awk '$0 == "pam-manager-test" {print NR}')
[[ -n $number ]]
printf '1\n%s\n1\n1\n2\n2\n%s\nAPPLY\n0\n0\n0\n0\n0\n' "$number" "$user" | root_cli > "$tmp/changed"
grep -Fq 'Transaction ' "$tmp/changed"
grep -Fq 'auth requisite pam_exec.so seteuid quiet ' "$test_service"
sudo pamtester pam-manager-test "$user" authenticate
if sudo pamtester pam-manager-test pam-ui-unregistered authenticate; then exit 1; fi

# Два отката возвращают сначала прежний вариант, затем отсутствие тестового файла.
for _ in 1 2; do
  printf '1\n%s\n1\n2\nROLLBACK\n0\n0\n0\n0\n0\n' "$number" | root_cli > "$tmp/restored"
  grep -Fq 'Done.' "$tmp/restored"
done
[[ ! -e $test_service ]]
snapshot > "$tmp/after"
cmp "$tmp/before" "$tmp/after"
echo 'PAM stack menu: preview, root check, real PAM, both rollbacks and unchanged system PAM passed.'
