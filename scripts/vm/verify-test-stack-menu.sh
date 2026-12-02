#!/usr/bin/env bash
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted &&
   ${PAM_MANAGER_TEST_VM:-} == 1 && $# == 1 && $EUID != 0 ]]
binary=$(realpath "$1")
test_service=/etc/pam.d/pam-manager-test
local_service=/etc/pam.d/pam-manager-local-account
helper=/usr/lib/pam-manager/pam-manager-usb
probe=/usr/lib/pam-manager/pam-manager-pam-probe
[[ -x $binary && ! -e $test_service && ! -e $local_service && ! -e /etc/pam-manager && ! -e $helper && ! -e $probe ]]
sudo apt-get update
sudo apt-get install -y --no-install-recommends pamtester e2fsprogs libpam-modules libpam0g-dev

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
cc -O2 -Wall -Wextra -Werror packaging/pam-probe.c -lpam -o "$tmp/probe"
sudo install -D -m 755 "$tmp/probe" "$probe"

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

create=$(( $(cli services | wc -l) + 2 ))
printf '1\n%s\n1\n0\n0\n0\n0\n' "$create" | cli > "$tmp/local-preview"
grep -Fq 'This action requires root.' "$tmp/local-preview"
[[ ! -e $local_service ]]
printf '1\n%s\n1\nCANCEL\n0\n0\n0\n' "$create" | root_cli > "$tmp/local-cancel"
grep -Fq 'Action canceled.' "$tmp/local-cancel"
[[ ! -e $local_service ]]

# Под тем же именем может уже находиться конфигурация администратора.
printf '# externally managed\naccount required pam_deny.so\n' > "$tmp/foreign"
sudo install -m 644 "$tmp/foreign" "$local_service"
number=$(cli services | awk '$0 == "pam-manager-local-account" {print NR}')
printf '1\n%s\n0\n0\n0\n' "$number" | root_cli > "$tmp/local-foreign"
grep -Fq 'Changes are unavailable from this menu.' "$tmp/local-foreign"
policy=/etc/pam-manager/local-account-test.toml
printf 'service = "pam-manager-local-account"\nself_test_user = "nobody"\nlocal_account = "enabled"\n' > "$tmp/local-policy"
sudo install -m 600 "$tmp/local-policy" "$policy"
if root_cli pam plan --policy "$policy" > "$tmp/foreign-plan" 2>&1; then exit 1; fi
grep -Fq 'existing managed stack is not recognized' "$tmp/foreign-plan"
cmp "$tmp/foreign" "$local_service"
sudo rm "$local_service"

printf '1\n%s\n1\nAPPLY\n0\n0\n0\n0\n' "$create" | root_cli > "$tmp/local-created"
grep -Fq 'Transaction ' "$tmp/local-created"
enabled=$(sha256sum "$local_service")
sudo "$probe" --local-account nobody
if sudo "$probe" --local-account pampolicy-absent-fixture; then exit 1; else [[ $? == 1 ]]; fi
if sudo pamtester pam-manager-local-account nobody authenticate; then exit 1; fi

number=$(cli services | awk '$0 == "pam-manager-local-account" {print NR}')
root_cli pam transactions > "$tmp/transactions-before"
printf '1\n%s\n1\n1\n0\n0\n0\n0\n0\n' "$number" | root_cli > "$tmp/local-noop"
grep -Fq 'NO CHANGES' "$tmp/local-noop"
root_cli pam transactions > "$tmp/transactions-after"
cmp "$tmp/transactions-before" "$tmp/transactions-after"

printf '1\n%s\n1\n2\nAPPLY\n0\n0\n0\n0\n0\n' "$number" | root_cli > "$tmp/local-paused"
grep -Fq 'Transaction ' "$tmp/local-paused"
grep -Fxq 'account requisite pam_deny.so' "$local_service"
if sudo "$probe" --local-account nobody; then exit 1; else [[ $? == 1 ]]; fi

rollback_local() {
  printf '1\n%s\n1\n3\nROLLBACK\n0\n0\n0\n0\n0\n' "$number" | root_cli > "$tmp/local-restored"
  grep -Fq 'Done.' "$tmp/local-restored"
}
rollback_local
[[ $(sha256sum "$local_service") == "$enabled" ]]
sudo "$probe" --local-account nobody

printf 'service = "pam-manager-local-account"\nself_test_user = "nobody"\nlocal_account = "arbitrary"\n' > "$tmp/local-policy"
sudo install -m 600 "$tmp/local-policy" "$policy"
if root_cli pam plan --policy "$policy"; then exit 1; fi
[[ $(sha256sum "$local_service") == "$enabled" ]]
sed -i 's/"arbitrary"/"paused"/' "$tmp/local-policy"
sudo install -m 600 "$tmp/local-policy" "$policy"

apply_with_fault() {
  local plan
  plan=$(root_cli pam plan --policy "$policy" --json)
  root_cli pam apply --policy "$policy" --expect-hash "$(jq -r '.before.hash' <<< "$plan")" \
    --expect-plan "$(jq -r '.plan_hash' <<< "$plan")" --test-failpoint "$1"
}
if apply_with_fault post-check > "$tmp/post-check" 2>&1; then exit 1; fi
grep -Fq 'rolled_back' "$tmp/post-check"
[[ $(sha256sum "$local_service") == "$enabled" ]]
if apply_with_fault after-rename; then exit 1; else [[ $? == 86 ]]; fi
grep -Fxq 'account requisite pam_deny.so' "$local_service"
root_cli pam recovery | jq -e 'any(.[]; .[0].service == "pam-manager-local-account")'
rollback_local
[[ $(sha256sum "$local_service") == "$enabled" ]]
sudo "$probe" --local-account nobody
rollback_local
[[ ! -e $local_service ]]
if sudo "$probe" --local-account nobody; then exit 1; else [[ $? == 2 ]]; fi
snapshot > "$tmp/after-local"
cmp "$tmp/before" "$tmp/after-local"
echo 'Local account service passed: create, pause, repeat, invalid input, root denial, cancellation, automatic rollback, interrupted recovery and unchanged system PAM.'
