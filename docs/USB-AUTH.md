# USB token factor — isolated PAM milestone

Реализован bearer-secret token factor с обязательным токеном для отдельного
`pam-manager-test` PAM service. Существующие sshd/sudo/login/su/display-manager
paths не подключаются и не изменяются. Helper намеренно принимает только
PAM_SERVICE=pam-manager-test и PAM_TYPE=auth; production login integration ещё нет.

## Token и trusted policy

Mounted medium содержит `pam-manager/token.toml` (version=1, id — 16 random bytes
в 32 lowercase hex символах) и `pam-manager/token.key` (32 random binary bytes).
Metadata не содержит secret. Directory 0700, files 0600, root-owned, one link.
В этой первой версии нужны Linux filesystem permissions; FAT/exFAT без безопасных
owner/mode настроек не поддерживаются. ID, serial, label, UUID и /dev/sdX сами
по себе никогда не дают authentication success.

Local `/etc/pam-manager/usb.toml` version=1 содержит registrations: id, user,
path, verifier, revoked, test_medium. Directory root:root 0700, policy и lock
root:root 0600. Не используются HOME/XDG/environment-selected policy paths.
Config хранит только SHA-256(`pam-manager-usb-v1\0` || id || 256-bit random secret),
не plaintext secret. Randomness — OS `getrandom`; SHA-256 — RustCrypto `sha2`;
comparison fixed-size digests — `subtle::ConstantTimeEq`; in-memory Token secret
хранится в Zeroizing, Debug redacted. High-entropy secret не является password:
password KDF здесь не нужен. Policy содержит максимум 128 registrations, 64 KiB.

`TokenProvider` отделяет validation от Linux filesystem discovery. Fixture provider
используется в tests. Linux provider принимает только explicit mount point внутри
/mnt, /media или /run/media, проверяет bounded mountinfo и device identity, USB
ancestor и removable sysfs evidence. Protected `test_medium=true` допускает только
mounted ext4 /dev/loopN для disposable VM. Никаких automatic mounts/device formatting
в application нет. Real USB использует тот же token format.

## CLI — explicit root operations

```sh
pam-manager usb enroll --path /mnt/my-usb --user pamtest
pam-manager usb verify --path /mnt/my-usb --user pamtest
pam-manager usb list
pam-manager usb revoke TOKEN_ID
# Только virtual integration, не physical USB proof:
pam-manager usb enroll --path /mnt/pam-manager-usb-test --user pamtest --test-medium
```

Администратор заранее монтирует выбранный medium с безопасными permissions.
Enroll требует существующего local Linux user, creates random ID/secret, записывает
token и atomic root verifier policy под lock, выводит только ID. Existing token
directory не перезаписывается. Если write прерван до local registration, токен
остаётся unregistered и authentication fail-closed. Для повторного enrollment
нужен другой medium или явный admin cleanup старого token directory.
Verify: 0 только для valid registered non-revoked token данного user, иначе nonzero.
List выводит ID/user/status; не secret и не verifier. Revoke меняет только local
policy атомарно: USB secret не удаляется, но перестаёт работать. Нет success cache.
`pam-manager usb` без subcommand сохраняет прежний USB device inventory.

## PAM helper

Выбран installed `pam_exec.so`: executable запускается напрямую, без shell script,
без native PAM ABI/unsafe .so. Man page в Debian VM проверена: pam_exec экспортирует
PAM_USER/PAM_SERVICE/PAM_TYPE и предупреждает о controlled environment; seteuid
использует effective UID вызывающего client. expose_authtok не используется.

Helper принадлежит root, имеет mode 0755 и не использует setuid bit.
Arch-пакет устанавливает `/usr/lib/pam-manager/pam-manager-usb`, а тестовая VM
использует `/usr/local/libexec/pam-manager-usb`. Установка пакета оставляет PAM
без изменений. Policy preview показывает путь helper для текущей сборки.
Это отдельная копия PAM Manager executable, entry `auth usb`. Она bypass-ит CLI
preferences, не читает stdin, не получает password, не запускает subprocesses,
не использует PATH/HOME/XDG. Reads allowlisted PAM_USER/PAM_SERVICE/PAM_TYPE только
как metadata, никогда как paths/commands. Invalid environment/root/config/token
ошибки возвращают exit 1; success — exit 0. Watchdog завершает process с failure
через 4 секунды; regular-file reads bounded, FIFO/device/symlink отвергаются.
Kernel uninterruptible I/O, как обычно в Linux, может задержать фактический reap
даже после завершения watchdog; обычные test cases существенно быстрее timeout.

Для PAM executable обязательно используется static-pie ELF, чтобы PAM-controlled
LD_PRELOAD/LD_LIBRARY_PATH не подменили dynamic loader code до входа в helper.
Build на данной Debian VM:

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --locked --release --target x86_64-unknown-linux-gnu
file target/x86_64-unknown-linux-gnu/release/pam-manager
```

Перед installation проверяется static linkage. CLI/receiver могут использовать
обычный build; VM test устанавливает static copy обоим. `auth usb` в non-root
process отказывает; тестовый client запускается администратором. Этот milestone
не устанавливает setuid helper или universal privileged service.

Единственный новый PAM file, root:root 0644:

```pam
auth required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb auth usb
```

Никаких include из common-auth/system-auth, password prompts, password bypass
для реальных service paths. Test-only пример: [pam-manager-test.pam](../examples/pam-manager-test.pam).

```sh
pamtester pam-manager-test pamtest authenticate
```

Семантика service: USB-only required factor для isolated authenticate. Это ещё
не password+USB MFA composition; account/session policy реального login не заменяется.

## Events → Rules → SSH

После реальной verification helper пишет structured Audit в native journald socket:
version, user, service, success, token_id, reason. Нет raw token/secret/verifier.
Journal parser принимает identifier pam-manager-usb при trusted `_UID=0`.
`_EXE` должен совпадать с одним из двух установочных путей helper выше.
Timestamp берётся из journal. Неподтверждённый
origin игнорируется; root остаётся доверенной частью системы и может подделать logs.
Helper сохраняет process identity ещё 50 ms для journald metadata collection.
Socket submission не является гарантией fsync journald: audit persistence следует
обычной journal retention/durability semantics. При ошибке socket helper fail-closed.

EventType: UsbAuthenticationSuccess / UsbAuthenticationFailure; fields username,
service, timestamp, result, token_id, reason. Reasons: valid, token_missing,
token_invalid, token_not_registered, token_user_mismatch, token_revoked,
configuration_invalid. Invalid PAM metadata отвергается до использования в Event.
Notification добавляет optional token_id/reason, сохраняет прежние allowlisted
fields. Старый receiver с deny_unknown_fields нужно обновить вместе с sender.

Rule пример: [usb-rules.toml](../examples/usb-rules.toml). Это explicit test config;
никаких default production Rules не добавляется. Monitor получает USB Event из
journal, matcher применяет критерии, SSH Action передаёт JSON stdin в pamadmin.
Действуют прежние [at-least-once ограничения](LIVE-EVENTS.md).

## Security и ограничения

Paths открываются descriptor-relative NOFOLLOW, regular/private/owned/one-link
files проверяются перед чтением, read sizes capped. Medium presence/device
проверяется до и после чтения, записи policy atomic+fsync под exclusive lock.
Другой user не меняет system policy. Normal unmount блокируется открытыми handles;
следующий новый helper после remove/unmount не использует прошлый success.
Root способен изменить medium/policy/process: это trusted administrator boundary.

Обычный flash bearer secret копируется при наличии read access к файлу или raw
medium. Clone/replay того же ID+secret будет принят на зарегистрированном medium
path, пока local policy не revoked. Это не hardware security key, не challenge-
response и не защита от malware, прочитавшего secret. NOFOLLOW/permissions защищают
локальное чтение; не доказывают неклонируемость removable hardware. Protected loop
image в VM находится в /var/lib/pam-manager-test (root-only), а не home user.

Physical USB passthrough отдельно не проверен. VM image mount/unmount проверяет
реальную PAM/helper/crypto/event/action цепочку и absence без physical USB proof.

## Повторение integration

На existing disposable Windows/VM setup, после sync/build static helper:

```powershell
& "$env:USERPROFILE\Documents\PAM-Manager-Test-Setup\ssh-bootstrap-venv\Scripts\python.exe" scripts/vm/Verify-Usb.py
```

Script устанавливает Debian pamtester, фиксированный helper/receiver, creates only
pam-manager-test, explicit loop image, root verifier и test Rules. Он сохраняет
before/after security hashes вне repository и сравнивает original bytes. Actual
token secret не покидает VM. При повторении script явно re-enables только свой
test token для тестов, затем снова revoke-ит; это не production unrevocation CLI.
Не запускать этот test setup на production machine.
