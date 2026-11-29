# Live Events, Rules и SSH notifications

Этот milestone добавляет foreground наблюдение и явные Actions. Он не меняет PAM,
sudoers, groups или SSH authentication policy. Никакой daemon не устанавливается.

## Команды

```sh
pam-manager events --follow
pam-manager events --follow --json --service sudo
pam-manager events --follow --user pamtest --success --limit 3
pam-manager rules validate /absolute/path/rules.toml
pam-manager monitor --rules /absolute/path/rules.toml
pam-manager monitor
pam-manager notify receive < notification.json
```

`events --follow` сначала фиксирует конец доступного journal, затем выводит только
новые нормализованные Events. Это независимая сессия без сохранённого monitor cursor.
`--since` вместе с `--follow` отклоняется: историю читают отдельным `events --since`.
Фильтры exact user/service/result действуют до вывода. Без явного `--limit` follow
не ограничен; явный limit завершает его после N подходящих событий. JSON — один
Event на строку, human output — одна строка на событие. Диагностика идёт в stderr.
SIGINT (Ctrl+C) и SIGTERM завершают ожидание; текущий Action может завершаться до
15 секунд, journal query — до 10 секунд. Live требует полного доступа к journal;
partial access диагностируется как ошибка. Приложение не повышает привилегии.
В disposable VM проверка использовала внешний `sudo`, не изменение journal groups.

## Config и exact matching

Default: `$XDG_CONFIG_HOME/pam-manager/rules.toml`, fallback
`$HOME/.config/pam-manager/rules.toml`. `--rules PATH` задаёт другой файл.
Относительный explicit path допустим; XDG roots должны быть абсолютными.
Config ограничен 256 KiB, должен быть regular file без group/world write; symlinks
в пути и `..` запрещены. Приложение не создаёт default rules автоматически.

Смотрите [полный пример](../examples/rules.toml). `enabled` обязателен. Правило
содержит непустой уникальный `id`, необязательный `[rules.match]` и непустой список
`[[rules.actions]]`. Критерии `user`, `service`, `event_type`, `result`,
`remote_host` сравниваются буквально; отсутствующий критерий — wildcard. Unknown
event fields не совпадают с указанным строковым критерием. Regex отсутствует.
Допустимые event types: `authentication_attempt`, `authentication_failure`,
`authentication_success`, `session_opened`, `session_closed`, `unknown`,
`usb_authentication_success`, `usb_authentication_failure`. Results: `success`, `failure`,
`unknown`. Actions: `type="console"` или `type="ssh", target="NAME"`.
Disabled правила валидируются, но не выполняются. Неизвестные поля/types, duplicate
id и missing target отклоняются с контекстом rule/target и поля. Validation не
запускает Actions, не подключается по SSH и не требует существования key files.

## Cursor и доставка

State: `$XDG_STATE_HOME/pam-manager/`, fallback `$HOME/.local/state/pam-manager/`.
Monitor использует `journal.cursor` и `monitor.lock`. Каталог mode 0700, файлы
0600, принадлежат текущему UID. Один monitor на state directory; второй получает
ошибку lock. Одному cursor соответствует одна цепочка Rules: изменение Rules
не переигрывает уже подтверждённые Events. Для независимых monitor используют
разные XDG_STATE_HOME.

Первый запуск без cursor фиксирует текущий конец journal и сохраняет его до
ожидания. Reads: `journalctl --after-cursor CURSOR --lines=+256 --output=json`.
Плюс в `+256` важен: берутся первые новые записи, не последние 256 backlog.
Full batch обрабатывается сразу, иначе ожидание 1 секунда с проверкой stop flag.
Не перечитываются последние 5000 записей. Временной фильтр не подменяет cursor.
Перед чтением проверяется точное существование cursor через `--cursor` и `+1`:
journalctl может иначе молча перейти к ближайшей записи после vacuum.

Event → matching Rules → Actions в порядке config → durable cursor commit.
Nonmatching/non-auth записи тоже подтверждаются. Action failure останавливает
monitor с nonzero и сообщением о неподтверждённой доставке; cursor остаётся перед
неудавшимся Event. Исправьте target/receiver и перезапустите с тем же state.
Неподтверждённое Event повторится, включая Actions, которые ранее успели завершиться.
Crash между успешным Action и cursor commit также допускает повтор. Это
at-least-once пока запись сохранена journal, не exactly-once.

Cursor заменяется через private create-new temporary file → fsync → rename →
fsync directory. Malformed cursor content/UTF-8 и cursor после vacuum диагностируются:
обработка продолжается с самого старого retained journal record. Возможны повторные
Actions и gap, если journal уже удалил данные. Symlink/неверный owner/mode/read I/O
не считаются обычным повреждением cursor: monitor останавливается. Journal rotation
без удаления записей сохраняет нормальное cursor resume. Malformed normalized
record с валидным envelope/cursor пропускается с диагностикой; невалидный JSON
envelope или отсутствующий cursor останавливает чтение без подтверждения.

## SSH и receiver

Target задаёт `host`, `port` 1..65535, `user`, absolute `identity_file`, absolute
`known_hosts_file`, optional `receiver_binary`. The Arch and Debian packages default to
`/usr/bin/pam-manager`; legacy source builds default to `/usr/local/bin/pam-manager`.
For mixed installations, set the absolute path of the executable on the receiver
explicitly.
Host/user принимают только ограниченные address/name символы, executable — safe
absolute path без shell metacharacters. Никакой пароль в config не используется.

На sender создайте отдельный key (`ssh-keygen -t ed25519`), разрешите его public
часть у receiver user. На receiver установите текущий binary в configured path.
Получите и сравните host key fingerprint через доверенный канал, затем запишите
его в target known_hosts; blind ssh-keyscan без проверки не подтверждает identity.
Private keys хранятся только вне repository с mode 0600. Receiver не требует sudo.
Для выделенного receiver key можно использовать authorized_keys `restrict` и
forced command `/usr/local/bin/pam-manager notify receive` (packaged build: `/usr/bin/pam-manager notify receive`); права и exact command
должны соответствовать установленному binary. Если receiver имеет иной path,
одновременно измените target и forced command.

Sender запускает `ssh` напрямую с argv, `-F /dev/null`, BatchMode, IdentitiesOnly,
IdentityAgent=none, StrictHostKeyChecking=yes, явным known_hosts, отключёнными
password/keyboard-interactive authentication и host key updates. Нет shell на
sender. На remote стороне OpenSSH выполняет только статическую validated команду
`ABSOLUTE_BINARY notify receive`; поля Event никогда в неё не вставляются.
JSON Notification передаётся только через stdin. SSH timeout 15 секунд,
stdout/stderr ограничены 16 KiB; timeout/overflow убивает и reap-ит process group.
Raw subprocess stderr не выводится в app diagnostics, чтобы не раскрывать секреты.
Success требует exit 0 и точного receiver ACK `received\n`.

Notification содержит rule_id, event_timestamp, username, service, event_type,
result, remote_host, source_machine. Optional отсутствующие поля — null/None;
source_machine читается из `/etc/hostname`. Raw MESSAGE, command, source_fields
и journal cursor не отправляются. JSON object ограничен 8 KiB; extra fields,
unknown enums, invalid UTF-8/JSON/required fields, control characters и несколько
objects отклоняются. Receiver сохраняет canonical JSONL в
`$XDG_STATE_HOME/pam-manager/notifications.jsonl` (тот же HOME fallback), mode 0600.
Private lock сериализует writes; при занятом lock receiver возвращает ошибку,
sender не подтверждает cursor. ACK выдаётся только после fsync файла и каталога.
Write failure пытается откатить partial append; crash может оставить incomplete
tail — следующий receive отклоняется до ремонта, не склеивает записи молча.
Log rotation и retention receiver пока выполняются владельцем вне приложения.

SSH notifier сам создаёт journal SSH events пользователя receiver. Ограничивайте
правило исходным user/service/event_type, чтобы не запускать цикл уведомлений о
собственных соединениях. Пример использует source user pamtest, receiver pamadmin.

## Проверки и следующий milestone

`tests/live.rs` использует mock process/journal boundary, synthetic Events и
temporary private state. Реальная SSH integration отдельно проверяет saved JSONL,
точное journal время, фильтры, clean restart, ошибку ключа/receiver и retry.
Все изменения исходников выполняются на Windows и синхронизируются в Debian VM;
Linux rustfmt получает stdin и возвращает форматированный source на Windows.
Тестовые ключи, пароли и runtime state не попадают в Git.

Повторение E2E на этом Windows/VM setup:

```powershell
& "$env:USERPROFILE\Documents\PAM-Manager-Test-Setup\ssh-bootstrap-venv\Scripts\python.exe" scripts/vm/Verify-Live.py
```

Это explicit disposable VM integration, не обычный CI: script использует уже
настроенный strict SSH alias/key, Paramiko и защищённый test sudo password file
в Windows setup directory. Он устанавливает текущий debug binary в VM,
создаёт pamadmin только при отсутствии, переиспользует отдельные VM keys,
генерирует реальные SSH/sudo Events и проверяет JSONL receiver. Private key
contents не копируются в source. Результаты пишутся вне repository в
`Documents/PAM-Manager-Test-Setup/live-e2e-evidence.json`.

Будущий USB producer может создавать typed `UsbAuthenticationSuccess` и передавать
Event matcher без изменений Actions. Сейчас этот вариант есть только в enum и
synthetic unit test; journal parser не выдаёт fake USB success. Реальную USB/PAM
интеграцию нужно проверять отдельным milestone внутри disposable VM. Изменение
sudo PAM policy требует отдельного preview/backup/apply/rollback проекта; здесь
оно не выполнялось.

USB producer реализован следующим milestone только для isolated pam-manager-test;
ранее описанный future status относится к Events milestone. Актуальная реализация:
[USB-AUTH.md](USB-AUTH.md).
