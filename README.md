# PAM Manager v0.2

PAM Manager развивается как **административный инструмент управления
пользователями и способами аутентификации Linux через PAM**. Текущая v0.2
работает только для чтения: она показывает учётные записи, доказуемые точки
входа и проверки, техническую PAM-конфигурацию и USB-накопители, пригодные для
будущей привязки фактора.

Поддерживаемые системы:

- Arch Linux;
- Kali Linux и Debian-family.

Kali compatibility проверяется отдельной fixture и CI-контейнером. Полный
smoke test на реальном Kali laptop выполняется отдельно. Обычный просмотр не
требует root.

## Интерфейс

```text
PAM Manager v0.2
────────────────────────────────────────

  1  Статус
  2  Пользователи
  3  Способы входа
  4  USB-устройства
  5  PAM
  6  Язык
  7  Обновление
  0  Выход
```

Русский язык используется по умолчанию; English выбирается через меню или
`--lang en`. Во вложенных списках пустой Enter и `b`/`B` возвращают на один
уровень; в главном меню пустой Enter ничего не закрывает. `q`/`Q` и `0`
завершают программу.
Экран очищается только в настоящем TTY, перенаправленный вывод не содержит
управляющих последовательностей очистки.

## Что показывает v0.2

- обычные пользовательские учётные записи в основном списке; system/service
  accounts доступны вторичным действием или `users --all`;
- карточку пользователя с UID, группами, Home, Shell и доказуемыми способами
  входа;
- точки входа `sddm`, `lightdm`, `lightdm-autologin`, `gdm-password`,
  `gdm-autologin`, `login`, `sudo`, `sshd`, только если соответствующий файл
  существует в `/etc/pam.d`;
- проверки паролем, `pam_device.so`, `pam_phone.so` и отдельное обозначение
  дополнительных PAM-условий;
- `И` только для простой последовательности `required`/`requisite`; extended,
  `optional` и `sufficient` не сводятся к ложному AND/OR и обозначаются как
  сложная PAM-схема;
- полный технический список PAM-модулей и компактно агрегированные замечания;
- primary PAM service configurations без backup/editor/package artifacts;
- только физические USB Mass Storage устройства, связанные с block device через
  sysfs parent relationship;
- `/dev/...`, размер, USB Serial, VID:PID, USB version/speed, vendor/model,
  partitions, filesystem UUID и PARTUUID;

PAM Manager не является `lsusb`, `lsblk`, forensic-инструментом или каталогом
оборудования. Микрофоны, HID, hubs, network и прочие USB-объекты не входят в
обычный продуктовый список.

## Использование

```bash
pam-manager
pam-manager status
pam-manager users
pam-manager users --all
pam-manager access
pam-manager modules
pam-manager module pam_unix.so
pam-manager services
pam-manager service login
pam-manager usb
pam-manager device usb:2-9.1
pam-manager update
pam-manager events
pam-manager events --user pamtest --service sshd --since '-1h' --limit 50
pam-manager events --failed --json
pam-manager --lang en status
```

Совместимые aliases: `overview`, `sign-in`, `configurations`, `devices`.

`events` читает существующий systemd journal: PAM authentication/session и SSH
events, фильтры user/service/result/time, JSON для будущего GUI. Команда не
вызывает sudo и не меняет права. Ограничения чтения, семантика результатов и
permissions описаны в [docs/EVENTS.md](docs/EVENTS.md).
Разработка с Windows и проверки в VirtualBox:
[docs/WINDOWS-VM.md](docs/WINDOWS-VM.md).

### Alternative root

```bash
cargo run -- --root tests/testroot status
cargo run -- --root /mnt/system modules
```

`--root` применяется к `/etc/passwd`, `/etc/group`, `/etc/login.defs`,
`/etc/shells`, `/etc/pam.d`, module configuration paths и sysfs fixture tree.
Package ownership для alternative root остаётся `Unknown`.

## Read-only boundary

Анализатор не изменяет PAM, accounts, packages, module binaries, security files,
devices, partitions или filesystem metadata. Он не монтирует носители и не
читает их содержимое. Разрешены filesystem/sysfs reads, read-only ownership
queries и enrichment через `udevadm info` и `blkid`.

Единственная обычная запись приложения — собственная настройка языка в
`$XDG_CONFIG_HOME/pam-manager/config` (fallback `~/.config/pam-manager/config`).
Отдельный `install.sh` устанавливает только PAM Manager и не меняет PAM.

## Установка

Из локального checkout на Arch, Kali или Debian:

```bash
./install.sh
./install.sh --yes
./install.sh --lang en
```

Installer определяет систему через `/etc/os-release` и выполняет
`cargo install --path . --locked --force`. Если не хватает `cargo`, `rustc` или
нужного для remote mode `git`, он показывает точный список пакетов и спрашивает
разрешение перед `sudo pacman` либо `sudo apt-get`. `--yes` разрешает установку
этих известных dependencies для non-interactive запуска. Installer никогда не
устанавливает PAM-модули и не изменяет `/etc/pam.d`.

Binary устанавливается в Cargo bin directory (обычно `~/.cargo/bin`). Для bash
и zsh installer может один раз добавить этот каталог в `~/.bashrc` или
`~/.zshrc`, не дублируя строку.

Первичная установка с canonical GitHub repository на Arch, Kali или Debian:

```bash
curl -fsSL https://raw.githubusercontent.com/DenisGraffDenCorp/PAM-Manager/master/install.sh | bash -s -- --yes
```

`--yes` разрешает installer установить только отсутствующие build dependencies.
Без автоматической установки dependencies:

```bash
git clone https://github.com/DenisGraffDenCorp/PAM-Manager.git
cd PAM-Manager
./install.sh
```

Ручной вариант:

```bash
cargo install --path .
pam-manager --version
```

## Обновление

Явное обновление доступно через `7  Обновление` или:

```bash
pam-manager update
```

Updater берёт trusted URL
`https://github.com/DenisGraffDenCorp/PAM-Manager` из Cargo package metadata и запускает
`cargo install --git URL --locked --force` без `sh -c`, root и изменения
developer checkout. Ошибка сети или сборки сохраняет текущий binary.

## PAM semantics

PAM application выбирает service name, а Linux-PAM читает
`/etc/pam.d/<service>`. Core сохраняет management group, control, module,
arguments, direct include/substack и leading `-`. `Referenced` означает прямую
ссылку в прочитанной конфигурации, а не доказанное runtime execution.

`pam_device.so` и `pam_phone.so` анализируются по их фактической config-модели.
Оба сопоставляют PAM user со строками `user VID PID serial`. Для
`pam_phone.so` учитывается `allow_unlisted`. Нечитаемый config не превращается в
подтверждённую пользовательскую привязку.

## Разработка

```bash
cargo fmt --check
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
bash -n install.sh
git diff --check
```

Tests используют alternative root, fake package ownership и synthetic sysfs;
они не зависят от текущего Arch host. Архитектура описана в
[ARCHITECTURE.md](ARCHITECTURE.md), product roadmap — в
[docs/PRODUCT.md](docs/PRODUCT.md), provenance — в
[docs/SOURCES.md](docs/SOURCES.md).

GitHub Actions содержит обычный Linux job и job в официальном
`kalilinux/kali-rolling`. Kali CI проверяет build, parser, paths и fixture
behavior, но не заменяет запуск на реальном laptop.

### Smoke test на Kali laptop

После установки:

```bash
pam-manager --version
pam-manager status
pam-manager users
pam-manager access
pam-manager usb
pam-manager modules
pam-manager services
```

В интерактивном UI следует проверить фактический `lightdm`, `gdm-password` или
другой найденный display-manager service, `common-auth`, `common-account`,
`common-password`, `common-session`, Debian multiarch PAM module paths и package
ownership через `dpkg-query`.

## Намеренные ограничения

Read-only views не меняют пароль, username, groups, account state или security config;
отдельные explicit USB и isolated policy commands описаны ниже. Не поддерживаются
phone/MTP/ADB, FIDO2, YubiKey, smart card,
Bluetooth authentication, GUI, daemon, telemetry или AD. Изменения реальных login
services остаются roadmap.

## Live Events, Rules и SSH notifications

`pam-manager events --follow` показывает новые события; `--json` использует JSONL.
`pam-manager rules validate PATH` проверяет TOML без выполнения Actions.
`pam-manager monitor [--rules PATH]` применяет правила в foreground, сохраняет cursor
и отправляет уведомления по SSH. `pam-manager notify receive` принимает JSON в stdin
и сохраняет его в приватном пользовательском state. В этом режиме приложение
выполняет явные Actions и пишет собственный state; PAM/sudoers остаются read-only.

Конфигурация, receiver, ключи, доставка и восстановление:
[docs/LIVE-EVENTS.md](docs/LIVE-EVENTS.md). Пример с условными путями, без ключей:
[examples/rules.toml](examples/rules.toml).

## USB factor: isolated PAM test

USB token enrollment/verification/list/revoke и отдельный `pam-manager-test` service
описаны в [docs/USB-AUTH.md](docs/USB-AUTH.md). Реальные sshd/sudo/login paths
остаются без USB requirement. Токен содержит random bearer secret; serial/UUID
не являются authentication secret. Physical USB passthrough ещё не проверен.

## PAM policy transactions — TEST SERVICE ONLY

Явные `pam plan/apply/transactions/recovery/rollback` поддерживают только
`pam-manager-test`. Apply требует root, immutable preview hashes, verified backup,
atomic replacement и real PAM self-test; failure вызывает rollback. `sshd`, `sudo`,
`login`, `su`, common-* и display managers запрещены. Формат, команды, recovery и
ограничения: [docs/PAM-POLICY.md](docs/PAM-POLICY.md).
