# PAM Manager

PAM Manager показывает конфигурации Linux PAM и применяет поддерживаемые
изменения через транзакции. В консоли доступны модули, локальные группы,
USB-носители, события, монитор правил и SSH-уведомления.

Поддерживаемые системы:

- Arch Linux;
- Kali Linux и Debian-family.

Kali compatibility проверяется отдельной fixture и CI-контейнером. Полный
smoke test на реальном Kali laptop выполняется отдельно. Обычный просмотр не
требует root.

## Интерфейс

Установленный `pam-manager` открывает GUI в графической сессии обычного
пользователя. `pam-manager --cli` всегда открывает консольное меню. На сервере
или без доступного дисплея команда `pam-manager` запускает консоль. В GUI
«Обновление» проверяет и устанавливает пакеты из того же подписанного
репозитория, после подтверждения через системный агент polkit.

```text
PAM Manager 0.3.0-rc.6
────────────────────────────────────────

  1  Управление PAM
  2  PAM-модули
  3  Пользователи и группы
  4  Устройства и токены
  5  События и журнал
  6  Дополнительные инструменты
  7  Язык
  8  Обновление
  9  Настройка входа
  0  Выход
```

Русский язык используется по умолчанию. English выбирается через меню или
`--lang en`. Пункт `0` возвращает на уровень выше или завершает программу из
главного меню.
Экран очищается только в настоящем TTY, перенаправленный вывод не содержит
управляющих последовательностей очистки.

[С чего начать](docs/START-HERE-RU.md) ·
[Руководство пользователя](docs/USER-GUIDE-RU.md) ·
[Руководство по коду](docs/CODE-GUIDE-RU.md)

## Что показывает анализатор

- обычные пользовательские учётные записи в основном списке; system/service
  accounts доступны вторичным действием или `users --all`;
- карточку пользователя с UID, основной и дополнительными группами, домашним
  каталогом и оболочкой;
- найденные конфигурации известных сервисов, включая `lightdm`, `login`,
  `sudo` и `sshd`. Наличие файла показывает конфигурационную ссылку. Доступность
  входа и результат аутентификации определяются отдельно;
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

## Установка и обновление

Первый графический интерфейс GTK4 доступен в ветке `develop`. Для сборки
и запуска используйте [инструкцию PAM Manager GUI](gui/README.md).

Для Kali Rolling и Debian 13 (amd64) доступен пакет .deb. Для Arch Linux x86_64
доступен пакет .pkg.tar.zst. Скачайте свой пакет и `SHA256SUMS` из
[GitHub Releases](https://github.com/DenisGraffDenCorp/PAM-Manager/releases).
Проверка происхождения, установка, обновление, удаление и переход с Cargo
описаны в [руководстве по установке](docs/INSTALL.md).

Для пакетной установки с подключённым подписанным репозиторием откройте
**Обновление → Установить обновление**. APT обновляет
`pam-manager`, а Pacman выполняет штатное полное обновление Arch. Для проверки
GitHub Releases из командной строки используйте `pam-manager update`.

Для разработки на Debian, Kali или Arch доступна явная пользовательская сборка
из checkout через `./install.sh`. Готовые пакеты не требуют Rust или Cargo.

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

`master` содержит последнюю проверенную версию. Новые задачи и итерации
интерфейса идут в `develop`. Каждый законченный этап сохраняется на GitHub.
Для перехода в `master` нужен PR из `develop`, проверка конфликтов, успешный CI
и явное подтверждение владельцем проверенного коммита. Для правок PAM, учётных
записей, SSH и аутентификации также нужны изолированные испытания входа, отказа
и восстановления. Выпуск и обновление подписанных APT/Pacman-репозиториев
требуют отдельного явного разрешения. Полный порядок описан в [AGENTS.md](AGENTS.md).

В [Experimental .deb (develop)](https://github.com/DenisGraffDenCorp/PAM-Manager/actions/workflows/develop-deb.yml?query=branch%3Adevelop)
откройте успешный запуск и скачайте ZIP в разделе **Artifacts** (нужен вход в
GitHub). Распакуйте ZIP, проверьте `sha256sum -c SHA256SUMS.debian` и установите
`sudo apt install ./pam-manager-experimental_*.deb` в тестовой Kali amd64.
Сборка использует то же имя пакета `pam-manager` и заменяет установленный
экземпляр при установке. Её Debian-версия ниже соответствующей версии выпуска.

```bash
cargo fmt --check
cargo check --locked
cargo test --all-targets --locked
cargo clippy --all-targets --all-features --locked -- -D warnings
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
Bluetooth authentication, GUI, daemon, telemetry или AD. USB-защита существующего `sshd` доступна в пакетах Debian 13, Kali Rolling и Arch Linux
для поддерживаемой конфигурации SSH и с отдельным доступом через локальную консоль. [Настройка и откат](docs/PAM-POLICY.md#ssh-usb-protection).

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
описаны в [docs/USB-AUTH.md](docs/USB-AUTH.md). Пакетное правило для существующего
`sshd` проверено в VM Debian 13, Kali Rolling и Arch Linux с эмулированным
съёмным USB. Проверены вход по ключу и паролю с токеном и без него, ручной
откат, восстановление после сбоя процесса и перезагрузки. Токен содержит случайный
секрет. Serial и UUID служат идентификаторами.

## Транзакции PAM

Меню управления позволяет создать, приостановить и восстановить отдельный
`pam-manager-local-account`, а также изменить тестовую политику
`pam-manager-test`. В поддерживаемых пакетных установках меню также настраивает
и восстанавливает USB-правило `sshd`. Остальные системные стеки доступны для
просмотра. Действия и ограничения описаны в
[документации транзакций](docs/PAM-POLICY.md).
