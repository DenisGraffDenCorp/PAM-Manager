# PAM Manager v0.2

PAM Manager развивается как **административный инструмент управления
пользователями и способами аутентификации Linux через PAM**. Текущая v0.2
работает только для чтения: она показывает учётные записи, доказуемые точки
входа и проверки, техническую PAM-конфигурацию и USB-накопители, пригодные для
будущей привязки фактора.

Проект поддерживает Arch Linux и Kali/Debian. Обычный просмотр не требует root.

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
  0  Выход
```

Русский язык используется по умолчанию; English выбирается через меню или
`--lang en`. `b`/`B` возвращает назад, `q`/`Q` и `0` завершают программу.
Экран очищается только в настоящем TTY, перенаправленный вывод не содержит
управляющих последовательностей очистки.

## Что показывает v0.2

- обычные пользовательские учётные записи в основном списке; system/service
  accounts доступны вторичным действием или `users --all`;
- карточку пользователя с UID, группами, Home, Shell и доказуемыми способами
  входа;
- точки входа `sddm`, `login`, `sudo`, `sshd`, только если соответствующий файл
  существует в `/etc/pam.d`;
- проверки паролем, `pam_device.so`, `pam_phone.so` и неизвестными PAM-модулями;
- `И` только для простой последовательности `required`/`requisite`; extended,
  `optional` и `sufficient` не сводятся к ложному AND/OR и обозначаются как
  сложная PAM-схема;
- полный технический список PAM-модулей и компактно агрегированные замечания;
- primary PAM service configurations без backup/editor/package artifacts;
- только физические USB Mass Storage устройства, связанные с block device через
  sysfs parent relationship;
- `/dev/...`, размер, USB Serial, VID:PID, USB version/speed, vendor/model,
  partitions, filesystem UUID и PARTUUID;
- хвостовое неразмеченное пространство только при полной и согласованной
  геометрии всех найденных разделов.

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
pam-manager --lang en status
```

Совместимые aliases: `overview`, `sign-in`, `configurations`, `devices`.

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

```bash
./install.sh
./install.sh --lang en
```

Installer не использует sudo и выполняет `cargo install --path . --force`.
Ручной вариант:

```bash
cargo install --path .
pam-manager --version
```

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

## Намеренные ограничения

v0.2 не меняет пароль, username, groups, account state, PAM или security config;
не создаёт USB token; не поддерживает phone/MTP/ADB, FIDO2, YubiKey, smart card,
Bluetooth authentication, GUI, daemon, monitoring, telemetry, AD или privileged
helper. Будущие write operations описаны как roadmap, а не как готовые функции.
