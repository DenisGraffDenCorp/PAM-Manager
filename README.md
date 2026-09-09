# PAM Manager v0.1

PAM Manager — минималистичный CLI-анализатор Linux PAM. Он показывает локальные
учётные записи, PAM-модули, конфигурации PAM-сервисов и проверяемые замечания,
не выдавая наличие конфигурации за runtime-активность.

Текущий milestone — **v0.1, законченный read-only analyzer**. Он поддерживает
Arch Linux и Kali/Debian и не требует root для обычного анализа.

## Что означает read-only

Analyzer не изменяет `/etc/pam.d`, `/etc/security`, `/etc/passwd`, package
database, module binaries или выбранное через `--root` дерево; он не ставит
пакеты и не исправляет PAM. Разрешены чтение и локальные ownership-запросы
`pacman -Qqo` / `dpkg-query -S`.

Два явно отделённых исключения не меняют PAM:

- интерактивный выбор языка может записать собственный файл
  `$XDG_CONFIG_HOME/pam-manager/config` (fallback `~/.config/pam-manager/config`);
- отдельный `install.sh` устанавливает только binary PAM Manager в Cargo home.

## Возможности

- русский интерфейс по умолчанию и English через `--lang en` или меню;
- все записи `/etc/passwd` с фактической UID-категорией из `/etc/login.defs`;
- все найденные и прямо указанные PAM-модули, их path и package ownership;
- состояния `В конфигурации`, `Нет прямых ссылок`, `Недоступен`, `Неизвестно`;
- severity недоступного модуля с учётом простых PAM controls;
- все primary PAM service configuration files и их typed stack;
- отдельный список строго распознанных backup/editor/package-manager файлов;
- source-backed RU/EN descriptions с источником в details;
- multiline tables без потери длинных списков ссылок, без tabs;
- `NO_COLOR`, `--no-color`, TTY-aware colors и alternative root.

## Установка / обновление

Нужен Rust с Cargo. Интерактивный installer не использует sudo, не запускает
`pacman`/`apt install` и работает повторно:

```bash
./install.sh
```

Он определяет Arch/Kali/Debian по `/etc/os-release`, проверяет окружение и для
установки выполняет `cargo install --path . --force`. Если Cargo bin directory
не находится в `PATH`, installer предложит — только после подтверждения —
однократно добавить строку в `~/.bashrc` или `~/.zshrc`. English installer:

```bash
./install.sh --lang en
```

Ручной вариант:

```bash
cargo install --path .
pam-manager --version
```

Если `~/.cargo/bin` не в `PATH`:

```bash
export PATH="$HOME/.cargo/bin:$PATH"
```

## Использование

```bash
pam-manager                         # интерактивное меню
pam-manager status
pam-manager users
pam-manager modules
pam-manager module pam_unix.so
pam-manager services
pam-manager service login
pam-manager backups
pam-manager --lang en status
```

### Интерактивный интерфейс

```text
PAM Manager v0.1
Анализатор Linux PAM — только чтение

  1  Статус
  2  Пользователи
  3  PAM-модули
  4  PAM-сервисы
  5  Язык
  0  Выход
```

Номер строки открывает details. `b`/`B` возвращает назад, `q`/`Q` или `0`
завершает работу. Смена языка в меню сохраняется, если app-owned config
доступен для записи; ошибка сохранения не прерывает текущий запуск.

### Команды и фильтры

```text
pam-manager status
pam-manager users [--all]
pam-manager modules [--custom] [--referenced|--not-referenced]
                    [--origin pam-core|packaged|custom|unavailable|unknown]
                    [--filter TEXT]
pam-manager module MODULE.so
pam-manager services [--filter TEXT]
pam-manager service SERVICE
pam-manager backups
```

`users --all` оставлен как совместимый alias: `users` уже показывает все
локальные entries. Старые module filters `--used`/`--unused` принимаются как
aliases, но UI не использует runtime-двусмысленные термины.

## Пользователи

`users` показывает все локальные записи `/etc/passwd`. Категории `Root`,
`Regular UID range`, `System UID range` и `Outside configured ranges` относятся
только к диапазонам `UID_*`/`SYS_UID_*` из `login.defs`; это не классификация
«человек/сервис» и не признак возможности или частоты входа. Details отдельно
показывают, указан ли shell в `/etc/shells` — также без вывода о доступности
login, которую могут ограничивать PAM и состояние account.

## Анализ модулей

`pam-manager modules` всегда показывает полный список, без обязательного
`--all`. Одна logical row может занимать несколько физических строк, поэтому
каждый `REFERENCED IN` остаётся видимым даже в узком terminal.

- `PAM Core`: local package database подтверждает основной PAM package;
- `Packaged`: подтверждён другой установленный package;
- `Custom / unmanaged`: package manager именно подтвердил отсутствие owner;
- `Unknown`: ownership query недоступен или завершился неоднозначно;
- `Unavailable`: config прямо ссылается на module, но analyzer не нашёл файл.

`Referenced` означает только прямую ссылку в прочитанных PAM service configs.
Это не доказывает, что модуль когда-либо выполнялся. Для runtime usage нужны
logs, audit, tracing или instrumentation — в v0.1 их нет. Include graph не
разворачивается рекурсивно.

Для недоступных `required`/`requisite` entries выводится серьёзная ошибка,
`optional` — информация, а `sufficient` и extended control — `needs review`,
поскольку упрощённая модель не доказывает итог PAM stack. Leading `-` перед
management group хранится отдельно: он подавляет logging ошибки загрузки, но не
превращает control в `optional`.

## Конфигурации PAM-сервисов

Файл `/etc/pam.d/<service>` содержит policy для service name, который выбирает
PAM application. Его наличие не означает runtime activity. Details показывают
`AUTH`, `ACCOUNT`, `PASSWORD`, `SESSION`, прямые `include`/`substack`, options и
релевантные findings. PAM Manager не симулирует authentication result или
порядок исполнения branches.

Backup-like (`.bak`, `.old`, `~`), editor и package-manager (`.pacnew` и т.п.)
файлы доступны в subsection/команде `backups`, но не смешиваются с primary
configuration list. Эта классификация основана только на строгом filename
pattern и не доказывает, что приложение никогда не выберет такое имя.

## Источники и provenance

Descriptions хранят RU/EN текст, source ID и scope вне renderer. Details
показывают источник; неизвестное назначение остаётся явно неподтверждённым.
Реестр и полный metadata audit: [docs/SOURCES.md](docs/SOURCES.md).

## Advanced usage: alternative root

```bash
cargo run -- --root tests/testroot status
cargo run -- --root /mnt/system modules
```

Для alternative root ownership остаётся `Unknown`: host package database не
описывает fixture/chroot. `tests/testroot` предназначен для tests, не для меню.

## Архитектура и разработка

Core collectors возвращают typed Rust structures; CLI только переводит и
рендерит их. Будущий GUI сможет вызывать core без parsing CLI output. См.
[ARCHITECTURE.md](ARCHITECTURE.md).

```bash
cargo run -- status
cargo run -- --lang en modules
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

Tests используют alternative root и fake ownership resolver, поэтому не
зависят от текущей Arch host system.

## Ограничения

- найденная ссылка не является доказательством runtime execution;
- include relationships показываются только напрямую, без recursive execution model;
- extended control expressions сохраняются, но их actions не симулируются;
- absolute module token сопоставляется с обнаруженным module filename; необычные
  loader layouts могут остаться `Unavailable` или потребовать ручной проверки;
- ownership неизвестен без подходящего package manager или при неоднозначной ошибке;
- unknown service/module purpose не выводится из имени;
- display width считается по Unicode scalar values без тяжёлой TUI dependency;
- v0.1 не показывает sessions, login history или account lock state.

## Roadmap

- **v0.1:** read-only PAM analyzer (текущий milestone).
- **Future v0.2:** device/USB inspection.
- Позже: GUI, safe PAM configuration preview, VM-tested apply/rollback.

Не реализованы: USB/FIDO2, GUI, PAM writes, automatic fixes, module installs,
root/sudo helpers, daemon, telemetry, background monitoring, sessions/history и
runtime tracing.
