# PAM Manager

PAM Manager — минималистичный Linux CLI для понятного анализа локальных
пользователей, PAM-модулей и PAM-services. Он превращает содержимое системных
файлов и package ownership в typed read-only модель, которую сможет напрямую
использовать будущий GUI.

Текущая версия — **PAM Manager v0.1**, законченный read-only анализатор PAM.

> PAM Manager ничего не изменяет в /etc/pam.d, /etc/security или package
> database, не устанавливает модули и не требует root.

## Supported systems

- Arch Linux (pacman ownership query);
- Kali Linux и другие Debian-based системы (dpkg-query ownership query).

Проект собирается только для Linux. Анализ других package managers и необычных
PAM layouts может вернуть Unknown; это намеренное безопасное поведение.

## Features

- интерактивное меню при запуске без команды;
- обзор пользователей, модулей, services, backups и проблем;
- interactive users с distribution-configurable UID_MIN;
- полный список найденных PAM modules по умолчанию;
- происхождение модулей: PAM Core, Packaged, Custom, Missing или Unknown;
- состояния Installed + Used, Installed + Unused и Referenced + Missing;
- package ownership через локальную package database без сети;
- все активные PAM-services по одной строке и typed detail stack;
- отдельный учёт .bak, .old, .orig, .pacnew, ~ и других строгих
  backup/editor patterns;
- короткий metadata catalog модулей и известных services;
- стабильные таблицы без tabs, семантический цвет, --no-color и NO_COLOR;
- анализ альтернативного filesystem tree через --root.

## Installation

Нужен установленный Rust toolchain. Local installation не требует sudo:

~~~bash
cargo install --path .
pam-manager
~~~

Cargo устанавливает binary в пользовательский каталог. Если команда не найдена,
добавьте его в PATH:

~~~bash
export PATH="$HOME/.cargo/bin:$PATH"
~~~

Добавьте эту строку в конфигурацию своего shell, чтобы сохранить настройку.

## Basic usage

~~~bash
pam-manager
pam-manager status
pam-manager users
pam-manager modules
pam-manager services
~~~

### Interactive menu

Запуск без аргументов открывает меню:

~~~text
PAM Manager v0.1
Read-only Linux PAM analyzer

  1  Overview
  2  Users
  3  PAM modules
  4  PAM services
  0  Exit
~~~

В Users, PAM modules и PAM services строки пронумерованы. Номер открывает
details, b возвращает назад, 0 завершает приложение.

### Non-interactive commands

~~~text
pam-manager status
pam-manager users [--all]
pam-manager modules [--custom] [--used|--unused]
                    [--origin ORIGIN] [--filter TEXT]
pam-manager module MODULE.so
pam-manager services [--filter TEXT]
pam-manager service SERVICE
pam-manager backups
~~~

--no-color можно передать в любой позиции. При redirected stdout цвет
автоматически отключается.

## Module analysis

pam-manager modules всегда показывает **все** обнаруженные module files и все
referenced-but-missing modules. Фильтры только сужают явно запрошенный результат:

~~~bash
pam-manager modules --custom
pam-manager modules --used
pam-manager modules --origin packaged
pam-manager modules --filter phone
pam-manager module pam_phone.so
~~~

Origin определяется ownership фактического файла, а не его именем:

- PAM Core — файл принадлежит основному PAM package дистрибутива;
- Packaged — файл принадлежит другому установленному package;
- Custom — package manager подтвердил, что файл не принадлежит package;
- Missing — active PAM config ссылается на отсутствующий .so;
- Unknown — ownership невозможно определить достоверно.

## PAM service analysis

pam-manager services показывает все active files из /etc/pam.d одной строкой.
Он не печатает сразу каждую stack line. Details структурируют service по AUTH,
ACCOUNT, PASSWORD, SESSION и INCLUDES:

~~~bash
pam-manager service sddm
pam-manager services --filter login
pam-manager backups
~~~

Очевидные backups и editor/package-manager artifacts не удаляются и не считаются
active services.

## Alternative root

--root PATH анализирует альтернативное дерево только чтением:

~~~bash
cargo run -- --root tests/testroot status
cargo run -- services --root tests/testroot
~~~

Для alternative root package ownership намеренно имеет значение Unknown,
поскольку host package database не описывает файлы fixture/chroot. В tests
ownership проверяется через fake resolver.

## Safety model

Normal analyzer path использует только чтение файлов, обход каталогов,
canonicalize и два возможных subprocess query:

~~~text
pacman -Qqo FILE
dpkg-query -S FILE
~~~

Обе команды читают локальную installed-package database. PAM Manager не
использует сеть, sudo, chmod/chown, create/delete/rename, package installation,
configuration writes или automatic fixes. forbid(unsafe_code) действует для
library и binary.

## Architecture

Data collection, typed core model и terminal presentation разделены. Подробная
карта находится в [ARCHITECTURE.md](ARCHITECTURE.md).

## Development

~~~bash
cargo run -- status
cargo run -- users
cargo run -- modules
cargo run -- services
~~~

## Tests

~~~bash
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
~~~

tests/testroot и fake package resolver делают тесты независимыми от текущего
Arch host.

## Known limitations

- @include отображается отдельно, но v0.1 не исполняет и не разворачивает PAM
  policy рекурсивно; usage отражает прямые references.
- Строки с неизвестным синтаксисом не интерпретируются как достоверные entries.
- Package ownership неизвестен без pacman/dpkg-query и для alternative root.
- Точная display width редких wide/combining Unicode glyphs зависит от terminal;
  ASCII и ANSI alignment поддерживаются без внешней crate.
- Недоступный обязательный системный файл завершает анализ с contextual error,
  а не с частично достоверным результатом.

## Roadmap

### v0.1

- read-only PAM analyzer.

### Future v0.2

- device / USB inspection.

### Later

- GUI;
- safe PAM configuration preview;
- VM-tested apply/rollback.

USB/FIDO2 inspection, GUI, PAM writes, auto-fix, active sessions и login history
не реализованы в v0.1.
