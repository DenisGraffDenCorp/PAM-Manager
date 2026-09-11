# Архитектура PAM Manager v0.2

PAM Manager преобразует Linux/PAM/sysfs данные в typed read-only product model.
Core не знает о terminal, языке или ANSI; CLI не повторяет filesystem analysis.

## Data flow

```text
/etc/passwd · /etc/pam.d · module configs · sysfs · udev · blkid
                              │
                              ▼
                 typed collectors and parsers
                              │
                 ┌────────────┴────────────┐
                 ▼                         ▼
       user/access/PAM model       USB storage model
                 └────────────┬────────────┘
                              ▼
                         CLI / future GUI
```

## Product model

`PamAnalysis` содержит полную backend-модель пользователей, PAM services,
модулей, diagnostics и `Vec<UserAccessSummary>`. Основной пользовательский
список фильтрует эту модель, не удаляя system accounts.

Access layer:

```text
UserAccessSummary
  └─ EntryPoint (display manager/login/sudo/sshd when present)
       ├─ AuthenticationCheck
       │    └─ Password | USB device | Phone | unknown PAM module
       └─ CheckRelationship
            └─ Single | AllRequired | Complex
```

Includes разворачиваются только для построения read-only auth summary, с защитой
от циклов. Факторы отделены от дополнительных PAM-проверок. `AllRequired`
допустим лишь для нескольких факторов с простыми `required`/`requisite` controls;
неоднозначный control flow нескольких факторов даёт `Complex`. Core не
симулирует PAM actions и не заявляет OR без доказательства.

Debian `@include common-*` хранится как typed include и раскрывается тем же
cycle-safe механизмом, что Arch `include`/`substack`. Graphical entry points
включают реально существующие `sddm`, LightDM и GDM PAM services и не
объединяются между собой.

Project modules не распознаются только по имени. `access.rs` учитывает
`config=`, PAM user, формат `user VID PID serial` и `allow_unlisted`. Если config
нельзя прочитать, user-specific factor остаётся неподтверждённым. Исследованные
исходники текущих модулей описаны в [docs/PRODUCT.md](docs/PRODUCT.md).

## USB storage boundary

Collector читает `/sys/bus/usb/devices` и `/sys/class/block`. Block disk
принадлежит ближайшему ancestor с USB descriptor attributes; `/dev/sdX` сам по
себе никогда не доказывает USB. В inventory попадает только USB entity, для
которой найден связанный whole block device. Поэтому audio, HID, hubs и network
не создают product rows.

Сохраняются только данные будущего enrollment и понятной карточки:

- VID/PID, USB Serial, version/speed, manufacturer/product;
- block device node and capacity;
- partition number/size/type;
- PARTUUID and filesystem UUID;

Report-only security enums, clone assessment, persistent names, raw sysfs/udev,
generic physical inventory, interface topology и presentation удалены.

## Code map

```text
src/
  analysis.rs      orchestration and concise status data
  access.rs        typed user → entry point → check summary
  model.rs         users, PAM, findings and access types
  users.rs         passwd/group/login.defs/shell collection
  services.rs      PAM parser and internal artifact inventory
  modules.rs       module discovery, references and ownership
  packages.rs      read-only pacman/dpkg ownership
  metadata.rs      bilingual sourced descriptions
  device_model.rs  compact USB storage types
  devices.rs       sysfs correlation plus udev/blkid enrichment
  cli.rs           commands and interactive navigation
  device_views.rs  compact USB list/detail presentation
  locale.rs        RU/EN catalog
  render.rs        ANSI-aware bounded tables
  update.rs        explicit Cargo/Git updater without shell interpolation
```

PAM modules ищутся только в стандартных direct directories, включая
`/usr/lib/security` и Debian multiarch `/usr/lib/<tuple>/security`; recursive
scan `/usr` не выполняется. Ownership использует read-only `pacman` на Arch и
`dpkg-query` на Debian/Kali с graceful `Unknown` fallback.

`ServiceInventory::additional_files` остаётся typed diagnostic data и покрыто
tests, но product UI его не показывает. Source provenance также остаётся в
metadata/docs и technical details, а не повторяется в каждой строке.

## Read-only and future writes

Collectors выполняют только reads и read-only subprocess queries. Обычный
процесс не требует root. Единственная app write — language preference;
`install.sh` отдельно устанавливает сам binary.

Будущие изменения PAM должны быть выделены из read-only core, иметь минимальный
privileged surface и обязательный цикл preview → backup → apply → rollback.
Никакой такой реализации в v0.2 нет.
