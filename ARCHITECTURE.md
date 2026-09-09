# Архитектура PAM Manager v0.2

PAM Manager преобразует локальные Linux/PAM/device данные в typed read-only модель.
Core не знает о terminal, языке или ANSI; CLI не повторяет filesystem analysis.

## Data flow

```text
Linux filesystem / sysfs / udev / blkid / local package database
                              │
                              ▼
 users · PAM collectors · device collector · ownership resolvers
                              │
                              ▼
               typed PAM and device core models
                         ┌────┴────┐
                         ▼         ▼
                  locale + CLI   future GUI
                         │
                         ▼
                 shared table renderer
```

Все collectors принимают `SystemRoot`: `/` для host и `tests/testroot` для
детерминированных tests. `PackageOwnerResolver` имеет два небольших production
backend (`pacman`, `dpkg-query`) и подменяется fake implementation в tests.

## Responsibilities

- Users читает `/etc/passwd`, `/etc/group`, UID ranges из `/etc/login.defs` и
  membership shell в `/etc/shells`. Категории описывают только числовые ranges.
- Services разделяет primary configurations и строго распознанные additional
  artifacts, сохраняет management group, leading `-`, control, module/options.
- Modules находит `.so`, связывает только прямые config references и отдельно
  вычисляет origin, reference state и resolved path.
- Analysis агрегирует данные и классифицирует недоступные references. Простые
  `required`/`requisite`/`optional` controls известны; остальные требуют review.
- Metadata хранит bilingual descriptions, scope и `SourceId`; registry источников
  расположен там же и документирован в `docs/SOURCES.md`.
- Locale централизует RU/EN strings. Presentation не содержит распределённых
  `if russian` branches.
- CLI управляет commands/navigation и app-owned language preference.
- Render предоставляет один ANSI-aware multiline table mechanism. Высота row —
  максимум lines её cells; secondary columns могут исчезнуть при малой ширине,
  semantic rows и reference values не удаляются.
- Devices группирует physical USB entities по sysfs parent relation, читает
  descriptors/interfaces и связывает child class objects. Block correlation
  следует sysfs chain USB → interface/SCSI → block, не имени `/dev/sdX`.
- Device security преобразует найденные identifiers в typed qualitative
  assessment: source, persistence, secrecy, independence, clone/spoof caveat и
  authentication suitability. Он не вычисляет runtime/security score.
- Device views переводят и отображают inventory/details/security/raw данные;
  collectors не знают о terminal или языке.

## Code map

```text
src/
  lib.rs          Core boundary and contextual read errors
  model.rs        Typed accounts, modules, services, references and findings
  analysis.rs     Collector orchestration, distro detection and severity
  paths.rs        Host/alternative paths and PAM module directories
  users.rs        Local account/range/shell collection
  services.rs     PAM config discovery, artifact classification and parser
  modules.rs      Module discovery, direct references, paths and origin
  packages.rs     Read-only pacman/dpkg ownership abstraction
  metadata.rs     Bilingual sourced descriptions and source registry
  device_model.rs Typed physical/USB/block/filesystem/identifier structures
  devices.rs      Linux sysfs collector and optional udevadm/blkid enrichment
  device_security.rs Qualitative identifier assessment
  locale.rs       Language, message catalog and semantic labels
  main.rs         Binary entry point
  cli.rs          Argument parsing, interactive navigation and views
  device_views.rs Device list/details/security/raw presentation
  preferences.rs  App-owned language config (binary-only concern)
  render.rs       ANSI-aware multiline tables and colors

tests/
  analysis.rs     Core/CLI integration tests with fake ownership
  devices.rs      Synthetic USB/storage fixtures and fake property provider
  testroot/       Alternative Linux filesystem fixture

docs/
  SOURCES.md      Authoritative source and metadata audit registry
  DEVICE-IDENTIFIERS.md Identifier layers and authentication limitations

install.sh        Separate install/update UX; not part of analyzer path
```

## Core model

`UserInfo`, `UidRanges`, `PamStackEntry`, `PamServiceInfo`,
`ServiceInventory`, `PamModuleInfo`, `ModuleReference`, `ModuleFinding`,
`PamStatus` and `PamAnalysis` contain data, not terminal strings. `ModuleOrigin`
and `ModuleState` are independent: an installed unmanaged file can be
`Referenced`; an unresolved ownership query becomes `Unknown`, not `Custom`.

`Referenced` is configuration provenance, never runtime usage. `PamStackEntry`
keeps `suppress_missing_log` separately from `control`, because Linux-PAM's
leading `-` does not change `required` into `optional`. Direct include names are
reported, but no recursive execution graph or authentication result is claimed.

`DeviceInventory` contains `DeviceInfo` physical rows and optional hidden
supported objects. `UsbDeviceInfo` owns interfaces; `BlockDeviceInfo` owns
partitions, filesystem metadata and persistent names. `IdentifierAssessment`
keeps raw value separate from `SecurityClass`, `Persistence`, `Independence`,
`CloneConsideration`, `AuthenticationSuitability` and `SourceId`. Missing fields
remain `Option::None`; absence is normal, not fabricated as a device property.

## Adding metadata

1. Register a primary/upstream source in `SOURCES` and `SourceId` if needed.
2. Add both short RU and EN paraphrases in `module_description` or
   `service_description` and attach that ID.
3. Mark distribution-specific descriptions with the corresponding scope.
4. If no authoritative source is available, return `MetadataText::unverified()`;
   never infer purpose from a filename.
5. Extend metadata invariant tests and `docs/SOURCES.md`.

## Future GUI

A GUI can link `pam_manager`, call `analysis::analyze()` and
`devices::collect_devices()` (or their fake-backed variants), and render typed
models. It does not need `cli.rs`,
`preferences.rs`, `render.rs`, subprocess-output parsing or CLI text parsing.

## Read-only boundary

Collectors perform reads, directory iteration and canonicalization. Production
subprocesses only query the local installed-package database, `udevadm info` and
`blkid --output export`, with `LC_ALL=C`. No default human-formatted `lsblk` or
`lsusb` output is parsed. `lsusb`/`bluetoothctl` availability is diagnostic only.
There is no mount/unmount, udev trigger, reset, SMART/vendor command or file scan.
The analyzer never writes the analyzed tree. Only `preferences.rs` may write the
application-owned language choice. `install.sh` is a separate, explicit tool
that installs PAM Manager itself and optionally edits a user shell rc after
confirmation; it never changes PAM or packages.
