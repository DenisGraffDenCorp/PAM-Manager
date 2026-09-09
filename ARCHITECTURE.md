# PAM Manager architecture

PAM Manager v0.1 — read-only analyzer, который отделяет Linux/PAM data
collection от terminal presentation. Основной crate возвращает typed Rust
structures; CLI не анализирует filesystem повторно.

## Data flow

~~~text
Linux filesystem / local package database
                    |
                    v
        users / services / modules / packages
                    |
                    v
             typed core model
                    |
              analysis aggregate
                    |
          +---------+----------+
          v                    v
     CLI renderer          future GUI
~~~

Collectors принимают SystemRoot, поэтому production analysis использует /,
а tests — tests/testroot. Package ownership скрыт за небольшим
PackageOwnerResolver: production resolver выбирает pacman или dpkg-query,
tests передают fake implementation.

## Responsibilities

- Users: парсинг /etc/passwd, /etc/group, /etc/login.defs, вычисление
  interactive flag и group membership.
- Services: разделение active/backup files, parsing PAM stack в PamStackEntry.
- Modules: поиск .so в распространённых Arch/Debian directories, соединение
  filesystem files с direct service references, state и origin.
- Package ownership: только локальные read-only pacman/dpkg queries.
- Metadata: короткие статические descriptions и известные config paths. Эти
  данные не зависят от renderer.
- Terminal UI: command parsing, interactive navigation, semantic colors и общий
  table renderer.

## Code map

~~~text
src/
  lib.rs          Core library boundary and contextual read error
  model.rs        Typed users, modules, services, overview and findings
  analysis.rs     Collector orchestration and overview aggregation
  paths.rs        Real/alternative filesystem path resolution
  users.rs        Local account discovery and interactive classification
  services.rs     PAM service discovery, backup filtering and stack parsing
  modules.rs      Module discovery, references, origin and state
  packages.rs     PackageOwnerResolver plus pacman/dpkg backends
  metadata.rs     Module/service descriptions and known config paths
  main.rs         Small CLI entry point
  cli.rs          Commands, interactive flow and presentation
  render.rs       ANSI-aware shared table/color renderer

tests/
  analysis.rs     Core and CLI integration tests with fake ownership
  testroot/       Alternative Linux filesystem fixture
~~~

## Core model

The important public structures are UserInfo, PamModuleInfo, PamServiceInfo,
PamStackEntry, ServiceInventory, PamOverview, Finding and PamAnalysis. Neither
collectors nor these structures print text or inspect terminal state.

Module origin and state are intentionally separate. For example an unmanaged
file can be installed and used, while a missing referenced module has
ModuleOrigin::Missing and ModuleState::ReferencedMissing.

## Adding module metadata

Add the exact .so filename and one short factual sentence to
module_description() in src/metadata.rs. If the module has a conventional
configuration file, add it independently to module_configuration_references().
Do not infer package ownership or custom status from metadata or filename.

## Future GUI

A GUI can link the pam_manager library, call analysis::analyze() (or
analyze_with() for an injected resolver), and render PamAnalysis directly. It
does not need cli.rs, render.rs, subprocess output parsing, or parsing of the
text emitted by the current binary.

## Read-only boundary

Filesystem operations in collectors are reads, directory iteration, metadata
checks and canonicalization. Production subprocesses are limited to ownership
queries. Presentation receives immutable references to the completed analysis.
