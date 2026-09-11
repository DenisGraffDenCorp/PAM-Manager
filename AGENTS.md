# PAM Manager development rules

## Product

- PAM Manager is a product, not a disposable teaching script.
- Its primary flow is user → sign-in entry point → authentication checks → PAM
  modules → linked factors. PAM and USB technical views are secondary.
- Version v0.2 is product cleanup plus a read-only access summary, not a new
  release or a hardware-report milestone.
- Keep the CLI minimal and understandable; do not add visual noise for decoration.
- Do not hide important information without a concrete reason.
- A user who opens a section must be able to see that section's complete data.

## Safety

- Version v0.2 is read-only with respect to PAM, accounts, packages, module
  binaries, security files, devices, storage metadata, and every analyzed tree.
- Never modify real PAM configuration and never add sudo/root operations or automatic fixes.
- Never mount/unmount, reset, format, flash, scan file contents, or issue
  vendor-specific/write commands to a device. Missing attributes are normal.
- Never present unknown data as confirmed.
- The only normal application write is its own language preference. `install.sh`
  is a separate explicit installer for PAM Manager itself and never changes PAM.

## Architecture

- Keep data collection separate from presentation.
- The core library returns typed Rust structures; renderers only display them.
- A future GUI must consume the core directly and must never parse CLI output.
- Factual built-in descriptions require a registered authoritative source and
  RU/EN text. Without one, metadata must say that purpose is unverified.
- Group physical USB devices through sysfs parent relationships. Never use an
  `/dev/sdX` prefix alone as proof of USB storage.
- USB product inventory contains only Mass Storage candidates correlated through
  sysfs parents. Device-reported serials and media UUIDs are enrollment signals,
  never cryptographic hardware proof.

## Code quality

- Use clear names and small, focused functions. Avoid giant functions and unnecessary abstraction layers.
- Comments explain decisions and Linux/PAM-specific behavior, not obvious Rust syntax.
- Errors include context and platform-specific code remains isolated.
- Tests use fixtures/fakes and never depend on the current Arch host.

## CLI

- Never use tabs for table layout.
- ANSI colors must not affect alignment.
- Support `NO_COLOR` and `--no-color`.
- Keep output readable with different username, module, service, and path lengths.
- Russian is the default; every user-facing message also has an English form.
- Say `Referenced`, not `Used`, for a direct configuration reference. Say
  `PAM service configuration`, not `Active service`, without runtime evidence.
- Multiline cells must preserve every list item; narrow terminals may hide only
  secondary columns, never semantic rows or referenced service names.
- `USB devices` means storage candidates for future enrollment, not every kernel
  object. Do not add report-style raw/security/topology views to the normal UI.

## Platform support

- Target Arch Linux and Kali Linux / Debian-based systems.
- Never assume Arch-specific behavior is universal Linux behavior.
- Preserve Debian `@include common-*`, direct multiarch PAM module discovery,
  and `dpkg-query` ownership without recursively scanning `/usr`.
- Installation and explicit updates may replace only PAM Manager's user-owned
  Cargo binary. Repository URLs come from canonical package metadata, never
  user shell interpolation.
