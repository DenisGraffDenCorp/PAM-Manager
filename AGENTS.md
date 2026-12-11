# PAM Manager development rules

## Branches and releases

- Start new tasks on `develop`, up to date with `origin/develop`. Commit each
  finished change and push it to `develop` without separate approval. Keep
  design iterations and other experiments on `develop`.
- `master` is the approved, tested version. Promote changes only with a GitHub
  pull request from `develop` to `master`. Check conflicts, run the required CI
  and verify the exact candidate. Wait for the owner's explicit approval of the
  PR and candidate commit before merging. A changed candidate needs fresh
  approval. Never push directly to `master` or bypass its protection.
- For UI-only work, use formatting, focused UI checks and a package smoke test.
  For changes to PAM, users, SSH or authentication, use disposable Linux
  environments and verify authentication, denial cases and recovery. Record
  that evidence in the PR before asking for approval.
- `develop` builds experimental `.deb` artifacts in Actions. Keep them out of
  GitHub Releases and signed repositories. Publish a main release only with
  explicit owner approval, from the verified `master` commit after merging.
  Update the signed APT and Pacman repositories only for that approved release.

## Product

- PAM Manager is a practical tool for inspecting and managing Linux PAM.
- Lead with service → current configuration → supported action → preview →
  apply or restore. Prioritize usable operations, safety and clear navigation.
- Use observable Linux data. Keep reports, classifications and reference
  material secondary and add them only when they help someone act.
- Deliver small, complete increments. Explain what users can now do and which
  workflows were actually verified. Preserve compatibility unless the change
  has a clear reason and migration path.
- Keep the CLI minimal and understandable.
- Do not hide important information without a concrete reason.
- A user who opens a section must be able to see that section's complete data.

## Safety

- Scope writes to explicitly supported services and actions. Privileged
  operations require pre-existing Linux privilege, an exact preview and
  confirmation, with the package-update exception below. Never collect a
  password inside PAM Manager.
- The package updater may invoke trusted system `sudo` in an interactive
  terminal, only after explicit confirmation and only for the native APT or
  Pacman commands that install an approved update. Keep package signatures and
  package guards enabled. Never apply this privilege exception to PAM changes.
- The desktop updater may request a single package-update action through
  polkit and the fixed packaged helper. The helper rechecks the signed
  candidate and installed version, uses the same package guards and accepts
  no commands, paths or package names from the caller.
- For PAM changes use the transaction engine: validate prerequisites, bind the
  preview to the original file, preserve a verified backup, replace atomically,
  verify the result and provide rollback and interrupted-operation recovery.
- Treat sudo, login, SSH and display-manager stacks as critical. Any new write
  scenario requires isolated tests with a verified access recovery path before
  being offered. Report evidence at the scope actually tested.
- Codex works on Windows and available isolated Linux environments. Never modify
  the user's physical Kali PAM or test lockout scenarios on their machine.
- Never mount/unmount, reset, format, flash, scan file contents, or issue
  vendor-specific/write commands to a device. Missing attributes are normal.
- Never present unknown data as confirmed.
- Read-only views never write PAM or protected account data. `install.sh`
  installs PAM Manager itself and never changes PAM.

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
- Match verification to risk. Use fixtures for collection, parsing and
  presentation. Verify a PAM write, native PAM result and working rollback in
  disposable Linux environments, including errors and interrupted operations.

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
- Install packaged updates through the canonical signed package repositories.
  Keep experimental artifacts out of this path. Scope APT to `pam-manager`.
  Use the supported full upgrade transaction on Arch and disclose that scope
  before confirmation. Run fixed trusted executables with explicit arguments.
