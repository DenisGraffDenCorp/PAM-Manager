# PAM Manager development rules

## Product

- PAM Manager is a product, not a disposable teaching script.
- Keep the CLI minimal and understandable; do not add visual noise for decoration.
- Do not hide important information without a concrete reason.
- A user who opens a section must be able to see that section's complete data.

## Safety

- Version v0.1 is strictly read-only.
- Never modify real PAM configuration and never add sudo/root operations or automatic fixes.
- Never present unknown data as confirmed.

## Architecture

- Keep data collection separate from presentation.
- The core library returns typed Rust structures; renderers only display them.
- A future GUI must consume the core directly and must never parse CLI output.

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

## Platform support

- Target Arch Linux and Kali Linux / Debian-based systems.
- Never assume Arch-specific behavior is universal Linux behavior.
