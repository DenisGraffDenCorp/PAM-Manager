# PAM Policy Transactions

The Arch and Debian packages support two dedicated stacks. `pam-manager-test`
is the isolated USB test service. `pam-manager-local-account` is an application
service for local account checks. Preview, installation and ordinary menu
navigation leave authentication configuration unchanged. The typed service parser
rejects `sudo`, `login`, `su`, `common-*`, `system-auth` and display managers.

The Debian 13, Kali Rolling and Arch Linux x86_64 packages support a USB gate
for an existing `sshd` stack.

## Dedicated local account service

The PAM management menu creates, pauses and restores `pam-manager-local-account`.
The enabled template uses `pam_localuser.so` for `account`. The paused template
denies all account checks. Both templates deny `auth`, `password` and `session`.
A consumer calls `pam_acct_mgmt` only after independently establishing the
identity it is checking. Applications must treat a missing managed stack as an
error, since PAM may otherwise select its `other` configuration.

The equivalent CLI policy is:

```toml
service = "pam-manager-local-account"
self_test_user = "nobody"
local_account = "enabled"
```

Set `local_account = "paused"` for the deny-all account template. The engine
checks the actual PAM response for `nobody` and an absent username. It refuses to
overwrite a same-named stack whose contents differ from both known templates.

## Format / Формат

```toml
service = "pam-manager-test"
self_test_user = "pamtest"
[[auth]]
type = "usb_auth"
control = "required"
```

Exactly one USB primitive is accepted. Its control is `required` or `requisite`.
The optional boolean `quiet` defaults to false and suppresses only the PAM
conversation message for the helper's failure. Unknown fields, duplicate entries,
other controls/modules, executables, arguments and paths fail parsing. UTF-8 TOML
is limited to 16 KiB. The renderer supplies a fixed TEST SERVICE ONLY comment and
a `pam_exec.so seteuid` entry. The Arch and Debian packages renders
`/usr/lib/pam-manager/pam-manager-usb auth usb`. The Debian test setup renders
`/usr/local/libexec/pam-manager-usb auth usb`. Both layouts recognize the original
managed contents and backup hashes. Other existing PAM stacks are rejected.

The policy file and every parent directory must be root:root, without group/world
write permission and without symlinks; policy must be regular and have one link.
Use an explicitly reviewed, root-owned policy, for example
`/etc/pam-manager/test-policy.toml` (0600). The repository example is source, not a
trusted policy for privileged execution. The VM integration script installs this
specific test example explicitly. The product never installs policy automatically.

## Commands / Команды

```sh
pam-manager --lang en pam plan --policy /etc/pam-manager/test-policy.toml
pam-manager --lang en pam plan --policy /etc/pam-manager/test-policy.toml --json
pam-manager pam apply --policy /etc/pam-manager/test-policy.toml --dry-run --json
# Run an already-root process. Copy BOTH values from the reviewed preview:
pam-manager pam apply --policy /etc/pam-manager/test-policy.toml \
  --expect-hash CURRENT_SHA256 --expect-plan PLAN_SHA256
pam-manager pam transactions
pam-manager pam recovery
pam-manager pam rollback TRANSACTION_ID
```

For creating a missing isolated file, current hash is the literal `absent`.
Preview/dry-run performs reads only: no lock, backup, transaction or journal event.
It includes current/desired bytes, added/removed/preserved lines, metadata, create
and changes flags, source hash and before/after hashes. `NO CHANGES` is explicit
in human output (`changes: false` in JSON). The second hash binds the entire
immutable plan, including inode/device, permissions, policy source and test user.
The caller must refresh/review preview if any part changes. No `--file`, `--root`,
unsafe `--force`, automatic sudo, shell command or environment-selected apply path.
Policy commands bypass HOME/XDG language preference reads and default to Russian;
`--lang en` selects English.

## Core architecture

```mermaid
flowchart LR
  Policy --> Plan --> Preview
  Plan --> Validate --> Backup --> AtomicApply --> Verify --> Commit
  AtomicApply --> Failure
  Verify --> Failure
  Failure --> Rollback --> VerifyRestore
```

`policy/mod.rs` is the typed domain/renderer and immutable `ChangePlan` with read
accessors for future GUI consumers. `filesystem.rs` provides secure filesystem
operations. `engine.rs` separates orchestration, persisted transactions, backups,
recovery and the mockable Validator. `audit.rs` integrates Events; `policy_views.rs`
only parses CLI options and presents core results.

## Backups and states

Root-private `/var/lib/pam-manager/backups/<32-lowercase-hex-random-id>/` contains:

- `manifest.json` (0600): version, ID, service/fixed path, Unix timestamp, state,
  original SHA-256/uid/gid/mode/device/inode, planned SHA-256/mode, source policy
  SHA-256, self-test username and bounded reason category.
- `original` (0600): exact original bytes, checked against the manifest hash before
  applying and restoring. For file creation, the manifest has `before: null`.

Directories are 0700. IDs come from the OS CSPRNG. Strict manifests cannot redirect
rollback to other files. Symlinks/hardlinks, foreign ownership, unsafe permissions,
nonregular/oversized files and malformed manifests are refused.

Lifecycle: `planned → backed_up → applied → validated → committed`;
failures restore/verify before persisting `rolled_back`. An unsafe or failed restore
persists `failed` when possible and returns an explicit **CRITICAL** error.
An audit or storage error can leave an incomplete transaction; inspect recovery.
Backups are retained and never pruned automatically.

## Atomic writes, conflicts and root trust

An exclusive root-private `backups/apply.lock` excludes simultaneous apply and
rollback processes. The second writer gets `busy`, with no transaction or content
change. Under the lock the engine rereads bytes and compares hash, inode/device and
metadata against the plan. It writes a random CREATE|EXCL|NOFOLLOW temp file in the
PAM directory, applies the preserved safe mode, fsyncs, validates and rechecks the
actual destination before rename. Root uid/gid are inherited from the already-root
process and verified; other owners/groups are not accepted in this milestone.

Linux `renameat2(RENAME_EXCHANGE)` captures the actual replaced inode atomically.
Its bytes/metadata/inode must match the expected original; a late conflict reverses
the exchange while the destination still matches the candidate. New files use
`RENAME_NOREPLACE`. Directories are fsynced. Rollback uses the same validated atomic
replacement; creation rollback moves to a fresh tombstone, verifies the captured
inode and removes it. Production filesystem operations use native Rust/rustix,
not cp/mv/sed or shell redirection.

This boundary protects against unprivileged filesystem attacks and cooperating
writers. An adversarial root process can alter private directories, backups or
executables and race a reversal itself; no application can make root untrusted.
Such a conflict returns CRITICAL and retains evidence rather than overwriting it.
Linux filesystems must support renameat2 exchange/no-replace and directory fsync;
there is no unsafe fallback. Arbitrary crash leftovers named `.pam-manager-*` are
not automatically deleted: retain them for investigation; the verified original
backup is the recovery source.

Validation checks trusted absolute probe, helper and module paths, including
ownership, permissions, file type, link count and parent directories. Debian
x86_64/aarch64 multiarch and Arch `/usr/lib/security/pam_exec.so` are supported.
Debian uses `/usr/bin/pamtester`. The Arch and Debian packages bundles a fixed non-interactive
`/usr/lib/pam-manager/pam-manager-pam-probe` linked to system libpam. The probe can
authenticate only through `pam-manager-test` and refuses PAM conversations.
The bounded probe subprocess gets an empty environment plus `LC_ALL=C`, closed
stdin and discarded output. The USB helper itself is statically linked because
PAM supplies its environment before the helper can validate it.

## Post-apply PAM verification and rollback

The destination must match the canonical renderer bytes/hash and expected owner,
group/mode, be regular/no symlink/one link, and retain trusted module/helper paths.
Self-test requires a non-revoked registration for the named user with explicit
`test_medium=true`. It calls the PAM probe for that user's valid virtual token,
then for a fresh nonexistent/unregistered username (absent factor) and requires
failure. This negative probe does not mutate a mounted token or registration.
The integration suite additionally removes the actual valid user's token.key
briefly and requires PAM failure after apply and each restore. Physical USB and
production-user self-test profiles are intentionally unsupported.

A failed verification triggers automatic rollback, restoring exact bytes/uid/gid/
mode and verifying the saved hash. Manual rollback refuses third-party content or
metadata; there is no force option. A file already at the original bytes/metadata
is an idempotent recovery. Restore verifies filesystem integrity; the VM suite
separately repeats valid/missing-secret PAM probes after every restore.

## Crash recovery

`pam recovery` reports incomplete transactions without writes:

- `before`: original hash and metadata remain; rollback ID finalizes safe recovery.
- `after`: desired hash/mode remain; rollback ID restores the verified backup.
- `unexpected`: preserve evidence; rollback refuses to guess or overwrite.

A new apply refuses all incomplete/failed transactions. Recovery always checks
actual filesystem state, even when a crash happened between rename and persisting
`applied`. It does not silently treat desired bytes as a committed transaction.
Malformed/symlinked/unsafe filesystem data returns an error and must be investigated.

The nondefault `policy-test-hooks` build feature exposes only fixed isolated test
failpoints: `post-check`, `after-backup`, `after-rename`. The latter two abruptly
exit with code 86. Production builds reject the option. There are no environment
failpoints, arbitrary validation commands or VirtualBox operations in the product.

## Audit and validation evidence

`PolicyPlanCreated`, `PolicyApplied`, `PolicyApplyFailed`, `PolicyRolledBack` are
native journald records with transaction ID, typed service, result derived from the
event kind, before/after hashes and reason category; no PAM contents/token material.
Hashes describe the transaction original/planned states; rollback reason confirms
the verified restoration of the original hash. The parser requires `_UID=0` and
an exact managed `_EXE` path (`/usr/bin/pam-manager` or `/usr/local/bin/pam-manager`).
Typed hashes and IDs are validated. Extra diagnostics are in Event.source_fields. Rules match new kinds
without special-case changes; a synthetic rollback Rule test covers this. No
mandatory/default SSH notification is added. Preview deliberately emits no audit;
PlanCreated is emitted when an explicit apply creates a durable transaction.

Run `scripts/vm/Invoke-Checks.ps1` for Windows→Linux source sync and Rust checks.
Build a static VM test binary with `--features policy-test-hooks`, then run
`scripts/vm/Verify-Policy.py` with the established private SSH setup outside Git.
The suite covers real apply/manual/auto rollback, crash before/after rename,
unexpected content refusal, stale inode/fingerprint, root requirement, actual
owner/mode/hardlink guards and a separate process holding the apply lock. Finish
with a static production rebuild **without** test hooks. The public work report
records transaction IDs/hashes and evidence paths.

## SSH USB protection

Mount and enroll a removable USB token for a local user through **USB
authentication**. Sign in on a Linux virtual console with a separate
administrator account and start `sudo /usr/bin/pam-manager`. Open **Manage PAM → sshd →
Change sign-in rules → Set up SSH USB protection**. Select the local account and
token, review the exact diff, then apply. Test a new SSH login as that user and
select **Confirm after testing a fresh SSH login**. Other users keep their
existing PAM stack. Only one USB rule can be active at a time.

Use **Disable the rule and restore the original configuration** from the console
to restore the verified backup. An independent systemd timer reverts an
unconfirmed change after two minutes. If the system reboots first, a systemd unit
restores the original before OpenSSH starts. The package blocks its own
upgrade and removal while an SSH rule or unfinished SSH transaction remains.
After restoration, retry the package operation.

The feature requires the stock OpenSSH systemd service with PAM enabled and a
supported distribution PAM layout. Socket activation, custom service overrides and
remote root sessions are outside this scope. Keep independent console access
available after confirmation. The copy on disk must still match the recorded
original or managed candidate. If another administrator changes the file, the
backup is damaged, or systemd recovery fails, use the console to inspect and
resolve the conflict. A committed rule continues to require the removable
medium when the user signs in. Mount it at the registered path after reboot.

Tests in Debian 13, Kali Rolling and Arch Linux VMs covered SSH password and
key logins with and without the token, manual rollback, process termination,
and boot recovery. The tests used emulated removable USB storage. Physical USB
passthrough remains unverified.

The existing source-build VM fixture uses `usbssh` and a test-medium binding.
That fixture continues to require its explicit lab marker and VM recovery.
