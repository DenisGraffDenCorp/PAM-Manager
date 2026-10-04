# Authentication events

`pam-manager events` reads the running Linux systemd journal. It never invokes
sudo or changes PAM, accounts, groups, sudoers, or journal permissions.
Russian is the default output language; use `--lang en` for English.

```sh
pam-manager events
pam-manager events --user pamtest --service sshd --since '-1h' --limit 50
pam-manager events --service sudo --success
pam-manager events --failed --json
```

The JSON object contains `events` and structured `warnings`. A warning remains
visible in JSON even when an event filter produces an empty result. Human output
shows UTC timestamps with microseconds, user, service, event type, and result;
absent values are `-`. JSON uses null for absent values. `--root` is rejected for
events instead of silently reading the host journal for an alternative root.

## Core boundary

`events::source::EventSource` receives a `JournalQuery`. `JournalEventSource`
uses a direct `std::process::Command` invocation of `journalctl` and separate
arguments, never a shell. `JournalRunner` provides the process boundary for
fixtures and failures; fixture sources can implement `EventSource` directly.
`events::parser` normalizes one structured JSON record. `events::model` exposes
typed, serializable data. `events::filter` applies filters after normalization;
`event_views` owns CLI arguments, bilingual errors, and terminal presentation.
A GUI can consume the core types directly.

Model fields: timestamp, username, subject UID, service, event type, result,
remote host, TTY, process, systemd unit, and allowlisted diagnostic source fields.
`EventType` is non-exhaustive for future extensions. No USB, policy writer,
notifications, daemon, or new authentication mechanism is implemented.

Journal fields consumed: `__REALTIME_TIMESTAMP`, `MESSAGE`, `SYSLOG_IDENTIFIER`,
`_COMM`, `_SYSTEMD_UNIT`, `_UID`, `_GID`, `_PID`, `_AUDIT_LOGINUID`, `PRIORITY`,
and optional `PAM_USER`/`USER_NAME`. Journal `_UID` identifies the logging process;
it is never copied into the subject UID. Subject UID is populated only from the
explicit `user name(uid=N)` portion of a PAM session message.

Raw MESSAGE, sudo command lines, PWD, and arbitrary fields are not included in
output. Diagnostic fields are allowlisted and bounded. Parser input remains
external, untrusted data; fields with unexpected types are left unknown.

## Recognized evidence

- PAM `session opened for user` and `session closed for user`: observed session
  operations, result success; neither proves a separate authentication success.
- PAM `authentication failure`: authentication failure.
- Explicit PAM `authentication success`: authentication success.
- OpenSSH `Accepted` / `Failed` for supported methods with a user, remote host,
  and valid port: authentication success/failure. `sshd`, `sshd-session`, and
  `sshd-auth` map to the service `sshd`.
- sudo command record: authentication attempt, result unknown; it may use an
  existing sudo credential cache and does not prove fresh authentication.
- SSH invalid-user record: attempt, unknown result. A disconnect message alone
  stays unknown because it does not prove PAM session closure.
- Unrecognized authentication-service messages: unknown event/result.

Known identifiers cover sudo, su, login, runuser, SDDM, LightDM, and GDM. Valid
PAM module headers can identify other services. Only understood message patterns
are classified. Structured journal output is locale independent; provider MESSAGE
formats can vary across versions/locales and then remain unknown. No claims are
made about every PAM event being logged or every service emitting a success log.

## Bounded reads and permissions

Each request scans the newest 5000 accessible journal records, newest first.
This is a bounded window across the journal, not a promise to find 5000 matching
authentication events. The default display limit is 50; accepted CLI limits are
1–1000. Filtering can therefore return fewer entries. Reaching the read window
adds a warning. Use `--since` for an interval; cursor pagination/follow is not
implemented.

The backend caps stdout at 8 MiB, stderr at 16 KiB, and runtime at 10 seconds.
Reader threads consume both pipes concurrently; overflow/timeout terminates and
reaps journalctl. Each JSON record is capped at 64 KiB. Oversized, malformed, and
invalid-UTF-8 records are skipped with a count. Missing/invalid timestamps remain
null; valid timestamps are journal realtime microseconds in UTC, not reconstructed
from terminal text. An incorrect system clock at logging time is not corrected.

Permission errors produce a bilingual error. Partial access produces a warning
and retains readable records. Because journalctl may silently return a split user
journal, unreadable system journal files in the standard runtime/persistent
journal directories also trigger a warning. Custom journal namespaces/storage
locations may need separate administrative inspection. This probe only tests file
open permission; it does not read log contents, recurse without limits, or change
permissions. For a full-system view an administrator may explicitly run the
program with existing privileges; the program never elevates itself.

## Authoritative references

- [systemd journal fields](https://manpages.debian.org/trixie/systemd/systemd.journal-fields.7.en.html)
- [journalctl output, limits, and access](https://man7.org/linux/man-pages/man1/journalctl.1.html)
- [OpenSSH authentication logging](https://github.com/openssh/openssh-portable/blob/master/auth.c)
- [Linux-PAM pam_unix session logging](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/pam_unix_sess.c)
