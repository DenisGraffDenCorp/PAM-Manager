use super::parser::parse_entry;
use super::{EventWarning, Events};
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_RECORDS: usize = 5000;
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 16 * 1024;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JournalQuery {
    pub since: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceError {
    Unavailable,
    PermissionDenied,
    ProcessFailed,
    InvalidQuery,
    InvalidEncoding,
    OutputTooLarge,
    TimedOut,
    ReadFailed,
}

impl std::fmt::Display for SourceError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "journal event source: {self:?}")
    }
}
impl std::error::Error for SourceError {}

pub trait EventSource {
    fn read(&self, query: &JournalQuery) -> Result<Events, SourceError>;
}

pub struct JournalOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub partial_access: bool,
}

/// Process boundary permits tests without systemd or privileged journal access.
pub trait JournalRunner {
    fn run(&self, args: &[OsString]) -> Result<JournalOutput, SourceError>;
}

pub struct SystemJournalRunner;

impl JournalRunner for SystemJournalRunner {
    fn run(&self, args: &[OsString]) -> Result<JournalOutput, SourceError> {
        let mut output = run_process("journalctl", args, Duration::from_secs(10))?;
        output.partial_access = journal_access_restricted(&[
            Path::new("/run/log/journal"),
            Path::new("/var/log/journal"),
        ]);
        Ok(output)
    }
}

pub struct JournalEventSource<R = SystemJournalRunner> {
    runner: R,
}

impl Default for JournalEventSource {
    fn default() -> Self {
        Self {
            runner: SystemJournalRunner,
        }
    }
}

impl<R: JournalRunner> JournalEventSource<R> {
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }
}

impl<R: JournalRunner> EventSource for JournalEventSource<R> {
    fn read(&self, query: &JournalQuery) -> Result<Events, SourceError> {
        let mut args: Vec<OsString> = [
            "--no-pager", "--output=json", "--all", "--reverse", "--lines=5000",
            "--output-fields=__REALTIME_TIMESTAMP,MESSAGE,SYSLOG_IDENTIFIER,_COMM,_EXE,_UID,_GID,_PID,_AUDIT_LOGINUID,_SYSTEMD_UNIT,PRIORITY,PAM_USER,USER_NAME",
        ].into_iter().map(OsString::from).collect();
        if let Some(since) = &query.since {
            if since.is_empty() || since.len() > 256 || since.chars().any(char::is_control) {
                return Err(SourceError::InvalidQuery);
            }
            args.push("--since".into());
            args.push(since.into());
        }
        let output = self.runner.run(&args)?;
        decode_output(output)
    }
}

fn decode_output(output: JournalOutput) -> Result<Events, SourceError> {
    if output.stdout.len() > MAX_OUTPUT_BYTES || output.stderr.len() > MAX_ERROR_BYTES {
        return Err(SourceError::OutputTooLarge);
    }
    let stderr = String::from_utf8(output.stderr).map_err(|_| SourceError::InvalidEncoding)?;
    let lower = stderr.to_ascii_lowercase();
    let permission_error = lower.contains("permission denied")
        || lower.contains("insufficient permissions")
        || lower.contains("access denied");
    let restricted =
        output.partial_access || permission_error || lower.contains("not seeing messages");
    if lower.contains("no journal files") && !restricted {
        return Err(SourceError::Unavailable);
    }
    if !output.success {
        return Err(if lower.contains("failed to parse timestamp") {
            SourceError::InvalidQuery
        } else if permission_error {
            SourceError::PermissionDenied
        } else if lower.contains("no journal files") || lower.contains("failed to open journal") {
            SourceError::Unavailable
        } else {
            SourceError::ProcessFailed
        });
    }
    if restricted && output.stdout.is_empty() && lower.contains("permission denied") {
        return Err(SourceError::PermissionDenied);
    }
    let mut result = Events::default();
    if restricted {
        result.warnings.push(EventWarning::PartialAccess);
    }
    let mut malformed = 0;
    let mut records = 0;
    for line in output
        .stdout
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        if records == MAX_RECORDS {
            break;
        }
        records += 1;
        match parse_entry(line) {
            Ok(Some(event)) => result.events.push(event),
            Ok(None) => {}
            Err(_) => malformed += 1,
        }
    }
    if malformed > 0 {
        result
            .warnings
            .push(EventWarning::MalformedEntries(malformed));
    }
    if records == MAX_RECORDS {
        result.warnings.push(EventWarning::ReadWindowReached);
    }
    // Backends and fixtures can supply arbitrary order; unknown timestamps stay last.
    result
        .events
        .sort_by_key(|event| std::cmp::Reverse(event.timestamp));
    Ok(result)
}

fn read_bounded(mut stream: impl Read, limit: usize) -> Result<Vec<u8>, SourceError> {
    let mut bytes = Vec::new();
    stream
        .by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| SourceError::ReadFailed)?;
    if bytes.len() > limit {
        Err(SourceError::OutputTooLarge)
    } else {
        Ok(bytes)
    }
}

fn run_process(
    executable: &str,
    args: &[OsString],
    timeout: Duration,
) -> Result<JournalOutput, SourceError> {
    let mut child = Command::new(executable)
        .args(args)
        // Locale affects diagnostics only. MESSAGE is never translated or changed here.
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => SourceError::Unavailable,
            io::ErrorKind::PermissionDenied => SourceError::PermissionDenied,
            _ => SourceError::ProcessFailed,
        })?;
    let stdout = child.stdout.take().ok_or(SourceError::ReadFailed)?;
    let stderr = child.stderr.take().ok_or(SourceError::ReadFailed)?;
    let (sender, receiver) = mpsc::channel();
    let other_sender = sender.clone();
    let out_reader = thread::spawn(move || {
        let _ = sender.send((true, read_bounded(stdout, MAX_OUTPUT_BYTES)));
    });
    let err_reader = thread::spawn(move || {
        let _ = other_sender.send((false, read_bounded(stderr, MAX_ERROR_BYTES)));
    });
    let deadline = Instant::now() + timeout;
    let mut out = None;
    let mut err = None;
    let mut status = None;
    let result = loop {
        if out.is_none() || err.is_none() {
            match receiver.recv_timeout(Duration::from_millis(10)) {
                Ok((is_out, Ok(bytes))) => {
                    if is_out {
                        out = Some(bytes);
                    } else {
                        err = Some(bytes);
                    }
                }
                Ok((_, Err(error))) => break Err(error),
                Err(mpsc::RecvTimeoutError::Disconnected) => break Err(SourceError::ReadFailed),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        match child.try_wait() {
            Ok(value) => {
                if value.is_some() {
                    status = value;
                }
            }
            Err(_) => break Err(SourceError::ProcessFailed),
        }
        if let (Some(status), Some(stdout), Some(stderr)) = (status, out.as_ref(), err.as_ref()) {
            break Ok(JournalOutput {
                success: status.success(),
                stdout: stdout.clone(),
                stderr: stderr.clone(),
                partial_access: false,
            });
        }
        if Instant::now() >= deadline {
            break Err(SourceError::TimedOut);
        }
        if out.is_some() && err.is_some() {
            thread::sleep(Duration::from_millis(10));
        }
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = out_reader.join();
    let _ = err_reader.join();
    result
}

// journalctl can silently return the caller's split user journal when system
// journal files exist but are unreadable. Test access without reading contents.
fn journal_access_restricted(roots: &[&Path]) -> bool {
    for root in roots {
        let directories = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return true,
            Err(_) => continue,
        };
        for directory in directories.take(64).flatten() {
            let files = match std::fs::read_dir(directory.path()) {
                Ok(entries) => entries,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return true,
                Err(_) => continue,
            };
            for file in files.take(128).flatten() {
                let name = file.file_name();
                let name = name.to_string_lossy();
                if name.starts_with("system")
                    && name.ends_with(".journal")
                    && std::fs::File::open(file.path())
                        .is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied)
                {
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FixtureRunner {
        output: RefCell<Option<Result<JournalOutput, SourceError>>>,
        args: RefCell<Vec<OsString>>,
    }
    impl JournalRunner for FixtureRunner {
        fn run(&self, args: &[OsString]) -> Result<JournalOutput, SourceError> {
            self.args.replace(args.to_vec());
            self.output.borrow_mut().take().unwrap()
        }
    }
    fn fixture(stdout: &[u8], stderr: &str, success: bool) -> JournalEventSource<FixtureRunner> {
        JournalEventSource::with_runner(FixtureRunner {
            output: RefCell::new(Some(Ok(JournalOutput {
                stdout: stdout.to_vec(),
                stderr: stderr.as_bytes().to_vec(),
                success,
                partial_access: false,
            }))),
            args: RefCell::new(Vec::new()),
        })
    }
    #[test]
    fn process_failure() {
        assert_eq!(
            fixture(b"", "journalctl failed", false)
                .read(&JournalQuery::default())
                .unwrap_err(),
            SourceError::ProcessFailed
        );
    }
    #[test]
    fn journal_unavailable() {
        assert_eq!(
            fixture(b"", "No journal files were found", false)
                .read(&JournalQuery::default())
                .unwrap_err(),
            SourceError::Unavailable
        );
        assert_eq!(
            run_process(
                "/missing-pam-manager-journalctl",
                &[],
                Duration::from_secs(1)
            )
            .err(),
            Some(SourceError::Unavailable)
        );
        assert_eq!(
            fixture(b"", "No journal files were found.", true)
                .read(&JournalQuery::default())
                .unwrap_err(),
            SourceError::Unavailable
        );
    }
    #[test]
    fn permission_error() {
        assert_eq!(
            fixture(b"", "Permission denied", false)
                .read(&JournalQuery::default())
                .unwrap_err(),
            SourceError::PermissionDenied
        );
    }
    #[test]
    fn partial_access_preserves_events_and_warning() {
        let result = fixture(
            include_bytes!("../../tests/fixtures/events/sudo.jsonl"),
            "Hint: You are currently not seeing messages from other users",
            true,
        )
        .read(&JournalQuery::default())
        .unwrap();
        assert_eq!(result.events.len(), 1);
        assert!(result.warnings.contains(&EventWarning::PartialAccess));
    }
    #[test]
    fn invalid_utf8_and_malformed_entries_are_skipped() {
        let result = fixture(b"\xff\nnot json\n{}\n", "", true)
            .read(&JournalQuery::default())
            .unwrap();
        assert_eq!(result.warnings, vec![EventWarning::MalformedEntries(2)]);
    }
    #[test]
    fn bounded_reads() {
        assert_eq!(
            read_bounded(&b"12345"[..], 4),
            Err(SourceError::OutputTooLarge)
        );
        let result = fixture("{}\n".repeat(MAX_RECORDS + 1).as_bytes(), "", true)
            .read(&JournalQuery::default())
            .unwrap();
        assert!(result.warnings.contains(&EventWarning::ReadWindowReached));
    }
    #[test]
    fn since_is_one_argument_and_not_a_shell_command() {
        let source = fixture(b"", "", true);
        let since = "2026-10-04; touch /tmp/pam-manager-injection".to_owned();
        source
            .read(&JournalQuery {
                since: Some(since.clone()),
            })
            .unwrap();
        let args = source.runner.args.borrow();
        assert_eq!(args.last(), Some(&OsString::from(since)));
        assert!(args.contains(&OsString::from("--lines=5000")));
    }
    #[test]
    fn rejects_invalid_query() {
        assert_eq!(
            fixture(b"", "", true)
                .read(&JournalQuery {
                    since: Some("\0".into())
                })
                .unwrap_err(),
            SourceError::InvalidQuery
        );
    }
    #[test]
    fn process_timeout() {
        // Direct executable, no shell. Verify child termination under a short deadline.
        assert_eq!(
            run_process("sleep", &[OsString::from("2")], Duration::from_millis(30)).err(),
            Some(SourceError::TimedOut)
        );
    }

    #[test]
    fn process_overflow_is_killed_and_reaped() {
        assert_eq!(
            run_process(
                "head",
                &["-c".into(), "9000000".into(), "/dev/zero".into()],
                Duration::from_secs(2)
            )
            .err(),
            Some(SourceError::OutputTooLarge)
        );
    }

    #[test]
    fn split_user_journal_warns_even_without_journalctl_hint() {
        let source = fixture(
            include_bytes!("../../tests/fixtures/events/sudo.jsonl"),
            "",
            true,
        );
        if let Some(Ok(output)) = source.runner.output.borrow_mut().as_mut() {
            output.partial_access = true;
        }
        let result = source.read(&JournalQuery::default()).unwrap();
        assert_eq!(result.events.len(), 1);
        assert!(result.warnings.contains(&EventWarning::PartialAccess));
    }

    #[test]
    fn invalid_timestamp_takes_precedence_over_partial_access() {
        let source = fixture(b"", "Failed to parse timestamp: invalid-time", false);
        if let Some(Ok(output)) = source.runner.output.borrow_mut().as_mut() {
            output.partial_access = true;
        }
        assert_eq!(
            source.read(&JournalQuery::default()).unwrap_err(),
            SourceError::InvalidQuery
        );
    }
}
