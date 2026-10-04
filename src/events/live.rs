//! Bounded forward cursor reads, never a repeated history window.
use super::parser::parse_entry;
use super::source::{JournalOutput, JournalRunner, SourceError, SystemJournalRunner};
use super::Event;
use crate::state::Error;
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;

pub const BATCH_SIZE: usize = 256;
const FIELDS: &str = "--output-fields=__CURSOR,__REALTIME_TIMESTAMP,MESSAGE,SYSLOG_IDENTIFIER,_COMM,_EXE,_UID,_GID,_PID,_AUDIT_LOGINUID,_SYSTEMD_UNIT,PRIORITY,PAM_USER,USER_NAME";
pub fn validate_cursor(cursor: &str) -> Result<(), Error> {
    if cursor.len() > 1024 || cursor.is_empty() {
        return Err("invalid journal cursor length".into());
    }
    let parts: Vec<_> = cursor.split(';').collect();
    for field in ["s", "i", "b", "m", "t", "x"] {
        if parts
            .iter()
            .filter(|part| {
                part.split_once('=').is_some_and(|(key, value)| {
                    key == field
                        && !value.is_empty()
                        && value.bytes().all(|c| c.is_ascii_hexdigit())
                })
            })
            .count()
            != 1
        {
            return Err(format!("invalid journal cursor field {field}").into());
        }
    }
    if parts.len() != 6 {
        return Err("invalid journal cursor fields".into());
    }
    Ok(())
}
#[derive(Debug)]
pub struct Record {
    pub cursor: String,
    pub event: Option<Event>,
    pub malformed: bool,
}
pub struct CursorSource<R = SystemJournalRunner> {
    pub runner: R,
}
impl Default for CursorSource {
    fn default() -> Self {
        Self {
            runner: SystemJournalRunner,
        }
    }
}
fn args() -> Vec<OsString> {
    ["--no-pager", "--output=json", "--all", FIELDS]
        .into_iter()
        .map(OsString::from)
        .collect()
}
fn checked(output: JournalOutput) -> Result<String, Error> {
    if output.stdout.len() > 8 * 1024 * 1024 || output.stderr.len() > 16384 {
        return Err("journal output exceeds limit".into());
    }
    if output.partial_access {
        return Err(
            "journal access is partial; monitor/follow requires full journal read permission"
                .into(),
        );
    }
    if !output.success {
        return Err("journalctl failed (invalid query/cursor or journal unavailable)".into());
    }
    if !output.stderr.is_empty() {
        return Err("journalctl reported a diagnostic; refusing to acknowledge unread data".into());
    }
    Ok(String::from_utf8(output.stdout)?)
}
pub fn decode_records(text: &str) -> Result<Vec<Record>, Error> {
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for line in text.lines().filter(|l| !l.is_empty()) {
        if records.len() >= BATCH_SIZE {
            return Err("journal batch exceeds limit".into());
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|_| "journal envelope invalid; cursor cannot safely advance")?;
        let cursor = value
            .get("__CURSOR")
            .and_then(Value::as_str)
            .ok_or("journal cursor missing")?;
        validate_cursor(cursor)?;
        if !seen.insert(cursor.to_owned()) {
            continue;
        }
        let parsed = parse_entry(line.as_bytes());
        let malformed = parsed.is_err();
        records.push(Record {
            cursor: cursor.into(),
            event: parsed.ok().flatten(),
            malformed,
        });
    }
    Ok(records)
}
impl<R: JournalRunner> CursorSource<R> {
    fn run(&self, arguments: Vec<OsString>) -> Result<String, Error> {
        checked(
            self.runner
                .run(&arguments)
                .map_err(|e: SourceError| -> Error { e.into() })?,
        )
    }
    pub fn anchor(&self) -> Result<Option<String>, Error> {
        let mut a = args();
        a.push("--lines=1".into());
        Ok(decode_records(&self.run(a)?)?
            .last()
            .map(|r| r.cursor.clone()))
    }
    /// Verify exact cursor identity, since journalctl may silently seek a nearby
    /// record after vacuum instead of reporting a stale cursor.
    pub fn contains(&self, cursor: &str) -> Result<bool, Error> {
        validate_cursor(cursor)?;
        let mut a = args();
        a.extend(["--cursor".into(), cursor.into(), "--lines=+1".into()]);
        Ok(decode_records(&self.run(a)?)?
            .first()
            .is_some_and(|r| r.cursor == cursor))
    }
    pub fn read_after(
        &self,
        cursor: Option<&str>,
        since: Option<&str>,
    ) -> Result<Vec<Record>, Error> {
        let mut a = args();
        a.push("--lines=+256".into());
        if let Some(cursor) = cursor {
            validate_cursor(cursor)?;
            a.extend(["--after-cursor".into(), cursor.into()]);
        } else if let Some(since) = since {
            if since.is_empty() || since.len() > 256 || since.chars().any(char::is_control) {
                return Err("invalid --since".into());
            }
            a.extend(["--since".into(), since.into()]);
        }
        let mut records = decode_records(&self.run(a)?)?;
        records.retain(|r| Some(r.cursor.as_str()) != cursor);
        Ok(records)
    }
}
