use crate::events::{Event, EventResult, EventType};
use crate::rules::safe_text;
use crate::state::{Error, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::io::Read;

pub const MAX_PAYLOAD: usize = 8192;
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notification {
    pub rule_id: String,
    pub event_timestamp: Option<DateTime<Utc>>,
    pub username: Option<String>,
    pub service: Option<String>,
    pub event_type: EventType,
    pub result: EventResult,
    pub token_id: Option<String>,
    pub reason: Option<String>,
    pub remote_host: Option<String>,
    pub source_machine: Option<String>,
}
impl Notification {
    pub fn from_event(rule_id: &str, e: &Event, machine: Option<String>) -> Self {
        Self {
            rule_id: rule_id.into(),
            event_timestamp: e.timestamp,
            username: e.username.clone(),
            service: e.service.clone(),
            event_type: e.event_type,
            result: e.result,
            token_id: e.token_id.clone(),
            reason: e.reason.clone(),
            remote_host: e.remote_host.clone(),
            source_machine: machine,
        }
    }
    pub fn validate(&self) -> Result<(), Error> {
        if !safe_text(&self.rule_id, 128) {
            return Err("notification.rule_id: invalid".into());
        }
        for (name, value) in [
            ("username", &self.username),
            ("service", &self.service),
            ("remote_host", &self.remote_host),
            ("source_machine", &self.source_machine),
            ("token_id", &self.token_id),
            ("reason", &self.reason),
        ] {
            if value.as_ref().is_some_and(|v| !safe_text(v, 256)) {
                return Err(format!("notification.{name}: invalid").into());
            }
        }
        Ok(())
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_PAYLOAD {
            return Err("notification exceeds 8 KiB".into());
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PAYLOAD {
            return Err("notification exceeds 8 KiB".into());
        }
        let value: Self = serde_json::from_slice(bytes)?;
        value.validate()?;
        Ok(value)
    }
}
pub fn receive(reader: impl Read, state: &State) -> Result<(), Error> {
    let mut bytes = Vec::new();
    reader
        .take((MAX_PAYLOAD + 1) as u64)
        .read_to_end(&mut bytes)?;
    let value = Notification::decode(&bytes)?;
    state.append_notification(&value.encode()?)
}
/// Return up to 20 complete, validated records, newest first.
pub fn recent(state: &State) -> Result<Vec<Notification>, Error> {
    let bytes = state.notification_tail(192 * 1024)?;
    Ok(bytes
        .split_inclusive(|b| *b == b'\n')
        .rev()
        .filter_map(|line| Notification::decode(line.strip_suffix(b"\n")?).ok())
        .take(20)
        .collect())
}
pub fn source_machine() -> Option<String> {
    let mut bytes = Vec::new();
    std::fs::File::open("/etc/hostname")
        .ok()?
        .take(257)
        .read_to_end(&mut bytes)
        .ok()?;
    let value = String::from_utf8(bytes).ok()?.trim().to_owned();
    safe_text(&value, 256).then_some(value)
}
