use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    AuthenticationAttempt,
    AuthenticationFailure,
    AuthenticationSuccess,
    SessionOpened,
    SessionClosed,
    /// Produced by the isolated USB helper after real token verification.
    UsbAuthenticationSuccess,
    UsbAuthenticationFailure,
    PolicyPlanCreated,
    PolicyApplied,
    PolicyApplyFailed,
    PolicyRolledBack,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventResult {
    Success,
    Failure,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Event {
    pub timestamp: Option<DateTime<Utc>>,
    pub username: Option<String>,
    /// Subject UID when explicitly provided. Journal _UID is the logger, not the subject.
    pub uid: Option<u32>,
    pub service: Option<String>,
    pub event_type: EventType,
    pub result: EventResult,
    pub token_id: Option<String>,
    pub reason: Option<String>,
    pub remote_host: Option<String>,
    pub tty: Option<String>,
    pub process: Option<String>,
    pub systemd_unit: Option<String>,
    /// Allowlisted diagnostic fields only; command lines and MESSAGE can contain secrets.
    pub source_fields: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "count", rename_all = "snake_case")]
pub enum EventWarning {
    PartialAccess,
    MalformedEntries(usize),
    ReadWindowReached,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Events {
    pub events: Vec<Event>,
    pub warnings: Vec<EventWarning>,
}
