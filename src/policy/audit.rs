use super::{valid_hash, Service};
use crate::{
    events::{Event, EventResult, EventType},
    state::Error,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, os::unix::net::UnixDatagram, time::Duration};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub transaction_id: String,
    pub service: Service,
    pub event_type: EventType,
    pub before_hash: Option<String>,
    pub after_hash: String,
    pub reason: String,
}
impl Audit {
    pub fn event(&self, timestamp: Option<chrono::DateTime<chrono::Utc>>) -> Option<Event> {
        if !super::engine::valid_id(&self.transaction_id)
            || !valid_hash(&self.after_hash)
            || self.before_hash.as_ref().is_some_and(|h| !valid_hash(h))
            || !matches!(
                self.reason.as_str(),
                "planned" | "validated" | "apply_or_verification_failed" | "restored_and_verified"
            )
        {
            return None;
        }
        let result = match self.event_type {
            EventType::PolicyApplyFailed => EventResult::Failure,
            EventType::PolicyPlanCreated
            | EventType::PolicyApplied
            | EventType::PolicyRolledBack => EventResult::Success,
            _ => return None,
        };
        let mut fields = BTreeMap::from([
            ("transaction_id".into(), self.transaction_id.clone()),
            ("after_hash".into(), self.after_hash.clone()),
        ]);
        if let Some(h) = &self.before_hash {
            fields.insert("before_hash".into(), h.clone());
        }
        Some(Event {
            timestamp,
            username: None,
            uid: None,
            service: Some(self.service.name().into()),
            event_type: self.event_type,
            result,
            token_id: None,
            reason: Some(self.reason.clone()),
            remote_host: None,
            tty: None,
            process: Some("pam-manager-policy".into()),
            systemd_unit: None,
            source_fields: fields,
        })
    }
    pub fn journal(&self) -> Result<(), Error> {
        if self.event(None).is_none() {
            return Err("invalid policy audit record".into());
        }
        let socket = UnixDatagram::unbound()?;
        socket.set_write_timeout(Some(Duration::from_millis(500)))?;
        socket.connect("/run/systemd/journal/socket")?;
        socket.send(
            format!(
                "SYSLOG_IDENTIFIER=pam-manager-policy\nPRIORITY=5\nMESSAGE={}\n",
                serde_json::to_string(self)?
            )
            .as_bytes(),
        )?;
        std::thread::sleep(Duration::from_millis(50));
        Ok(())
    }
}
