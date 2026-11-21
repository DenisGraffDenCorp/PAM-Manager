use super::{Event, EventResult, EventType};
use chrono::DateTime;
use serde_json::Value;
use std::collections::BTreeMap;

pub const MAX_ENTRY_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MalformedEntry;

/// A journal record is one JSON object. Missing or binary fields stay unknown.
pub fn parse_entry(bytes: &[u8]) -> Result<Option<Event>, MalformedEntry> {
    if bytes.len() > MAX_ENTRY_BYTES {
        return Err(MalformedEntry);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| MalformedEntry)?;
    let object = value.as_object().ok_or(MalformedEntry)?;
    let field = |key: &str| object.get(key).and_then(Value::as_str);
    if field("SYSLOG_IDENTIFIER") == Some("pam-manager-usb") {
        if field("_UID") != Some("0")
            || !field("_EXE").is_some_and(crate::paths::is_managed_usb_helper)
        {
            return Ok(None);
        }
        let audit: crate::usb_auth::Audit =
            serde_json::from_str(field("MESSAGE").unwrap_or("")).map_err(|_| MalformedEntry)?;
        let timestamp = field("__REALTIME_TIMESTAMP")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|n| (0..=253_402_300_799_999_999).contains(n))
            .and_then(DateTime::from_timestamp_micros);
        return Ok(audit.event(timestamp));
    }
    if field("SYSLOG_IDENTIFIER") == Some("pam-manager-policy") {
        if field("_UID") != Some("0") || !field("_EXE").is_some_and(crate::paths::is_managed_cli) {
            return Ok(None);
        }
        let audit: crate::policy::audit::Audit =
            serde_json::from_str(field("MESSAGE").unwrap_or("")).map_err(|_| MalformedEntry)?;
        let timestamp = field("__REALTIME_TIMESTAMP")
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(DateTime::from_timestamp_micros);
        return Ok(audit.event(timestamp));
    }
    let message = field("MESSAGE").unwrap_or("");
    let pam = pam_parts(message);
    let service = pam
        .map(|(service, _)| service)
        .or_else(|| field("SYSLOG_IDENTIFIER").and_then(service_name))
        .or_else(|| field("_COMM").and_then(service_name));
    if service.is_none() && !message.starts_with("pam_") {
        return Ok(None);
    }
    let body = pam.map(|(_, body)| body).unwrap_or(message).trim_start();
    let (event_type, result) = classify(service, body, pam.is_some());
    let mut username = field("PAM_USER")
        .or_else(|| field("USER_NAME"))
        .and_then(token);
    let mut uid = None;
    let mut remote_host = assignment(body, "rhost=");
    let mut tty = assignment(body, "tty=").or_else(|| assignment(body, "TTY="));
    if let Some(subject) = body
        .strip_prefix("session opened for user ")
        .or_else(|| body.strip_prefix("session closed for user "))
    {
        let name = subject.split_whitespace().next().unwrap_or("");
        username = token(name.split('(').next().unwrap_or(""));
        uid = name
            .split_once("(uid=")
            .and_then(|(_, rest)| rest.strip_suffix(')'))
            .and_then(|value| value.parse().ok());
    } else if service == Some("sshd") {
        if let Some((_, user, host)) = ssh_authentication(body) {
            username = Some(user);
            remote_host = Some(host);
        } else if let Some(rest) = body.strip_prefix("Disconnected from user ") {
            let mut words = rest.split_whitespace();
            username = words.next().and_then(token);
            remote_host = words.next().and_then(token);
        } else if let Some(rest) = body.strip_prefix("Invalid user ") {
            username = rest.split_whitespace().next().and_then(token);
            remote_host = rest
                .split_once(" from ")
                .and_then(|(_, host)| host.split_whitespace().next())
                .and_then(token);
        }
    } else if service == Some("sudo") && body.contains(" ; COMMAND=") {
        username = body
            .split_once(" : ")
            .and_then(|(user, _)| token(user.trim()));
        tty = assignment(body, "TTY=");
    }
    if username.is_none() {
        username = assignment(body, "user=");
    }
    let timestamp = field("__REALTIME_TIMESTAMP")
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| (0..=253_402_300_799_999_999).contains(value))
        .and_then(DateTime::from_timestamp_micros);
    let mut source_fields = BTreeMap::new();
    for name in [
        "SYSLOG_IDENTIFIER",
        "_UID",
        "_GID",
        "_PID",
        "_AUDIT_LOGINUID",
        "PRIORITY",
    ] {
        if let Some(value) = field(name) {
            source_fields.insert(name.to_owned(), clean(value));
        }
    }
    Ok(Some(Event {
        timestamp,
        username,
        uid,
        service: service.map(clean),
        event_type,
        result,
        token_id: None,
        reason: None,
        remote_host,
        tty,
        process: field("_COMM").map(clean),
        systemd_unit: field("_SYSTEMD_UNIT").map(clean),
        source_fields,
    }))
}

fn service_name(identifier: &str) -> Option<&str> {
    match identifier {
        "sshd" | "sshd-session" | "sshd-auth" => Some("sshd"),
        "sudo" | "su" | "login" | "runuser" | "sddm" | "lightdm" | "gdm-password"
        | "gdm-session-worker" | "gdm-autologin" => Some(identifier),
        _ => None,
    }
}

fn pam_parts(message: &str) -> Option<(&str, &str)> {
    let rest = message.strip_prefix("pam_")?;
    let (module, rest) = rest.split_once('(')?;
    if !module
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    let (header, body) = rest.split_once("): ")?;
    let (service, _) = header.split_once(':')?;
    token(service)?;
    Some((service, body))
}

fn classify(service: Option<&str>, body: &str, pam: bool) -> (EventType, EventResult) {
    if pam && body.starts_with("session opened for user ") {
        (EventType::SessionOpened, EventResult::Success)
    } else if pam && body.starts_with("session closed for user ") {
        (EventType::SessionClosed, EventResult::Success)
    } else if (pam
        && (body == "authentication failure" || body.starts_with("authentication failure;")))
        || (service == Some("sshd")
            && ssh_authentication(body).is_some_and(|(success, _, _)| !success))
    {
        (EventType::AuthenticationFailure, EventResult::Failure)
    } else if (service == Some("sshd")
        && ssh_authentication(body).is_some_and(|(success, _, _)| success))
        || (pam && body == "authentication success")
    {
        (EventType::AuthenticationSuccess, EventResult::Success)
    } else if (service == Some("sudo") && body.contains(" ; COMMAND="))
        || (service == Some("sshd") && body.starts_with("Invalid user "))
    {
        (EventType::AuthenticationAttempt, EventResult::Unknown)
    } else {
        (EventType::Unknown, EventResult::Unknown)
    }
}

fn ssh_authentication(body: &str) -> Option<(bool, String, String)> {
    let words: Vec<_> = body.split_whitespace().collect();
    let success = match words.first().copied()? {
        "Accepted" => true,
        "Failed" => false,
        _ => return None,
    };
    if !matches!(
        words.get(1).copied()?,
        "password" | "publickey" | "keyboard-interactive/pam" | "hostbased" | "gssapi-with-mic"
    ) || words.get(2) != Some(&"for")
    {
        return None;
    }
    let user_index =
        if !success && words.get(3) == Some(&"invalid") && words.get(4) == Some(&"user") {
            5
        } else {
            3
        };
    if words.get(user_index + 1) != Some(&"from")
        || words.get(user_index + 3) != Some(&"port")
        || words.get(user_index + 4)?.parse::<u16>().is_err()
    {
        return None;
    }
    Some((
        success,
        token(words.get(user_index)?)?,
        token(words.get(user_index + 2)?)?,
    ))
}

fn assignment(message: &str, key: &str) -> Option<String> {
    message.split_whitespace().find_map(|word| {
        word.strip_prefix(key)
            .and_then(|value| token(value.trim_end_matches(';')))
    })
}

fn token(value: &str) -> Option<String> {
    if value.is_empty()
        || value.len() > 256
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        None
    } else {
        Some(value.to_owned())
    }
}

fn clean(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}
