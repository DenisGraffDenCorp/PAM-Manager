use pam_manager::events::parser::{parse_entry, MAX_ENTRY_BYTES};
use pam_manager::events::{
    EventFilter, EventResult, EventSource, EventType, Events, JournalQuery, SourceError,
};
use serde_json::json;

fn event(value: serde_json::Value) -> pam_manager::events::Event {
    parse_entry(&serde_json::to_vec(&value).unwrap())
        .unwrap()
        .unwrap()
}

#[test]
fn sudo_session_subject_differs_from_logger_and_actor() {
    let entry = parse_entry(include_bytes!("fixtures/events/sudo.jsonl"))
        .unwrap()
        .unwrap();
    assert_eq!(entry.service.as_deref(), Some("sudo"));
    assert_eq!(entry.username.as_deref(), Some("root"));
    assert_eq!(entry.uid, Some(0));
    assert_eq!(
        entry.source_fields.get("_UID").map(String::as_str),
        Some("1000")
    );
    assert_eq!(entry.event_type, EventType::SessionOpened);
    assert_eq!(entry.result, EventResult::Success);
    assert_eq!(
        entry.timestamp.unwrap().to_rfc3339(),
        "2026-10-04T11:32:22.457081+00:00"
    );
}

#[test]
fn sshd_success_sessions_and_failure() {
    let entries: Vec<_> = include_str!("fixtures/events/sshd.jsonl")
        .lines()
        .map(|line| parse_entry(line.as_bytes()).unwrap().unwrap())
        .collect();
    assert_eq!(entries[0].event_type, EventType::AuthenticationSuccess);
    assert_eq!(entries[0].remote_host.as_deref(), Some("10.0.2.2"));
    assert_eq!(entries[0].username.as_deref(), Some("pamtest"));
    assert_eq!(entries[1].event_type, EventType::SessionOpened);
    assert_eq!(entries[1].uid, Some(1000));
    assert_eq!(entries[2].event_type, EventType::SessionClosed);
    assert_eq!(entries[3].event_type, EventType::AuthenticationFailure);
    assert_eq!(entries[3].username.as_deref(), Some("missing"));
    assert_eq!(entries[3].result, EventResult::Failure);
}

#[test]
fn login_authentication_failure() {
    let entry = parse_entry(include_bytes!("fixtures/events/login.jsonl"))
        .unwrap()
        .unwrap();
    assert_eq!(entry.service.as_deref(), Some("login"));
    assert_eq!(entry.tty.as_deref(), Some("/dev/tty1"));
    assert_eq!(entry.username.as_deref(), Some("pamtest"));
    assert_eq!(entry.uid, None);
    assert_eq!(entry.result, EventResult::Failure);
}

#[test]
fn sudo_command_is_attempt_and_not_proof_of_authentication_success() {
    let entry = event(
        json!({"SYSLOG_IDENTIFIER":"sudo","MESSAGE":" pamtest : TTY=pts/1 ; PWD=/home/pamtest ; USER=root ; COMMAND=/usr/bin/true"}),
    );
    assert_eq!(entry.username.as_deref(), Some("pamtest"));
    assert_eq!(entry.tty.as_deref(), Some("pts/1"));
    assert_eq!(entry.event_type, EventType::AuthenticationAttempt);
    assert_eq!(entry.result, EventResult::Unknown);
}

#[test]
fn malformed_entry_never_panics() {
    for bytes in [
        &b"{"[..],
        &b"[]"[..],
        &b"null"[..],
        &b"\xff"[..],
        &b"{\"MESSAGE\":1}"[..],
    ] {
        let _ = parse_entry(bytes);
    }
}

#[test]
fn absent_username_is_unknown() {
    assert_eq!(event(json!({"SYSLOG_IDENTIFIER":"sudo", "MESSAGE":"pam_unix(sudo:auth): authentication failure; user="})).username, None);
}

#[test]
fn absent_service_is_unknown() {
    assert_eq!(
        event(json!({"MESSAGE":"pam_unix: authentication failure"})).service,
        None
    );
}

#[test]
fn absent_timestamp_is_unknown() {
    assert_eq!(event(json!({"SYSLOG_IDENTIFIER":"sudo"})).timestamp, None);
}

#[test]
fn malformed_timestamp_is_unknown() {
    for value in ["not a time", "18446744073709551615", "-1", "1.5"] {
        assert_eq!(
            event(json!({"SYSLOG_IDENTIFIER":"sudo", "__REALTIME_TIMESTAMP":value})).timestamp,
            None
        );
    }
}

#[test]
fn unknown_event_does_not_infer_success() {
    let entry = event(
        json!({"SYSLOG_IDENTIFIER":"sshd", "MESSAGE":"successful-looking connection established"}),
    );
    assert_eq!(entry.event_type, EventType::Unknown);
    assert_eq!(entry.result, EventResult::Unknown);
}

#[test]
fn accepted_looking_messages_and_malformed_ssh_fields_are_unknown() {
    for message in [
        "Accepted unverified for pamtest from 10.0.2.2 port 22",
        "Accepted publickey for pamtest from 10.0.2.2 port invalid",
        "Accepted publickey for user from",
        "Failed vague for pamtest from host port 22",
    ] {
        assert_eq!(
            event(json!({"SYSLOG_IDENTIFIER":"sshd", "MESSAGE":message})).result,
            EventResult::Unknown
        );
    }
}

#[test]
fn pam_message_detects_other_services_and_process_fallback() {
    assert_eq!(
        event(json!({"MESSAGE":"pam_unix(custom-pam:session): session closed for user alice"}))
            .service
            .as_deref(),
        Some("custom-pam")
    );
    assert_eq!(
        event(json!({"SYSLOG_IDENTIFIER":"unknown", "_COMM":"sudo"}))
            .service
            .as_deref(),
        Some("sudo")
    );
}

#[test]
fn unknown_additional_fields_are_ignored_without_disclosing_messages() {
    let entry = event(
        json!({"SYSLOG_IDENTIFIER":"sudo", "NEW_JOURNAL_FIELD":{"secret":"password"}, "MESSAGE":"COMMAND=secret"}),
    );
    let serialized = serde_json::to_string(&entry).unwrap();
    assert!(!serialized.contains("secret"));
    assert!(!serialized.contains("MESSAGE"));
}

#[test]
fn binary_and_array_fields_are_unknown() {
    let entry = event(
        json!({"SYSLOG_IDENTIFIER":"sudo", "MESSAGE":[255,1], "__REALTIME_TIMESTAMP":["1","2"], "_COMM":["one","two"]}),
    );
    assert_eq!(entry.timestamp, None);
    assert_eq!(entry.process, None);
    assert_eq!(entry.result, EventResult::Unknown);
}

#[test]
fn huge_message_is_rejected() {
    assert!(parse_entry(
        &serde_json::to_vec(
            &json!({"SYSLOG_IDENTIFIER":"sudo", "MESSAGE":"a".repeat(MAX_ENTRY_BYTES)})
        )
        .unwrap()
    )
    .is_err());
}

#[test]
fn terminal_control_characters_are_not_exposed() {
    let entry = event(
        json!({"SYSLOG_IDENTIFIER":"sudo", "_COMM":"sudo\u{1b}[31m", "MESSAGE":"pam_unix(sudo:auth): authentication failure; user=bad\u{1b}name"}),
    );
    assert_eq!(entry.username, None);
    assert!(!serde_json::to_string(&entry).unwrap().contains("\\u001b"));
}

#[test]
fn unrelated_journal_entries_are_excluded() {
    assert!(parse_entry(
        br#"{"SYSLOG_IDENTIFIER":"kernel","MESSAGE":"session opened successfully"}"#
    )
    .unwrap()
    .is_none());
}

struct FixtureEventSource;
impl EventSource for FixtureEventSource {
    fn read(&self, _: &JournalQuery) -> Result<Events, SourceError> {
        Ok(Events {
            events: include_str!("fixtures/events/sshd.jsonl")
                .lines()
                .map(|line| parse_entry(line.as_bytes()).unwrap().unwrap())
                .collect(),
            warnings: vec![],
        })
    }
}

#[test]
fn filter_by_user() {
    let values = FixtureEventSource
        .read(&JournalQuery::default())
        .unwrap()
        .events;
    assert_eq!(
        EventFilter {
            username: Some("pamtest".into()),
            ..EventFilter::default()
        }
        .apply(values)
        .len(),
        3
    );
}

#[test]
fn filter_by_service() {
    let mut values = FixtureEventSource
        .read(&JournalQuery::default())
        .unwrap()
        .events;
    values.push(
        parse_entry(include_bytes!("fixtures/events/sudo.jsonl"))
            .unwrap()
            .unwrap(),
    );
    assert_eq!(
        EventFilter {
            service: Some("sudo".into()),
            ..EventFilter::default()
        }
        .apply(values)
        .len(),
        1
    );
}

#[test]
fn filter_by_result() {
    let values = FixtureEventSource
        .read(&JournalQuery::default())
        .unwrap()
        .events;
    let filtered = EventFilter {
        result: Some(EventResult::Failure),
        ..EventFilter::default()
    }
    .apply(values);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].username.as_deref(), Some("missing"));
}

#[test]
fn limit_applies_after_filtering() {
    let values = FixtureEventSource
        .read(&JournalQuery::default())
        .unwrap()
        .events;
    assert_eq!(
        EventFilter {
            username: Some("pamtest".into()),
            limit: 2,
            ..EventFilter::default()
        }
        .apply(values.clone())
        .len(),
        2
    );
    assert!(EventFilter {
        limit: 0,
        ..EventFilter::default()
    }
    .apply(values)
    .is_empty());
}
