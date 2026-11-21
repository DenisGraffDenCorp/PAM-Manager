use pam_manager::actions::{
    bounded_process, ssh_args, ActionExecutor, ProcessOutput, ProcessRunner, OUTPUT_LIMIT,
};
use pam_manager::events::live::{decode_records, validate_cursor, CursorSource, Record};
use pam_manager::events::source::{JournalOutput, JournalRunner, SourceError};
use pam_manager::events::{Event, EventResult, EventType};
use pam_manager::monitor::process_record;
use pam_manager::notification::{receive, Notification, MAX_PAYLOAD};
use pam_manager::rules::{RuleEngine, Target};
use pam_manager::state::{Error, State};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

const C1: &str = "s=aa;i=1;b=bb;m=1;t=1;x=1";
const C2: &str = "s=aa;i=2;b=bb;m=2;t=2;x=2";
const CONFIG: &str = r#"
[targets.admin]
host = "127.0.0.1"
port = 22
user = "pamadmin"
identity_file = "/home/test/key"
known_hosts_file = "/home/test/known_hosts"
[[rules]]
id = "login"
enabled = true
[rules.match]
user = "pamtest"
service = "sshd"
event_type = "authentication_success"
result = "success"
[[rules.actions]]
type = "ssh"
target = "admin"
"#;
fn event() -> Event {
    Event {
        timestamp: chrono::DateTime::from_timestamp(1700000000, 123000),
        username: Some("pamtest".into()),
        uid: None,
        service: Some("sshd".into()),
        event_type: EventType::AuthenticationSuccess,
        result: EventResult::Success,
        remote_host: Some("127.0.0.1".into()),
        tty: None,
        process: None,
        systemd_unit: None,
        source_fields: BTreeMap::new(),
        token_id: None,
        reason: None,
    }
}
fn notification() -> Notification {
    Notification::from_event("login", &event(), Some("test-vm".into()))
}
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "pam-live-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    fn state(&self) -> State {
        State::open(&self.0).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn cursor_validation() {
    validate_cursor(C1).unwrap();
    for bad in [
        "",
        "bogus",
        "s=aa;i=1;b=bb;m=1;t=1;x=1\n",
        "s=aa;i=1;b=bb;m=1;t=1;x=1;extra=f",
        "s=aa;i=1;b=bb;m=1;t=1;x=1;$(cmd)",
    ] {
        assert!(validate_cursor(bad).is_err(), "{bad}");
    }
}
#[test]
fn cursor_missing_is_normal() {
    assert_eq!(Temp::new().state().load_cursor().unwrap(), None);
}
#[test]
fn cursor_atomic_roundtrip_replacement() {
    let t = Temp::new();
    let s = t.state();
    s.save_cursor(C1).unwrap();
    s.save_cursor(C2).unwrap();
    assert_eq!(s.load_cursor().unwrap().as_deref(), Some(C2));
    assert_eq!(fs::read_dir(&t.0).unwrap().count(), 1);
    assert_eq!(
        fs::metadata(t.0.join("journal.cursor"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
#[test]
fn cursor_invalid_state_returns_typed_error() {
    let t = Temp::new();
    fs::write(t.0.join("journal.cursor"), "bad").unwrap();
    fs::set_permissions(
        t.0.join("journal.cursor"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(t
        .state()
        .load_cursor()
        .unwrap_err()
        .is::<pam_manager::state::InvalidCursor>());
}
#[test]
fn cursor_invalid_utf8_returns_error() {
    let t = Temp::new();
    fs::write(t.0.join("journal.cursor"), [255]).unwrap();
    fs::set_permissions(
        t.0.join("journal.cursor"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(t.state().load_cursor().is_err());
}
#[test]
fn cursor_failed_validation_preserves_old_state() {
    let t = Temp::new();
    let s = t.state();
    s.save_cursor(C1).unwrap();
    assert!(s.save_cursor("invalid").is_err());
    assert_eq!(s.load_cursor().unwrap().as_deref(), Some(C1));
}
#[test]
fn state_lock_excludes_second_monitor() {
    let t = Temp::new();
    let s = t.state();
    let lock = s.lock("monitor.lock").unwrap();
    assert!(s.lock("monitor.lock").is_err());
    drop(lock);
    assert!(s.lock("monitor.lock").is_ok());
}
#[test]
fn state_symlink_directory_refused() {
    let t = Temp::new();
    symlink(&t.0, t.0.join("linked")).unwrap();
    assert!(State::open(&t.0.join("linked")).is_err());
}
#[test]
fn cursor_symlink_refused() {
    let t = Temp::new();
    fs::write(t.0.join("elsewhere"), C1).unwrap();
    symlink("elsewhere", t.0.join("journal.cursor")).unwrap();
    assert!(t.state().load_cursor().is_err());
}
#[test]
fn state_traversal_and_public_directory_refused() {
    let t = Temp::new();
    assert!(State::open(&t.0.join("../escape")).is_err());
    fs::set_permissions(&t.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(State::open(&t.0).is_err());
}
#[test]
fn config_symlink_and_public_write_refused() {
    let t = Temp::new();
    fs::write(t.0.join("rules"), CONFIG).unwrap();
    symlink("rules", t.0.join("linked")).unwrap();
    assert!(RuleEngine::load(&t.0.join("linked")).is_err());
    fs::set_permissions(t.0.join("rules"), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(RuleEngine::load(&t.0.join("rules")).is_err());
}

#[test]
fn rule_all_criteria_match() {
    let e = RuleEngine::parse(CONFIG).unwrap();
    assert_eq!(e.matching(&event()).count(), 1);
}
#[test]
fn rule_exact_each_criterion_mismatch() {
    let engine = RuleEngine::parse(CONFIG).unwrap();
    let original = event();
    let mut changes = vec![original.clone(); 5];
    changes[0].username = Some("other".into());
    changes[1].service = Some("sudo".into());
    changes[2].event_type = EventType::AuthenticationFailure;
    changes[3].result = EventResult::Failure;
    changes[4].username = None;
    for e in changes {
        assert_eq!(engine.matching(&e).count(), 0);
    }
}
#[test]
fn rule_remote_host_exact() {
    let e = RuleEngine::parse(&CONFIG.replace(
        "user = \"pamtest\"",
        "user = \"pamtest\"\nremote_host = \"10.0.0.1\"",
    ))
    .unwrap();
    assert_eq!(e.matching(&event()).count(), 0);
}
#[test]
fn rule_disabled_never_matches() {
    let e = RuleEngine::parse(&CONFIG.replace("enabled = true", "enabled = false")).unwrap();
    assert_eq!(e.matching(&event()).count(), 0);
}
#[test]
fn rule_absent_criteria_are_wildcards() {
    let e =
        RuleEngine::parse("[[rules]]\nid='wild'\nenabled=true\n[[rules.actions]]\ntype='console'")
            .unwrap();
    let mut unknown = event();
    unknown.username = None;
    unknown.service = None;
    unknown.result = EventResult::Unknown;
    assert_eq!(e.matching(&unknown).count(), 1);
}
#[test]
fn rule_duplicate_id_is_contextual_error() {
    let rules = CONFIG.split("[[rules]]").nth(1).unwrap();
    let bad = format!("{CONFIG}\n[[rules]]{rules}");
    assert!(RuleEngine::parse(&bad)
        .unwrap_err()
        .to_string()
        .contains("duplicate id"));
}
#[test]
fn rule_empty_id_rejected() {
    assert!(RuleEngine::parse(&CONFIG.replace("id = \"login\"", "id = \"\"")).is_err());
}
#[test]
fn rule_missing_target_context() {
    let error = RuleEngine::parse(&CONFIG.replace("target = \"admin\"", "target = \"missing\""))
        .unwrap_err()
        .to_string();
    assert!(error.contains("login") && error.contains("actions.target"));
}
#[test]
fn rule_unknown_action_and_event_are_rejected() {
    for (old, new) in [
        ("type = \"ssh\"", "type = \"exec\""),
        ("authentication_success", "unknown_event"),
    ] {
        let error = RuleEngine::parse(&CONFIG.replace(old, new))
            .unwrap_err()
            .to_string();
        assert!(error.contains("login"));
    }
}
#[test]
fn rule_malformed_and_empty_actions_are_rejected() {
    assert!(RuleEngine::parse("[[broken").is_err());
    assert!(RuleEngine::parse("[[rules]]\nid='empty'\nenabled=true\nactions=[]").is_err());
}
#[test]
fn rule_future_usb_producer_matches_without_fake_journal_data() {
    let engine =
        RuleEngine::parse(&CONFIG.replace("authentication_success", "usb_authentication_success"))
            .unwrap();
    let mut e = event();
    assert_eq!(engine.matching(&e).count(), 0);
    e.event_type = EventType::UsbAuthenticationSuccess;
    assert_eq!(engine.matching(&e).count(), 1);
}
#[test]
fn target_shell_and_option_injection_rejected() {
    for (old, new) in [
        ("127.0.0.1", "-oProxyCommand=evil"),
        ("pamadmin", "user; touch /tmp/evil"),
        ("/home/test/key", "relative"),
        ("port = 22", "port = 0"),
    ] {
        assert!(RuleEngine::parse(&CONFIG.replace(old, new)).is_err());
    }
    let bad = format!(
        "{}\n",
        CONFIG.replace(
            "known_hosts_file = \"/home/test/known_hosts\"",
            "known_hosts_file = \"/home/test/known_hosts\"\nreceiver_binary = \"/bin/x;touch\""
        )
    );
    assert!(RuleEngine::parse(&bad).is_err());
}

#[test]
fn notification_json_roundtrip_allowlist() {
    let mut e = event();
    e.source_fields
        .insert("SECRET".into(), "do not send".into());
    let n = Notification::from_event("login", &e, None);
    let bytes = n.encode().unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("SECRET"));
    assert_eq!(Notification::decode(&bytes).unwrap(), n);
}
#[test]
fn notification_missing_optional_fields_accepted() {
    let n = Notification::decode(br#"{"rule_id":"r","event_type":"unknown","result":"unknown"}"#)
        .unwrap();
    assert_eq!(n.username, None);
}
#[test]
fn notification_invalid_missing_required_extra_and_controls_rejected() {
    for bad in [
        b"invalid".as_slice(),
        br#"{"rule_id":"r"}"#,
        br#"{"rule_id":"r","event_type":"unknown","result":"unknown","command":"evil"}"#,
        br#"{"rule_id":"x\n","event_type":"unknown","result":"unknown"}"#,
        &[255],
    ] {
        assert!(Notification::decode(bad).is_err());
    }
}
#[test]
fn notification_payload_limit_and_concatenation_rejected() {
    assert!(Notification::decode(&vec![b' '; MAX_PAYLOAD + 1]).is_err());
    let n = notification().encode().unwrap();
    assert!(Notification::decode(&[n.clone(), n].concat()).is_err());
}
#[test]
fn receiver_durable_jsonl_and_invalid_no_append() {
    let t = Temp::new();
    let state = t.state();
    let bytes = notification().encode().unwrap();
    receive(bytes.as_slice(), &state).unwrap();
    assert!(receive(b"{}".as_slice(), &state).is_err());
    let saved = fs::read(t.0.join("notifications.jsonl")).unwrap();
    assert_eq!(saved.last(), Some(&b'\n'));
    assert_eq!(Notification::decode(&saved).unwrap(), notification());
}
#[test]
fn receiver_symlink_output_refused() {
    let t = Temp::new();
    fs::write(t.0.join("other"), "untouched").unwrap();
    symlink("other", t.0.join("notifications.jsonl")).unwrap();
    assert!(receive(notification().encode().unwrap().as_slice(), &t.state()).is_err());
    assert_eq!(fs::read_to_string(t.0.join("other")).unwrap(), "untouched");
}

type CapturedCall = (String, Vec<OsString>, Vec<u8>);
#[derive(Default)]
struct Mock {
    calls: RefCell<Vec<CapturedCall>>,
    fail: bool,
    missing_ack: bool,
    overflow: bool,
}
impl ProcessRunner for Mock {
    fn run(
        &self,
        program: &str,
        args: &[OsString],
        input: &[u8],
        timeout: Duration,
    ) -> Result<ProcessOutput, Error> {
        assert_eq!(timeout, Duration::from_secs(15));
        self.calls
            .borrow_mut()
            .push((program.into(), args.to_vec(), input.to_vec()));
        Ok(ProcessOutput {
            success: !self.fail,
            stdout: if self.missing_ack {
                vec![]
            } else {
                b"received\n".to_vec()
            },
            stderr: if self.overflow {
                vec![b'x'; OUTPUT_LIMIT + 1]
            } else {
                vec![]
            },
        })
    }
}
#[test]
fn ssh_argv_fixed_receiver_and_payload_stdin() {
    let engine = RuleEngine::parse(CONFIG).unwrap();
    let executor = ActionExecutor {
        runner: Mock::default(),
    };
    let mut n = notification();
    n.username = Some("$(touch /tmp/evil);'quoted'".into());
    executor
        .execute(&engine.rules[0].actions[0], &engine, &n)
        .unwrap();
    let calls = executor.runner.calls.borrow();
    assert_eq!(calls[0].0, "ssh");
    assert_eq!(
        calls[0].1.last().unwrap(),
        &std::ffi::OsString::from(format!("{} notify receive", pam_manager::paths::CLI_PATH))
    );
    assert!(!calls[0]
        .1
        .iter()
        .any(|a| a.to_string_lossy().contains("touch")));
    assert_eq!(Notification::decode(&calls[0].2).unwrap(), n);
    assert!(calls[0].1.contains(&"StrictHostKeyChecking=yes".into()));
    assert!(calls[0].1.contains(&"BatchMode=yes".into()));
}
#[test]
fn ssh_nonzero_missing_ack_and_overflow_fail() {
    let engine = RuleEngine::parse(CONFIG).unwrap();
    for mock in [
        Mock {
            fail: true,
            ..Mock::default()
        },
        Mock {
            missing_ack: true,
            ..Mock::default()
        },
        Mock {
            overflow: true,
            ..Mock::default()
        },
    ] {
        assert!(ActionExecutor { runner: mock }
            .execute(&engine.rules[0].actions[0], &engine, &notification())
            .is_err());
    }
}
#[test]
fn process_spawn_failure() {
    assert!(bounded_process("/missing-pam-process", &[], b"", Duration::from_secs(1)).is_err());
}
#[test]
fn process_timeout_kills_descendant_and_reaps() {
    let now = Instant::now();
    let result = bounded_process(
        "/bin/sh",
        &["-c".into(), "sleep 10".into()],
        b"",
        Duration::from_millis(100),
    );
    assert!(result.unwrap_err().to_string().contains("timed out"));
    assert!(now.elapsed() < Duration::from_secs(3));
}
#[test]
fn process_stderr_bound_and_nonzero_status() {
    let result = bounded_process(
        "/bin/sh",
        &["-c".into(), "head -c 20000 /dev/zero >&2".into()],
        b"",
        Duration::from_secs(2),
    );
    assert!(result.is_err());
    assert!(
        !bounded_process("/bin/false", &[], b"", Duration::from_secs(1))
            .unwrap()
            .success
    );
}
#[test]
fn process_real_stdin_roundtrip() {
    let output =
        bounded_process("/bin/cat", &[], b"data via stdin", Duration::from_secs(1)).unwrap();
    assert_eq!(output.stdout, b"data via stdin");
}
#[test]
fn action_failure_does_not_ack_cursor() {
    let t = Temp::new();
    let state = t.state();
    state.save_cursor(C1).unwrap();
    let record = Record {
        cursor: C2.into(),
        event: Some(event()),
        malformed: false,
    };
    let engine = RuleEngine::parse(CONFIG).unwrap();
    assert!(process_record(
        &record,
        &engine,
        &ActionExecutor {
            runner: Mock {
                fail: true,
                ..Mock::default()
            }
        },
        &state,
        None
    )
    .is_err());
    assert_eq!(state.load_cursor().unwrap().as_deref(), Some(C1));
}
#[test]
fn action_success_then_ack_and_nonmatching_ack() {
    let t = Temp::new();
    let state = t.state();
    let engine = RuleEngine::parse(CONFIG).unwrap();
    let executor = ActionExecutor {
        runner: Mock::default(),
    };
    let mut record = Record {
        cursor: C1.into(),
        event: Some(event()),
        malformed: false,
    };
    process_record(&record, &engine, &executor, &state, None).unwrap();
    assert_eq!(executor.runner.calls.borrow().len(), 1);
    record.cursor = C2.into();
    record.event.as_mut().unwrap().username = None;
    process_record(&record, &engine, &executor, &state, None).unwrap();
    assert_eq!(executor.runner.calls.borrow().len(), 1);
    assert_eq!(state.load_cursor().unwrap().as_deref(), Some(C2));
}

struct JournalMock {
    outputs: RefCell<Vec<String>>,
    args: RefCell<Vec<Vec<OsString>>>,
}
impl JournalRunner for JournalMock {
    fn run(&self, args: &[OsString]) -> Result<JournalOutput, SourceError> {
        self.args.borrow_mut().push(args.to_vec());
        Ok(JournalOutput {
            success: true,
            stdout: self.outputs.borrow_mut().remove(0).into_bytes(),
            stderr: vec![],
            partial_access: false,
        })
    }
}
fn entry(cursor: &str) -> String {
    serde_json::json!({"__CURSOR": cursor,"__REALTIME_TIMESTAMP":"1700000000000123","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"Accepted publickey for pamtest from 127.0.0.1 port 12345 ssh2"}).to_string()
}
#[test]
fn incremental_forward_args_and_clean_resume() {
    let source = CursorSource {
        runner: JournalMock {
            outputs: RefCell::new(vec![entry(C1), entry(C1), entry(C2), "".into()]),
            args: RefCell::new(vec![]),
        },
    };
    assert_eq!(source.anchor().unwrap().as_deref(), Some(C1));
    assert!(source.contains(C1).unwrap());
    let records = source.read_after(Some(C1), None).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].cursor, C2);
    assert!(source.read_after(Some(C2), None).unwrap().is_empty());
    let args = source.runner.args.borrow();
    assert!(args[2].contains(&"--lines=+256".into()));
    assert!(args[2].contains(&"--after-cursor".into()));
    assert!(!args[2].contains(&"--reverse".into()));
    assert_eq!(args[3].last().unwrap(), C2);
}
#[test]
fn stale_cursor_identity_detected() {
    let source = CursorSource {
        runner: JournalMock {
            outputs: RefCell::new(vec![entry(C2)]),
            args: RefCell::new(vec![]),
        },
    };
    assert!(!source.contains(C1).unwrap());
}
#[test]
fn journal_duplicate_cursor_not_delivered_twice() {
    assert_eq!(
        decode_records(&format!("{}\n{}", entry(C1), entry(C1)))
            .unwrap()
            .len(),
        1
    );
}
#[test]
fn malformed_envelope_does_not_advance_cursor() {
    for input in ["not json", "{}", "{\"__CURSOR\":\"invalid\"}"] {
        assert!(decode_records(input).is_err());
    }
}
#[test]
fn oversized_event_with_valid_cursor_can_be_skipped() {
    let input =
        serde_json::json!({"__CURSOR":C1,"SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x".repeat(70000)})
            .to_string();
    let r = decode_records(&input).unwrap();
    assert!(r[0].malformed);
    assert!(r[0].event.is_none());
}
#[test]
fn live_filter_on_incremental_events() {
    let records = decode_records(&entry(C1)).unwrap();
    let mut filter = pam_manager::events::EventFilter {
        service: Some("sudo".into()),
        ..Default::default()
    };
    assert!(filter
        .apply(vec![records[0].event.clone().unwrap()])
        .is_empty());
    filter.service = Some("sshd".into());
    assert_eq!(
        filter.apply(vec![records[0].event.clone().unwrap()]).len(),
        1
    );
}
#[test]
fn ssh_target_direct_validation() {
    let target: Target = RuleEngine::parse(CONFIG)
        .unwrap()
        .targets
        .remove("admin")
        .unwrap();
    assert!(ssh_args(&target).is_ok());
    let mut bad = target;
    bad.receiver_binary = "/bin/cmd $(evil)".into();
    assert!(ssh_args(&bad).is_err());
}

#[test]
fn receiver_incomplete_tail_is_rejected_without_merging_records() {
    let t = Temp::new();
    let state = t.state();
    let path = t.0.join("notifications.jsonl");
    fs::write(&path, b"{\"rule_id\":").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(receive(notification().encode().unwrap().as_slice(), &state).is_err());
    assert_eq!(fs::read(path).unwrap(), b"{\"rule_id\":");
}

#[test]
fn cursor_recovery_reads_oldest_retained_without_epoch_timestamp() {
    let source = CursorSource {
        runner: JournalMock {
            outputs: RefCell::new(vec![entry(C1)]),
            args: RefCell::new(vec![]),
        },
    };
    assert_eq!(source.read_after(None, None).unwrap()[0].cursor, C1);
    let args = source.runner.args.borrow();
    assert!(args[0].contains(&"--lines=+256".into()));
    assert!(!args[0]
        .iter()
        .any(|a| a.to_string_lossy().contains("--since")));
}

#[test]
fn process_stdout_overflow_is_bounded() {
    assert!(bounded_process(
        "/bin/sh",
        &["-c".into(), "head -c 20000 /dev/zero".into()],
        b"",
        Duration::from_secs(2)
    )
    .is_err());
}

#[test]
fn multiple_actions_failure_leaves_cursor_before_event() {
    struct SecondFails(RefCell<usize>);
    impl ProcessRunner for SecondFails {
        fn run(
            &self,
            _: &str,
            _: &[OsString],
            _: &[u8],
            _: Duration,
        ) -> Result<ProcessOutput, Error> {
            *self.0.borrow_mut() += 1;
            Ok(ProcessOutput {
                success: *self.0.borrow() == 1,
                stdout: b"received\n".to_vec(),
                stderr: vec![],
            })
        }
    }
    let t = Temp::new();
    let state = t.state();
    state.save_cursor(C1).unwrap();
    let config = format!("{CONFIG}\n[[rules.actions]]\ntype='ssh'\ntarget='admin'\n");
    let engine = RuleEngine::parse(&config).unwrap();
    let executor = ActionExecutor {
        runner: SecondFails(RefCell::new(0)),
    };
    let record = Record {
        cursor: C2.into(),
        event: Some(event()),
        malformed: false,
    };
    assert!(process_record(&record, &engine, &executor, &state, None).is_err());
    assert_eq!(*executor.runner.0.borrow(), 2);
    assert_eq!(state.load_cursor().unwrap().as_deref(), Some(C1));
}
