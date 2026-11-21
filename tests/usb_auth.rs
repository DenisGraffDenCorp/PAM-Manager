use pam_manager::state::State;
use pam_manager::usb_auth::*;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

struct Fixture {
    metadata: Vec<u8>,
    secret: Vec<u8>,
    missing: bool,
}
impl TokenProvider for Fixture {
    fn read(&self, _: &Registration) -> Result<Token, ProviderError> {
        if self.missing {
            return Err(ProviderError::Missing);
        }
        Token::parse(&self.metadata, self.secret.clone()).map_err(|_| ProviderError::Invalid)
    }
}
fn fixture() -> (Fixture, Registration) {
    let bytes = vec![42; 32];
    let id = "a".repeat(32);
    let metadata = format!("version=1\nid='{id}'\n").into_bytes();
    let token = Token::parse(&metadata, bytes.clone()).unwrap();
    (
        Fixture {
            metadata,
            secret: bytes,
            missing: false,
        },
        Registration {
            id,
            user: "pamtest".into(),
            path: "/mnt/pam-usb".into(),
            verifier: token.verifier(),
            revoked: false,
            test_medium: true,
        },
    )
}
#[test]
fn random_generation_unique_and_redacted() {
    let a = Token::generate().unwrap();
    let b = Token::generate().unwrap();
    assert_ne!(a.metadata.id, b.metadata.id);
    assert_ne!(a.verifier(), b.verifier());
    assert!(format!("{a:?}").contains("REDACTED"));
    assert!(valid_id(&a.metadata.id));
    assert_eq!(a.metadata.version, 1);
}
#[test]
fn verifier_standard_domain_sha256_vector() {
    use sha2::{Digest, Sha256};
    let (f, r) = fixture();
    let mut h = Sha256::new();
    h.update(b"pam-manager-usb-v1\0");
    h.update(r.id.as_bytes());
    h.update(&f.secret);
    let expected: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(r.verifier, expected);
}
#[test]
fn valid_token_success() {
    let (f, r) = fixture();
    let a = verify(&f, &r, "pamtest", "pam-manager-test");
    assert!(a.success);
    assert_eq!(a.reason, Reason::Valid);
}
#[test]
fn wrong_secret_fails() {
    let (mut f, r) = fixture();
    f.secret[0] ^= 1;
    let a = verify(&f, &r, "pamtest", "pam-manager-test");
    assert!(!a.success);
    assert_eq!(a.reason, Reason::TokenInvalid);
}
#[test]
fn missing_token_fails() {
    let (mut f, r) = fixture();
    f.missing = true;
    assert_eq!(
        verify(&f, &r, "pamtest", "pam-manager-test").reason,
        Reason::TokenMissing
    );
}
#[test]
fn corrupt_metadata_fails() {
    let (mut f, r) = fixture();
    f.metadata = b"bad toml".to_vec();
    assert_eq!(
        verify(&f, &r, "pamtest", "pam-manager-test").reason,
        Reason::TokenInvalid
    );
}
#[test]
fn wrong_user_fails() {
    let (f, r) = fixture();
    assert_eq!(
        verify(&f, &r, "pamadmin", "pam-manager-test").reason,
        Reason::TokenUserMismatch
    );
}
#[test]
fn revoked_token_fails() {
    let (f, mut r) = fixture();
    r.revoked = true;
    assert_eq!(
        verify(&f, &r, "pamtest", "pam-manager-test").reason,
        Reason::TokenRevoked
    );
}
#[test]
fn unknown_id_fails() {
    let (mut f, r) = fixture();
    f.metadata = format!("version=1\nid='{}'", "b".repeat(32)).into_bytes();
    assert_eq!(
        verify(&f, &r, "pamtest", "pam-manager-test").reason,
        Reason::TokenNotRegistered
    );
}
#[test]
fn short_long_secret_and_metadata_limits() {
    let (f, _) = fixture();
    for n in [0, 31, 33, 1024] {
        assert!(Token::parse(&f.metadata, vec![1; n]).is_err());
    }
    assert!(Token::parse(&vec![b' '; 1025], f.secret).is_err());
}
#[test]
fn invalid_utf8_unknown_fields_versions_ids() {
    let (f, _) = fixture();
    for bytes in [
        vec![255],
        b"version=2\nid='x'".to_vec(),
        b"version=1\nid='../../bad'".to_vec(),
        format!("version=1\nid='{}'\nsecret='no'", "a".repeat(32)).into_bytes(),
    ] {
        assert!(Token::parse(&bytes, f.secret.clone()).is_err());
    }
}
#[test]
fn policy_roundtrip_and_no_plaintext_secret() {
    let (f, r) = fixture();
    let p = Policy {
        version: 1,
        tokens: vec![r],
    };
    let bytes = toml::to_string(&p).unwrap();
    assert!(!bytes.contains(&String::from_utf8(f.secret).unwrap()));
    assert_eq!(Policy::parse(bytes.as_bytes()).unwrap().tokens.len(), 1);
}
#[test]
fn duplicate_ids_rejected() {
    let (_, r) = fixture();
    let p = Policy {
        version: 1,
        tokens: vec![r.clone(), r],
    };
    assert!(p.validate().is_err());
}
#[test]
fn revoke_and_unknown_revoke() {
    let (_, r) = fixture();
    let mut p = Policy {
        version: 1,
        tokens: vec![r.clone()],
    };
    p.revoke(&r.id).unwrap();
    assert!(p.tokens[0].revoked);
    assert!(p.revoke(&"b".repeat(32)).is_err());
}
#[test]
fn unsafe_paths_rejected() {
    for path in [
        "/",
        "/mnt",
        "/etc",
        "/etc/pam.d",
        "/home/a",
        "relative",
        "/mnt/../etc",
        "/mnt/x\n",
    ] {
        assert!(!safe_mount(std::path::Path::new(path)), "{path}");
    }
    assert!(safe_mount(std::path::Path::new("/media/test")));
}
#[test]
fn invalid_policy_verifier_and_utf8() {
    let (_, mut r) = fixture();
    r.verifier = "not hex".into();
    assert!(Policy {
        version: 1,
        tokens: vec![r]
    }
    .validate()
    .is_err());
    assert!(Policy::parse(&[255]).is_err());
    assert!(Policy::parse(&vec![b' '; MAX_POLICY + 1]).is_err());
}
#[test]
fn valid_audit_real_fields_and_no_secret() {
    let (f, r) = fixture();
    let a = verify(&f, &r, "pamtest", "pam-manager-test");
    let e = a
        .event(Some(chrono::DateTime::from_timestamp(1, 0).unwrap()))
        .unwrap();
    assert_eq!(
        e.event_type,
        pam_manager::events::EventType::UsbAuthenticationSuccess
    );
    assert_eq!(e.token_id.as_deref(), Some(r.id.as_str()));
    assert_eq!(e.reason.as_deref(), Some("valid"));
    assert!(!serde_json::to_string(&e)
        .unwrap()
        .contains(&String::from_utf8(f.secret).unwrap()));
}
#[test]
fn failed_audit_is_failure_event() {
    let (mut f, r) = fixture();
    f.missing = true;
    let e = verify(&f, &r, "pamtest", "pam-manager-test")
        .event(None)
        .unwrap();
    assert_eq!(
        e.event_type,
        pam_manager::events::EventType::UsbAuthenticationFailure
    );
    assert_eq!(e.result, pam_manager::events::EventResult::Failure);
}
#[test]
fn audit_injection_or_inconsistent_success_rejected() {
    let (f, r) = fixture();
    let mut a = verify(&f, &r, "pamtest", "pam-manager-test");
    a.user = "$(touch x)\n".into();
    assert!(a.event(None).is_none());
    a.user = "pamtest".into();
    a.reason = Reason::TokenInvalid;
    assert!(a.event(None).is_none());
}
#[test]
fn pam_environment_only_isolated_service() {
    assert!(pam::request("pamtest", "pam-manager-test", "auth").is_ok());
    for (u, s, t) in [
        ("../../root", "pam-manager-test", "auth"),
        ("pamtest", "sudo", "auth"),
        ("pamtest", "pam-manager-test", "account"),
        ("pamtest", "sshd", "auth"),
    ] {
        assert!(pam::request(u, s, t).is_err());
    }
}
#[test]
fn usb_rule_and_notification_fields() {
    let (f, r) = fixture();
    let event = verify(&f, &r, "pamtest", "pam-manager-test")
        .event(None)
        .unwrap();
    let rules=pam_manager::rules::RuleEngine::parse("[[rules]]\nid='usb'\nenabled=true\n[rules.match]\nuser='pamtest'\nevent_type='usb_authentication_success'\nresult='success'\n[[rules.actions]]\ntype='console'").unwrap();
    assert_eq!(rules.matching(&event).count(), 1);
    let n = pam_manager::notification::Notification::from_event("usb", &event, None);
    assert_eq!(n.token_id, Some(r.id));
    assert_eq!(n.reason.as_deref(), Some("valid"));
}
#[test]
fn journal_usb_requires_trusted_uid_executable_and_valid_audit() {
    let (f, r) = fixture();
    let a = verify(&f, &r, "pamtest", "pam-manager-test");
    let mut value = serde_json::json!({"SYSLOG_IDENTIFIER":"pam-manager-usb","_UID":"0","_EXE":"/usr/local/libexec/pam-manager-usb","__REALTIME_TIMESTAMP":"1000000","MESSAGE":serde_json::to_string(&a).unwrap()});
    assert!(
        pam_manager::events::parser::parse_entry(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .is_some()
    );
    value["_EXE"] = pam_manager::paths::PACKAGED_USB_HELPER.into();
    assert!(
        pam_manager::events::parser::parse_entry(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .is_some()
    );
    value["_UID"] = "1000".into();
    assert!(
        pam_manager::events::parser::parse_entry(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .is_none()
    );
    value["_UID"] = "0".into();
    value["_EXE"] = "/usr/bin/echo".into();
    assert!(
        pam_manager::events::parser::parse_entry(&serde_json::to_vec(&value).unwrap())
            .unwrap()
            .is_none()
    );
}
#[test]
fn mountinfo_exact_mount_and_escape_parsing() {
    let m = linux::parse_mounts("10 1 7:0 / /mnt/pam\\040usb rw - ext4 /dev/loop0 rw\ninvalid");
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].path, PathBuf::from("/mnt/pam usb"));
}
static SERIAL: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "pam-usb-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn policy_store_atomic_permissions_missing_and_symlink() {
    let t = Temp::new();
    let state = State::open_existing(&t.0).unwrap();
    assert!(Policy::load(&state).is_err());
    let (_, r) = fixture();
    let p = Policy {
        version: 1,
        tokens: vec![r],
    };
    p.save(&state).unwrap();
    assert_eq!(Policy::load(&state).unwrap().tokens.len(), 1);
    assert_eq!(
        fs::metadata(t.0.join(POLICY_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    fs::remove_file(t.0.join(POLICY_FILE)).unwrap();
    symlink("outside", t.0.join(POLICY_FILE)).unwrap();
    assert!(Policy::load(&state).is_err());
}
#[test]
fn policy_unsafe_mode_refused() {
    let t = Temp::new();
    let s = State::open_existing(&t.0).unwrap();
    Policy::default().save(&s).unwrap();
    fs::set_permissions(t.0.join(POLICY_FILE), fs::Permissions::from_mode(0o666)).unwrap();
    assert!(Policy::load(&s).is_err());
}
#[test]
fn cli_unsafe_paths_fail_and_helper_never_waits_stdin() {
    use std::process::{Command, Stdio};
    let bin = env!("CARGO_BIN_EXE_pam-manager");
    assert!(!Command::new(bin)
        .args(["usb", "enroll", "--path", "/", "--user", "pamtest"])
        .output()
        .unwrap()
        .status
        .success());
    let mut child = Command::new(bin)
        .args(["auth", "usb"])
        .env_clear()
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    assert!(!child.wait().unwrap().success());
}
