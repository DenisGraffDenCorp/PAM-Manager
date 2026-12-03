use super::*;
use crate::policy::{Auth, Control, Primitive, DESIRED, STACK};
use std::os::unix::fs::{symlink, PermissionsExt};
struct Fixture {
    base: PathBuf,
    engine: Engine,
}
impl Fixture {
    fn new() -> Self {
        let base = std::env::temp_dir().join(format!("policy-test-{}", random_id().unwrap()));
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let pam = base.join("pam");
        std::fs::create_dir(&pam).unwrap();
        std::fs::set_permissions(&pam, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(pam.join("pam-manager-test"), STACK).unwrap();
        std::fs::set_permissions(
            pam.join("pam-manager-test"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        Self {
            engine: Engine {
                pam,
                backups: base.join("backups"),
                uid: rustix::process::geteuid().as_raw(),
            },
            base,
        }
    }
    fn policy(&self) -> DesiredPolicy {
        DesiredPolicy {
            account: vec![],
            local_account: None,
            service: Service::Test,
            self_test_user: "pamtest".into(),
            auth: vec![Auth {
                kind: Primitive::UsbAuth,
                control: Control::Required,
                quiet: false,
            }],
        }
    }
    fn plan(&self) -> ChangePlan {
        self.engine.plan(&self.policy(), b"fixture").unwrap()
    }
    fn path(&self) -> PathBuf {
        self.engine.pam.join("pam-manager-test")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}
struct Good;
impl Validator for Good {
    fn prerequisites(&self, _: &str) -> Result<(), Error> {
        Ok(())
    }
    fn authenticate(&self, _: &str) -> Result<(), Error> {
        Ok(())
    }
}
struct Bad;
impl Validator for Bad {
    fn prerequisites(&self, _: &str) -> Result<(), Error> {
        Ok(())
    }
    fn authenticate(&self, _: &str) -> Result<(), Error> {
        Err("controlled authentication failure".into())
    }
}
fn source() -> String {
    "service='pam-manager-test'\nself_test_user='pamtest'\n[[auth]]\ntype='usb_auth'\ncontrol='required'\n".into()
}
#[test]
fn parser_renderer() {
    let p = DesiredPolicy::parse(source().as_bytes()).unwrap();
    assert_eq!(p.render(), DESIRED);
    assert_eq!(p.service.path(), "/etc/pam.d/pam-manager-test");
}

#[test]
fn parser_accepts_only_the_supported_control_and_quiet_option() {
    let updated = source().replace("required", "requisite") + "quiet=true\n";
    let policy = DesiredPolicy::parse(updated.as_bytes()).unwrap();
    assert!(policy
        .render()
        .contains("auth requisite pam_exec.so seteuid quiet "));
    assert!(crate::policy::known_managed_stack(policy.render()));
    assert!(known_rendered_hash(
        Service::Test,
        &hash(policy.render().as_bytes())
    ));
    assert!(DesiredPolicy::parse((updated + "quiet_log=true\n").as_bytes()).is_err());
}
#[test]
fn parser_attacks() {
    for s in [
        source().replace("pam-manager-test", "sshd"),
        source().replace("pam-manager-test", "../sudo"),
        source().replace("pam-manager-test", "/etc/shadow"),
        source().replace("usb_auth", "pam_permit.so"),
        source().replace("required", "sufficient"),
        source() + "module='pam_exec.so'\n",
        source() + "executable='/tmp/payload'\n",
        source() + "arguments=['/bin/sh']\n",
        source() + "[[auth]]\ntype='usb_auth'\ncontrol='required'\n",
        source().replace("pamtest", "x\ny"),
        "malformed = [".into(),
        "x".repeat(LIMIT + 1),
    ] {
        assert!(DesiredPolicy::parse(s.as_bytes()).is_err(), "{s}");
    }
}
#[test]
fn policy_utf8() {
    assert!(DesiredPolicy::parse(&[255]).is_err());
}
#[test]
fn plan_diff() {
    let f = Fixture::new();
    let p = f.plan();
    assert!(p.changes());
    assert_eq!(p.added.len(), 1);
    assert!(p.removed.is_empty());
    assert_eq!(p.preserved.len(), 1);
    assert!(!p.create);
}
#[test]
fn preview_no_writes() {
    let f = Fixture::new();
    let _ = f.plan();
    assert!(!f.engine.backups.exists());
    assert_eq!(std::fs::read(f.path()).unwrap(), STACK.as_bytes());
}
#[test]
fn no_change() {
    let f = Fixture::new();
    std::fs::write(f.path(), DESIRED).unwrap();
    assert!(!f.plan().changes());
    assert!(f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .is_err());
}
#[test]
fn unfamiliar_stack_refused() {
    let f = Fixture::new();
    std::fs::write(f.path(), "auth sufficient pam_permit.so\n").unwrap();
    assert!(f.engine.plan(&f.policy(), b"p").is_err());
}
#[test]
fn committed_and_manual_restore() {
    let f = Fixture::new();
    let before = f.plan().before.unwrap();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    assert_eq!(t.state, TransactionState::Committed);
    assert_eq!(std::fs::read(f.path()).unwrap(), DESIRED.as_bytes());
    let (_, loaded) = f.engine.load(&t.id).unwrap();
    assert_eq!(loaded.before.unwrap(), before);
    assert_eq!(
        f.engine.rollback(&t.id).unwrap().state,
        TransactionState::RolledBack
    );
    let after = f.plan().before.unwrap();
    assert_eq!(
        (after.hash, after.uid, after.gid, after.mode),
        (before.hash, before.uid, before.gid, before.mode)
    );
}
#[test]
fn auto_rollback() {
    let f = Fixture::new();
    assert!(f
        .engine
        .apply_with_validator(&f.plan(), &Bad, Failpoint::None)
        .unwrap_err()
        .to_string()
        .contains("rolled_back"));
    assert_eq!(std::fs::read(f.path()).unwrap(), STACK.as_bytes());
    assert_eq!(
        f.engine.transactions().unwrap()[0].state,
        TransactionState::RolledBack
    );
}
#[test]
fn creation_and_rollback() {
    let f = Fixture::new();
    std::fs::remove_file(f.path()).unwrap();
    let p = f.plan();
    assert!(p.create);
    assert_eq!(p.expected_hash(), "absent");
    let t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    f.engine.rollback(&t.id).unwrap();
    assert!(!f.path().exists());
}
#[test]
fn stale_content() {
    let f = Fixture::new();
    let p = f.plan();
    std::fs::write(f.path(), "other").unwrap();
    assert!(f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .is_err());
    assert_eq!(std::fs::read(f.path()).unwrap(), b"other");
}
#[test]
fn stale_inode_same_bytes() {
    let f = Fixture::new();
    let p = f.plan();
    std::fs::rename(f.path(), f.base.join("old")).unwrap();
    std::fs::write(f.path(), STACK).unwrap();
    assert!(f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .is_err());
}
#[test]
fn rollback_conflict() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    std::fs::write(f.path(), "third party").unwrap();
    assert!(f.engine.rollback(&t.id).is_err());
    assert_eq!(std::fs::read(f.path()).unwrap(), b"third party");
}
#[test]
fn corrupt_backup_refused() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    std::fs::write(f.engine.backups.join(&t.id).join("original"), "tampered").unwrap();
    assert!(f.engine.rollback(&t.id).is_err());
    assert_eq!(std::fs::read(f.path()).unwrap(), DESIRED.as_bytes());
}
#[test]
fn symlink_pam() {
    let f = Fixture::new();
    std::fs::remove_file(f.path()).unwrap();
    symlink(f.base.join("victim"), f.path()).unwrap();
    assert!(f.engine.plan(&f.policy(), b"x").is_err());
}
#[test]
fn hardlink_pam() {
    let f = Fixture::new();
    std::fs::hard_link(f.path(), f.base.join("alias")).unwrap();
    assert!(f.engine.plan(&f.policy(), b"x").is_err());
}
#[test]
fn unsafe_mode() {
    let f = Fixture::new();
    std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o666)).unwrap();
    assert!(f.engine.plan(&f.policy(), b"x").is_err());
}
#[test]
fn wrong_owner() {
    let f = Fixture::new();
    let uid = rustix::process::geteuid().as_raw() + 1;
    assert!(Directory::open(&f.engine.pam, false, uid).is_err());
}
#[test]
fn unsafe_parent() {
    let f = Fixture::new();
    std::fs::set_permissions(&f.engine.pam, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(f.engine.plan(&f.policy(), b"x").is_err());
}
#[test]
fn backup_symlink() {
    let f = Fixture::new();
    symlink(&f.engine.pam, &f.engine.backups).unwrap();
    assert!(f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .is_err());
}
#[test]
fn manifest_symlink() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let m = f.engine.backups.join(&t.id).join("manifest.json");
    std::fs::remove_file(&m).unwrap();
    symlink(f.path(), m).unwrap();
    assert!(f.engine.rollback(&t.id).is_err());
}
#[test]
fn manifest_unknown_fields() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let mut v = serde_json::to_value(&t).unwrap();
    v["executable"] = "/tmp/x".into();
    let d = f.engine.store(false).unwrap().child(&t.id, false).unwrap();
    d.save_private("manifest.json", &serde_json::to_vec(&v).unwrap())
        .unwrap();
    assert!(f.engine.load(&t.id).is_err());
}
#[test]
fn manifest_path_injection() {
    let f = Fixture::new();
    let mut t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    t.path = "/etc/shadow".into();
    let d = f.engine.store(false).unwrap().child(&t.id, false).unwrap();
    f.engine.save(&d, &t).unwrap();
    assert!(f.engine.rollback(&t.id).is_err());
}
#[test]
fn incomplete_before_and_after() {
    let f = Fixture::new();
    let mut t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let d = f.engine.store(false).unwrap().child(&t.id, false).unwrap();
    t.state = TransactionState::BackedUp;
    f.engine.save(&d, &t).unwrap();
    assert!(f.engine.recovery_status().unwrap()[0]
        .1
        .starts_with("after"));
    assert!(f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .is_err());
    f.engine.rollback(&t.id).unwrap();
    t.state = TransactionState::BackedUp;
    f.engine.save(&d, &t).unwrap();
    assert!(f.engine.recovery_status().unwrap()[0]
        .1
        .starts_with("before"));
    f.engine.rollback(&t.id).unwrap();
}
#[test]
fn recovery_unexpected() {
    let f = Fixture::new();
    let mut t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let d = f.engine.store(false).unwrap().child(&t.id, false).unwrap();
    t.state = TransactionState::Applied;
    f.engine.save(&d, &t).unwrap();
    std::fs::write(f.path(), "third party").unwrap();
    assert!(f.engine.recovery_status().unwrap()[0]
        .1
        .starts_with("unexpected"));
    assert!(f.engine.rollback(&t.id).is_err());
}
#[test]
fn lock_collision() {
    let f = Fixture::new();
    let store = f.engine.store(true).unwrap();
    let _lock = store.lock().unwrap();
    assert!(f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap_err()
        .to_string()
        .contains("busy"));
    assert_eq!(std::fs::read(f.path()).unwrap(), STACK.as_bytes());
    assert!(f.engine.transactions().unwrap().is_empty());
}
#[test]
fn atomic_inode_and_mode() {
    let f = Fixture::new();
    let d = Directory::open(&f.engine.pam, false, f.engine.uid).unwrap();
    let s = f.plan().before.unwrap();
    d.replace(
        "pam-manager-test",
        DESIRED.as_bytes(),
        s.mode,
        Some(&s),
        false,
    )
    .unwrap();
    let new = d.read("pam-manager-test", false, LIMIT).unwrap().unwrap().0;
    assert_ne!(s.inode, new.inode);
    assert_eq!(s.mode, new.mode);
    assert_eq!(new.hash, hash(DESIRED.as_bytes()));
}
#[test]
fn audit_no_contents() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let a = t.audit(EventType::PolicyApplied, "validated");
    let e = a.event(None).unwrap();
    assert_eq!(e.source_fields["transaction_id"], t.id);
    assert!(!serde_json::to_string(&a).unwrap().contains("pam_exec"));
    assert_eq!(e.result, crate::events::EventResult::Success);
}
#[test]
fn audit_rule_matches() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let e = t
        .audit(EventType::PolicyRolledBack, "restored_and_verified")
        .event(None)
        .unwrap();
    let config="[[rules]]\nid='rollback'\nenabled=true\n[rules.match]\nevent_type='policy_rolled_back'\n[[rules.actions]]\ntype='console'\n";
    let engine = crate::rules::RuleEngine::parse(config).unwrap();
    assert_eq!(engine.matching(&e).count(), 1);
}
#[test]
fn transaction_states_serialize() {
    for state in [
        TransactionState::Planned,
        TransactionState::BackedUp,
        TransactionState::Applied,
        TransactionState::Validated,
        TransactionState::Committed,
        TransactionState::RolledBack,
        TransactionState::Failed,
    ] {
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(state, serde_json::from_str(&json).unwrap());
    }
}
#[test]
fn transaction_id_injection() {
    let f = Fixture::new();
    for id in ["../x", "/etc/shadow", "--force", "abc"] {
        assert!(f.engine.rollback(id).is_err());
    }
}
#[test]
fn fingerprint_detects_inode_policy_and_user_changes() {
    let f = Fixture::new();
    let p = f.plan();
    let first = p.fingerprint().unwrap();
    let mut changed = p.clone();
    changed.policy_source_hash = hash(b"different");
    assert_ne!(first, changed.fingerprint().unwrap());
    changed = p.clone();
    changed.before.as_mut().unwrap().inode += 1;
    assert_ne!(first, changed.fingerprint().unwrap());
    changed = p.clone();
    changed.self_test_user = "other".into();
    assert_ne!(first, changed.fingerprint().unwrap());
}
#[test]
fn model_validation_not_only_parser() {
    let f = Fixture::new();
    let mut p = f.policy();
    p.auth.clear();
    assert!(f.engine.plan(&p, b"x").is_err());
}
#[test]
fn manifest_hardlink_refused() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    std::fs::hard_link(
        f.engine.backups.join(&t.id).join("manifest.json"),
        f.base.join("manifest-alias"),
    )
    .unwrap();
    assert!(f.engine.rollback(&t.id).is_err());
}
#[test]
fn journal_policy_trust_boundary() {
    let f = Fixture::new();
    let t = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap();
    let mut v = serde_json::json!({"SYSLOG_IDENTIFIER":"pam-manager-policy","_UID":"0","_EXE":"/usr/local/bin/pam-manager","MESSAGE":serde_json::to_string(&t.audit(EventType::PolicyApplied,"validated")).unwrap()});
    assert!(
        crate::events::parser::parse_entry(&serde_json::to_vec(&v).unwrap())
            .unwrap()
            .is_some()
    );
    v["_UID"] = "1000".into();
    assert!(
        crate::events::parser::parse_entry(&serde_json::to_vec(&v).unwrap())
            .unwrap()
            .is_none()
    );
    v["_UID"] = "0".into();
    v["_EXE"] = "/tmp/fake".into();
    assert!(
        crate::events::parser::parse_entry(&serde_json::to_vec(&v).unwrap())
            .unwrap()
            .is_none()
    );
}
fn ssh_policy() -> DesiredPolicy {
    DesiredPolicy {
        local_account: None,
        service: Service::Sshd,
        self_test_user: "usbssh".into(),
        auth: vec![],
        account: vec![crate::policy::AccountGate {
            kind: crate::policy::GatePrimitive::UsbGate,
            user: "usbssh".into(),
            token_id: None,
        }],
    }
}
fn ssh_fixture() -> Fixture {
    let f = Fixture::new();
    std::fs::write(f.engine.pam.join("sshd"),"# Debian fixture\n@include common-auth\naccount required pam_nologin.so\n@include common-account\nsession optional pam_test.so\n").unwrap();
    std::fs::set_permissions(
        f.engine.pam.join("sshd"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    f
}
#[test]
fn ssh_typed_policy_and_recovery_targets_rejected() {
    let p = ssh_policy();
    assert_eq!(p.service.path(), "/etc/pam.d/sshd");
    let s = toml::to_string(&p).unwrap();
    assert!(DesiredPolicy::parse(s.as_bytes()).is_ok());
    for u in ["pamtest", "root", "*", "other"] {
        let mut p = ssh_policy();
        p.account[0].user = u.into();
        assert!(p.validate().is_err());
    }
    let mut p = ssh_policy();
    p.account.clear();
    assert!(p.validate().is_err());
}
#[test]
fn ssh_pending_confirm_and_manual_restore() {
    let f = ssh_fixture();
    let p = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    let before = std::fs::read(f.engine.pam.join("sshd")).unwrap();
    let t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    assert_eq!(t.state, TransactionState::PendingConfirmation);
    assert!(t.confirmation_deadline.is_some());
    assert_eq!(
        f.engine.confirm(&t.id).unwrap().state,
        TransactionState::Committed
    );
    f.engine.rollback(&t.id).unwrap();
    assert_eq!(std::fs::read(f.engine.pam.join("sshd")).unwrap(), before);
}
#[test]
fn ssh_timer_expire_restores() {
    let f = ssh_fixture();
    let p = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    let t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    assert_eq!(
        f.engine.expire(&t.id).unwrap().state,
        TransactionState::RolledBack
    );
    assert_eq!(
        hash(&std::fs::read(f.engine.pam.join("sshd")).unwrap()),
        p.expected_hash()
    );
}
#[test]
fn expired_recovery_and_confirm_rejection() {
    let f = ssh_fixture();
    let p = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    let mut t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    t.confirmation_deadline = Some(0);
    let d = f.engine.store(false).unwrap().child(&t.id, false).unwrap();
    f.engine.save(&d, &t).unwrap();
    assert_eq!(
        f.engine.recover_expired().unwrap()[0].state,
        TransactionState::RolledBack
    );
    assert!(f.engine.confirm(&t.id).is_err());
}
#[test]
fn timer_does_not_undo_committed() {
    let f = ssh_fixture();
    let p = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    let t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    f.engine.confirm(&t.id).unwrap();
    assert_eq!(
        f.engine.expire(&t.id).unwrap().state,
        TransactionState::Committed
    );
    assert_eq!(
        hash(&std::fs::read(f.engine.pam.join("sshd")).unwrap()),
        p.after_hash()
    );
}
#[test]
fn ssh_stale_inode_and_pending_collision() {
    let f = ssh_fixture();
    // Keep the original inode alive through rollback. Otherwise the filesystem
    // can recycle its number when rollback creates a file with the same bytes.
    let original = std::fs::File::open(f.engine.pam.join("sshd")).unwrap();
    let p = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    let t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    let collision = f
        .engine
        .apply_with_validator(&f.plan(), &Good, Failpoint::None)
        .unwrap_err();
    assert!(collision.to_string().contains("incomplete transaction"));
    f.engine.rollback(&t.id).unwrap();
    let restored = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    assert_eq!(restored.expected_hash(), p.expected_hash());
    assert_ne!(restored.before().unwrap().inode, p.before().unwrap().inode);
    let stale = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap_err();
    assert!(stale.to_string().contains("stale plan"));
    drop(original);
}

#[test]
fn ssh_rollback_finalizes_unwritten_backup_without_breaking_manifests() {
    let f = ssh_fixture();
    let p = f.engine.plan(&ssh_policy(), b"fixture").unwrap();
    let mut t = f
        .engine
        .apply_with_validator(&p, &Good, Failpoint::None)
        .unwrap();
    f.engine.rollback(&t.id).unwrap();

    // Interrupted during the first durable manifest write. The original file
    // still matches before, so rollback needs no backup bytes to finalize it.
    t.state = TransactionState::Planned;
    t.confirmation_deadline = None;
    let backups = f.engine.store(false).unwrap();
    let dir = backups.child(&t.id, false).unwrap();
    f.engine.save(&dir, &t).unwrap();
    std::fs::remove_file(f.engine.backups.join(&t.id).join("original")).unwrap();
    assert_eq!(
        f.engine.rollback(&t.id).unwrap().state,
        TransactionState::RolledBack
    );
    assert_eq!(
        f.engine.transactions().unwrap()[0].state,
        TransactionState::RolledBack
    );
}

#[test]
fn package_layout_and_old_managed_stack_are_compatible() {
    let f = Fixture::new();
    assert!(f.policy().render().contains(crate::paths::USB_HELPER_PATH));
    let old = "# PAM Manager: TEST SERVICE ONLY; managed USB authentication\nauth required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb auth usb\n";
    std::fs::write(f.path(), old).unwrap();
    let plan = f.plan();
    assert!(known_rendered_hash(Service::Test, plan.expected_hash()));
    assert_eq!(plan.changes(), cfg!(feature = "system-package"));
}
