use super::audit::Audit;
use super::filesystem::{random_id, Directory};
use super::{
    hash, known_rendered_hash, valid_hash, ChangePlan, DesiredPolicy, LocalAccountMode, Service,
    Snapshot, LIMIT, LOCAL_ENABLED,
};
use crate::{events::EventType, paths, state::Error};
use serde::{Deserialize, Serialize};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransactionState {
    Planned,
    BackedUp,
    Applied,
    Validated,
    Committed,
    PendingConfirmation,
    RolledBack,
    Failed,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transaction {
    pub version: u32,
    pub id: String,
    pub service: Service,
    pub path: String,
    pub timestamp: u64,
    pub state: TransactionState,
    pub before: Option<Snapshot>,
    pub after_hash: String,
    pub after_mode: u32,
    pub policy_source_hash: String,
    pub self_test_user: String,
    pub reason: String,
    #[serde(default)]
    pub confirmation_deadline: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
}
impl Transaction {
    fn unfinished(&self) -> bool {
        !matches!(
            self.state,
            TransactionState::Committed | TransactionState::RolledBack
        )
    }

    fn validate(&self, id: &str) -> Result<(), Error> {
        if self.version != 1
            || self.id != id
            || !valid_id(id)
            || self.path != self.service.path()
            || !valid_hash(&self.after_hash)
            || !known_rendered_hash(self.service, &self.after_hash)
            || (self.service == Service::LocalAccount && self.self_test_user != "nobody")
            || (self.service == Service::Sshd
                && (self.before.is_none()
                    || (self.token_id.is_none() && self.self_test_user != "usbssh")))
            || self
                .token_id
                .as_ref()
                .is_some_and(|id| self.service != Service::Sshd || !valid_id(id))
            || self.token_id.is_some() != self.boot_id.is_some()
            || self.boot_id.as_ref().is_some_and(|id| !valid_id(id))
            || (self.state == TransactionState::PendingConfirmation
                && (self.service != Service::Sshd || self.confirmation_deadline.is_none()))
            || !valid_hash(&self.policy_source_hash)
            || !crate::usb_auth::valid_user(&self.self_test_user)
            || self.reason.len() > 512
        {
            return Err("invalid transaction manifest".into());
        }
        if let Some(b) = &self.before {
            if !valid_hash(&b.hash) || b.uid != 0 || b.gid != 0 || b.mode & 0o7022 != 0 {
                return Err("unsafe backup metadata".into());
            }
        }
        if self.after_mode != self.before.as_ref().map(|b| b.mode).unwrap_or(0o644) {
            return Err("invalid transaction mode".into());
        }
        Ok(())
    }
    pub fn audit(&self, kind: EventType, reason: &str) -> Audit {
        Audit {
            transaction_id: self.id.clone(),
            service: self.service,
            event_type: kind,
            before_hash: self.before.as_ref().map(|b| b.hash.clone()),
            after_hash: self.after_hash.clone(),
            reason: reason.into(),
        }
    }
}
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub trait Validator {
    fn prerequisites(&self, user: &str) -> Result<(), Error>;
    fn authenticate(&self, user: &str) -> Result<(), Error>;
}
pub struct PamValidator;
impl Validator for PamValidator {
    fn prerequisites(&self, user: &str) -> Result<(), Error> {
        trusted_executable(Path::new(probe_executable()))?;
        trusted_executable(Path::new(paths::USB_HELPER_PATH))?;
        verify_pam_exec_module()?;
        let store = crate::usb_auth::system_store()?;
        let policy = crate::usb_auth::Policy::load(&store)?;
        if !policy
            .tokens
            .iter()
            .any(|t| t.user == user && t.test_medium && !t.revoked)
        {
            return Err("self-test requires enrolled, non-revoked virtual test token".into());
        }
        Ok(())
    }
    fn authenticate(&self, user: &str) -> Result<(), Error> {
        if !probe(user)? {
            return Err("valid virtual token PAM self-test failed".into());
        }
        // A fresh valid username with no account/registration supplies an absent factor without mutating the medium.
        let negative = format!("pm-negative-{}", &random_id()?[..16]);
        if probe(&negative)? {
            return Err("absent-factor PAM self-test unexpectedly succeeded".into());
        }
        Ok(())
    }
}
pub(crate) fn verify_pam_exec_module() -> Result<(), Error> {
    verify_pam_module("pam_exec.so")
}

pub(crate) fn verify_pam_module(name: &str) -> Result<(), Error> {
    for path in [
        "/usr/lib/x86_64-linux-gnu/security",
        "/usr/lib/aarch64-linux-gnu/security",
        "/usr/lib/security",
    ] {
        let path = Path::new(path);
        if path.join(name).try_exists()?
            && Directory::open(path, false, 0)?
                .read(name, false, 4 * 1024 * 1024)?
                .is_some()
        {
            return Ok(());
        }
    }
    Err(format!("trusted {name} module not found").into())
}

struct LocalAccountValidator(LocalAccountMode);

impl Validator for LocalAccountValidator {
    fn prerequisites(&self, user: &str) -> Result<(), Error> {
        trusted_executable(Path::new(probe_executable()))?;
        verify_pam_module("pam_deny.so")?;
        if self.0 == LocalAccountMode::Enabled {
            verify_pam_module("pam_localuser.so")?;
        }
        if !crate::usb_auth::linux::local_user_exists(user) {
            return Err("local test account nobody is missing".into());
        }
        Ok(())
    }

    fn authenticate(&self, user: &str) -> Result<(), Error> {
        let absent = format!("pm-absent-{}", &random_id()?[..16]);
        let expected = self.0 == LocalAccountMode::Enabled;
        // Проверяем результат для существующей и отсутствующей записи.
        // Профиль «Пауза» должен отклонить обе проверки account.
        if crate::usb_auth::linux::local_user_exists(&absent)
            || probe_service(Service::LocalAccount, user)? != expected
            || probe_service(Service::LocalAccount, &absent)?
        {
            return Err("local account PAM check returned an unexpected result".into());
        }
        Ok(())
    }
}
pub(crate) fn trusted_executable(path: &Path) -> Result<(), Error> {
    let d = Directory::open(path.parent().ok_or("executable parent missing")?, false, 0)?;
    let (s, _) = d
        .read(
            path.file_name()
                .and_then(|s| s.to_str())
                .ok_or("executable basename missing")?,
            false,
            64 * 1024 * 1024,
        )?
        .ok_or("trusted executable missing")?;
    if s.mode & 0o111 == 0 || s.mode & 0o6000 != 0 {
        return Err("trusted executable mode invalid".into());
    }
    Ok(())
}
fn probe_executable() -> &'static str {
    if cfg!(feature = "system-package") {
        paths::PACKAGED_PAM_PROBE
    } else {
        "/usr/bin/pamtester"
    }
}
fn probe(user: &str) -> Result<bool, Error> {
    probe_service(Service::Test, user)
}

fn probe_service(service: Service, user: &str) -> Result<bool, Error> {
    let executable = probe_executable();
    trusted_executable(Path::new(executable))?;
    let mut command = Command::new(executable);
    if cfg!(feature = "system-package") {
        if service == Service::LocalAccount {
            command.arg("--local-account");
        }
        command.arg(user);
    } else {
        let operation = if service == Service::LocalAccount {
            "acct_mgmt"
        } else {
            "authenticate"
        };
        command.args([service.name(), user, operation]);
    }
    let mut child = command
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = std::time::Instant::now();
    loop {
        if let Some(s) = child.try_wait()? {
            return match s.code() {
                Some(0) => Ok(true),
                Some(1) => Ok(false),
                _ => Err("isolated PAM self-test could not complete".into()),
            };
        }
        if start.elapsed() > Duration::from_secs(8) {
            child.kill()?;
            child.wait()?;
            return Err("isolated PAM self-test timed out".into());
        }
        thread::sleep(Duration::from_millis(10));
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Failpoint {
    #[default]
    None,
    PostCheck,
    AfterBackup,
    AfterRename,
    ShortConfirmation,
}
impl Failpoint {
    fn hit(self, point: Self) {
        #[cfg(feature = "policy-test-hooks")]
        if self == point {
            std::process::exit(86)
        }
        #[cfg(not(feature = "policy-test-hooks"))]
        let _ = point;
    }
}
pub struct Engine {
    pam: PathBuf,
    backups: PathBuf,
    uid: u32,
}
impl Default for Engine {
    fn default() -> Self {
        Self {
            pam: "/etc/pam.d".into(),
            backups: "/var/lib/pam-manager/backups".into(),
            uid: 0,
        }
    }
}
impl Engine {
    fn root(&self) -> Result<(), Error> {
        if rustix::process::geteuid().as_raw() != self.uid {
            return Err(
                "policy changes require an already-root process; sudo is never launched".into(),
            );
        }
        Ok(())
    }
    pub fn policy(&self, path: &Path) -> Result<(DesiredPolicy, Vec<u8>), Error> {
        let p = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let d = Directory::open(p.parent().ok_or("policy parent missing")?, false, self.uid)?;
        let (_, bytes) = d
            .read(
                p.file_name()
                    .and_then(|s| s.to_str())
                    .ok_or("policy basename missing")?,
                false,
                LIMIT,
            )?
            .ok_or("policy missing")?;
        Ok((DesiredPolicy::parse(&bytes)?, bytes))
    }
    pub fn plan(&self, p: &DesiredPolicy, bytes: &[u8]) -> Result<ChangePlan, Error> {
        let d = Directory::open(&self.pam, false, self.uid)?;
        ChangePlan::build(p, bytes, d.read(p.service.name(), false, LIMIT)?)
    }
    fn store(&self, create: bool) -> Result<Directory, Error> {
        Directory::open(&self.backups, create, self.uid)?.require_private()
    }
    fn save(&self, d: &Directory, t: &Transaction) -> Result<(), Error> {
        d.save_private("manifest.json", &serde_json::to_vec_pretty(t)?)
    }
    fn load(&self, id: &str) -> Result<(Directory, Transaction), Error> {
        if !valid_id(id) {
            return Err("invalid transaction ID".into());
        }
        let d = self.store(false)?.child(id, false)?;
        let (_, b) = d
            .read("manifest.json", true, 32768)?
            .ok_or("manifest missing")?;
        let t: Transaction = serde_json::from_slice(&b)?;
        // Test fixtures use the effective user; production manifests are always root.
        #[cfg(not(test))]
        t.validate(id)?;
        #[cfg(test)]
        {
            let mut v = t.clone();
            if let Some(b) = v.before.as_mut() {
                b.uid = 0;
                b.gid = 0;
            }
            v.validate(id)?;
        }
        Ok((d, t))
    }
    fn verified_backup(
        d: &Directory,
        t: &Transaction,
        before: &Snapshot,
    ) -> Result<Vec<u8>, Error> {
        let (_, original) = d
            .read("original", true, LIMIT)?
            .ok_or("original backup missing")?;
        if hash(&original) != before.hash {
            return Err("backup hash mismatch; refusing restore".into());
        }
        if t.service == Service::Sshd {
            let text = std::str::from_utf8(&original)?;
            let preserves_stack = match &t.token_id {
                Some(id) => super::ssh_block::render_package(text, &t.self_test_user, id)
                    .is_ok_and(|candidate| hash(candidate.as_bytes()) == t.after_hash),
                None => super::ssh_block::matches_rendered_hash(text, &t.after_hash),
            };
            if !preserves_stack {
                return Err("SSH manifest does not preserve the original stack".into());
            }
        }
        Ok(original)
    }
    fn emit(&self, t: &Transaction, kind: EventType, reason: &str) -> Result<(), Error> {
        #[cfg(not(test))]
        t.audit(kind, reason).journal()?;
        #[cfg(test)]
        let _ = (t, kind, reason);
        Ok(())
    }
    pub fn apply(&self, plan: &ChangePlan) -> Result<Transaction, Error> {
        self.apply_service(plan, Failpoint::None)
    }
    #[cfg(feature = "policy-test-hooks")]
    pub fn apply_test(
        &self,
        plan: &ChangePlan,
        failpoint: Failpoint,
    ) -> Result<Transaction, Error> {
        self.apply_service(plan, failpoint)
    }
    fn apply_service(&self, plan: &ChangePlan, failpoint: Failpoint) -> Result<Transaction, Error> {
        match plan.service {
            Service::Sshd => {
                if let Some(id) = &plan.token_id {
                    self.root()?;
                    let _package = super::ssh_guard::package_lock()?;
                    self.apply_with_validator(
                        plan,
                        &super::ssh_guard::PackageValidator(id),
                        failpoint,
                    )
                } else {
                    self.apply_with_validator(plan, &super::ssh_guard::SshValidator, failpoint)
                }
            }
            Service::Test => {
                self.root()?;
                let _package =
                    if cfg!(feature = "system-package") && !cfg!(feature = "policy-test-hooks") {
                        Some(super::ssh_guard::package_lock()?)
                    } else {
                        None
                    };
                self.apply_with_validator(plan, &PamValidator, failpoint)
            }

            Service::LocalAccount => {
                let mode = if plan.desired == LOCAL_ENABLED {
                    LocalAccountMode::Enabled
                } else {
                    LocalAccountMode::Paused
                };
                self.apply_with_validator(plan, &LocalAccountValidator(mode), failpoint)
            }
        }
    }
    fn apply_with_validator(
        &self,
        plan: &ChangePlan,
        validator: &dyn Validator,
        failpoint: Failpoint,
    ) -> Result<Transaction, Error> {
        self.root()?;
        #[cfg(not(feature = "policy-test-hooks"))]
        if failpoint != Failpoint::None {
            return Err("test hooks are disabled in this build".into());
        }
        validator.prerequisites(&plan.self_test_user)?;
        let store = self.store(true)?;
        let _lock = store.lock()?;
        // Refuse new work while an earlier change has not been resolved.
        for t in self.transactions()? {
            if matches!(
                t.state,
                TransactionState::Planned
                    | TransactionState::BackedUp
                    | TransactionState::Applied
                    | TransactionState::Validated
                    | TransactionState::Failed
                    | TransactionState::PendingConfirmation
            ) {
                return Err(format!(
                    "incomplete transaction {}; inspect recovery status first",
                    t.id
                )
                .into());
            }
        }
        let pam = Directory::open(&self.pam, false, self.uid)?;
        let current = pam.read(plan.service.name(), false, LIMIT)?;
        if current.as_ref().map(|x| &x.0) != plan.before.as_ref() {
            return Err("stale plan: destination hash/inode/metadata changed".into());
        }
        if !plan.changes {
            return Err("NO CHANGES; no transaction created".into());
        }
        let mut t = Transaction {
            version: 1,
            id: random_id()?,
            service: plan.service,
            path: plan.path.clone(),
            timestamp: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            state: TransactionState::Planned,
            before: plan.before.clone(),
            after_hash: plan.after_hash.clone(),
            after_mode: plan.before.as_ref().map(|b| b.mode).unwrap_or(0o644),
            policy_source_hash: plan.policy_source_hash.clone(),
            self_test_user: plan.self_test_user.clone(),
            reason: "planned".into(),
            confirmation_deadline: None,
            token_id: plan.token_id.clone(),
            boot_id: plan
                .token_id
                .as_ref()
                .map(|_| super::ssh_guard::boot_id())
                .transpose()?,
        };
        let d = store.child(&t.id, true)?;
        self.save(&d, &t)?;
        self.emit(&t, EventType::PolicyPlanCreated, "planned")?;
        if let Some((s, b)) = current {
            d.save_private("original", &b)?;
            let (_, saved) = d.read("original", true, LIMIT)?.ok_or("backup missing")?;
            if hash(&saved) != s.hash {
                return Err("backup hash verification failed".into());
            }
        }
        t.state = TransactionState::BackedUp;
        self.save(&d, &t)?;
        if t.service == Service::Sshd {
            let seconds = if failpoint == Failpoint::ShortConfirmation {
                8
            } else {
                120
            };
            t.confirmation_deadline =
                Some(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + seconds);
            self.save(&d, &t)?;
            super::ssh_guard::arm(&t.id, seconds)?;
        }
        failpoint.hit(Failpoint::AfterBackup);
        let result: Result<(), Error> = (|| {
            pam.replace(
                t.service.name(),
                plan.desired.as_bytes(),
                t.after_mode,
                t.before.as_ref(),
                false,
            )?;
            failpoint.hit(Failpoint::AfterRename);
            t.state = TransactionState::Applied;
            self.save(&d, &t)?;
            self.verify_after(&pam, &t)?;
            validator.prerequisites(&t.self_test_user)?;
            if failpoint == Failpoint::PostCheck {
                return Err("controlled post-check failure".into());
            }
            validator.authenticate(&t.self_test_user)?;
            t.state = TransactionState::Validated;
            self.save(&d, &t)?;
            if t.service == Service::Sshd {
                t.state = TransactionState::PendingConfirmation;
                t.reason = "pending_confirmation".into();
            } else {
                self.emit(&t, EventType::PolicyApplied, "validated")?;
                t.state = TransactionState::Committed;
                t.reason = "committed".into();
            }
            self.save(&d, &t)?;
            Ok(())
        })();
        if let Err(e) = result {
            let reason = e.to_string();
            let _ = self.emit(
                &t,
                EventType::PolicyApplyFailed,
                "apply_or_verification_failed",
            );
            if let Err(rollback) = self.restore(&pam, &d, &mut t) {
                t.state = TransactionState::Failed;
                t.reason = "rollback_failed".into();
                let _ = self.save(&d, &t);
                return Err(format!("CRITICAL transaction {}: apply failed ({reason}); rollback failed ({rollback})",t.id).into());
            }
            return Err(format!("transaction {} rolled_back: {reason}", t.id).into());
        }
        Ok(t)
    }
    fn verify_after(&self, pam: &Directory, t: &Transaction) -> Result<Snapshot, Error> {
        let (s, b) = pam
            .read(t.service.name(), false, LIMIT)?
            .ok_or("applied file missing")?;
        if s.hash != t.after_hash || s.mode != t.after_mode {
            return Err("post-apply content/metadata/roundtrip mismatch".into());
        }
        if t.service == Service::Sshd {
            super::ssh_block::validate_candidate(&b)?;
        }
        Ok(s)
    }
    fn restore(&self, pam: &Directory, d: &Directory, t: &mut Transaction) -> Result<(), Error> {
        let current = pam.read(t.service.name(), false, LIMIT)?;
        match (&t.before, &current) {
            (Some(before), Some((now, b)))
                if now.hash == before.hash
                    && now.uid == before.uid
                    && now.gid == before.gid
                    && now.mode == before.mode =>
            {
                let _ = b;
            }
            (None, None) => {}
            (_, Some((now, _))) if now.hash == t.after_hash && now.mode == t.after_mode => {
                if let Some(before) = &t.before {
                    let bytes = Self::verified_backup(d, t, before)?;
                    pam.replace(t.service.name(), &bytes, before.mode, Some(now), false)?;
                } else {
                    pam.remove(t.service.name(), now)?;
                }
            }
            _ => return Err("unexpected third-party content/metadata; rollback refused".into()),
        }
        let restored = pam.read(t.service.name(), false, LIMIT)?;
        if restored
            .as_ref()
            .map(|(s, _)| (&s.hash, s.uid, s.gid, s.mode))
            != t.before.as_ref().map(|s| (&s.hash, s.uid, s.gid, s.mode))
        {
            return Err("restored hash/metadata mismatch".into());
        }
        t.state = TransactionState::RolledBack;
        t.reason = "restored_and_verified".into();
        self.save(d, t)?;
        self.emit(t, EventType::PolicyRolledBack, "restored_and_verified")?;
        if t.service == Service::Sshd {
            super::ssh_guard::disarm(&t.id)?;
        }
        Ok(())
    }
    pub fn rollback(&self, id: &str) -> Result<Transaction, Error> {
        self.root()?;
        let store = self.store(false)?;
        let _lock = store.lock()?;
        let (d, mut t) = self.load(id)?;
        let pam = Directory::open(&self.pam, false, self.uid)?;
        self.restore(&pam, &d, &mut t)?;
        Ok(t)
    }
    pub fn transactions(&self) -> Result<Vec<Transaction>, Error> {
        match self.store(false) {
            Ok(_) => {}
            Err(e) if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {
                return Ok(vec![])
            }
            Err(e) => return Err(e),
        }
        let mut out = vec![];
        for entry in std::fs::read_dir(&self.backups)? {
            let name = entry?.file_name();
            let id = name.to_str().ok_or("non-UTF8 transaction name")?;
            if valid_id(id) {
                out.push(self.load(id)?.1)
            }
        }
        out.sort_by_key(|t| (t.timestamp, t.id.clone()));
        Ok(out)
    }
    pub fn confirm(&self, id: &str) -> Result<Transaction, Error> {
        self.root()?;
        let store = self.store(false)?;
        let _lock = store.lock()?;
        let (d, mut t) = self.load(id)?;
        if t.service != Service::Sshd || t.state != TransactionState::PendingConfirmation {
            return Err("only a pending SSH transaction can be confirmed".into());
        }
        let pam = Directory::open(&self.pam, false, self.uid)?;
        if t.confirmation_deadline.is_none_or(|n| {
            n <= SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(u64::MAX)
        }) {
            self.restore(&pam, &d, &mut t)?;
            return Err("confirmation expired; original restored".into());
        }
        self.verify_after(&pam, &t)?;
        Self::verified_backup(
            &d,
            &t,
            t.before.as_ref().ok_or("original snapshot missing")?,
        )?;
        #[cfg(not(test))]
        {
            let package;
            let v: &dyn Validator = if let Some(id) = &t.token_id {
                if t.boot_id.as_deref() != Some(super::ssh_guard::boot_id()?.as_str()) {
                    return Err("SSH transaction requires recovery after reboot".into());
                }
                package = super::ssh_guard::PackageValidator(id);
                &package
            } else {
                &super::ssh_guard::SshValidator
            };
            v.prerequisites(&t.self_test_user)?;
            v.authenticate(&t.self_test_user)?;
        }
        if t.confirmation_deadline.is_none_or(|n| {
            n <= SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(u64::MAX)
        }) {
            self.restore(&pam, &d, &mut t)?;
            return Err("confirmation expired during validation; original restored".into());
        }
        self.emit(&t, EventType::PolicyApplied, "validated")?;
        t.state = TransactionState::Committed;
        t.reason = "confirmed".into();
        self.save(&d, &t)?;
        super::ssh_guard::disarm(id)?;
        Ok(t)
    }
    /// Called by the already-armed monotonic systemd timer; committed transactions are untouched.
    pub fn expire(&self, id: &str) -> Result<Transaction, Error> {
        self.root()?;
        let store = self.store(false)?;
        let _lock = store.lock()?;
        let (d, mut t) = self.load(id)?;
        if t.service == Service::Sshd
            && !matches!(
                t.state,
                TransactionState::Committed | TransactionState::RolledBack
            )
        {
            let pam = Directory::open(&self.pam, false, self.uid)?;
            self.restore(&pam, &d, &mut t)?;
        }
        Ok(t)
    }
    /// After reboot transient timers are gone; explicit root recovery consumes persisted deadlines.
    pub fn recover_expired(&self) -> Result<Vec<Transaction>, Error> {
        self.root()?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut out = vec![];
        for t in self.transactions()? {
            if t.service == Service::Sshd
                && t.confirmation_deadline.is_some_and(|n| n <= now)
                && !matches!(
                    t.state,
                    TransactionState::Committed | TransactionState::RolledBack
                )
            {
                out.push(self.expire(&t.id)?);
            }
        }
        Ok(out)
    }

    /// Run before sshd starts. Never recover a transaction belonging to this boot.
    pub fn recover_boot(&self) -> Result<(), Error> {
        self.root()?;
        let current = super::ssh_guard::boot_id()?;
        for t in self.transactions()? {
            if t.boot_id.as_ref().is_some_and(|id| id != &current) && t.unfinished() {
                self.expire(&t.id)?;
            }
        }
        Ok(())
    }

    pub fn package_guard(&self) -> Result<(), Error> {
        self.root()?;
        let _package = if cfg!(feature = "arch-package") {
            Some(super::ssh_guard::arch_hook_lock()?)
        } else {
            None
        };
        let pam = Directory::open(&self.pam, false, self.uid)?;
        let installed = pam.read(Service::Sshd.name(), false, LIMIT)?;
        if let Some((_, bytes)) = installed {
            let text = std::str::from_utf8(&bytes)?;
            if [
                super::ssh_block::BEGIN,
                super::ssh_block::END,
                paths::PACKAGED_USB_HELPER,
            ]
            .iter()
            .any(|needle| text.contains(needle))
            {
                return Err(
                    "restore the original sshd PAM rule before changing the PAM Manager package"
                        .into(),
                );
            }
        }
        if !crate::components::usb_references(&crate::paths::SystemRoot::real_system())?.is_empty()
        {
            return Err("restore PAM configurations that reference the USB helper before changing its package".into());
        }
        if self
            .transactions()?
            .iter()
            .any(|t| t.token_id.is_some() && t.unfinished())
        {
            return Err(
                "resolve the unfinished SSH transaction before changing the PAM Manager package"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn recovery_status(&self) -> Result<Vec<(Transaction, String)>, Error> {
        let pam = Directory::open(&self.pam, false, self.uid)?;

        let mut out = vec![];
        for t in self.transactions()? {
            let current = pam.read(t.service.name(), false, LIMIT)?;
            if !matches!(
                t.state,
                TransactionState::Committed | TransactionState::RolledBack
            ) {
                let state = if current
                    .as_ref()
                    .map(|x| (&x.0.hash, x.0.uid, x.0.gid, x.0.mode))
                    == t.before.as_ref().map(|s| (&s.hash, s.uid, s.gid, s.mode))
                {
                    "before: rollback ID will finalize safe recovery"
                } else if current
                    .as_ref()
                    .is_some_and(|x| x.0.hash == t.after_hash && x.0.mode == t.after_mode)
                {
                    "after: rollback ID will restore original backup"
                } else {
                    "unexpected: preserve evidence; automatic recovery refused"
                };
                out.push((t, state.into()))
            }
        }
        Ok(out)
    }
}
#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
