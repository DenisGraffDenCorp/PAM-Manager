//! Narrow policy domain: TEST SERVICE ONLY. No executable or path comes from TOML.
use crate::state::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub mod audit;
pub mod engine;
pub(crate) mod filesystem;
pub const STACK: &str =
    "auth required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb auth usb\n";
pub const DESIRED: &str = "# PAM Manager: TEST SERVICE ONLY; managed USB authentication\nauth required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb auth usb\n";
pub const LIMIT: usize = 16384;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Service {
    #[serde(rename = "pam-manager-test")]
    Test,
}
impl Service {
    pub fn name(self) -> &'static str {
        "pam-manager-test"
    }
    pub fn path(self) -> &'static str {
        "/etc/pam.d/pam-manager-test"
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredPolicy {
    pub service: Service,
    pub self_test_user: String,
    pub auth: Vec<Auth>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    #[serde(rename = "type")]
    pub kind: Primitive,
    pub control: Control,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Primitive {
    UsbAuth,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Control {
    Required,
}
impl DesiredPolicy {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > LIMIT {
            return Err("policy exceeds 16 KiB".into());
        }
        let p: Self = toml::from_str(std::str::from_utf8(bytes)?)?;
        p.validate()?;
        Ok(p)
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.auth.len() != 1 || !crate::usb_auth::valid_user(&self.self_test_user) {
            return Err(
                "one required USB primitive and a valid self-test user are required".into(),
            );
        }
        Ok(())
    }
    pub fn render(&self) -> &'static str {
        DESIRED
    }
}
pub fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|n| format!("{n:02x}"))
        .collect()
}
pub fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub hash: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub device: u64,
    pub inode: u64,
}
#[derive(Clone, Debug, Serialize)]
pub struct ChangePlan {
    service: Service,
    path: String,
    before: Option<Snapshot>,
    current: Option<String>,
    desired: String,
    added: Vec<String>,
    removed: Vec<String>,
    preserved: Vec<String>,
    after_hash: String,
    policy_source_hash: String,
    self_test_user: String,
    create: bool,
    changes: bool,
}
impl ChangePlan {
    pub fn build(
        policy: &DesiredPolicy,
        source: &[u8],
        current: Option<(Snapshot, Vec<u8>)>,
    ) -> Result<Self, Error> {
        policy.validate()?;
        let before = current.as_ref().map(|x| x.0.clone());
        let text = current.map(|x| String::from_utf8(x.1)).transpose()?;
        // Refuse to replace an unfamiliar stack, even on the isolated service.
        if let Some(s) = &text {
            if s != STACK && s != DESIRED {
                return Err(
                    "existing isolated stack is not recognized; no automatic overwrite".into(),
                );
            }
        }
        let desired = policy.render().to_string();
        let old: Vec<_> = text
            .as_deref()
            .unwrap_or("")
            .lines()
            .map(str::to_string)
            .collect();
        let new: Vec<_> = desired.lines().map(str::to_string).collect();
        Ok(Self {
            service: policy.service,
            path: policy.service.path().into(),
            added: new.iter().filter(|s| !old.contains(s)).cloned().collect(),
            removed: old.iter().filter(|s| !new.contains(s)).cloned().collect(),
            preserved: new.iter().filter(|s| old.contains(s)).cloned().collect(),
            after_hash: hash(desired.as_bytes()),
            policy_source_hash: hash(source),
            self_test_user: policy.self_test_user.clone(),
            create: before.is_none(),
            changes: text.as_deref() != Some(&desired),
            before,
            current: text,
            desired,
        })
    }
    pub fn service(&self) -> Service {
        self.service
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn before(&self) -> Option<&Snapshot> {
        self.before.as_ref()
    }
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }
    pub fn desired(&self) -> &str {
        &self.desired
    }
    pub fn added(&self) -> &[String] {
        &self.added
    }
    pub fn removed(&self) -> &[String] {
        &self.removed
    }
    pub fn preserved(&self) -> &[String] {
        &self.preserved
    }
    pub fn after_hash(&self) -> &str {
        &self.after_hash
    }
    pub fn expected_hash(&self) -> &str {
        self.before
            .as_ref()
            .map(|s| s.hash.as_str())
            .unwrap_or("absent")
    }
    pub fn fingerprint(&self) -> Result<String, Error> {
        Ok(hash(&serde_json::to_vec(self)?))
    }
    pub fn changes(&self) -> bool {
        self.changes
    }
}
