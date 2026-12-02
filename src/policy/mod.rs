//! Narrow policy domain. Executable and service paths come from build layouts.
use crate::state::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub mod audit;
pub mod engine;
pub(crate) mod filesystem;
pub mod ssh_block;
pub(crate) mod ssh_guard;
const LEGACY_STACK: &str =
    "auth required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb auth usb\n";
const PACKAGED_STACK: &str =
    "auth required pam_exec.so seteuid /usr/lib/pam-manager/pam-manager-usb auth usb\n";
macro_rules! test_stack {
    ($helper:literal, $control:literal, $option:literal) => {
        concat!(
            "# PAM Manager: TEST SERVICE ONLY; managed USB authentication\n",
            "auth ",
            $control,
            " pam_exec.so seteuid ",
            $option,
            $helper,
            " auth usb\n"
        )
    };
}
macro_rules! test_stacks {
    ($helper:literal) => {
        [
            test_stack!($helper, "required", ""),
            test_stack!($helper, "required", "quiet "),
            test_stack!($helper, "requisite", ""),
            test_stack!($helper, "requisite", "quiet "),
        ]
    };
}
const TEST_STACKS: [[&str; 4]; 2] = [
    test_stacks!("/usr/local/libexec/pam-manager-usb"),
    test_stacks!("/usr/lib/pam-manager/pam-manager-usb"),
];
const LAYOUT: usize = if cfg!(feature = "system-package") {
    1
} else {
    0
};
pub const STACK: &str = if cfg!(feature = "system-package") {
    PACKAGED_STACK
} else {
    LEGACY_STACK
};
pub const DESIRED: &str = TEST_STACKS[LAYOUT][0];

fn known_managed_stack(stack: &str) -> bool {
    matches!(stack, LEGACY_STACK | PACKAGED_STACK)
        || TEST_STACKS.iter().flatten().any(|known| *known == stack)
}

fn known_rendered_hash(value: &str) -> bool {
    TEST_STACKS
        .iter()
        .flatten()
        .any(|stack| hash(stack.as_bytes()) == value)
}
pub const LIMIT: usize = 16384;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Service {
    #[serde(rename = "pam-manager-test")]
    Test,
    #[serde(rename = "sshd")]
    Sshd,
}
impl Service {
    pub fn name(self) -> &'static str {
        match self {
            Self::Test => "pam-manager-test",
            Self::Sshd => "sshd",
        }
    }
    pub fn path(self) -> &'static str {
        match self {
            Self::Test => "/etc/pam.d/pam-manager-test",
            Self::Sshd => "/etc/pam.d/sshd",
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DesiredPolicy {
    pub service: Service,
    pub self_test_user: String,
    #[serde(default)]
    pub auth: Vec<Auth>,
    #[serde(default)]
    pub account: Vec<AccountGate>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    #[serde(rename = "type")]
    pub kind: Primitive,
    pub control: Control,
    #[serde(default)]
    pub quiet: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountGate {
    #[serde(rename = "type")]
    pub kind: GatePrimitive,
    pub user: String,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GatePrimitive {
    UsbGate,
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
    Requisite,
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
        match self.service {
            Service::Test
                if self.auth.len() == 1
                    && self.account.is_empty()
                    && crate::usb_auth::valid_user(&self.self_test_user) =>
            {
                Ok(())
            }
            Service::Sshd
                if self.auth.is_empty()
                    && self.account.len() == 1
                    && self.account[0].user == "usbssh"
                    && self.self_test_user == "usbssh" =>
            {
                Ok(())
            }
            _ => Err(
                "only one USB test primitive or usbssh scoped SSH account gate is allowed".into(),
            ),
        }
    }
    pub fn render(&self) -> &'static str {
        match self.service {
            Service::Test => self.auth.first().map_or(DESIRED, |auth| {
                // Единственная auth-запись по-прежнему обязательна. quiet
                // скрывает сообщение об отказе, а запись в журнале сохраняется.
                let control = if matches!(auth.control, Control::Required) {
                    0
                } else {
                    2
                };
                TEST_STACKS[LAYOUT][control + usize::from(auth.quiet)]
            }),
            Service::Sshd => ssh_block::BLOCK,
        }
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
    pam_type: String,
    managed_user: Option<String>,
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
        if policy.service == Service::Test {
            if let Some(s) = &text {
                if !known_managed_stack(s) {
                    return Err(
                        "existing isolated stack is not recognized; no automatic overwrite".into(),
                    );
                }
            }
        }
        let desired = match policy.service {
            Service::Test => policy.render().to_string(),
            Service::Sshd => {
                ssh_block::render(text.as_deref().ok_or("sshd PAM must already exist")?)?
            }
        };
        let old: Vec<_> = text
            .as_deref()
            .unwrap_or("")
            .lines()
            .map(str::to_string)
            .collect();
        let new: Vec<_> = desired.lines().map(str::to_string).collect();
        Ok(Self {
            pam_type: if policy.service == Service::Sshd {
                "account"
            } else {
                "auth"
            }
            .into(),
            managed_user: if policy.service == Service::Sshd {
                Some("usbssh".into())
            } else {
                None
            },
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
