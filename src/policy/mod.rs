//! Narrow policy domain. Executable and service paths come from build layouts.
use crate::state::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub mod audit;
pub mod engine;
pub(crate) mod filesystem;
pub mod ssh_block;
pub(crate) mod ssh_guard;
pub fn ssh_editing_readiness() -> Result<(), Error> {
    if cfg!(feature = "system-package") {
        ssh_guard::supported_package()
    } else {
        ssh_guard::lab_marker()
    }
}

pub use ssh_guard::package_targets as ssh_package_targets;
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
const LOCAL_ENABLED: &str = "# PAM Manager: local account check only\nauth requisite pam_deny.so\naccount required pam_localuser.so\npassword requisite pam_deny.so\nsession requisite pam_deny.so\n";
const LOCAL_PAUSED: &str = "# PAM Manager: local account check only\nauth requisite pam_deny.so\naccount requisite pam_deny.so\npassword requisite pam_deny.so\nsession requisite pam_deny.so\n";

fn known_managed_stack(stack: &str) -> bool {
    matches!(stack, LEGACY_STACK | PACKAGED_STACK)
        || TEST_STACKS.iter().flatten().any(|known| *known == stack)
}

fn known_rendered_hash(service: Service, value: &str) -> bool {
    match service {
        Service::Test => TEST_STACKS
            .iter()
            .flatten()
            .any(|stack| hash(stack.as_bytes()) == value),
        Service::LocalAccount => [LOCAL_ENABLED, LOCAL_PAUSED]
            .iter()
            .any(|stack| hash(stack.as_bytes()) == value),
        Service::Sshd => true, // A separate guard verifies that the original SSH stack is retained.
    }
}
pub const LIMIT: usize = 16384;
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Service {
    #[serde(rename = "pam-manager-test")]
    Test,
    #[serde(rename = "pam-manager-local-account")]
    LocalAccount,
    #[serde(rename = "sshd")]
    Sshd,
}
impl Service {
    pub fn name(self) -> &'static str {
        match self {
            Self::Test => "pam-manager-test",
            Self::LocalAccount => "pam-manager-local-account",
            Self::Sshd => "sshd",
        }
    }
    pub fn path(self) -> &'static str {
        match self {
            Self::Test => "/etc/pam.d/pam-manager-test",
            Self::LocalAccount => "/etc/pam.d/pam-manager-local-account",
            Self::Sshd => "/etc/pam.d/sshd",
        }
    }

    pub fn recognizes_managed_stack(self, text: &str) -> bool {
        match self {
            Self::Test => known_managed_stack(text),
            Self::LocalAccount => matches!(text, LOCAL_ENABLED | LOCAL_PAUSED),
            Self::Sshd => {
                (cfg!(feature = "arch-package") && ssh_block::stock_arch_stack(text))
                    || ssh_block::render(text).is_ok()
                    || ssh_block::validate_candidate(text.as_bytes()).is_ok()
            }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_account: Option<LocalAccountMode>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalAccountMode {
    Enabled,
    Paused,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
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
    pub fn local_account(mode: LocalAccountMode) -> Self {
        Self {
            service: Service::LocalAccount,
            self_test_user: "nobody".into(),
            auth: Vec::new(),
            account: Vec::new(),
            local_account: Some(mode),
        }
    }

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
                    && self.local_account.is_none()
                    && crate::usb_auth::valid_user(&self.self_test_user) =>
            {
                Ok(())
            }
            Service::LocalAccount
                if self.auth.is_empty()
                    && self.account.is_empty()
                    && self.local_account.is_some()
                    && self.self_test_user == "nobody" =>
            {
                Ok(())
            }
            Service::Sshd
                if self.auth.is_empty()
                    && self.account.len() == 1
                    && self.local_account.is_none()
                    && self.account[0].user == self.self_test_user
                    && match &self.account[0].token_id {
                        Some(id) => {
                            engine::valid_id(id)
                                && crate::usb_auth::valid_user(&self.self_test_user)
                        }
                        None => self.self_test_user == "usbssh",
                    } =>
            {
                Ok(())
            }
            _ => Err("unsupported policy for the selected PAM service".into()),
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
            Service::LocalAccount => match self.local_account {
                Some(LocalAccountMode::Enabled) => LOCAL_ENABLED,
                _ => LOCAL_PAUSED,
            },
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
    #[serde(skip_serializing_if = "Option::is_none")]
    token_id: Option<String>,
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
        // Узнаём точные шаблоны, а не только имя или комментарий в файле.
        if policy.service != Service::Sshd
            && text
                .as_deref()
                .is_some_and(|s| !policy.service.recognizes_managed_stack(s))
        {
            return Err("existing managed stack is not recognized; no automatic overwrite".into());
        }
        let token_id = policy
            .account
            .first()
            .and_then(|gate| gate.token_id.clone());
        let desired = match policy.service {
            Service::Test | Service::LocalAccount => policy.render().to_string(),
            Service::Sshd => {
                let current = text.as_deref().ok_or("sshd PAM must already exist")?;
                match &token_id {
                    Some(id) => ssh_block::render_package(current, &policy.self_test_user, id)?,
                    None => ssh_block::render(current)?,
                }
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
            pam_type: if policy.service == Service::Test {
                "auth"
            } else {
                "account"
            }
            .into(),
            managed_user: if policy.service == Service::Sshd {
                Some(policy.self_test_user.clone())
            } else {
                None
            },
            token_id,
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
