//! Bearer-secret token factor. Storage identity is discovery, never authentication.
pub mod linux;
pub mod pam;
pub mod ssh_gate;
use crate::events::{Event, EventResult, EventType};
use crate::state::{Error, State};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::PathBuf;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const POLICY_DIR: &str = "/etc/pam-manager";
pub const POLICY_FILE: &str = "usb.toml";
pub const MAX_POLICY: usize = 65536;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub version: u32,
    pub id: String,
}
pub struct Token {
    pub metadata: Metadata,
    secret: Zeroizing<Vec<u8>>,
}
impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Token")
            .field("metadata", &self.metadata)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
pub fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
pub fn safe_mount(path: &std::path::Path) -> bool {
    path.is_absolute()
        && path.components().count() >= 3
        && ["/mnt", "/media", "/run/media"]
            .iter()
            .any(|base| path.starts_with(base) && path != std::path::Path::new(base))
        && path
            .to_str()
            .is_some_and(|s| s.len() <= 1024 && !s.chars().any(char::is_control))
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn decode_hex(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; 32];
    for (index, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}
impl Token {
    pub fn generate() -> Result<Self, Error> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| "OS randomness unavailable")?;
        let mut secret = Zeroizing::new(vec![0; 32]);
        getrandom::fill(&mut secret).map_err(|_| "OS randomness unavailable")?;
        Ok(Self {
            metadata: Metadata {
                version: 1,
                id: hex(&id),
            },
            secret,
        })
    }
    pub fn parse(metadata: &[u8], secret: Vec<u8>) -> Result<Self, Error> {
        let secret = Zeroizing::new(secret);
        if metadata.len() > 1024 || secret.len() != 32 {
            return Err("token size invalid".into());
        }
        let metadata: Metadata =
            toml::from_str(std::str::from_utf8(metadata)?).map_err(|_| "token metadata invalid")?;
        if metadata.version != 1 || !valid_id(&metadata.id) {
            return Err("token version/id invalid".into());
        }
        Ok(Self { metadata, secret })
    }
    pub fn verifier(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"pam-manager-usb-v1\0");
        hash.update(self.metadata.id.as_bytes());
        hash.update(&*self.secret);
        hex(&hash.finalize())
    }
    pub fn metadata_bytes(&self) -> Result<Vec<u8>, Error> {
        Ok(toml::to_string(&self.metadata)?.into_bytes())
    }
    pub(crate) fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub id: String,
    pub user: String,
    pub path: PathBuf,
    pub verifier: String,
    pub revoked: bool,
    pub test_medium: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub tokens: Vec<Registration>,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            tokens: vec![],
        }
    }
}
impl Policy {
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != 1 || self.tokens.len() > 128 {
            return Err("policy version/token count invalid".into());
        }
        let mut ids = BTreeSet::new();
        for r in &self.tokens {
            if !valid_id(&r.id)
                || !valid_user(&r.user)
                || !safe_mount(&r.path)
                || decode_hex(&r.verifier).is_none()
            {
                return Err("policy registration invalid".into());
            }
            if !ids.insert(&r.id) {
                return Err("duplicate token id".into());
            }
        }
        Ok(())
    }
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_POLICY {
            return Err("policy exceeds size limit".into());
        }
        let p: Self =
            toml::from_str(std::str::from_utf8(bytes)?).map_err(|_| "USB policy invalid")?;
        p.validate()?;
        Ok(p)
    }
    pub fn load(state: &State) -> Result<Self, Error> {
        Self::parse(&state.read_private(POLICY_FILE, MAX_POLICY)?)
    }
    pub fn save(&self, state: &State) -> Result<(), Error> {
        self.validate()?;
        state.write_atomic(POLICY_FILE, toml::to_string(self)?.as_bytes())
    }
    pub fn register(&mut self, r: Registration) -> Result<(), Error> {
        if self.tokens.iter().any(|old| old.id == r.id) {
            return Err("duplicate token id".into());
        }
        self.tokens.push(r);
        self.validate()
    }
    pub fn revoke(&mut self, id: &str) -> Result<(), Error> {
        self.tokens
            .iter_mut()
            .find(|r| r.id == id)
            .ok_or("token not registered")?
            .revoked = true;
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Valid,
    TokenMissing,
    TokenInvalid,
    TokenNotRegistered,
    TokenUserMismatch,
    TokenRevoked,
    ConfigurationInvalid,
    EnvironmentInvalid,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    pub version: u32,
    pub user: String,
    pub service: String,
    pub success: bool,
    pub token_id: Option<String>,
    pub reason: Reason,
}
impl Audit {
    pub fn event(&self, timestamp: Option<chrono::DateTime<chrono::Utc>>) -> Option<Event> {
        if self.version != 1
            || (self.success && self.token_id.is_none())
            || !valid_user(&self.user)
            || !valid_user(&self.service)
            || self.token_id.as_ref().is_some_and(|id| !valid_id(id))
            || self.success != (self.reason == Reason::Valid)
        {
            return None;
        }
        Some(Event {
            timestamp,
            username: Some(self.user.clone()),
            uid: None,
            service: Some(self.service.clone()),
            event_type: if self.success {
                EventType::UsbAuthenticationSuccess
            } else {
                EventType::UsbAuthenticationFailure
            },
            result: if self.success {
                EventResult::Success
            } else {
                EventResult::Failure
            },
            token_id: self.token_id.clone(),
            reason: Some(serde_json::to_value(self.reason).ok()?.as_str()?.into()),
            remote_host: None,
            tty: None,
            process: Some("pam-manager-usb".into()),
            systemd_unit: None,
            source_fields: if self.service == "sshd" {
                [("pam_type".into(), "account".into())].into()
            } else {
                [("pam_type".into(), "auth".into())].into()
            },
        })
    }
}
pub enum ProviderError {
    Missing,
    Invalid,
}
pub trait TokenProvider {
    fn read(&self, registration: &Registration) -> Result<Token, ProviderError>;
}
pub fn verify<P: TokenProvider>(
    provider: &P,
    registration: &Registration,
    user: &str,
    service: &str,
) -> Audit {
    let mut audit = Audit {
        version: 1,
        user: user.into(),
        service: service.into(),
        success: false,
        token_id: Some(registration.id.clone()),
        reason: Reason::TokenInvalid,
    };
    audit.reason = if registration.user != user {
        Reason::TokenUserMismatch
    } else if registration.revoked {
        Reason::TokenRevoked
    } else {
        match provider.read(registration) {
            Err(ProviderError::Missing) => Reason::TokenMissing,
            Err(ProviderError::Invalid) => Reason::TokenInvalid,
            Ok(token) => {
                if token.metadata.id != registration.id {
                    Reason::TokenNotRegistered
                } else {
                    let actual = decode_hex(&token.verifier());
                    let expected = decode_hex(&registration.verifier);
                    if actual
                        .zip(expected)
                        .is_some_and(|(a, b)| bool::from(a.ct_eq(&b)))
                    {
                        Reason::Valid
                    } else {
                        Reason::TokenInvalid
                    }
                }
            }
        }
    };
    audit.success = audit.reason == Reason::Valid;
    audit
}
pub fn system_store() -> Result<State, Error> {
    if !rustix::process::geteuid().is_root() {
        return Err("USB system policy requires root".into());
    }
    State::open_existing(std::path::Path::new(POLICY_DIR))
}
