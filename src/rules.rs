//! Exact matching independent of event producers and action execution.
use crate::events::{Event, EventResult, EventType};
use crate::state::{self, Error};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub identity_file: PathBuf,
    pub known_hosts_file: PathBuf,
    #[serde(default = "receiver")]
    pub receiver_binary: String,
}
fn receiver() -> String {
    "/usr/local/bin/pam-manager".into()
}
#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Console,
    Ssh { target: String },
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Criteria {
    pub user: Option<String>,
    pub service: Option<String>,
    pub event_type: Option<EventType>,
    pub result: Option<EventResult>,
    pub remote_host: Option<String>,
}
impl Criteria {
    pub fn matches(&self, e: &Event) -> bool {
        self.user
            .as_ref()
            .is_none_or(|v| e.username.as_ref() == Some(v))
            && self
                .service
                .as_ref()
                .is_none_or(|v| e.service.as_ref() == Some(v))
            && self.event_type.is_none_or(|v| e.event_type == v)
            && self.result.is_none_or(|v| e.result == v)
            && self
                .remote_host
                .as_ref()
                .is_none_or(|v| e.remote_host.as_ref() == Some(v))
    }
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub enabled: bool,
    #[serde(rename = "match", default)]
    pub criteria: Criteria,
    pub actions: Vec<Action>,
}
#[derive(Clone, Debug, Default)]
pub struct RuleEngine {
    pub rules: Vec<Rule>,
    pub targets: BTreeMap<String, Target>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(default)]
    rules: Vec<toml::Value>,
    #[serde(default)]
    targets: BTreeMap<String, toml::Value>,
}
pub fn safe_text(value: &str, max: usize) -> bool {
    !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control)
}
fn safe_path(path: &Path) -> bool {
    path.is_absolute()
        && path.to_str().is_some_and(|s| safe_text(s, 4096))
        && !path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
}
impl Target {
    pub fn validate(&self) -> Result<(), Error> {
        if !safe_text(&self.host, 253)
            || self.host.starts_with('-')
            || !self
                .host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".:-".contains(c))
        {
            return Err("host: invalid host/address".into());
        }
        if !safe_text(&self.user, 64)
            || self.user.starts_with('-')
            || !self
                .user
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_-".contains(c))
        {
            return Err("user: invalid SSH user".into());
        }
        if self.port == 0 {
            return Err("port: must be 1..65535".into());
        }
        if !safe_path(&self.identity_file) {
            return Err("identity_file: absolute path without traversal required".into());
        }
        if !safe_path(&self.known_hosts_file) {
            return Err("known_hosts_file: absolute path without traversal required".into());
        }
        if !self.receiver_binary.starts_with('/')
            || !self
                .receiver_binary
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/_-.".contains(c))
            || self.receiver_binary.split('/').any(|c| c == "..")
        {
            return Err("receiver_binary: safe absolute executable path required".into());
        }
        Ok(())
    }
}
impl RuleEngine {
    pub fn load(path: &Path) -> Result<Self, Error> {
        Self::parse(&state::read_config(path)?)
    }
    pub fn default_path() -> Result<PathBuf, Error> {
        Ok(state::user_path("XDG_CONFIG_HOME", ".config")?.join("rules.toml"))
    }
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > 262144 {
            return Err("config exceeds 256 KiB".into());
        }
        let doc: Document = toml::from_str(text).map_err(|e| format!("rules TOML: {e}"))?;
        let mut engine = Self::default();
        for (id, value) in doc.targets {
            if !safe_text(&id, 128) {
                return Err("target id: invalid".into());
            }
            let target: Target = value
                .try_into()
                .map_err(|e| format!("target {id:?}: {e}"))?;
            target
                .validate()
                .map_err(|e| format!("target {id:?}: {e}"))?;
            engine.targets.insert(id, target);
        }
        let mut ids = BTreeSet::new();
        for (index, value) in doc.rules.into_iter().enumerate() {
            let id = value
                .get("id")
                .and_then(toml::Value::as_str)
                .unwrap_or("<missing>")
                .to_owned();
            let rule: Rule = value
                .try_into()
                .map_err(|e| format!("rule {id:?} (index {index}): {e}"))?;
            if !safe_text(&rule.id, 128) {
                return Err(format!(
                    "rule {id:?}: id must be nonempty, <=128 bytes, without controls"
                )
                .into());
            }
            if !ids.insert(rule.id.clone()) {
                return Err(format!("rule {id:?}: duplicate id").into());
            }
            if rule.actions.is_empty() {
                return Err(format!("rule {id:?}: actions must not be empty").into());
            }
            for (name, value) in [
                ("user", &rule.criteria.user),
                ("service", &rule.criteria.service),
                ("remote_host", &rule.criteria.remote_host),
            ] {
                if value.as_ref().is_some_and(|v| !safe_text(v, 256)) {
                    return Err(format!("rule {id:?}: match.{name}: invalid text").into());
                }
            }
            for action in &rule.actions {
                if let Action::Ssh { target } = action {
                    if !engine.targets.contains_key(target) {
                        return Err(format!(
                            "rule {id:?}: actions.target {target:?}: missing target"
                        )
                        .into());
                    }
                }
            }
            engine.rules.push(rule);
        }
        Ok(engine)
    }
    pub fn matching<'a>(&'a self, event: &'a Event) -> impl Iterator<Item = &'a Rule> {
        self.rules
            .iter()
            .filter(move |r| r.enabled && r.criteria.matches(event))
    }
}
