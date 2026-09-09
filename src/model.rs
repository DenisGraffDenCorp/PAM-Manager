use std::fmt;
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserInfo {
    pub username: String,
    pub uid: u32,
    pub primary_gid: u32,
    pub primary_group: Option<String>,
    pub home: String,
    pub shell: String,
    pub groups: Vec<String>,
    pub interactive: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PamStackKind {
    Auth,
    Account,
    Password,
    Session,
    Include,
}

impl fmt::Display for PamStackKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Auth => "auth",
            Self::Account => "account",
            Self::Password => "password",
            Self::Session => "session",
            Self::Include => "include",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamStackEntry {
    pub kind: PamStackKind,
    pub control: String,
    pub module: String,
    pub options: Vec<String>,
    pub line_number: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamServiceInfo {
    pub name: String,
    pub path: PathBuf,
    pub description: &'static str,
    pub entries: Vec<PamStackEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BackupFileInfo {
    pub name: String,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceInventory {
    pub active: Vec<PamServiceInfo>,
    pub backups: Vec<BackupFileInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleOrigin {
    PamCore,
    Packaged,
    CustomUnmanaged,
    Missing,
    Unknown,
}

impl fmt::Display for ModuleOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PamCore => "PAM Core",
            Self::Packaged => "Packaged",
            Self::CustomUnmanaged => "Custom / unmanaged",
            Self::Missing => "Missing",
            Self::Unknown => "Unknown",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleState {
    InstalledUsed,
    InstalledUnused,
    ReferencedMissing,
    Unknown,
}

impl fmt::Display for ModuleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InstalledUsed => "Used",
            Self::InstalledUnused => "Unused",
            Self::ReferencedMissing => "Missing",
            Self::Unknown => "Unknown",
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamModuleInfo {
    pub name: String,
    pub path: Option<PathBuf>,
    pub origin: ModuleOrigin,
    pub package_owner: Option<String>,
    pub state: ModuleState,
    pub used_by: Vec<String>,
    pub description: &'static str,
    pub configuration_references: Vec<PathBuf>,
    pub pam_references: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FindingLevel {
    Warning,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Finding {
    pub level: FindingLevel,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamOverview {
    pub interactive_users: usize,
    pub modules: usize,
    pub active_services: usize,
    pub backups_ignored: usize,
    pub project_modules: Vec<PamModuleInfo>,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamAnalysis {
    pub uid_min: u32,
    pub users: Vec<UserInfo>,
    pub modules: Vec<PamModuleInfo>,
    pub services: ServiceInventory,
    pub overview: PamOverview,
}
