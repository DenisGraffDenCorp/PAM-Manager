use crate::metadata::MetadataText;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Distribution {
    Arch,
    Kali,
    Debian,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RangeSource {
    LoginDefs,
    FallbackDefaults,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UidRanges {
    pub regular_min: u32,
    pub regular_max: u32,
    pub system_min: u32,
    pub system_max: u32,
    pub source: RangeSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UserCategory {
    Root,
    RegularUidRange,
    SystemUidRange,
    OutsideConfiguredRanges,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserInfo {
    pub username: String,
    pub uid: u32,
    pub primary_gid: u32,
    pub primary_group: Option<String>,
    pub home: String,
    pub shell: String,
    pub groups: Vec<String>,
    pub supplementary_groups: Vec<String>,
    pub category: UserCategory,
    pub shell_listed: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum PamStackKind {
    Auth,
    Account,
    Password,
    Session,
    Include,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamStackEntry {
    pub kind: PamStackKind,
    pub suppress_missing_log: bool,
    pub control: String,
    pub module: String,
    pub options: Vec<String>,
    pub line_number: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamServiceInfo {
    pub name: String,
    pub path: PathBuf,
    pub description: MetadataText,
    pub entries: Vec<PamStackEntry>,
    pub parse_issues: Vec<PamParseIssue>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamParseIssue {
    pub line_number: usize,
    pub line: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdditionalFileKind {
    BackupLike,
    PackageManagerArtifact,
    EditorArtifact,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdditionalPamFile {
    pub name: String,
    pub path: PathBuf,
    pub kind: AdditionalFileKind,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceInventory {
    pub configurations: Vec<PamServiceInfo>,
    pub additional_files: Vec<AdditionalPamFile>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleOrigin {
    PamCore,
    Packaged,
    CustomUnmanaged,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ModuleState {
    Referenced,
    NotReferenced,
    Unavailable,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleReference {
    pub service: String,
    pub service_path: PathBuf,
    pub management_group: PamStackKind,
    pub suppress_missing_log: bool,
    pub control: String,
    pub line_number: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamModuleInfo {
    pub name: String,
    pub path: Option<PathBuf>,
    pub origin: ModuleOrigin,
    pub package_owner: Option<String>,
    pub state: ModuleState,
    pub references: Vec<ModuleReference>,
    pub description: MetadataText,
    pub configuration_references: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum FindingSeverity {
    Information,
    Review,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleFinding {
    pub severity: FindingSeverity,
    pub module: String,
    pub service: String,
    pub management_group: PamStackKind,
    pub control: String,
    pub suppress_missing_log: bool,
    pub line_number: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamStatus {
    pub local_accounts: usize,
    pub modules_found: usize,
    pub service_configurations: usize,
    pub project_modules: Vec<PamModuleInfo>,
    pub module_findings: Vec<ModuleFinding>,
    pub parse_issue_count: usize,
    pub regular_accounts: usize,
    pub entry_points: usize,
    pub users_with_usb: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamAnalysis {
    pub distribution: Distribution,
    pub uid_ranges: UidRanges,
    pub users: Vec<UserInfo>,
    pub modules: Vec<PamModuleInfo>,
    pub services: ServiceInventory,
    pub status: PamStatus,
    pub access: Vec<UserAccessSummary>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryPointKind {
    Graphical,
    Console,
    PrivilegeElevation,
    RemoteShell,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthenticationFactor {
    Password,
    UsbDevice,
    Phone,
    UnknownModule(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticationCheck {
    pub factor: AuthenticationFactor,
    pub module: String,
    pub control: String,
    pub devices: Vec<DeviceBinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceBinding {
    pub vendor_id: String,
    pub product_id: String,
    pub serial: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckRelationship {
    Single,
    AllRequired,
    Complex,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccessEntryPoint {
    pub kind: EntryPointKind,
    pub service: String,
    pub checks: Vec<AuthenticationCheck>,
    pub relationship: CheckRelationship,
    pub has_additional_pam_checks: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UserAccessSummary {
    pub username: String,
    pub entry_points: Vec<AccessEntryPoint>,
}
