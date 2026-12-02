use crate::metadata::service_description;
use crate::model::{
    AdditionalFileKind, AdditionalPamFile, Distribution, PamParseIssue, PamServiceInfo,
    PamStackEntry, PamStackKind, ServiceInventory,
};
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

pub struct ServiceFile {
    pub path: PathBuf,
    pub text: String,
    pub entries: Vec<PamStackEntry>,
}

pub struct IncludeLink {
    pub from: String,
    pub line: usize,
    pub target: String,
    pub directive: &'static str,
    pub scope: Option<PamStackKind>,
}

#[derive(Default)]
pub struct ServiceTrace {
    pub links: Vec<IncludeLink>,
    pub modules: BTreeMap<(String, usize), PamStackEntry>,
}

pub fn include_directive(entry: &PamStackEntry) -> Option<&'static str> {
    match (entry.kind, entry.control.as_str()) {
        (PamStackKind::Include, _) => Some("@include"),
        (_, "include") => Some("include"),
        (_, "substack") => Some("substack"),
        _ => None,
    }
}

pub fn service_names(root: &SystemRoot) -> Result<Vec<String>> {
    let dir = root.pam_dir();
    let mut names = Vec::new();
    for entry in fs::read_dir(&dir).map_err(|error| ReadError::new(&dir, error))? {
        let entry = entry.map_err(|error| ReadError::new(&dir, error))?;
        if let Ok(name) = entry.file_name().into_string() {
            if classify_additional_file(&name).is_none() && entry.path().is_file() {
                names.push(name);
            }
        }
    }
    names.sort();
    Ok(names)
}

pub fn read_service_file(root: &SystemRoot, name: &str) -> Result<ServiceFile> {
    let dir = root.pam_dir();
    let name_path = Path::new(name);
    if !matches!(name_path.components().next(), Some(Component::Normal(_)))
        || name_path.file_name().is_none_or(|part| part != name)
        || classify_additional_file(name).is_some()
    {
        return Err(ReadError::new(dir, io::ErrorKind::InvalidInput.into()));
    }
    let path = dir.join(name);
    let canonical = fs::canonicalize(&path).map_err(|error| ReadError::new(&path, error))?;
    let within_pam_dir = fs::canonicalize(&dir).is_ok_and(|base| canonical.starts_with(base));
    let within_vendor_dir = fs::canonicalize(root.resolve("/usr/lib/pam.d"))
        .is_ok_and(|base| canonical.starts_with(base));
    let within_root = root.is_real_system()
        || fs::canonicalize(root.resolve("/")).is_ok_and(|base| canonical.starts_with(base));
    if !(within_root && (within_pam_dir || within_vendor_dir)) {
        return Err(ReadError::new(path, io::ErrorKind::InvalidInput.into()));
    }
    // O_NONBLOCK защищает просмотр от зависания, если в момент открытия
    // обычный файл подменили FIFO. Проверяем тип открытого дескриптора.
    let fd = rustix::fs::open(
        &canonical,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(|error| ReadError::new(&path, error.into()))?;
    let mut file = fs::File::from(fd);
    if !file
        .metadata()
        .map_err(|error| ReadError::new(&path, error))?
        .is_file()
    {
        return Err(ReadError::new(path, io::ErrorKind::InvalidInput.into()));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|error| ReadError::new(&path, error))?;
    let entries = parse_pam_service(&text);
    Ok(ServiceFile {
        path: root.display_path(&path),
        text,
        entries,
    })
}

pub fn trace_service<T: AsRef<[PamStackEntry]>>(
    name: &str,
    mut entries: impl FnMut(&str) -> Option<T>,
) -> ServiceTrace {
    let mut trace = ServiceTrace::default();
    let mut queue = VecDeque::from([(name.to_owned(), None)]);
    let mut visited = BTreeSet::new();
    // include/substack с типом PAM наследуют только этот тип. Debian @include
    // сохраняет уже выбранный тип. Пара «файл, тип» также замыкает циклы.
    while let Some((from, scope)) = queue.pop_front() {
        if !visited.insert((from.clone(), scope)) {
            continue;
        }
        let Some(stack) = entries(&from) else {
            continue;
        };
        for entry in stack.as_ref() {
            let debian_include = entry.kind == PamStackKind::Include;
            if !debian_include && scope.is_some_and(|kind| entry.kind != kind) {
                continue;
            }
            let Some(directive) = include_directive(entry) else {
                trace
                    .modules
                    .insert((from.clone(), entry.line_number), entry.clone());
                continue;
            };
            let inherited = if debian_include {
                scope
            } else {
                Some(entry.kind)
            };
            trace.links.push(IncludeLink {
                from: from.clone(),
                line: entry.line_number,
                target: entry.module.clone(),
                directive,
                scope: inherited,
            });
            queue.push_back((entry.module.clone(), inherited));
        }
    }
    trace
}

pub fn read_services(root: &SystemRoot, distribution: Distribution) -> Result<ServiceInventory> {
    let directory = root.pam_dir();
    let entries = fs::read_dir(&directory).map_err(|error| ReadError::new(&directory, error))?;
    let mut inventory = ServiceInventory::default();

    for entry in entries {
        let entry = entry.map_err(|error| ReadError::new(&directory, error))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(kind) = classify_additional_file(&name) {
            inventory.additional_files.push(AdditionalPamFile {
                name,
                path: root.display_path(&path),
                kind,
            });
            continue;
        }
        let contents = fs::read_to_string(&path).map_err(|error| ReadError::new(&path, error))?;
        let (entries, parse_issues) = parse_pam_service_with_issues(&contents);
        inventory.configurations.push(PamServiceInfo {
            description: service_description(&name, distribution),
            name,
            path: root.display_path(&path),
            entries,
            parse_issues,
        });
    }
    inventory
        .configurations
        .sort_by(|left, right| left.name.cmp(&right.name));
    inventory
        .additional_files
        .sort_by(|left, right| left.name.cmp(&right.name));
    Ok(inventory)
}

pub fn classify_additional_file(name: &str) -> Option<AdditionalFileKind> {
    let lower = name.to_ascii_lowercase();
    if [".pacnew", ".pacsave", ".dpkg-old", ".dpkg-dist"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
    {
        return Some(AdditionalFileKind::PackageManagerArtifact);
    }
    if lower.ends_with('~')
        || (lower.starts_with('#') && lower.ends_with('#'))
        || lower.starts_with(".#")
        || lower.ends_with(".swp")
    {
        return Some(AdditionalFileKind::EditorArtifact);
    }
    if [".bak", ".backup", ".old", ".orig", ".save"]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        || [".bak.", ".backup.", ".old.", ".orig."]
            .iter()
            .any(|marker| lower.contains(marker))
    {
        return Some(AdditionalFileKind::BackupLike);
    }
    None
}

pub fn parse_pam_service(contents: &str) -> Vec<PamStackEntry> {
    parse_pam_service_with_issues(contents).0
}

fn parse_pam_service_with_issues(contents: &str) -> (Vec<PamStackEntry>, Vec<PamParseIssue>) {
    let mut entries = Vec::new();
    let mut issues = Vec::new();
    let mut physical_lines = contents.lines().enumerate();
    while let Some((index, line)) = physical_lines.next() {
        let mut line = without_comment(line);
        let mut continued = String::new();
        while let Some(prefix) = line.strip_suffix('\\') {
            let Some((_, next)) = physical_lines.next() else {
                break;
            };
            continued.push_str(prefix);
            line = without_comment(next);
        }
        continued.push_str(line);
        let line = continued.trim();
        if line.is_empty() {
            continue;
        }
        match parse_stack_line(line, index + 1) {
            Some(entry) => entries.push(entry),
            None => issues.push(PamParseIssue {
                line_number: index + 1,
                line: line.to_owned(),
            }),
        }
    }
    (entries, issues)
}

fn without_comment(line: &str) -> &str {
    line.split_once('#').map_or(line, |(rule, _)| rule)
}

fn parse_stack_line(line: &str, line_number: usize) -> Option<PamStackEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let tokens = line.split_whitespace().collect::<Vec<_>>();
    if tokens.first() == Some(&"@include") && tokens.len() >= 2 {
        return Some(PamStackEntry {
            kind: PamStackKind::Include,
            suppress_missing_log: false,
            control: "include".into(),
            module: tokens[1].into(),
            options: tokens[2..].iter().map(|value| (*value).into()).collect(),
            line_number,
        });
    }

    let type_token = *tokens.first()?;
    let suppress_missing_log = type_token.starts_with('-');
    let kind = match type_token.trim_start_matches('-') {
        "auth" => PamStackKind::Auth,
        "account" => PamStackKind::Account,
        "password" => PamStackKind::Password,
        "session" => PamStackKind::Session,
        _ => return None,
    };
    if tokens.len() < 3 {
        return None;
    }
    let (control, module_index) = if tokens[1].starts_with('[') {
        let end = tokens[1..].iter().position(|token| token.ends_with(']'))? + 1;
        (tokens[1..=end].join(" "), end + 1)
    } else {
        (tokens[1].to_owned(), 2)
    };
    let module = tokens.get(module_index)?.to_string();
    let options = tokens[module_index + 1..]
        .iter()
        .map(|value| (*value).to_owned())
        .collect();
    Some(PamStackEntry {
        kind,
        suppress_missing_log,
        control,
        module,
        options,
        line_number,
    })
}

pub fn direct_includes(service: &PamServiceInfo) -> Vec<String> {
    service
        .entries
        .iter()
        .filter(|entry| {
            entry.kind == PamStackKind::Include
                || matches!(entry.control.as_str(), "include" | "substack")
        })
        .map(|entry| entry.module.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        classify_additional_file, direct_includes, parse_pam_service, parse_pam_service_with_issues,
    };
    use crate::metadata::service_description;
    use crate::model::{AdditionalFileKind, Distribution, PamServiceInfo, PamStackKind};
    use std::path::PathBuf;

    #[test]
    fn trace_respects_type_scopes_and_cycles() {
        let outer = parse_pam_service("auth substack middle\naccount include middle\n");
        let middle = parse_pam_service(
            "@include nested\nauth required pam_unix.so\naccount include outer\nsession optional pam_warn.so\n",
        );
        let nested = parse_pam_service("auth include outer\npassword required pam_other.so\n");
        let files = [("outer", outer), ("middle", middle), ("nested", nested)];
        let trace = super::trace_service("outer", |name| {
            files
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, rows)| rows.as_slice())
        });
        assert!(trace.links.iter().any(|link| link.directive == "substack"));
        assert!(trace
            .links
            .iter()
            .any(|link| link.from == "nested" && link.target == "outer"));
        assert_eq!(trace.modules.len(), 1);
        assert_eq!(trace.modules[&("middle".into(), 2)].module, "pam_unix.so");
    }

    #[test]
    fn classifies_only_strict_additional_file_patterns() {
        assert_eq!(
            classify_additional_file("login.bak"),
            Some(AdditionalFileKind::BackupLike)
        );
        assert_eq!(
            classify_additional_file("sddm.bak.20260101"),
            Some(AdditionalFileKind::BackupLike)
        );
        assert_eq!(
            classify_additional_file("su.pacnew"),
            Some(AdditionalFileKind::PackageManagerArtifact)
        );
        assert_eq!(
            classify_additional_file("sudo~"),
            Some(AdditionalFileKind::EditorArtifact)
        );
        assert_eq!(classify_additional_file("unusually.baked.service"), None);
    }

    #[test]
    fn preserves_management_group_dash_and_extended_controls() {
        let parsed = parse_pam_service(
            "# comment\n\n-auth optional pam_missing.so\naccount [success=ok default=bad] pam_unix.so try_first_pass\npassword required pam_unix.so\nsession optional pam_keyinit.so force revoke\n@include common-auth\n",
        );
        assert_eq!(parsed.len(), 5);
        assert_eq!(parsed[0].kind, PamStackKind::Auth);
        assert!(parsed[0].suppress_missing_log);
        assert_eq!(parsed[0].control, "optional");
        assert_eq!(parsed[1].control, "[success=ok default=bad]");
        assert_eq!(parsed[4].kind, PamStackKind::Include);
    }

    #[test]
    fn reports_only_direct_include_relationships() {
        let service = PamServiceInfo {
            name: "login".into(),
            path: PathBuf::from("/etc/pam.d/login"),
            description: service_description("login", Distribution::Arch),
            entries: parse_pam_service(
                "auth include system-login\naccount substack system-auth\n@include common-session\n",
            ),
            parse_issues: Vec::new(),
        };
        assert_eq!(
            direct_includes(&service),
            ["common-session", "system-auth", "system-login"]
        );
    }

    #[test]
    fn malformed_non_comment_lines_are_reported_not_silently_discarded() {
        let (entries, issues) =
            parse_pam_service_with_issues("# comment\nauth required pam_unix.so\ninvalid\n");
        assert_eq!(entries.len(), 1);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].line_number, 3);
    }
}
