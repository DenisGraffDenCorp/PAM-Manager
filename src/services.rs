use crate::metadata::service_description;
use crate::model::{
    AdditionalFileKind, AdditionalPamFile, Distribution, PamParseIssue, PamServiceInfo,
    PamStackEntry, PamStackKind, ServiceInventory,
};
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::BTreeSet;
use std::fs;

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
    contents
        .lines()
        .enumerate()
        .filter(|(_, line)| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        })
        .for_each(|(index, line)| match parse_stack_line(line, index + 1) {
            Some(entry) => entries.push(entry),
            None => issues.push(PamParseIssue {
                line_number: index + 1,
                line: line.trim().to_owned(),
            }),
        });
    (entries, issues)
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
