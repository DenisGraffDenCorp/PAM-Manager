use crate::metadata::service_description;
use crate::model::{BackupFileInfo, PamServiceInfo, PamStackEntry, PamStackKind, ServiceInventory};
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::fs;

pub fn read_services(root: &SystemRoot) -> Result<ServiceInventory> {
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
        if is_backup_artifact(&name) {
            inventory.backups.push(BackupFileInfo {
                name,
                path: root.display_path(&path),
            });
            continue;
        }
        let contents = fs::read_to_string(&path).map_err(|error| ReadError::new(&path, error))?;
        inventory.active.push(PamServiceInfo {
            description: service_description(&name),
            name,
            path: root.display_path(&path),
            entries: parse_pam_service(&contents),
        });
    }
    inventory.active.sort_by(|a, b| a.name.cmp(&b.name));
    inventory.backups.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(inventory)
}

pub fn is_backup_artifact(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with('~')
        || [
            ".bak",
            ".backup",
            ".old",
            ".orig",
            ".save",
            ".pacnew",
            ".pacsave",
            ".dpkg-old",
            ".dpkg-dist",
        ]
        .iter()
        .any(|suffix| lower.ends_with(suffix))
        || [".bak.", ".backup.", ".old.", ".orig."]
            .iter()
            .any(|marker| lower.contains(marker))
        || (lower.starts_with('#') && lower.ends_with('#'))
        || lower.starts_with(".#")
        || lower.ends_with(".swp")
}

pub fn parse_pam_service(contents: &str) -> Vec<PamStackEntry> {
    contents
        .lines()
        .enumerate()
        .filter_map(|(index, line)| parse_stack_line(line, index + 1))
        .collect()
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
            control: "include".into(),
            module: tokens[1].into(),
            options: tokens[2..].iter().map(|value| (*value).into()).collect(),
            line_number,
        });
    }

    let kind = match tokens.first()?.trim_start_matches('-') {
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
        control,
        module,
        options,
        line_number,
    })
}

pub fn services_using_module(services: &[PamServiceInfo], module_name: &str) -> Vec<String> {
    services
        .iter()
        .filter(|service| {
            service.entries.iter().any(|entry| {
                entry.module.rsplit('/').next().unwrap_or(&entry.module) == module_name
            })
        })
        .map(|service| service.name.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{is_backup_artifact, parse_pam_service};
    use crate::model::PamStackKind;

    #[test]
    fn filters_strict_backup_patterns() {
        for name in [
            "login.bak",
            "sddm.bak.20260101",
            "su.old",
            "sudo~",
            "x.orig",
            "su.pacnew",
        ] {
            assert!(is_backup_artifact(name), "{name}");
        }
        assert!(!is_backup_artifact("unusually.baked.service"));
    }

    #[test]
    fn parses_all_stack_kinds_and_extended_controls() {
        let parsed = parse_pam_service(
            "# comment\n\nauth [success=ok default=bad] pam_unix.so try_first_pass\n-account include system-auth\npassword required pam_unix.so\nsession optional pam_keyinit.so force revoke\n@include common-auth\n",
        );
        assert_eq!(parsed.len(), 5);
        assert_eq!(parsed[0].control, "[success=ok default=bad]");
        assert_eq!(parsed[0].options, ["try_first_pass"]);
        assert_eq!(parsed[1].kind, PamStackKind::Account);
        assert_eq!(parsed[4].kind, PamStackKind::Include);
    }
}
