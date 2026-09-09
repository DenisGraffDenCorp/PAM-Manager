use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::fs;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamService {
    pub name: String,
    pub lines: Vec<String>,
}

pub fn read_services(root: &SystemRoot) -> Result<Vec<PamService>> {
    let path = root.pam_dir();
    let entries = fs::read_dir(&path).map_err(|e| ReadError::new(&path, e))?;
    let mut services = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|e| ReadError::new(&path, e))?;
        let entry_path = entry.path();
        if !entry_path.is_file() {
            continue;
        }
        let contents =
            fs::read_to_string(&entry_path).map_err(|e| ReadError::new(&entry_path, e))?;
        let lines = active_pam_lines(&contents);
        services.push(PamService {
            name: entry.file_name().to_string_lossy().into_owned(),
            lines,
        });
    }
    services.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(services)
}

pub fn active_pam_lines(contents: &str) -> Vec<String> {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| {
            line.split_whitespace()
                .next()
                .map(|kind| {
                    matches!(
                        kind.trim_start_matches('-'),
                        "auth" | "account" | "password" | "session"
                    )
                })
                .unwrap_or(false)
        })
        .map(str::to_owned)
        .collect()
}

pub fn module_is_used(services: &[PamService], module_name: &str) -> bool {
    services
        .iter()
        .flat_map(|service| &service.lines)
        .any(|line| {
            line.split_whitespace()
                .any(|token| token.rsplit('/').next().unwrap_or(token) == module_name)
        })
}

#[cfg(test)]
mod tests {
    use super::active_pam_lines;

    #[test]
    fn keeps_only_active_stack_lines() {
        let text = "# comment\n\nauth required pam_unix.so\n@include common-auth\n-account optional pam_test.so\n";
        assert_eq!(
            active_pam_lines(text),
            vec!["auth required pam_unix.so", "-account optional pam_test.so"]
        );
    }
}
