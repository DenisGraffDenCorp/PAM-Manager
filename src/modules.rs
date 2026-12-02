use crate::metadata::{module_configuration_references, module_description};
use crate::model::{ModuleOrigin, ModuleReference, ModuleState, PamModuleInfo, PamServiceInfo};
use crate::packages::{Ownership, PackageOwnerResolver};
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const PROJECT_MODULES: [&str; 2] = ["pam_phone.so", "pam_device.so"];

pub fn read_modules(
    root: &SystemRoot,
    services: &[PamServiceInfo],
    resolver: &dyn PackageOwnerResolver,
) -> Result<Vec<PamModuleInfo>> {
    let files = discover_module_files(root)?;
    let all_references = module_references(services);
    let mut modules = Vec::new();
    let mut installed_names = BTreeSet::new();

    for path in files {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !installed_names.insert(name.clone()) {
            continue;
        }
        let references = all_references.get(&name).cloned().unwrap_or_default();
        let (origin, package_owner) = origin_for(resolver.owner_of(&path));
        modules.push(PamModuleInfo {
            description: module_description(&name),
            configuration_references: configuration_paths(&name, services),
            state: if references.is_empty() {
                ModuleState::NotReferenced
            } else {
                ModuleState::Referenced
            },
            name,
            path: Some(root.display_path(&path)),
            origin,
            package_owner,
            references,
        });
    }

    for (name, references) in all_references {
        if installed_names.contains(&name) {
            continue;
        }
        modules.push(PamModuleInfo {
            description: module_description(&name),
            configuration_references: configuration_paths(&name, services),
            name,
            path: None,
            origin: ModuleOrigin::Unavailable,
            package_owner: None,
            state: ModuleState::Unavailable,
            references,
        });
    }
    modules.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.path.cmp(&right.path))
    });
    Ok(modules)
}

pub fn discover_module_files(root: &SystemRoot) -> Result<Vec<PathBuf>> {
    let directories = root.module_dirs();
    let mut files = Vec::new();
    let mut canonical_seen = BTreeSet::new();
    let mut found_directory = false;
    for directory in &directories {
        if !directory.is_dir() {
            continue;
        }
        found_directory = true;
        let entries = fs::read_dir(directory).map_err(|error| ReadError::new(directory, error))?;
        for entry in entries {
            let entry = entry.map_err(|error| ReadError::new(directory, error))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if path.is_file() && name.starts_with("pam_") && name.ends_with(".so") {
                let identity = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                if canonical_seen.insert(identity) {
                    files.push(path);
                }
            }
        }
    }
    if !found_directory {
        let path = directories
            .first()
            .cloned()
            .unwrap_or_else(|| root.resolve("/usr/lib/security"));
        return Err(ReadError::new(
            path,
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no PAM module directory found",
            ),
        ));
    }
    files.sort();
    Ok(files)
}

fn origin_for(ownership: Ownership) -> (ModuleOrigin, Option<String>) {
    match ownership {
        Ownership::Owned {
            package,
            pam_core: true,
        } => (ModuleOrigin::PamCore, Some(package)),
        Ownership::Owned {
            package,
            pam_core: false,
        } => (ModuleOrigin::Packaged, Some(package)),
        Ownership::Unowned => (ModuleOrigin::CustomUnmanaged, None),
        Ownership::Unknown(_) => (ModuleOrigin::Unknown, None),
    }
}

fn module_references(services: &[PamServiceInfo]) -> BTreeMap<String, Vec<ModuleReference>> {
    let mut references = BTreeMap::<String, Vec<ModuleReference>>::new();
    for service in services {
        for entry in &service.entries {
            let name = entry.module.rsplit('/').next().unwrap_or(&entry.module);
            if name.starts_with("pam_") && name.ends_with(".so") {
                references
                    .entry(name.to_owned())
                    .or_default()
                    .push(ModuleReference {
                        service: service.name.clone(),
                        service_path: service.path.clone(),
                        management_group: entry.kind,
                        suppress_missing_log: entry.suppress_missing_log,
                        control: entry.control.clone(),
                        line_number: entry.line_number,
                    });
            }
        }
    }
    references
}

fn configuration_paths(name: &str, services: &[PamServiceInfo]) -> Vec<PathBuf> {
    let mut paths = module_configuration_references(name)
        .iter()
        .map(Path::new)
        .map(Path::to_path_buf)
        .collect::<BTreeSet<_>>();
    for service in services {
        for entry in &service.entries {
            if entry.module.rsplit('/').next().unwrap_or(&entry.module) != name {
                continue;
            }
            for option in &entry.options {
                let value = option
                    .split_once('=')
                    .map(|(_, value)| value)
                    .unwrap_or(option);
                if value.starts_with('/') {
                    paths.insert(PathBuf::from(value));
                }
            }
        }
    }
    paths.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::origin_for;
    use crate::model::ModuleOrigin;
    use crate::packages::Ownership;

    #[test]
    fn ownership_drives_origin_without_filename_guessing() {
        assert_eq!(
            origin_for(Ownership::Unowned).0,
            ModuleOrigin::CustomUnmanaged
        );
        assert_eq!(
            origin_for(Ownership::Unknown("test".into())).0,
            ModuleOrigin::Unknown
        );
        assert_eq!(
            origin_for(Ownership::Owned {
                package: "pam".into(),
                pam_core: true,
            })
            .0,
            ModuleOrigin::PamCore
        );
    }
}
