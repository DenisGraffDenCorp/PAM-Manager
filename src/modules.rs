use crate::metadata::{module_configuration_references, module_description};
use crate::model::{ModuleOrigin, ModuleState, PamModuleInfo, PamServiceInfo};
use crate::packages::{Ownership, PackageOwnerResolver};
use crate::paths::SystemRoot;
use crate::services::services_using_module;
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
    let mut modules = Vec::new();
    let mut installed_names = BTreeSet::new();

    for path in files {
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        installed_names.insert(name.clone());
        let used_by = services_using_module(services, &name);
        let (origin, package_owner) = origin_for(resolver.owner_of(&path));
        modules.push(PamModuleInfo {
            description: module_description(&name),
            configuration_references: configuration_paths(&name),
            pam_references: pam_reference_paths(services, &name),
            state: if used_by.is_empty() {
                ModuleState::InstalledUnused
            } else {
                ModuleState::InstalledUsed
            },
            name,
            path: Some(root.display_path(&path)),
            origin,
            package_owner,
            used_by,
        });
    }

    for (name, paths) in referenced_module_names(services) {
        if installed_names.contains(&name) {
            continue;
        }
        let used_by = services_using_module(services, &name);
        modules.push(PamModuleInfo {
            description: module_description(&name),
            configuration_references: configuration_paths(&name),
            pam_references: paths,
            name,
            path: None,
            origin: ModuleOrigin::Missing,
            package_owner: None,
            state: ModuleState::ReferencedMissing,
            used_by,
        });
    }
    modules.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.path.cmp(&b.path)));
    Ok(modules)
}

fn discover_module_files(root: &SystemRoot) -> Result<Vec<PathBuf>> {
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

fn referenced_module_names(services: &[PamServiceInfo]) -> BTreeMap<String, Vec<PathBuf>> {
    let mut references = BTreeMap::<String, BTreeSet<PathBuf>>::new();
    for service in services {
        for entry in &service.entries {
            let name = entry.module.rsplit('/').next().unwrap_or(&entry.module);
            if name.starts_with("pam_") && name.ends_with(".so") {
                references
                    .entry(name.to_owned())
                    .or_default()
                    .insert(service.path.clone());
            }
        }
    }
    references
        .into_iter()
        .map(|(name, paths)| (name, paths.into_iter().collect()))
        .collect()
}

fn pam_reference_paths(services: &[PamServiceInfo], name: &str) -> Vec<PathBuf> {
    referenced_module_names(services)
        .remove(name)
        .unwrap_or_default()
}

fn configuration_paths(name: &str) -> Vec<PathBuf> {
    module_configuration_references(name)
        .iter()
        .map(Path::new)
        .map(Path::to_path_buf)
        .collect()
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
                pam_core: true
            })
            .0,
            ModuleOrigin::PamCore
        );
    }
}
