use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::fs;

pub const LEGACY_MODULE: &str = "pam_phone.so";
pub const MANAGED_MODULE: &str = "pam_manager_device.so";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ModuleKind {
    Standard,
    LegacyCustom,
    FutureManaged,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PamModule {
    pub name: String,
    pub kind: ModuleKind,
}

pub fn read_modules(root: &SystemRoot) -> Result<Vec<PamModule>> {
    let path = root.module_dir();
    let entries = fs::read_dir(&path).map_err(|e| ReadError::new(&path, e))?;
    let mut modules = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|e| ReadError::new(&path, e))?;
        if !entry.path().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("pam_") && name.ends_with(".so") {
            let kind = match name.as_str() {
                LEGACY_MODULE => ModuleKind::LegacyCustom,
                MANAGED_MODULE => ModuleKind::FutureManaged,
                _ => ModuleKind::Standard,
            };
            modules.push(PamModule { name, kind });
        }
    }
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(modules)
}
