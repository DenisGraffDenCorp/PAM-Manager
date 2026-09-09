use crate::model::{Finding, FindingLevel, ModuleState, PamAnalysis, PamOverview};
use crate::modules::{read_modules, PROJECT_MODULES};
use crate::packages::{PackageOwnerResolver, SystemPackageOwnerResolver};
use crate::paths::SystemRoot;
use crate::services::read_services;
use crate::users::{interactive_users, read_users};
use crate::Result;

pub fn analyze(root: &SystemRoot) -> Result<PamAnalysis> {
    let resolver = SystemPackageOwnerResolver::detect(root.is_real_system());
    analyze_with(root, &resolver)
}

pub fn analyze_with(root: &SystemRoot, resolver: &dyn PackageOwnerResolver) -> Result<PamAnalysis> {
    let (uid_min, users) = read_users(root)?;
    let services = read_services(root)?;
    let modules = read_modules(root, &services.active, resolver)?;
    let findings = modules
        .iter()
        .filter(|module| module.state == ModuleState::ReferencedMissing)
        .map(|module| Finding {
            level: FindingLevel::Error,
            message: format!(
                "{} is referenced by {} but was not found",
                module.name,
                module.used_by.join(", ")
            ),
        })
        .collect::<Vec<_>>();
    let project_modules = modules
        .iter()
        .filter(|module| PROJECT_MODULES.contains(&module.name.as_str()))
        .cloned()
        .collect();
    let overview = PamOverview {
        interactive_users: interactive_users(&users).len(),
        modules: modules
            .iter()
            .filter(|module| module.path.is_some())
            .count(),
        active_services: services.active.len(),
        backups_ignored: services.backups.len(),
        project_modules,
        findings,
    };
    Ok(PamAnalysis {
        uid_min,
        users,
        modules,
        services,
        overview,
    })
}
