use crate::access::build_user_access;
use crate::model::{
    Distribution, FindingSeverity, ModuleFinding, ModuleState, PamAnalysis, PamStatus,
};
use crate::modules::{read_modules, PROJECT_MODULES};
use crate::packages::{PackageOwnerResolver, SystemPackageOwnerResolver};
use crate::paths::SystemRoot;
use crate::services::read_services;
use crate::users::read_users;
use crate::Result;
use std::fs;

pub fn analyze(root: &SystemRoot) -> Result<PamAnalysis> {
    let distribution = detect_distribution(root);
    let resolver = SystemPackageOwnerResolver::detect(distribution, root.is_real_system());
    analyze_with(root, &resolver)
}

pub fn analyze_with(root: &SystemRoot, resolver: &dyn PackageOwnerResolver) -> Result<PamAnalysis> {
    let distribution = detect_distribution(root);
    let (uid_ranges, users) = read_users(root)?;
    let services = read_services(root, distribution)?;
    let modules = read_modules(root, &services.configurations, resolver)?;
    let module_findings = unavailable_module_findings(&modules);
    let access = build_user_access(root, &services.configurations, &users);
    let project_modules = modules
        .iter()
        .filter(|module| PROJECT_MODULES.contains(&module.name.as_str()))
        .cloned()
        .collect();
    let status = PamStatus {
        local_accounts: users.len(),
        modules_found: modules
            .iter()
            .filter(|module| module.path.is_some())
            .count(),
        service_configurations: services.configurations.len(),
        project_modules,
        module_findings,
        parse_issue_count: services
            .configurations
            .iter()
            .map(|service| service.parse_issues.len())
            .sum(),
        regular_accounts: users
            .iter()
            .filter(|user| {
                user.category == crate::model::UserCategory::RegularUidRange
                    && user.shell_listed != Some(false)
            })
            .count(),
        entry_points: access
            .first()
            .map_or(0, |summary| summary.entry_points.len()),
        users_with_usb: access
            .iter()
            .filter(|summary| {
                summary.entry_points.iter().any(|entry| {
                    entry
                        .checks
                        .iter()
                        .any(|check| check.factor == crate::model::AuthenticationFactor::UsbDevice)
                })
            })
            .count(),
    };
    Ok(PamAnalysis {
        distribution,
        uid_ranges,
        users,
        modules,
        services,
        status,
        access,
    })
}

pub fn detect_distribution(root: &SystemRoot) -> Distribution {
    let Ok(contents) = fs::read_to_string(root.os_release()) else {
        return Distribution::Unknown;
    };
    let mut id = "";
    let mut id_like = "";
    for line in contents.lines() {
        if let Some(value) = line.strip_prefix("ID=") {
            id = value.trim_matches('"');
        } else if let Some(value) = line.strip_prefix("ID_LIKE=") {
            id_like = value.trim_matches('"');
        }
    }
    if id == "kali" {
        Distribution::Kali
    } else if id == "arch" || id_like.split_whitespace().any(|value| value == "arch") {
        Distribution::Arch
    } else if id == "debian" || id_like.split_whitespace().any(|value| value == "debian") {
        Distribution::Debian
    } else {
        Distribution::Unknown
    }
}

fn unavailable_module_findings(modules: &[crate::model::PamModuleInfo]) -> Vec<ModuleFinding> {
    modules
        .iter()
        .filter(|module| module.state == ModuleState::Unavailable)
        .flat_map(|module| {
            module.references.iter().map(|reference| ModuleFinding {
                severity: severity_for_control(&reference.control),
                module: module.name.clone(),
                service: reference.service.clone(),
                management_group: reference.management_group,
                control: reference.control.clone(),
                suppress_missing_log: reference.suppress_missing_log,
                line_number: reference.line_number,
            })
        })
        .collect()
}

fn severity_for_control(control: &str) -> FindingSeverity {
    match control {
        "required" | "requisite" => FindingSeverity::Error,
        "optional" => FindingSeverity::Information,
        "sufficient" => FindingSeverity::Review,
        _ => FindingSeverity::Review,
    }
}

#[cfg(test)]
mod tests {
    use super::{detect_distribution, severity_for_control};
    use crate::model::{Distribution, FindingSeverity};
    use crate::paths::SystemRoot;

    #[test]
    fn unavailable_severity_respects_simple_controls() {
        assert_eq!(severity_for_control("required"), FindingSeverity::Error);
        assert_eq!(severity_for_control("requisite"), FindingSeverity::Error);
        assert_eq!(
            severity_for_control("optional"),
            FindingSeverity::Information
        );
        assert_eq!(severity_for_control("sufficient"), FindingSeverity::Review);
        assert_eq!(
            severity_for_control("[success=ok default=ignore]"),
            FindingSeverity::Review
        );
    }

    #[test]
    fn os_release_distinguishes_arch_kali_debian_and_debian_like() {
        let base =
            std::env::temp_dir().join(format!("pam-manager-distributions-{}", std::process::id()));
        for (name, contents, expected) in [
            ("arch", "ID=arch\n", Distribution::Arch),
            ("kali", "ID=kali\nID_LIKE=debian\n", Distribution::Kali),
            ("debian", "ID=debian\n", Distribution::Debian),
            (
                "derived",
                "ID=derived\nID_LIKE=debian\n",
                Distribution::Debian,
            ),
            ("unknown", "ID=other\n", Distribution::Unknown),
        ] {
            let root_path = base.join(name);
            std::fs::create_dir_all(root_path.join("etc")).unwrap();
            std::fs::write(root_path.join("etc/os-release"), contents).unwrap();
            assert_eq!(detect_distribution(&SystemRoot::new(root_path)), expected);
        }
        std::fs::remove_dir_all(base).unwrap();
    }
}
