use crate::metadata::{module_description, MetadataScope};
use crate::model::{
    AccessEntryPoint, AuthenticationCheck, AuthenticationFactor, CheckRelationship, DeviceBinding,
    EntryPointKind, PamServiceInfo, PamStackEntry, PamStackKind, UserAccessSummary, UserInfo,
};
use crate::paths::SystemRoot;
use std::collections::BTreeSet;
use std::fs;

pub fn build_user_access(
    root: &SystemRoot,
    services: &[PamServiceInfo],
    users: &[UserInfo],
) -> Vec<UserAccessSummary> {
    users
        .iter()
        .map(|user| UserAccessSummary {
            username: user.username.clone(),
            entry_points: known_entry_points(services)
                .into_iter()
                .map(|(kind, service)| summarize_entry_point(root, services, user, kind, service))
                .collect(),
        })
        .collect()
}

fn known_entry_points(services: &[PamServiceInfo]) -> Vec<(EntryPointKind, &PamServiceInfo)> {
    [
        ("sddm", EntryPointKind::Graphical),
        ("lightdm", EntryPointKind::Graphical),
        ("lightdm-autologin", EntryPointKind::Graphical),
        ("gdm-password", EntryPointKind::Graphical),
        ("gdm-autologin", EntryPointKind::Graphical),
        ("login", EntryPointKind::Console),
        ("sudo", EntryPointKind::PrivilegeElevation),
        ("sshd", EntryPointKind::RemoteShell),
    ]
    .into_iter()
    .filter_map(|(name, kind)| {
        services
            .iter()
            .find(|service| service.name == name)
            .map(|service| (kind, service))
    })
    .collect()
}

fn summarize_entry_point(
    root: &SystemRoot,
    services: &[PamServiceInfo],
    user: &UserInfo,
    kind: EntryPointKind,
    service: &PamServiceInfo,
) -> AccessEntryPoint {
    let mut visited = BTreeSet::new();
    let entries = expanded_auth_entries(services, service, &mut visited);
    let resolved = entries
        .iter()
        .map(|entry| (*entry, check_for_user(root, user, entry)))
        .collect::<Vec<_>>();
    let mut checks = Vec::new();
    for (_, check) in &resolved {
        let Some(check) = check else { continue };
        if !checks.iter().any(|existing: &AuthenticationCheck| {
            existing.module == check.module && existing.factor == check.factor
        }) {
            checks.push(check.clone());
        }
    }
    let has_additional_pam_checks = resolved.iter().any(|(entry, check)| {
        check.is_none() || !matches!(entry.control.as_str(), "required" | "requisite")
    });
    let factor_control_needs_review = checks.len() > 1
        && resolved.iter().any(|(entry, check)| {
            check.is_some() && !matches!(entry.control.as_str(), "required" | "requisite")
        });
    let relationship = if factor_control_needs_review {
        CheckRelationship::Complex
    } else if checks.len() > 1 {
        CheckRelationship::AllRequired
    } else {
        CheckRelationship::Single
    };
    AccessEntryPoint {
        kind,
        service: service.name.clone(),
        checks,
        relationship,
        has_additional_pam_checks,
    }
}

fn expanded_auth_entries<'a>(
    services: &'a [PamServiceInfo],
    service: &'a PamServiceInfo,
    visited: &mut BTreeSet<String>,
) -> Vec<&'a PamStackEntry> {
    if !visited.insert(service.name.clone()) {
        return Vec::new();
    }
    let mut result = Vec::new();
    for entry in &service.entries {
        if entry.kind == PamStackKind::Include
            || (entry.kind == PamStackKind::Auth
                && matches!(entry.control.as_str(), "include" | "substack"))
        {
            if let Some(included) = services.iter().find(|item| item.name == entry.module) {
                result.extend(expanded_auth_entries(services, included, visited));
            }
        } else if entry.kind == PamStackKind::Auth {
            result.push(entry);
        }
    }
    result
}

fn check_for_user(
    root: &SystemRoot,
    user: &UserInfo,
    entry: &PamStackEntry,
) -> Option<AuthenticationCheck> {
    let module = entry.module.rsplit('/').next().unwrap_or(&entry.module);
    let (factor, devices) = match module {
        "pam_unix.so" => (AuthenticationFactor::Password, Vec::new()),
        "pam_device.so" => {
            let devices = module_rules_for_user(root, user, entry, false)?;
            (AuthenticationFactor::UsbDevice, devices)
        }
        "pam_phone.so" => {
            let devices = module_rules_for_user(root, user, entry, true)?;
            (AuthenticationFactor::Phone, devices)
        }
        name if name.starts_with("pam_")
            && name.ends_with(".so")
            && module_description(name).scope == MetadataScope::Unverified =>
        {
            return None
        }
        _ => return None,
    };
    Some(AuthenticationCheck {
        factor,
        module: module.to_owned(),
        control: entry.control.clone(),
        devices,
    })
}

fn module_rules_for_user(
    root: &SystemRoot,
    user: &UserInfo,
    entry: &PamStackEntry,
    is_phone: bool,
) -> Option<Vec<DeviceBinding>> {
    let default = if is_phone {
        "/etc/security/pam_phone.conf"
    } else {
        "/etc/security/pam_device.conf"
    };
    let configured = option_value(&entry.options, "config").unwrap_or(default);
    let contents = fs::read_to_string(root.resolve(configured)).ok()?;
    let rules = contents
        .lines()
        .filter_map(|line| {
            let rule = line
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect::<Vec<_>>();
            (rule.len() == 4 && rule[0] == user.username).then(|| DeviceBinding {
                vendor_id: rule[1].to_owned(),
                product_id: rule[2].to_owned(),
                serial: rule[3].to_owned(),
            })
        })
        .collect::<Vec<_>>();
    match rules.is_empty() {
        false => Some(rules),
        true => None,
    }
}

fn option_value<'a>(options: &'a [String], name: &str) -> Option<&'a str> {
    options
        .iter()
        .find_map(|option| option.strip_prefix(&format!("{name}=")))
}

#[cfg(test)]
mod tests {
    use super::build_user_access;
    use crate::metadata::module_description;
    use crate::model::*;
    use crate::paths::SystemRoot;
    use crate::services::parse_pam_service;
    use std::fs;

    fn service(name: &str, text: &str) -> PamServiceInfo {
        PamServiceInfo {
            name: name.into(),
            path: format!("/etc/pam.d/{name}").into(),
            description: module_description("unknown.so"),
            entries: parse_pam_service(text),
            parse_issues: Vec::new(),
        }
    }

    fn user() -> UserInfo {
        UserInfo {
            username: "alice".into(),
            uid: 1000,
            primary_gid: 1000,
            primary_group: Some("alice".into()),
            home: "/home/alice".into(),
            shell: "/bin/bash".into(),
            groups: vec!["alice".into()],
            supplementary_groups: Vec::new(),
            category: UserCategory::RegularUidRange,
            shell_listed: Some(true),
        }
    }

    #[test]
    fn simple_required_checks_are_all_required_but_extended_control_is_complex() {
        let root_path = std::env::temp_dir().join(format!("pam-access-{}", std::process::id()));
        fs::create_dir_all(root_path.join("etc/security")).unwrap();
        fs::write(
            root_path.join("etc/security/pam_device.conf"),
            "alice 1234 5678 S\n",
        )
        .unwrap();
        let root = SystemRoot::new(&root_path);
        let simple = vec![service(
            "login",
            "auth required pam_unix.so\nauth required pam_device.so\n",
        )];
        let summary = build_user_access(&root, &simple, &[user()]);
        assert_eq!(summary[0].entry_points[0].checks.len(), 2);
        assert_eq!(
            summary[0].entry_points[0].checks[0].factor,
            AuthenticationFactor::Password
        );
        assert_eq!(
            summary[0].entry_points[0].checks[1].factor,
            AuthenticationFactor::UsbDevice
        );
        assert_eq!(
            summary[0].entry_points[0].relationship,
            CheckRelationship::AllRequired
        );
        let complex = vec![service(
            "login",
            "auth required pam_unix.so\nauth [success=ok default=die] pam_device.so\n",
        )];
        let summary = build_user_access(&root, &complex, &[user()]);
        assert_eq!(
            summary[0].entry_points[0].relationship,
            CheckRelationship::Complex
        );
        let _ = fs::remove_dir_all(root_path);
    }

    #[test]
    fn password_only_stack_stays_a_single_proven_check() {
        let services = vec![service("login", "auth required pam_unix.so\n")];
        let summary = build_user_access(&SystemRoot::new("/missing"), &services, &[user()]);
        let point = &summary[0].entry_points[0];
        assert_eq!(point.relationship, CheckRelationship::Single);
        assert_eq!(point.checks.len(), 1);
        assert_eq!(point.checks[0].factor, AuthenticationFactor::Password);
        assert!(!point.has_additional_pam_checks);
    }

    #[test]
    fn graphical_entry_points_are_detected_individually_when_present() {
        let services = [
            "sddm",
            "lightdm",
            "lightdm-autologin",
            "gdm-password",
            "gdm-autologin",
        ]
        .into_iter()
        .map(|name| service(name, "auth required pam_unix.so\n"))
        .collect::<Vec<_>>();
        let summary = build_user_access(&SystemRoot::new("/missing"), &services, &[user()]);
        assert_eq!(summary[0].entry_points.len(), 5);
        for point in &summary[0].entry_points {
            assert_eq!(point.kind, EntryPointKind::Graphical);
            assert_eq!(point.checks[0].factor, AuthenticationFactor::Password);
        }
    }

    #[test]
    fn non_factor_auth_modules_are_additional_checks_not_factors() {
        let services = vec![service(
            "login",
            "auth required pam_faillock.so preauth\nauth required pam_unix.so\n",
        )];
        let summary = build_user_access(&SystemRoot::new("/missing"), &services, &[user()]);
        let point = &summary[0].entry_points[0];
        assert_eq!(point.relationship, CheckRelationship::Single);
        assert_eq!(point.checks.len(), 1);
        assert_eq!(point.checks[0].factor, AuthenticationFactor::Password);
        assert!(point.has_additional_pam_checks);
    }

    #[test]
    fn allow_unlisted_and_config_file_are_user_specific() {
        let root_path =
            std::env::temp_dir().join(format!("pam-phone-access-{}", std::process::id()));
        fs::create_dir_all(root_path.join("etc/security")).unwrap();
        fs::write(
            root_path.join("etc/security/pam_phone.conf"),
            "alice 12d1 107d S\nalice 18d1 4ee7 SECOND\n",
        )
        .unwrap();
        let root = SystemRoot::new(&root_path);
        let services = vec![service(
            "login",
            "auth required pam_phone.so config=/etc/security/pam_phone.conf allow_unlisted\n",
        )];
        let summary = build_user_access(&root, &services, &[user()]);
        assert_eq!(
            summary[0].entry_points[0].checks[0].factor,
            AuthenticationFactor::Phone
        );
        assert_eq!(summary[0].entry_points[0].checks[0].devices.len(), 2);

        let mut unlisted = user();
        unlisted.username = "bob".into();
        let strict = vec![service(
            "login",
            "auth required pam_phone.so config=/etc/security/pam_phone.conf\n",
        )];
        let summary = build_user_access(&root, &strict, &[unlisted]);
        assert!(summary[0].entry_points[0].checks.is_empty());
        assert!(summary[0].entry_points[0].has_additional_pam_checks);
        let _ = fs::remove_dir_all(root_path);
    }
}
