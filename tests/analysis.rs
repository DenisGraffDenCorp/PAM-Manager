use pam_manager::modules::{read_modules, ModuleKind};
use pam_manager::paths::SystemRoot;
use pam_manager::services::read_services;
use pam_manager::status::read_status;
use pam_manager::users::read_regular_users;

fn test_root() -> SystemRoot {
    SystemRoot::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot"))
}

#[test]
fn reads_regular_users_and_groups() {
    let users = read_regular_users(&test_root()).unwrap();
    assert_eq!(users.len(), 2);
    assert_eq!(users[0].username, "alice");
    assert_eq!(users[0].groups, ["alice", "developers", "wheel"]);
    assert_eq!(users[1].groups, ["bob", "developers"]);
}

#[test]
fn identifies_special_modules() {
    let modules = read_modules(&test_root()).unwrap();
    assert_eq!(modules.len(), 3);
    assert_eq!(modules[0].kind, ModuleKind::FutureManaged);
    assert_eq!(modules[1].kind, ModuleKind::LegacyCustom);
    assert_eq!(modules[2].kind, ModuleKind::Standard);
}

#[test]
fn reads_services_without_comments_or_blank_lines() {
    let services = read_services(&test_root()).unwrap();
    assert_eq!(services.len(), 2);
    assert!(services.iter().all(|service| service
        .lines
        .iter()
        .all(|line| !line.is_empty() && !line.starts_with('#'))));
}

#[test]
fn builds_expected_status() {
    let status = read_status(&test_root()).unwrap();
    assert_eq!(status.regular_users, 2);
    assert_eq!(status.pam_modules, 3);
    assert_eq!(status.pam_services, 2);
    assert!(status.legacy_module_found);
    assert!(status.managed_module_found);
    assert!(status.legacy_module_used);
    assert!(!status.managed_module_used);
}
