use pam_manager::analysis::analyze_with;
use pam_manager::model::{ModuleOrigin, ModuleState, PamStackKind};
use pam_manager::packages::{Ownership, PackageOwnerResolver};
use pam_manager::paths::SystemRoot;
use pam_manager::services::read_services;
use pam_manager::users::{interactive_users, read_users};
use std::path::Path;
use std::process::Command;

fn test_root() -> SystemRoot {
    SystemRoot::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot"))
}

struct FakeOwnerResolver;

impl PackageOwnerResolver for FakeOwnerResolver {
    fn owner_of(&self, path: &Path) -> Ownership {
        match path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
        {
            "pam_unix.so" | "pam_keyinit.so" => Ownership::Owned {
                package: "pam".into(),
                pam_core: true,
            },
            "pam_packaged.so" | "pam_unused.so" => Ownership::Owned {
                package: "example-pam-package".into(),
                pam_core: false,
            },
            "pam_phone.so" | "pam_device.so" => Ownership::Unowned,
            _ => Ownership::Unknown("fixture has no ownership record".into()),
        }
    }

    fn backend_name(&self) -> &'static str {
        "fake"
    }
}

#[test]
fn reads_uid_min_and_classifies_interactive_users() {
    let (uid_min, users) = read_users(&test_root()).unwrap();
    assert_eq!(uid_min, 1500);
    let interactive = interactive_users(&users);
    assert_eq!(interactive.len(), 3);
    assert!(interactive.iter().any(|user| user.username == "alice"));
    assert!(interactive.iter().any(|user| user.username == "bob"));
    assert!(interactive
        .iter()
        .any(|user| user.username == "user_with_a_very_long_name" && user.groups.len() == 6));
    assert!(users
        .iter()
        .any(|user| user.username == "service" && !user.interactive));
    assert!(users
        .iter()
        .any(|user| user.username == "disabled" && !user.interactive));
}

#[test]
fn separates_active_services_from_backups_and_parses_stacks() {
    let services = read_services(&test_root()).unwrap();
    assert_eq!(services.active.len(), 3);
    assert_eq!(services.backups.len(), 4);
    assert!(services
        .backups
        .iter()
        .any(|backup| backup.name == "sddm.bak.20260101"));
    let login = services
        .active
        .iter()
        .find(|service| service.name == "login")
        .unwrap();
    for kind in [
        PamStackKind::Auth,
        PamStackKind::Account,
        PamStackKind::Password,
        PamStackKind::Session,
        PamStackKind::Include,
    ] {
        assert!(login.entries.iter().any(|entry| entry.kind == kind));
    }
    assert_eq!(login.entries[0].control, "[success=ok default=bad]");
    assert_eq!(login.description, "Console login.");
    assert_eq!(
        services
            .active
            .iter()
            .find(|service| service.name == "custom_unknown_service")
            .unwrap()
            .description,
        "Unknown/custom PAM service."
    );
}

#[test]
fn classifies_modules_from_ownership_and_usage() {
    let analysis = analyze_with(&test_root(), &FakeOwnerResolver).unwrap();
    let module = |name: &str| {
        analysis
            .modules
            .iter()
            .find(|module| module.name == name)
            .unwrap()
    };

    assert_eq!(module("pam_unix.so").origin, ModuleOrigin::PamCore);
    assert_eq!(module("pam_packaged.so").origin, ModuleOrigin::Packaged);
    assert_eq!(module("pam_phone.so").origin, ModuleOrigin::CustomUnmanaged);
    assert_eq!(module("pam_unknown.so").origin, ModuleOrigin::Unknown);
    assert_eq!(
        module("pam_missing.so").state,
        ModuleState::ReferencedMissing
    );
    assert_eq!(module("pam_unused.so").state, ModuleState::InstalledUnused);
    assert_eq!(module("pam_device.so").used_by, ["custom_unknown_service"]);
    assert_eq!(module("pam_phone.so").used_by, ["login", "sshd"]);
    assert_eq!(analysis.overview.backups_ignored, 4);
    assert!(analysis
        .modules
        .iter()
        .any(|module| module.name.contains("exceptionally_long")));
}

#[test]
fn alternative_root_cli_lists_all_modules_and_has_no_ansi_when_disabled() {
    let binary = env!("CARGO_BIN_EXE_pam-manager");
    let output = Command::new(binary)
        .args([
            "--root",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot"),
            "--no-color",
            "modules",
        ])
        .env("COLUMNS", "24")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(!stdout.contains('\u{1b}'));
    for name in [
        "pam_phone.so",
        "pam_device.so",
        "pam_unused.so",
        "pam_missing.so",
    ] {
        assert!(stdout.contains(name), "{name} missing from output");
    }
}

#[test]
fn users_all_includes_system_accounts() {
    let binary = env!("CARGO_BIN_EXE_pam-manager");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let default = Command::new(binary)
        .args(["--root", root, "users"])
        .output()
        .unwrap();
    let all = Command::new(binary)
        .args(["--root", root, "users", "--all"])
        .output()
        .unwrap();
    assert!(!String::from_utf8(default.stdout)
        .unwrap()
        .contains("service"));
    assert!(String::from_utf8(all.stdout).unwrap().contains("service"));
}

#[test]
fn no_color_environment_disables_ansi() {
    let output = Command::new(env!("CARGO_BIN_EXE_pam-manager"))
        .args([
            "--root",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot"),
            "status",
        ])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(!String::from_utf8(output.stdout).unwrap().contains('\u{1b}'));
}
