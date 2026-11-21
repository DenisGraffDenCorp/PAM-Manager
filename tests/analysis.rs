use pam_manager::analysis::{analyze_with, detect_distribution};
use pam_manager::locale::{Language, Translator};
use pam_manager::model::{
    AdditionalFileKind, Distribution, FindingSeverity, ModuleOrigin, ModuleState, PamStackKind,
    UserCategory,
};
use pam_manager::packages::{Ownership, PackageOwnerResolver};
use pam_manager::paths::SystemRoot;
use pam_manager::services::{direct_includes, read_services};
use pam_manager::users::read_users;
use std::path::Path;
use std::process::{Command, Stdio};

fn test_root() -> SystemRoot {
    SystemRoot::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot"))
}

fn kali_root() -> SystemRoot {
    SystemRoot::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kaliroot"))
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
fn users_are_local_entries_with_factual_uid_categories_and_shell_membership() {
    let (ranges, users) = read_users(&test_root()).unwrap();
    assert_eq!((ranges.regular_min, ranges.regular_max), (1500, 60000));
    assert_eq!((ranges.system_min, ranges.system_max), (101, 1499));
    let user = |name: &str| users.iter().find(|user| user.username == name).unwrap();
    assert_eq!(user("root").category, UserCategory::Root);
    assert_eq!(user("service").category, UserCategory::SystemUidRange);
    assert_eq!(user("alice").category, UserCategory::RegularUidRange);
    assert_eq!(user("disabled").shell_listed, Some(false));
    assert_eq!(user("bob").shell_listed, Some(true));
    assert_eq!(user("user_with_a_very_long_name").groups.len(), 6);
}

#[test]
fn kali_fixture_uses_debian_layout_and_uid_configuration() {
    let root = kali_root();
    assert_eq!(detect_distribution(&root), Distribution::Kali);
    let (ranges, users) = read_users(&root).unwrap();
    assert_eq!((ranges.regular_min, ranges.system_max), (1000, 999));
    assert_eq!(
        users
            .iter()
            .find(|user| user.username == "kali")
            .unwrap()
            .category,
        UserCategory::RegularUidRange
    );
    assert_eq!(
        users
            .iter()
            .find(|user| user.username == "daemon")
            .unwrap()
            .category,
        UserCategory::OutsideConfiguredRanges
    );
    let root_path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kaliroot");
    let regular = run(&["--root", root_path, "users"], &[]);
    assert!(regular.contains("kali"));
    assert!(!regular.contains("daemon"));
    let system = run(&["--root", root_path, "users", "--all"], &[]);
    assert!(system.contains("daemon"));
    assert!(!system.contains("kali"));
}

#[test]
fn kali_include_stack_is_recursive_cycle_safe_and_missing_safe() {
    let analysis = analyze_with(&kali_root(), &FakeOwnerResolver).unwrap();
    assert_eq!(analysis.distribution, Distribution::Kali);
    let passwd = analysis
        .services
        .configurations
        .iter()
        .find(|service| service.name == "passwd")
        .unwrap();
    assert_eq!(direct_includes(passwd), ["common-password"]);
    let kali = analysis
        .access
        .iter()
        .find(|summary| summary.username == "kali")
        .unwrap();
    for service in ["lightdm", "login", "sudo", "sshd"] {
        let point = kali
            .entry_points
            .iter()
            .find(|point| point.service == service)
            .unwrap();
        assert!(point
            .checks
            .iter()
            .any(|check| check.factor == pam_manager::model::AuthenticationFactor::Password));
    }
    let lightdm = kali
        .entry_points
        .iter()
        .find(|point| point.service == "lightdm")
        .unwrap();
    assert_eq!(lightdm.kind, pam_manager::model::EntryPointKind::Graphical);
    assert!(lightdm.has_additional_pam_checks);
    let unix = analysis
        .modules
        .iter()
        .find(|module| module.name == "pam_unix.so")
        .unwrap();
    assert_eq!(
        unix.path.as_deref(),
        Some(Path::new("/usr/lib/security/pam_unix.so"))
    );
    assert_eq!(
        analysis
            .modules
            .iter()
            .filter(|module| module.name == "pam_unix.so")
            .count(),
        1
    );
    assert_eq!(
        analysis
            .modules
            .iter()
            .find(|module| module.name == "pam_permit.so")
            .unwrap()
            .path
            .as_deref(),
        Some(Path::new("/usr/lib/test-linux-gnu/security/pam_permit.so"))
    );
}

#[test]
fn kali_fixture_renders_russian_and_english_entry_points() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/kaliroot");
    let ru = run(&["--root", root, "access"], &[]);
    assert!(ru.contains("Графический вход (lightdm)"));
    assert!(ru.contains("Пароль"));
    let en = run(&["--root", root, "--lang=en", "access"], &[]);
    assert!(en.contains("Graphical sign-in (lightdm)"));
    assert!(en.contains("Password"));
    let status = run(&["--root", root, "status"], &[]);
    assert!(status.contains("pam_device.so        не установлен"));
    assert!(status.contains("pam_phone.so         не установлен"));
    assert!(!status.contains("Вход по USB настроен"));
}

#[test]
fn service_configurations_are_separate_from_strict_filename_artifacts() {
    let services = read_services(&test_root(), Distribution::Arch).unwrap();
    assert_eq!(services.configurations.len(), 3);
    assert_eq!(services.additional_files.len(), 5);
    assert!(services.additional_files.iter().any(|file| {
        file.name == "sddm.bak.20260101" && file.kind == AdditionalFileKind::BackupLike
    }));
    assert!(services.additional_files.iter().any(|file| {
        file.name == "su.pacnew" && file.kind == AdditionalFileKind::PackageManagerArtifact
    }));
    let login = services
        .configurations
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
    let optional = login
        .entries
        .iter()
        .find(|entry| entry.module == "pam_optional_missing.so")
        .unwrap();
    assert!(optional.suppress_missing_log);
    assert_eq!(optional.control, "optional");
    assert_eq!(
        direct_includes(login),
        ["common-session", "system-auth"].map(str::to_owned)
    );
}

#[test]
fn module_origin_references_and_unavailable_severity_are_distinct() {
    let analysis = analyze_with(&test_root(), &FakeOwnerResolver).unwrap();
    let module = |name: &str| {
        analysis
            .modules
            .iter()
            .find(|module| module.name == name)
            .unwrap()
    };
    assert_eq!(analysis.distribution, Distribution::Arch);
    assert_eq!(module("pam_unix.so").origin, ModuleOrigin::PamCore);
    assert_eq!(module("pam_packaged.so").origin, ModuleOrigin::Packaged);
    assert_eq!(module("pam_phone.so").origin, ModuleOrigin::CustomUnmanaged);
    assert_eq!(module("pam_unknown.so").origin, ModuleOrigin::Unknown);
    assert_eq!(module("pam_unused.so").state, ModuleState::NotReferenced);
    assert_eq!(module("pam_phone.so").references.len(), 2);
    assert_eq!(
        module("pam_required_missing.so").state,
        ModuleState::Unavailable
    );
    let severity = |name: &str| {
        analysis
            .status
            .module_findings
            .iter()
            .find(|finding| finding.module == name)
            .unwrap()
            .severity
    };
    assert_eq!(severity("pam_required_missing.so"), FindingSeverity::Error);
    assert_eq!(
        severity("pam_optional_missing.so"),
        FindingSeverity::Information
    );
    assert_eq!(severity("pam_review_missing.so"), FindingSeverity::Review);
    assert_eq!(severity("pam_extended_missing.so"), FindingSeverity::Review);
}

#[test]
fn access_summary_respects_module_configuration_and_complex_controls() {
    let analysis = analyze_with(&test_root(), &FakeOwnerResolver).unwrap();
    let alice = analysis
        .access
        .iter()
        .find(|summary| summary.username == "alice")
        .unwrap();
    let login = alice
        .entry_points
        .iter()
        .find(|point| point.service == "login")
        .unwrap();
    assert!(login
        .checks
        .iter()
        .any(|check| check.factor == pam_manager::model::AuthenticationFactor::Phone));
    let phone = login
        .checks
        .iter()
        .find(|check| check.factor == pam_manager::model::AuthenticationFactor::Phone)
        .unwrap();
    assert_eq!(phone.devices[0].serial, "PHONE-A");
    assert_eq!(
        login.relationship,
        pam_manager::model::CheckRelationship::Complex
    );
    let bob = analysis
        .access
        .iter()
        .find(|summary| summary.username == "bob")
        .unwrap();
    let login = bob
        .entry_points
        .iter()
        .find(|point| point.service == "login")
        .unwrap();
    assert!(!login
        .checks
        .iter()
        .any(|check| check.factor == pam_manager::model::AuthenticationFactor::Phone));
}

fn run(args: &[&str], environment: &[(&str, &str)]) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pam-manager"));
    command.args(args).env("NO_COLOR", "1");
    for (key, value) in environment {
        command.env(key, value);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn run_interactive(input: &[u8]) -> String {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let mut child = Command::new(env!("CARGO_BIN_EXE_pam-manager"))
        .args(["--root", root])
        .env("NO_COLOR", "1")
        .env("HOME", tempfile_path("interactive-home"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child.stdin.as_mut().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn access_screen_keeps_user_specific_phone_rules_separate() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let output = run(&["--root", root, "access"], &[]);
    let (_, after_alice) = output.split_once("alice").unwrap();
    let (alice, after_bob) = after_alice.split_once("bob").unwrap();
    assert!(alice.contains("Телефон"));
    assert!(!after_bob.contains("Телефон"));
}

#[test]
fn pam_group_explanations_are_short_bilingual_and_only_rendered_when_present() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let ru = run(&["--root", root, "service", "login"], &[]);
    for explanation in [
        "AUTH — проверка личности пользователя при входе",
        "ACCOUNT — проверка состояния и ограничений учётной записи",
        "PASSWORD — правила изменения пароля",
        "SESSION — действия при открытии и закрытии сеанса",
    ] {
        assert_eq!(ru.matches(explanation).count(), 1);
    }
    assert!(ru.contains("Часть правил подключается"));

    let en = run(&["--root", root, "--lang=en", "service", "login"], &[]);
    for explanation in [
        "AUTH — user authentication checks",
        "ACCOUNT — account state and access restrictions",
        "PASSWORD — password change rules",
        "SESSION — session setup and cleanup",
    ] {
        assert_eq!(en.matches(explanation).count(), 1);
    }

    let auth_only = run(&["--root", root, "service", "custom_unknown_service"], &[]);
    assert!(auth_only.contains("AUTH —"));
    assert!(!auth_only.contains("ACCOUNT —"));
    assert!(!auth_only.contains("PASSWORD —"));
    assert!(!auth_only.contains("SESSION —"));
}

#[test]
fn empty_enter_navigates_back_only_from_nested_selection_screens() {
    let main = run_interactive(b"\nQ\n");
    assert!(
        main.matches(concat!("PAM Manager ", env!("CARGO_PKG_VERSION")))
            .count()
            >= 2
    );

    let users = run_interactive(b"2\n\nQ\n");
    assert_eq!(users.matches("Номер, a — системные").count(), 1);
    assert!(
        users
            .matches(concat!("PAM Manager ", env!("CARGO_PKG_VERSION")))
            .count()
            >= 2
    );

    let modules = run_interactive(b"5\n1\n\nQ\n");
    assert_eq!(modules.matches("Номер модуля, Enter/b").count(), 1);

    let configurations = run_interactive(b"5\n2\n\nQ\n");
    assert_eq!(
        configurations
            .matches("Номер конфигурации, Enter/b")
            .count(),
        1
    );

    let usb = run_interactive(b"4\n\nQ\n");
    assert_eq!(usb.matches("Номер, r — обновить, Enter/b").count(), 1);

    let update = run_interactive(b"7\n\nQ\n");
    assert_eq!(update.matches("Проверить релизы GitHub").count(), 1);
}

#[test]
fn detail_enter_and_case_insensitive_back_and_exit_keep_their_semantics() {
    let detail = run_interactive(b"2\n1\n\n\nQ\n");
    assert!(detail.contains("Учётная запись"));
    assert!(detail.matches("Пользователи\n").count() >= 2);

    let back = run_interactive(b"2\nB\n0\n");
    assert!(
        back.matches(concat!("PAM Manager ", env!("CARGO_PKG_VERSION")))
            .count()
            >= 2
    );
    assert!(run_interactive(b"q\n").contains(concat!("PAM Manager ", env!("CARGO_PKG_VERSION"))));
    assert!(run_interactive(b"Q\n").contains(concat!("PAM Manager ", env!("CARGO_PKG_VERSION"))));
}

#[test]
fn default_is_russian_and_english_override_translates_semantics() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let temporary_home = tempfile_path("missing-language-home");
    let ru = run(&["--root", root, "status"], &[("HOME", &temporary_home)]);
    assert!(ru.contains("Статус"));
    assert!(ru.contains("Обычные учётные записи"));
    let en = run(
        &["--root", root, "--lang", "en", "modules"],
        &[("HOME", &temporary_home)],
    );
    assert!(en.contains("PAM modules"));
    assert!(en.contains("REFERENCED IN"));
    assert!(en.contains("optional module unavailable"));
}

#[test]
fn persisted_language_is_used_and_uppercase_back_navigation_works() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let config_home = std::env::temp_dir().join(format!(
        "pam-manager-locale-integration-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(config_home.join("pam-manager")).unwrap();
    std::fs::write(config_home.join("pam-manager/config"), "language=en\n").unwrap();

    let status = run(
        &["--root", root, "status"],
        &[("XDG_CONFIG_HOME", config_home.to_str().unwrap())],
    );
    assert!(status.contains("Status"));
    assert!(status.contains("Regular accounts"));

    let mut child = Command::new(env!("CARGO_BIN_EXE_pam-manager"))
        .args(["--root", root])
        .env("XDG_CONFIG_HOME", &config_home)
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"2\nB\nQ\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout
            .matches(concat!("PAM Manager ", env!("CARGO_PKG_VERSION")))
            .count()
            >= 2
    );

    std::fs::remove_dir_all(config_home).unwrap();
}

#[test]
fn module_table_preserves_every_reference_without_ellipsis() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let stdout = run(
        &["--root", root, "--lang=en", "modules"],
        &[("COLUMNS", "58")],
    );
    assert!(!stdout.contains('…'));
    assert_eq!(stdout.matches("PAM modules\n").count(), 1);
    assert_eq!(stdout.matches("Findings\n").count(), 1);
    for name in [
        "pam_phone.so",
        "pam_device.so",
        "pam_unused.so",
        "pam_required_missing.so",
        "pam_optional_missing.so",
    ] {
        assert!(stdout.contains(name), "{name} missing from output");
    }
    assert!(stdout.contains("login"));
    assert!(stdout.contains("sshd"));
}

#[test]
fn users_default_is_regular_and_system_accounts_are_secondary() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let stdout = run(&["--root", root, "users"], &[]);
    assert!(!stdout.contains("root"));
    assert!(!stdout.contains("service"));
    assert!(stdout.contains("alice"));
    assert!(stdout.contains("bob"));
    assert!(!stdout.contains("disabled"));
    let system = run(&["--root", root, "users", "--all"], &[]);
    assert!(system.contains("root"));
    assert!(system.contains("service"));
    assert!(system.contains("disabled"));
    assert!(!system.contains("alice"));
}

#[test]
fn backup_like_files_are_absent_from_main_configuration_ui() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let services = run(&["--root", root, "services"], &[]);
    assert!(!services.contains("Дополнительные файлы"));
    assert!(!services.contains("sddm.bak.20260101"));
    assert!(!services.contains("su.pacnew"));
    assert!(services.contains("custom_unknown_service"));
    assert!(services.contains("—"));
}

#[test]
fn no_color_environment_disables_ansi() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/testroot");
    let stdout = run(&["--root", root, "status"], &[("NO_COLOR", "1")]);
    assert!(!stdout.contains('\u{1b}'));
}

#[test]
fn locale_metadata_has_both_languages() {
    let ru = Translator::new(Language::Russian);
    let en = Translator::new(Language::English);
    let metadata = pam_manager::metadata::module_description("pam_unix.so");
    assert_ne!(ru.metadata(metadata), en.metadata(metadata));
}

fn tempfile_path(name: &str) -> String {
    std::env::temp_dir()
        .join(format!("pam-manager-{name}-{}", std::process::id()))
        .display()
        .to_string()
}
