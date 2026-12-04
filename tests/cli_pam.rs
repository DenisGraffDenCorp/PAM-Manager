use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn run(root: &str, language: &str, args: &[&str], input: Option<&str>) -> (bool, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
    let mut child = Command::new(env!("CARGO_BIN_EXE_pam-manager"))
        .args(["--lang", language, "--no-color", "--root"])
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap()
    );
    (output.status.success(), text)
}

#[test]
fn startup_and_exit_do_not_read_any_system_inventory() {
    for (language, title) in [("ru", "1  Управление PAM"), ("en", "1  Manage PAM")] {
        let (ok, output) = run("tests/missing-root", language, &[], Some("0\n"));
        assert!(ok && output.contains(title), "{output}");
    }
}

#[test]
fn service_output_includes_raw_numbered_lines_and_related_modules() {
    let (ok, output) = run("tests/kaliroot", "en", &["service", "lightdm"], None);
    assert!(ok, "{output}");
    let fixture = include_str!("kaliroot/etc/pam.d/lightdm");
    for (index, line) in fixture.lines().enumerate() {
        assert!(
            output.contains(&format!("{:>4} | {line}", index + 1)),
            "{output}"
        );
    }
    assert!(output.contains("lightdm:1  @include"), "{output}");
    assert!(
        output.contains("common-auth") && output.contains("pam_unix.so"),
        "{output}"
    );

    let (ok, output) = run(
        "tests/testroot",
        "ru",
        &["service", "custom_unknown_service"],
        None,
    );
    assert!(
        ok && output.contains("1 | auth required pam_device.so"),
        "{output}"
    );
    assert!(!run("tests/kaliroot", "en", &["service", "../passwd"], None).0);
}

#[test]
fn module_view_includes_originating_service_and_arguments() {
    let (ok, output) = run("tests/kaliroot", "en", &["module", "pam_unix.so"], None);
    assert!(ok && output.contains("lightdm → common-auth"), "{output}");
    assert!(output.contains("/usr/lib/"), "{output}");
    let (ok, output) = run("tests/testroot", "en", &["module", "pam_unix.so"], None);
    assert!(ok && output.contains("try_first_pass"), "{output}");
}

#[test]
fn zero_from_linked_configuration_returns_to_starting_file() {
    let (_, names) = run("tests/kaliroot", "en", &["services"], None);
    let service = names.lines().position(|name| name == "lightdm").unwrap() + 1;
    let input = format!("1\n{service}\n1\n1\n0\n0\n0\n0\n");
    let (ok, output) = run("tests/kaliroot", "en", &[], Some(&input));
    let lightdm = "lightdm  /etc/pam.d/lightdm";
    let common = "common-account  /etc/pam.d/common-account";
    let (_, after_lightdm) = output.split_once(lightdm).expect(&output);
    let (_, after_common) = after_lightdm.split_once(common).expect(&output);
    assert!(ok && after_common.contains(lightdm), "{output}");
}

#[test]
fn unprivileged_token_list_explains_the_protected_store_and_scoped_sudo_command() {
    if rustix::process::geteuid().is_root() {
        return;
    }
    let (ok, output) = run("/", "en", &["usb", "list"], None);
    assert!(!ok && output.contains("protected store"), "{output}");
    assert!(output.contains("sudo pam-manager usb list"), "{output}");
    let (ok, menu) = run("/", "ru", &[], Some("4\n2\n1\n0\n0\n0\n0\n"));
    assert!(
        ok && menu.contains("защищёнными данными проверки токенов"),
        "{menu}"
    );
    assert!(menu.contains("sudo pam-manager usb list"), "{menu}");
}
