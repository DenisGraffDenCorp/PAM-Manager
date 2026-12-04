use crate::analysis::detect_distribution;
use crate::model::Distribution;
use crate::packages::{Ownership, PackageOwnerResolver, SystemPackageOwnerResolver};
use crate::paths::{SystemRoot, PACKAGED_USB_HELPER};
use crate::state::Error;
use std::io::IsTerminal;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

pub const USB_PACKAGE: &str = "pam-manager";

pub fn usb_package_owns_helper(root: &SystemRoot) -> bool {
    let resolver =
        SystemPackageOwnerResolver::detect(detect_distribution(root), root.is_real_system());
    matches!(
        resolver.owner_of(Path::new(PACKAGED_USB_HELPER)),
        Ownership::Owned { package, .. } if package.split(':').next() == Some(USB_PACKAGE)
    )
}

pub fn usb_installed(root: &SystemRoot) -> bool {
    root.is_real_system()
        && crate::policy::engine::trusted_executable(Path::new(PACKAGED_USB_HELPER)).is_ok()
        && usb_package_owns_helper(root)
}

pub fn usb_references(root: &SystemRoot) -> Result<Vec<String>, Error> {
    let mut matches = Vec::new();
    for name in crate::services::service_names(root)? {
        let file = crate::services::read_service_file(root, &name)?;
        if file.entries.iter().any(|entry| {
            entry.module == PACKAGED_USB_HELPER
                || (entry.module.rsplit('/').next() == Some("pam_exec.so")
                    && entry
                        .options
                        .iter()
                        .any(|option| option == PACKAGED_USB_HELPER))
        }) {
            matches.push(name);
        }
    }
    Ok(matches)
}

pub fn package_command(
    distribution: Distribution,
    remove: bool,
    installed: bool,
) -> Result<(&'static str, &'static [&'static str]), Error> {
    match (distribution, remove, installed) {
        (Distribution::Kali | Distribution::Debian, true, _) => {
            Ok(("/usr/bin/apt-get", &["remove", USB_PACKAGE]))
        }
        (Distribution::Kali | Distribution::Debian, false, true) => {
            Ok(("/usr/bin/apt-get", &["install", "--reinstall", USB_PACKAGE]))
        }
        (Distribution::Kali | Distribution::Debian, false, false) => {
            Ok(("/usr/bin/apt-get", &["install", USB_PACKAGE]))
        }
        (Distribution::Arch, true, _) => Ok(("/usr/bin/pacman", &["-R", USB_PACKAGE])),
        (Distribution::Arch, false, _) => Ok(("/usr/bin/pacman", &["-S", USB_PACKAGE])),
        _ => Err("PAM Manager package management is unavailable on this system".into()),
    }
}

fn administrator() -> Result<(), Error> {
    if !rustix::process::geteuid().is_root() {
        return Err("start PAM Manager with explicit administrator privileges".into());
    }
    Ok(())
}

pub fn manage_usb_package(remove: bool) -> Result<(), Error> {
    administrator()?;
    let root = SystemRoot::real_system();
    let owned = usb_package_owns_helper(&root);
    if !owned && std::fs::symlink_metadata(PACKAGED_USB_HELPER).is_ok() {
        return Err("package ownership of the existing USB helper could not be verified".into());
    }
    if remove && !owned {
        return Err("the USB component is not installed by the PAM Manager package".into());
    }
    if !usb_references(&root)?.is_empty() {
        return Err("restore PAM configurations that reference the USB helper before replacing or removing its package".into());
    }
    let (program, args) = package_command(detect_distribution(&root), remove, owned)?;
    crate::policy::engine::trusted_executable(Path::new(program))?;
    run(program, args)
}

pub fn valid_account_name(user: &str) -> bool {
    user.len() <= 32
        && user
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && user.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
        && !matches!(user, "root" | "nobody")
}

pub fn create_local_account(user: &str) -> Result<(), Error> {
    administrator()?;
    if !valid_account_name(user) {
        return Err("invalid local account name".into());
    }
    let root = SystemRoot::real_system();
    let program = match detect_distribution(&root) {
        Distribution::Arch => "/usr/bin/useradd",
        Distribution::Debian | Distribution::Kali => "/usr/sbin/useradd",
        _ => return Err("local account creation is unavailable on this system".into()),
    };
    crate::policy::engine::trusted_executable(Path::new(program))?;
    crate::policy::filesystem::Directory::open(Path::new("/home"), false, 0)?;
    let home = format!("/home/{user}");
    match std::fs::symlink_metadata(&home) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Ok(_) => return Err("home path already exists; choose a different account name".into()),
        Err(error) => return Err(error.into()),
    }
    // useradd allocates and locks the UID and login name in the system account database.
    run(
        program,
        &[
            "--create-home",
            "--home-dir",
            &home,
            "--user-group",
            "--groups",
            "",
            "--shell",
            "/bin/bash",
            "--",
            user,
        ],
    )
}

pub fn set_new_account_password(user: &str) -> Result<(), Error> {
    administrator()?;
    if !valid_account_name(user) || !std::io::stdin().is_terminal() {
        return Err("passwd requires a valid user and an interactive terminal".into());
    }
    let (_, users) = crate::users::read_users(&SystemRoot::real_system())?;
    if !users.iter().any(|account| {
        account.username == user
            && account.category == crate::model::UserCategory::RegularUidRange
            && account.uid != 0
    }) {
        return Err("not a regular local account".into());
    }
    crate::policy::filesystem::Directory::open(Path::new("/usr/bin"), false, 0)?;
    let passwd = std::fs::symlink_metadata("/usr/bin/passwd")?;
    if !passwd.is_file()
        || passwd.uid() != 0
        || passwd.gid() != 0
        || passwd.mode() & 0o2022 != 0
        || passwd.mode() & 0o111 == 0
    {
        return Err("untrusted passwd executable".into());
    }
    run("/usr/bin/passwd", &["--", user])
}

fn run(program: &str, args: &[&str]) -> Result<(), Error> {
    let status = Command::new(program)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("TERM", "dumb")
        .env("LC_ALL", "C")
        .args(args)
        .status()?;
    if !status.success() {
        return Err(format!("{program} exited with {status}").into());
    }
    Ok(())
}
