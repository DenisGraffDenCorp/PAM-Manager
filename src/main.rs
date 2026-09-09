#![forbid(unsafe_code)]

use pam_manager::modules::{read_modules, ModuleKind};
use pam_manager::paths::SystemRoot;
use pam_manager::services::read_services;
use pam_manager::status::read_status;
use pam_manager::users::read_regular_users;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "PAM Manager - read-only PAM analyzer

Usage: pam-manager [--root PATH] <COMMAND>

Commands:
  users       List regular users
  modules     List installed PAM modules
  services    Show active PAM service lines
  status      Show a system summary

Options:
  --root PATH Read an alternative filesystem tree (default: /)
  -h, --help  Show this help
  -V, --version  Show version";

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("pam-manager: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    let (command, root) = parse_args(args)?;
    let root = SystemRoot::new(root);
    match command.as_str() {
        "users" => print_users(&root),
        "modules" => print_modules(&root),
        "services" => print_services(&root),
        "status" => print_status(&root),
        "help" => {
            println!("{HELP}");
            Ok(())
        }
        "version" => {
            println!("pam-manager {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err(format!("unknown command '{command}'\n\n{HELP}")),
    }
}

fn parse_args(args: Vec<String>) -> Result<(String, PathBuf), String> {
    let mut root = PathBuf::from("/");
    let mut command = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--root" {
            index += 1;
            let value = args.get(index).ok_or("--root requires a path")?;
            root = PathBuf::from(value);
        } else if let Some(value) = arg.strip_prefix("--root=") {
            if value.is_empty() {
                return Err("--root requires a path".to_owned());
            }
            root = PathBuf::from(value);
        } else if matches!(arg.as_str(), "-h" | "--help") {
            command = Some("help".to_owned());
        } else if matches!(arg.as_str(), "-V" | "--version") {
            command = Some("version".to_owned());
        } else if command.replace(arg.clone()).is_some() {
            return Err(format!("unexpected argument '{arg}'"));
        }
        index += 1;
    }
    Ok((command.unwrap_or_else(|| "help".to_owned()), root))
}

fn print_users(root: &SystemRoot) -> Result<(), String> {
    println!("USERNAME\tUID\tGID\tHOME\tSHELL\tGROUPS");
    for user in read_regular_users(root).map_err(|e| e.to_string())? {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            user.username,
            user.uid,
            user.gid,
            user.home,
            user.shell,
            user.groups.join(",")
        );
    }
    Ok(())
}

fn print_modules(root: &SystemRoot) -> Result<(), String> {
    println!("MODULE\tTYPE");
    for module in read_modules(root).map_err(|e| e.to_string())? {
        let kind = match module.kind {
            ModuleKind::Standard => "standard",
            ModuleKind::LegacyCustom => "legacy/custom",
            ModuleKind::FutureManaged => "future managed",
        };
        println!("{}\t{}", module.name, kind);
    }
    Ok(())
}

fn print_services(root: &SystemRoot) -> Result<(), String> {
    for service in read_services(root).map_err(|e| e.to_string())? {
        println!("[{}]", service.name);
        for line in service.lines {
            println!("{line}");
        }
    }
    Ok(())
}

fn print_status(root: &SystemRoot) -> Result<(), String> {
    let status = read_status(root).map_err(|e| e.to_string())?;
    println!("regular_users: {}", status.regular_users);
    println!("pam_modules: {}", status.pam_modules);
    println!("pam_services: {}", status.pam_services);
    println!("pam_phone_found: {}", yes_no(status.legacy_module_found));
    println!(
        "pam_manager_device_found: {}",
        yes_no(status.managed_module_found)
    );
    println!("pam_phone_used: {}", yes_no(status.legacy_module_used));
    println!(
        "pam_manager_device_used: {}",
        yes_no(status.managed_module_used)
    );
    Ok(())
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

#[cfg(test)]
mod tests {
    use super::parse_args;
    use std::path::PathBuf;

    #[test]
    fn accepts_root_before_or_after_command() {
        let before = parse_args(vec!["--root".into(), "fixture".into(), "status".into()]).unwrap();
        let after = parse_args(vec!["status".into(), "--root=fixture".into()]).unwrap();
        assert_eq!(before, ("status".into(), PathBuf::from("fixture")));
        assert_eq!(after, before);
    }
}
