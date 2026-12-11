#![forbid(unsafe_code)]

mod cli;
mod configuration_menu;
mod device_views;
mod event_views;
mod operations_menu;
mod pam_browser;
mod policy_views;
mod preferences;
mod render;
mod runtime_views;
mod usb_views;

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|argument| argument == "--cli") {
        args.remove(0);
    } else if args.is_empty() {
        if let Some(status) = launch_graphical_session() {
            return status;
        }
    }
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let helper = match words.as_slice() {
        ["auth", "usb"] => Some(pam_manager::usb_auth::pam::helper()),
        ["account", "ssh-usb"] => Some(pam_manager::usb_auth::ssh_gate::helper(None)),
        ["account", "ssh-usb", user, id] => {
            Some(pam_manager::usb_auth::ssh_gate::helper(Some((user, id))))
        }
        _ => None,
    };
    if let Some(success) = helper {
        return if success {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    match cli::run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn launch_graphical_session() -> Option<ExitCode> {
    use pam_manager::package_update::{GUI_EXECUTABLE, NO_GRAPHICAL_DISPLAY};
    use pam_manager::paths::PACKAGED_CLI;
    use std::{path::Path, process::Command};

    if !cfg!(feature = "system-package")
        || rustix::process::geteuid().is_root()
        || std::env::current_exe().ok().as_deref() != Some(Path::new(PACKAGED_CLI))
        || !["DISPLAY", "WAYLAND_DISPLAY", "WAYLAND_SOCKET"]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        return None;
    }

    match Command::new(GUI_EXECUTABLE).status().ok()?.code() {
        // The dynamic loader returns 127 if optional desktop libraries are missing.
        Some(NO_GRAPHICAL_DISPLAY | 127) => None,
        Some(0) => Some(ExitCode::SUCCESS),
        Some(code) => Some(ExitCode::from(u8::try_from(code).unwrap_or(1))),
        None => Some(ExitCode::FAILURE),
    }
}
