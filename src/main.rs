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
    let args: Vec<String> = std::env::args().skip(1).collect();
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
