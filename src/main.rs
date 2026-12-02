#![forbid(unsafe_code)]

mod cli;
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
    if std::env::args().skip(1).collect::<Vec<_>>() == ["auth", "usb"] {
        return if pam_manager::usb_auth::pam::helper() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    if std::env::args().skip(1).collect::<Vec<_>>() == ["account", "ssh-usb"] {
        return if pam_manager::usb_auth::ssh_gate::helper() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    match cli::run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
