#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let arguments: Vec<_> = std::env::args().skip(1).take(3).collect();
    pam_manager::package_update::privileged_graphical_update(&arguments).into()
}
