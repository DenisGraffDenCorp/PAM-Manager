use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Ownership {
    Owned { package: String, pam_core: bool },
    Unowned,
    Unknown(String),
}

pub trait PackageOwnerResolver {
    fn owner_of(&self, path: &Path) -> Ownership;
    fn backend_name(&self) -> &'static str;
}

#[derive(Clone, Debug)]
enum Backend {
    Pacman(PathBuf),
    DpkgQuery(PathBuf),
    None,
}

#[derive(Clone, Debug)]
pub struct SystemPackageOwnerResolver {
    backend: Backend,
}

impl SystemPackageOwnerResolver {
    pub fn detect(enabled: bool) -> Self {
        let backend = if !enabled {
            Backend::None
        } else if let Some(path) = find_executable("pacman") {
            Backend::Pacman(path)
        } else if let Some(path) = find_executable("dpkg-query") {
            Backend::DpkgQuery(path)
        } else {
            Backend::None
        };
        Self { backend }
    }
}

impl PackageOwnerResolver for SystemPackageOwnerResolver {
    fn owner_of(&self, path: &Path) -> Ownership {
        match &self.backend {
            Backend::Pacman(command) => query_pacman(command, path),
            Backend::DpkgQuery(command) => query_dpkg(command, path),
            Backend::None => Ownership::Unknown("no supported package manager available".into()),
        }
    }

    fn backend_name(&self) -> &'static str {
        match self.backend {
            Backend::Pacman(_) => "pacman",
            Backend::DpkgQuery(_) => "dpkg-query",
            Backend::None => "none",
        }
    }
}

fn query_pacman(command: &Path, path: &Path) -> Ownership {
    // These flags only query pacman's local installed-package database.
    match Command::new(command).args(["-Qqo"]).arg(path).output() {
        Ok(output) if output.status.success() => {
            let package = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if package.is_empty() {
                Ownership::Unknown("pacman returned an empty owner".into())
            } else {
                Ownership::Owned {
                    pam_core: is_pam_core_package(&package),
                    package,
                }
            }
        }
        Ok(_) => Ownership::Unowned,
        Err(error) => Ownership::Unknown(format!("unable to run pacman: {error}")),
    }
}

fn query_dpkg(command: &Path, path: &Path) -> Ownership {
    // dpkg-query -S searches the installed package database and is read-only.
    match Command::new(command).arg("-S").arg(path).output() {
        Ok(output) if output.status.success() => {
            let line = String::from_utf8_lossy(&output.stdout);
            let Some((package, _)) = line.lines().next().and_then(|line| line.split_once(": "))
            else {
                return Ownership::Unknown("dpkg-query returned an unrecognized owner".into());
            };
            let package = package.to_owned();
            Ownership::Owned {
                pam_core: is_pam_core_package(&package),
                package,
            }
        }
        Ok(_) => Ownership::Unowned,
        Err(error) => Ownership::Unknown(format!("unable to run dpkg-query: {error}")),
    }
}

fn is_pam_core_package(package: &str) -> bool {
    let package = package.split(':').next().unwrap_or(package);
    matches!(
        package,
        "pam" | "libpam-modules" | "libpam-modules-bin" | "libpam-runtime"
    )
}

fn find_executable(name: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|directory| directory.join(name))
            .find(|path| path.is_file())
    })
}

#[cfg(test)]
mod tests {
    use super::is_pam_core_package;

    #[test]
    fn recognizes_arch_and_debian_pam_packages() {
        assert!(is_pam_core_package("pam"));
        assert!(is_pam_core_package("libpam-modules:amd64"));
        assert!(!is_pam_core_package("pam-u2f"));
    }
}
