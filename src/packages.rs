use crate::model::Distribution;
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
    pub fn detect(distribution: Distribution, enabled: bool) -> Self {
        let backend = if !enabled {
            Backend::None
        } else {
            match distribution {
                Distribution::Arch => find_executable("pacman")
                    .map(Backend::Pacman)
                    .unwrap_or(Backend::None),
                Distribution::Kali | Distribution::Debian => find_executable("dpkg-query")
                    .map(Backend::DpkgQuery)
                    .unwrap_or(Backend::None),
                Distribution::Unknown => find_executable("pacman")
                    .map(Backend::Pacman)
                    .or_else(|| find_executable("dpkg-query").map(Backend::DpkgQuery))
                    .unwrap_or(Backend::None),
            }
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
    match Command::new(command)
        .env("LC_ALL", "C")
        .args(["-Qqo"])
        .arg(path)
        .output()
    {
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
        Ok(output) => classify_failed_query(
            &output.stderr,
            "No package owns",
            "pacman could not determine package ownership",
        ),
        Err(error) => Ownership::Unknown(format!("unable to run pacman: {error}")),
    }
}

fn query_dpkg(command: &Path, path: &Path) -> Ownership {
    // dpkg-query -S searches the installed package database and is read-only.
    match Command::new(command)
        .env("LC_ALL", "C")
        .arg("-S")
        .arg(path)
        .output()
    {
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
        Ok(output) => classify_failed_query(
            &output.stderr,
            "no path found matching pattern",
            "dpkg-query could not determine package ownership",
        ),
        Err(error) => Ownership::Unknown(format!("unable to run dpkg-query: {error}")),
    }
}

fn classify_failed_query(stderr: &[u8], unowned_marker: &str, fallback: &str) -> Ownership {
    let stderr = String::from_utf8_lossy(stderr);
    if stderr.contains(unowned_marker) {
        Ownership::Unowned
    } else {
        let detail = stderr.trim();
        Ownership::Unknown(if detail.is_empty() {
            fallback.into()
        } else {
            format!("{fallback}: {detail}")
        })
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
    use super::{classify_failed_query, is_pam_core_package, query_dpkg, Ownership};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn recognizes_arch_and_debian_pam_packages() {
        assert!(is_pam_core_package("pam"));
        assert!(is_pam_core_package("libpam-modules:amd64"));
        assert!(!is_pam_core_package("pam-u2f"));
    }

    #[test]
    fn failed_query_is_not_automatically_called_unowned() {
        assert_eq!(
            classify_failed_query(
                b"error: No package owns /tmp/x\n",
                "No package owns",
                "failed"
            ),
            Ownership::Unowned
        );
        assert!(matches!(
            classify_failed_query(b"database is locked", "No package owns", "failed"),
            Ownership::Unknown(_)
        ));
    }

    #[test]
    fn dpkg_query_backend_parses_multiarch_owner_and_keeps_unknown_failures() {
        let directory =
            std::env::temp_dir().join(format!("pam-manager-dpkg-query-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let owned = directory.join("owned");
        std::fs::write(
            &owned,
            "#!/bin/sh\nprintf '%s\\n' 'libpam-modules:amd64: /usr/lib/x86_64-linux-gnu/security/pam_unix.so'\n",
        )
        .unwrap();
        std::fs::set_permissions(&owned, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            query_dpkg(
                &owned,
                std::path::Path::new("/usr/lib/x86_64-linux-gnu/security/pam_unix.so")
            ),
            Ownership::Owned {
                package: "libpam-modules:amd64".into(),
                pam_core: true
            }
        );

        let failed = directory.join("failed");
        std::fs::write(
            &failed,
            "#!/bin/sh\nprintf '%s\\n' 'database unavailable' >&2\nexit 2\n",
        )
        .unwrap();
        std::fs::set_permissions(&failed, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            query_dpkg(&failed, std::path::Path::new("/test")),
            Ownership::Unknown(_)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }
}
