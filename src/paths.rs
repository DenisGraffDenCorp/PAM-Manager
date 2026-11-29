use std::path::{Path, PathBuf};

pub const LEGACY_CLI: &str = "/usr/local/bin/pam-manager";
pub const PACKAGED_CLI: &str = "/usr/bin/pam-manager";
pub const LEGACY_USB_HELPER: &str = "/usr/local/libexec/pam-manager-usb";
pub const PACKAGED_USB_HELPER: &str = "/usr/lib/pam-manager/pam-manager-usb";
pub const PACKAGED_PAM_PROBE: &str = "/usr/lib/pam-manager/pam-manager-pam-probe";

pub const CLI_PATH: &str = if cfg!(feature = "system-package") {
    PACKAGED_CLI
} else {
    LEGACY_CLI
};
pub const USB_HELPER_PATH: &str = if cfg!(feature = "system-package") {
    PACKAGED_USB_HELPER
} else {
    LEGACY_USB_HELPER
};

pub fn is_managed_cli(path: &str) -> bool {
    matches!(path, LEGACY_CLI | PACKAGED_CLI)
}

pub fn is_managed_usb_helper(path: &str) -> bool {
    matches!(path, LEGACY_USB_HELPER | PACKAGED_USB_HELPER)
}

#[derive(Clone, Debug)]
pub struct SystemRoot {
    root: PathBuf,
}

impl SystemRoot {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn real_system() -> Self {
        Self::new("/")
    }

    pub fn resolve(&self, absolute_path: impl AsRef<Path>) -> PathBuf {
        let path = absolute_path.as_ref();
        let relative = path.strip_prefix("/").unwrap_or(path);
        self.root.join(relative)
    }

    pub fn passwd(&self) -> PathBuf {
        self.resolve("/etc/passwd")
    }

    pub fn group(&self) -> PathBuf {
        self.resolve("/etc/group")
    }

    pub fn login_defs(&self) -> PathBuf {
        self.resolve("/etc/login.defs")
    }

    pub fn shells(&self) -> PathBuf {
        self.resolve("/etc/shells")
    }

    pub fn os_release(&self) -> PathBuf {
        self.resolve("/etc/os-release")
    }

    pub fn pam_dir(&self) -> PathBuf {
        self.resolve("/etc/pam.d")
    }

    pub fn sys_usb_devices(&self) -> PathBuf {
        self.resolve("/sys/bus/usb/devices")
    }

    pub fn sys_class_block(&self) -> PathBuf {
        self.resolve("/sys/class/block")
    }

    pub fn sys_class_net(&self) -> PathBuf {
        self.resolve("/sys/class/net")
    }

    pub fn sys_class_input(&self) -> PathBuf {
        self.resolve("/sys/class/input")
    }

    pub fn sys_class_sound(&self) -> PathBuf {
        self.resolve("/sys/class/sound")
    }

    pub fn proc_self_mountinfo(&self) -> PathBuf {
        self.resolve("/proc/self/mountinfo")
    }

    pub fn dev_disk(&self) -> PathBuf {
        self.resolve("/dev/disk")
    }

    pub fn dev_node(&self, name: &str) -> PathBuf {
        self.resolve(Path::new("/dev").join(name))
    }

    pub fn module_dirs(&self) -> Vec<PathBuf> {
        let mut directories = [
            "/usr/lib/security",
            "/usr/lib64/security",
            "/lib/security",
            "/lib64/security",
        ]
        .into_iter()
        .map(|path| self.resolve(path))
        .collect::<Vec<_>>();

        // Debian multiarch keeps PAM modules below directories such as
        // /usr/lib/x86_64-linux-gnu/security. Discover only this strict shape.
        for base in ["/usr/lib", "/lib"] {
            let base = self.resolve(base);
            let Ok(entries) = std::fs::read_dir(base) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                // Debian multiarch tuples include x86_64-linux-gnu as well as
                // variants such as arm-linux-gnueabihf. Stay within direct
                // children of the standard library roots.
                if name.to_string_lossy().contains("-linux-") {
                    let candidate = entry.path().join("security");
                    if candidate.is_dir() {
                        directories.push(candidate);
                    }
                }
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        directories.retain(|directory| seen.insert(directory.clone()));
        directories
    }

    pub fn is_real_system(&self) -> bool {
        self.root == Path::new("/")
    }

    pub fn display_path(&self, path: &Path) -> PathBuf {
        if self.is_real_system() {
            return path.to_path_buf();
        }
        path.strip_prefix(&self.root)
            .map(|relative| Path::new("/").join(relative))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

impl Default for SystemRoot {
    fn default() -> Self {
        Self::real_system()
    }
}

#[cfg(test)]
mod tests {
    use super::SystemRoot;
    use std::path::PathBuf;

    #[test]
    fn resolves_absolute_paths_below_selected_root() {
        let root = SystemRoot::new("tests/testroot");
        assert_eq!(
            root.resolve("/etc/passwd"),
            PathBuf::from("tests/testroot/etc/passwd")
        );
    }

    #[test]
    fn discovers_debian_multiarch_security_directory() {
        let temporary =
            std::env::temp_dir().join(format!("pam-manager-paths-{}", std::process::id()));
        let security = temporary.join("usr/lib/test-linux-gnu/security");
        std::fs::create_dir_all(&security).unwrap();
        let root = SystemRoot::new(&temporary);
        assert!(root.module_dirs().contains(&security));
        std::fs::remove_dir_all(temporary).unwrap();
    }
}
