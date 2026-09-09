use std::path::{Path, PathBuf};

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

    pub fn pam_dir(&self) -> PathBuf {
        self.resolve("/etc/pam.d")
    }

    pub fn module_dir(&self) -> PathBuf {
        self.resolve("/usr/lib/security")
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
}
