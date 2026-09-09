use pam_manager::locale::Language;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug)]
pub struct PreferenceStore {
    path: Option<PathBuf>,
}

impl PreferenceStore {
    pub fn from_environment() -> Self {
        let path = env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
            .map(|directory| directory.join("pam-manager/config"));
        Self { path }
    }

    #[cfg(test)]
    fn with_path(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    pub fn load(&self) -> Language {
        self.path
            .as_deref()
            .and_then(read_language)
            .unwrap_or_default()
    }

    pub fn save(&self, language: Language) -> io::Result<()> {
        let path = self.path.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "no user config directory available",
            )
        })?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, format!("language={}\n", language.code()))
    }
}

fn read_language(path: &Path) -> Option<Language> {
    let contents = fs::read_to_string(path).ok()?;
    contents.lines().find_map(|line| {
        line.trim()
            .strip_prefix("language=")
            .and_then(Language::parse)
    })
}

#[cfg(test)]
mod tests {
    use super::PreferenceStore;
    use pam_manager::locale::Language;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path(name: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("pam-manager-{name}-{nonce}/config"))
    }

    #[test]
    fn missing_and_invalid_preferences_fall_back_to_russian() {
        let missing = PreferenceStore::with_path(test_path("missing"));
        assert_eq!(missing.load(), Language::Russian);

        let path = test_path("invalid");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "language=invalid\n").unwrap();
        assert_eq!(PreferenceStore::with_path(path).load(), Language::Russian);
    }

    #[test]
    fn persisted_language_can_be_loaded() {
        let store = PreferenceStore::with_path(test_path("persisted"));
        store.save(Language::English).unwrap();
        assert_eq!(store.load(), Language::English);
    }

    #[test]
    fn unwritable_preference_does_not_need_to_abort_the_caller() {
        let parent_file = test_path("unwritable");
        fs::create_dir_all(parent_file.parent().unwrap()).unwrap();
        fs::write(&parent_file, "not a directory").unwrap();
        let store = PreferenceStore::with_path(parent_file.join("config"));
        assert!(store.save(Language::English).is_err());
    }
}
