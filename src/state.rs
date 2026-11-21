//! User state through directory descriptors: no symlink traversal, private files.
use fs2::FileExt;
use rustix::fs::{self, AtFlags, Mode, OFlags};
use std::env;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub type Error = Box<dyn std::error::Error + Send + Sync>;
static SERIAL: AtomicU64 = AtomicU64::new(0);
#[derive(Debug)]
pub struct InvalidCursor;
impl std::fmt::Display for InvalidCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cursor state is invalid")
    }
}
impl std::error::Error for InvalidCursor {}

pub fn user_path(variable: &str, fallback: &str) -> Result<PathBuf, Error> {
    let base = match env::var_os(variable).filter(|s| !s.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => PathBuf::from(env::var_os("HOME").ok_or("HOME is missing")?).join(fallback),
    };
    if !base.is_absolute() {
        return Err(format!("{variable}: absolute path required").into());
    }
    Ok(base.join("pam-manager"))
}

pub(crate) fn directory(path: &Path, create: bool) -> Result<File, Error> {
    if !path.is_absolute() {
        return Err("absolute path required".into());
    }
    if path.components().any(|part| {
        matches!(
            part,
            Component::ParentDir | Component::CurDir | Component::Prefix(_)
        )
    }) {
        return Err("path traversal is forbidden".into());
    }
    let mut dir = File::open("/")?;
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => {
                if create {
                    match fs::mkdirat(&dir, name, Mode::from_bits_truncate(0o700)) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                dir = File::from(fs::openat(
                    &dir,
                    name,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )?);
            }
            _ => return Err("path traversal is forbidden".into()),
        }
    }
    Ok(dir)
}

pub fn read_config(path: &Path) -> Result<String, Error> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        env::current_dir()?.join(path)
    };
    let dir = directory(absolute.parent().ok_or("config parent missing")?, false)?;
    let file = File::from(fs::openat(
        &dir,
        absolute.file_name().ok_or("config name missing")?,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.mode() & 0o022 != 0 {
        return Err("config must be a regular file without group/world write permission".into());
    }
    let mut bytes = Vec::new();
    file.take(262145).read_to_end(&mut bytes)?;
    if bytes.len() > 262144 {
        return Err("config exceeds 256 KiB".into());
    }
    Ok(String::from_utf8(bytes)?)
}

pub struct State {
    dir: File,
}
impl State {
    pub fn read_private(&self, name: &str, max: usize) -> Result<Vec<u8>, Error> {
        let file = self.file(name, OFlags::RDONLY)?;
        let mut bytes = Vec::new();
        file.take((max + 1) as u64).read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err("private file exceeds size limit".into());
        }
        Ok(bytes)
    }
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Err("invalid state filename".into());
        }
        let temporary = format!(
            ".write-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let result = (|| {
            let mut file = self.file(&temporary, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::renameat(&self.dir, &temporary, &self.dir, name)?;
            self.dir.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&self.dir, &temporary, AtFlags::empty());
        }
        result
    }
    pub fn from_environment() -> Result<Self, Error> {
        Self::open(&user_path("XDG_STATE_HOME", ".local/state")?)
    }
    pub fn open(path: &Path) -> Result<Self, Error> {
        Self::checked_directory(directory(path, true)?)
    }
    pub fn open_existing(path: &Path) -> Result<Self, Error> {
        Self::checked_directory(directory(path, false)?)
    }
    fn checked_directory(dir: File) -> Result<Self, Error> {
        let meta = dir.metadata()?;
        if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o077 != 0 {
            return Err("state directory must belong to current user with mode 0700".into());
        }
        Ok(Self { dir })
    }
    fn file(&self, name: &str, flags: OFlags) -> Result<File, Error> {
        if name.contains('/') || name == "." || name == ".." {
            return Err("invalid state filename".into());
        }
        let file = File::from(fs::openat(
            &self.dir,
            name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);
        let m = file.metadata()?;
        if !m.is_file()
            || m.uid() != rustix::process::geteuid().as_raw()
            || m.mode() & 0o077 != 0
            || m.nlink() != 1
        {
            return Err("state file must be private, regular, owned, and have one link".into());
        }
        Ok(file)
    }
    pub fn lock(&self, name: &str) -> Result<File, Error> {
        let file = self.file(name, OFlags::CREATE | OFlags::RDWR)?;
        file.try_lock_exclusive()
            .map_err(|_| "another process holds the state lock")?;
        Ok(file)
    }
    pub fn load_cursor(&self) -> Result<Option<String>, Error> {
        let file = match self.file("journal.cursor", OFlags::RDONLY) {
            Ok(file) => file,
            Err(e) if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes)?;
        let value = String::from_utf8(bytes).map_err(|_| InvalidCursor)?;
        let value = value.trim_end_matches('\n');
        crate::events::live::validate_cursor(value).map_err(|_| InvalidCursor)?;
        Ok(Some(value.into()))
    }
    pub fn save_cursor(&self, cursor: &str) -> Result<(), Error> {
        crate::events::live::validate_cursor(cursor)?;
        let name = format!(
            ".cursor-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        );
        let result = (|| {
            let mut file = self.file(&name, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)?;
            writeln!(file, "{cursor}")?;
            file.sync_all()?;
            fs::renameat(&self.dir, &name, &self.dir, "journal.cursor")?;
            self.dir.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::unlinkat(&self.dir, &name, AtFlags::empty());
        }
        result
    }
    /// Read a bounded suffix without creating a directory, log or lock.
    pub(crate) fn notification_tail(&self, limit: u64) -> Result<Vec<u8>, Error> {
        let mut file = match self.file("notifications.jsonl", OFlags::RDONLY) {
            Ok(file) => file,
            Err(error)
                if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) =>
            {
                return Ok(Vec::new())
            }
            Err(error) => return Err(error),
        };
        let len = file.metadata()?.len();
        let start = len.saturating_sub(limit);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.take(len - start).read_to_end(&mut bytes)?;
        if start > 0 {
            let first_record = bytes
                .iter()
                .position(|b| *b == b'\n')
                .map_or(bytes.len(), |i| i + 1);
            bytes.drain(..first_record);
        }
        Ok(bytes)
    }
    pub fn append_notification(&self, payload: &[u8]) -> Result<(), Error> {
        let _lock = self.lock("notifications.lock")?;
        let mut file = self.file(
            "notifications.jsonl",
            OFlags::RDWR | OFlags::CREATE | OFlags::APPEND,
        )?;
        let previous_length = file.metadata()?.len();
        if previous_length > 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0];
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                return Err("notification log has an incomplete tail; repair it before receiving more records".into());
            }
        }
        let mut record = payload.to_vec();
        record.push(b'\n');
        if let Err(error) = file.write_all(&record) {
            let _ = file.set_len(previous_length);
            let _ = file.sync_all();
            return Err(error.into());
        }
        file.sync_all()?;
        self.dir.sync_all()?;
        Ok(())
    }
}
