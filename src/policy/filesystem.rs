//! Descriptor-relative operations. The root-only directory is the namespace boundary.
use super::{hash, Snapshot, LIMIT};
use crate::state::Error;
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags};
use std::os::unix::fs::MetadataExt;
use std::{
    fs::File,
    io::{Read, Write},
    path::{Component, Path},
};
pub struct Directory {
    file: File,
    uid: u32,
}
impl Directory {
    pub fn open(path: &Path, create: bool, uid: u32) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err("absolute directory required".into());
        }
        let mut f = File::open("/")?;
        for c in path.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(n) => {
                    #[cfg(not(test))]
                    check_dir(&f, uid, false)?;
                    if create {
                        match fs::mkdirat(&f, n, Mode::from_bits_truncate(0o700)) {
                            Ok(()) => f.sync_all()?,
                            Err(rustix::io::Errno::EXIST) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                    f = File::from(fs::openat(
                        &f,
                        n,
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )?);
                }
                _ => return Err("directory traversal forbidden".into()),
            }
        }
        check_dir(&f, uid, create)?;
        Ok(Self { file: f, uid })
    }
    pub fn require_private(self) -> Result<Self, Error> {
        check_dir(&self.file, self.uid, true)?;
        Ok(self)
    }
    pub fn child(&self, name: &str, create: bool) -> Result<Self, Error> {
        name_ok(name)?;
        if create {
            fs::mkdirat(&self.file, name, Mode::from_bits_truncate(0o700))?;
            self.file.sync_all()?
        }
        let file = File::from(fs::openat(
            &self.file,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        check_dir(&file, self.uid, true)?;
        Ok(Self {
            file,
            uid: self.uid,
        })
    }
    fn open_file(&self, name: &str, flags: OFlags, private: bool) -> Result<File, Error> {
        name_ok(name)?;
        let f = File::from(fs::openat(
            &self.file,
            name,
            flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )?);
        let m = f.metadata()?;
        if !m.is_file()
            || m.uid() != self.uid
            || m.gid() != self.uid
            || m.nlink() != 1
            || m.mode() & 0o7022 != 0
            || (private && m.mode() & 0o177 != 0)
        {
            return Err("file type/owner/group/mode/link safety check failed".into());
        }
        Ok(f)
    }
    pub fn read(
        &self,
        name: &str,
        private: bool,
        max: usize,
    ) -> Result<Option<(Snapshot, Vec<u8>)>, Error> {
        let f = match self.open_file(name, OFlags::RDONLY, private) {
            Ok(f) => f,
            Err(e) if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {
                return Ok(None)
            }
            Err(e) => return Err(e),
        };
        let m = f.metadata()?;
        let mut b = vec![];
        (&f).take((max + 1) as u64).read_to_end(&mut b)?;
        let after = f.metadata()?;
        if b.len() > max
            || m.len() != after.len()
            || m.mtime() != after.mtime()
            || m.mtime_nsec() != after.mtime_nsec()
            || m.ctime() != after.ctime()
            || m.ctime_nsec() != after.ctime_nsec()
        {
            return Err("file oversized or changed while reading".into());
        }
        Ok(Some((
            Snapshot {
                hash: hash(&b),
                uid: m.uid(),
                gid: m.gid(),
                mode: m.mode() & 0o7777,
                device: m.dev(),
                inode: m.ino(),
            },
            b,
        )))
    }
    pub fn save_private(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let expected = self.read(name, true, 131072)?.map(|x| x.0);
        self.replace(name, bytes, 0o600, expected.as_ref(), true)
    }
    pub fn replace(
        &self,
        name: &str,
        bytes: &[u8],
        mode: u32,
        expected: Option<&Snapshot>,
        private: bool,
    ) -> Result<(), Error> {
        name_ok(name)?;
        let temp = format!(".pam-manager-{}", random_id()?);
        let result = (|| {
            let mut f =
                self.open_file(&temp, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL, true)?;
            f.write_all(bytes)?;
            fs::fchmod(&f, Mode::from_bits_truncate(mode))?;
            f.sync_all()?;
            let candidate = self
                .read(&temp, private, 131072)?
                .ok_or("temporary file missing")?
                .0;
            if candidate.hash != hash(bytes) {
                return Err("temporary file hash mismatch".into());
            }
            let current = self.read(name, private, 131072)?.map(|x| x.0);
            if current.as_ref() != expected {
                return Err("destination changed: hash/inode/metadata conflict".into());
            }
            if let Some(wanted) = expected {
                // Exchange captures the actual old inode atomically, closing the check/rename gap.
                fs::renameat_with(&self.file, &temp, &self.file, name, RenameFlags::EXCHANGE)?;
                let captured = self
                    .read(&temp, private, 131072)
                    .ok()
                    .flatten()
                    .map(|x| x.0);
                if captured.as_ref() != Some(wanted) {
                    let now = self.read(name, private, 131072).ok().flatten().map(|x| x.0);
                    if now.as_ref() != Some(&candidate) {
                        return Err(
                            "CRITICAL: concurrent root replacement prevents safe exchange reversal"
                                .into(),
                        );
                    }
                    fs::renameat_with(&self.file, &temp, &self.file, name, RenameFlags::EXCHANGE)
                        .map_err(|e| format!("CRITICAL: exchange reversal failed: {e}"))?;
                    self.file.sync_all()?;
                    return Err(
                        "destination raced atomic exchange; original destination restored".into(),
                    );
                }
                fs::unlinkat(&self.file, &temp, AtFlags::empty())?;
            } else {
                fs::renameat_with(&self.file, &temp, &self.file, name, RenameFlags::NOREPLACE)?;
            }
            self.file.sync_all()?;
            Ok(())
        })();
        // Do not remove captured data when a critical namespace conflict needs investigation.
        if result
            .as_ref()
            .err()
            .is_none_or(|e: &Error| !e.to_string().starts_with("CRITICAL"))
        {
            let _ = fs::unlinkat(&self.file, &temp, AtFlags::empty());
        }
        result
    }
    pub fn remove(&self, name: &str, expected: &Snapshot) -> Result<(), Error> {
        if self.read(name, false, LIMIT)?.map(|x| x.0).as_ref() != Some(expected) {
            return Err("destination conflict before removal".into());
        }
        // Move into a fresh tombstone so the captured inode can be checked before unlink.
        let tomb = format!(".pam-manager-{}", random_id()?);
        fs::renameat_with(&self.file, name, &self.file, &tomb, RenameFlags::NOREPLACE)?;
        let captured = self.read(&tomb, false, LIMIT).ok().flatten().map(|x| x.0);
        if captured.as_ref() != Some(expected) {
            fs::renameat_with(&self.file, &tomb, &self.file, name, RenameFlags::NOREPLACE)
                .map_err(|e| format!("CRITICAL: rollback tombstone reversal failed: {e}"))?;
            return Err("destination raced rollback removal".into());
        }
        fs::unlinkat(&self.file, &tomb, AtFlags::empty())?;
        self.file.sync_all()?;
        Ok(())
    }
    pub fn lock(&self) -> Result<File, Error> {
        let f = self.open_file("apply.lock", OFlags::RDWR | OFlags::CREATE, true)?;
        fs2::FileExt::try_lock_exclusive(&f)
            .map_err(|_| "policy engine busy: another transaction holds the lock")?;
        Ok(f)
    }
}
fn check_dir(f: &File, uid: u32, private: bool) -> Result<(), Error> {
    let m = f.metadata()?;
    if !m.is_dir()
        || m.uid() != uid
        || m.gid() != uid
        || m.mode() & 0o022 != 0
        || (private && m.mode() & 0o077 != 0)
    {
        return Err("directory owner/group/permissions unsafe".into());
    }
    Ok(())
}
fn name_ok(n: &str) -> Result<(), Error> {
    if n.is_empty() || n == "." || n == ".." || n.contains('/') || n.contains('\0') {
        return Err("unsafe basename".into());
    }
    Ok(())
}
pub fn random_id() -> Result<String, Error> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b)?;
    Ok(b.iter().map(|n| format!("{n:02x}")).collect())
}
