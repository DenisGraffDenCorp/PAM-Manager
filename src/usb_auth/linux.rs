use super::*;
use crate::state::{directory, State};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Mount {
    pub device: String,
    pub path: PathBuf,
    pub fs: String,
    pub source: String,
}
#[derive(Clone, Copy, Debug)]
pub enum MediumError {
    NotMounted,
    Unsupported,
    Unsafe,
}

impl std::fmt::Display for MediumError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::NotMounted => "token medium is not mounted",
            Self::Unsupported => "medium is not removable USB",
            Self::Unsafe => "token mount ownership/mode/device unsafe",
        })
    }
}

impl std::error::Error for MediumError {}
fn unescape(value: &str) -> Option<String> {
    let result = value.replace("\\040", " ").replace("\\134", "\\");
    (!result.contains('\\') && !result.chars().any(char::is_control)).then_some(result)
}
pub fn parse_mounts(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let a: Vec<_> = before.split_whitespace().collect();
            let b: Vec<_> = after.split_whitespace().collect();
            Some(Mount {
                device: a.get(2)?.to_string(),
                path: unescape(a.get(4)?)?.into(),
                fs: b.first()?.to_string(),
                source: unescape(b.get(1)?)?,
            })
        })
        .collect()
}
pub fn mounts() -> Result<Vec<Mount>, Error> {
    let mut bytes = Vec::new();
    std::fs::File::open("/proc/self/mountinfo")?
        .take(1048577)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 1048576 {
        return Err("mount table too large".into());
    }
    Ok(parse_mounts(std::str::from_utf8(&bytes)?))
}
fn approved(mount: &Mount, virtual_medium: bool) -> bool {
    if virtual_medium {
        return mount.fs == "ext4"
            && mount
                .source
                .strip_prefix("/dev/loop")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    }
    let Ok(path) = std::fs::canonicalize(format!("/sys/dev/block/{}", mount.device)) else {
        return false;
    };
    let mut usb = false;
    let mut removable = false;
    for ancestor in path.ancestors().take(16) {
        if small_text(&ancestor.join("uevent"))
            .is_ok_and(|s| s.lines().any(|l| l == "DEVTYPE=usb_device"))
        {
            usb = true;
        }
        if small_text(&ancestor.join("removable")).is_ok_and(|s| s.trim() == "1") {
            removable = true;
        }
    }
    usb && removable
}
fn small_text(path: &Path) -> Result<String, Error> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(4097)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 4096 {
        return Err("sysfs attribute too large".into());
    }
    Ok(String::from_utf8(bytes)?)
}
pub fn medium(path: &Path, virtual_medium: bool) -> Result<Mount, Error> {
    if !safe_mount(path) {
        return Err(MediumError::Unsafe.into());
    }
    let mount = mounts()?
        .into_iter()
        .find(|m| m.path == path)
        .ok_or(MediumError::NotMounted)?;
    if !approved(&mount, virtual_medium) {
        return Err(MediumError::Unsupported.into());
    }
    let dir = directory(path, false)?;
    let meta = dir.metadata()?;
    let device = format!(
        "{}:{}",
        rustix::fs::major(meta.dev()),
        rustix::fs::minor(meta.dev())
    );
    if device != mount.device || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(MediumError::Unsafe.into());
    }
    Ok(mount)
}
pub struct LinuxProvider;
impl TokenProvider for LinuxProvider {
    fn read(&self, registration: &Registration) -> Result<Token, ProviderError> {
        let before = medium(&registration.path, registration.test_medium)
            .map_err(|_| ProviderError::Missing)?;
        let work = (|| -> Result<Token, Error> {
            let state = State::open_existing(&registration.path.join("pam-manager"))?;
            let token = Token::parse(
                &state.read_private("token.toml", 1024)?,
                state.read_private("token.key", 32)?,
            )?;
            let after = medium(&registration.path, registration.test_medium)?;
            if after.device != before.device {
                return Err("token medium changed while reading".into());
            }
            Ok(token)
        })();
        work.map_err(|_| ProviderError::Invalid)
    }
}
pub fn enroll(path: &Path, user: &str, test_medium: bool) -> Result<String, Error> {
    if !valid_user(user) || !rustix::process::geteuid().is_root() {
        return Err("enrollment requires root and a valid Linux user".into());
    }
    if !local_user_exists(user) {
        return Err("enrollment user is not a local Linux account".into());
    }
    medium(path, test_medium)?;
    let store = State::open(Path::new(POLICY_DIR))?;
    let _lock = store.lock("usb.lock")?;
    let mut policy = match Policy::load(&store) {
        Ok(p) => p,
        Err(e) if e.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) => {
            Policy::default()
        }
        Err(e) => return Err(e),
    };
    // Never overwrite an existing token directory or rotate a user's secret implicitly.
    let dir = directory(path, false)?;
    rustix::fs::mkdirat(
        &dir,
        "pam-manager",
        rustix::fs::Mode::from_bits_truncate(0o700),
    )?;
    let token = Token::generate()?;
    let token_store = State::open_existing(&path.join("pam-manager"))?;
    token_store.write_atomic("token.key", token.secret_bytes())?;
    token_store.write_atomic("token.toml", &token.metadata_bytes()?)?;
    medium(path, test_medium)?;
    policy.register(Registration {
        id: token.metadata.id.clone(),
        user: user.into(),
        path: path.into(),
        verifier: token.verifier(),
        revoked: false,
        test_medium,
    })?;
    policy.save(&store)?;
    Ok(token.metadata.id.clone())
}
pub fn local_user_exists(user: &str) -> bool {
    if !valid_user(user) {
        return false;
    }
    let work = (|| -> Result<bool, Error> {
        let mut bytes = Vec::new();
        std::fs::File::open("/etc/passwd")?
            .take(1048577)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 1048576 {
            return Ok(false);
        }
        Ok(std::str::from_utf8(&bytes)?.lines().any(|line| {
            let fields: Vec<_> = line.split(':').collect();
            fields.len() == 7 && fields[0] == user && fields[2].parse::<u32>().is_ok()
        }))
    })();
    work.unwrap_or(false)
}
