//! Root-only, absolute subprocesses; systemd timer is armed BEFORE the PAM rename.
use super::{
    engine::{trusted_executable, verify_pam_exec_module, verify_pam_module, Validator},
    filesystem::Directory,
    hash,
};
use crate::{
    paths::{LEGACY_CLI, LEGACY_USB_HELPER, PACKAGED_CLI, PACKAGED_USB_HELPER},
    state::Error,
    usb_auth::{self, ssh_gate::Binding},
};
use rustix::fs::{fcntl_lock, open, FlockOperation, Mode, OFlags};
use std::{ffi::OsString, fs::File, os::unix::fs::MetadataExt, path::Path, time::Duration};
pub(crate) fn run(program: &str, args: &[String]) -> Result<Vec<u8>, Error> {
    trusted_executable(Path::new(program))?;
    let args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let out = crate::actions::privileged_process(program, &args, Duration::from_secs(12))?;
    if !out.success {
        return Err(format!("trusted validation command failed: {program}").into());
    }
    Ok(out.stdout)
}
fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|s| s.to_string()).collect()
}
fn read_root(path: &str, private: bool, max: usize) -> Result<Vec<u8>, Error> {
    let p = Path::new(path);
    let d = Directory::open(p.parent().ok_or("root file parent missing")?, false, 0)?;
    Ok(d.read(
        p.file_name()
            .and_then(|n| n.to_str())
            .ok_or("root basename missing")?,
        private,
        max,
    )?
    .ok_or("trusted file missing")?
    .1)
}
pub(crate) fn lab_marker() -> Result<(), Error> {
    if cfg!(feature = "system-package") {
        return Err("the SSH rule is available only in the Debian VM build".into());
    }
    if read_root("/etc/pam-manager-ssh-lab-vm", false, 128)
        .ok()
        .as_deref()
        != Some(b"pam-manager-sshd-vm-v1\n")
    {
        return Err(
            "the SSH lab marker must be provisioned after verifying VM console recovery".into(),
        );
    }
    Ok(())
}
pub fn recovery_probe() -> Result<(), Error> {
    read_root("/etc/pam-manager/recovery-ssh.key", true, 16384)?;
    read_root("/etc/pam-manager/recovery-known-hosts", true, 16384)?;
    let output = run(
        "/usr/bin/ssh",
        &args(&[
            "-F",
            "/dev/null",
            "-T",
            "-p",
            "22",
            "-o",
            "BatchMode=yes",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "IdentityAgent=none",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "UserKnownHostsFile=/etc/pam-manager/recovery-known-hosts",
            "-o",
            "PasswordAuthentication=no",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "ConnectTimeout=5",
            "-i",
            "/etc/pam-manager/recovery-ssh.key",
            "pamtest@127.0.0.1",
            "/usr/bin/id -un",
        ]),
    )?;
    if output != b"pamtest\n" {
        return Err("fresh pamtest recovery key login failed".into());
    }
    Ok(())
}
const RECOVERY_UNIT: &str = "pam-manager-ssh-recovery.service";
const DPKG_GUARD: &str = "/var/lib/dpkg/info/pam-manager.prerm";
pub(super) const GUARD_VERSION: &str = "# PAM Manager SSH package guard v1";

pub fn supported_package() -> Result<(), Error> {
    let distro = String::from_utf8(read_root("/usr/lib/os-release", false, 16384)?)?;
    let os_field = |key: &str, value: &str| {
        distro.lines().any(|line| {
            line.split_once('=').is_some_and(|(name, contents)| {
                name == key
                    && (contents == value
                        || contents.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
                            == Some(value))
            })
        })
    };
    let debian = os_field("ID", "debian") && os_field("VERSION_ID", "13");
    let kali = os_field("ID", "kali") && os_field("VERSION_CODENAME", "kali-rolling");
    let arch = os_field("ID", "arch");
    let supported = if cfg!(feature = "arch-package") {
        arch
    } else {
        debian || kali
    };
    if !cfg!(feature = "system-package") || !cfg!(target_arch = "x86_64") || !supported {
        return Err(
            "packaged SSH editing requires a verified Debian, Kali or Arch installation".into(),
        );
    }
    Ok(())
}

pub(super) fn package_lock() -> Result<File, Error> {
    supported_package()?;
    if cfg!(feature = "arch-package") {
        let lock = arch_hook_lock()?;
        // libalpm creates this file before invoking the PreTransaction hook.
        // The hook takes our lock before allowing upgrades and removals.
        match std::fs::symlink_metadata("/var/lib/pacman/db.lck") {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err(
                    "pacman is busy; finish package maintenance before applying an SSH rule".into(),
                )
            }
            Err(error) => return Err(error.into()),
        }
        return Ok(lock);
    }
    let file = File::from(open(
        "/var/lib/dpkg/lock",
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err("untrusted dpkg lock".into());
    }
    fcntl_lock(&file, FlockOperation::NonBlockingLockExclusive)
        .map_err(|_| "dpkg is busy; finish package maintenance before applying an SSH rule")?;
    Ok(file)
}

const ARCH_HOOK: &str = "90-pam-manager-ssh-guard.hook";
const ARCH_GUARD: &str = include_str!("../../packaging/arch/90-pam-manager-ssh-guard.hook");

pub(super) fn arch_hook_lock() -> Result<File, Error> {
    crate::state::State::open(Path::new("/var/lib/pam-manager/package"))?.lock("ssh.lock")
}

fn verify_package_protection() -> Result<(), Error> {
    if !cfg!(feature = "arch-package") {
        if run(
            "/usr/bin/dpkg-query",
            &args(&["-W", "-f=${db:Status-Status}", "pam-manager"]),
        )? != b"installed"
            || !String::from_utf8(read_root(DPKG_GUARD, false, 16384)?)?
                .lines()
                .any(|line| line == GUARD_VERSION)
        {
            return Err("SSH editing requires the installed package with dpkg protection".into());
        }
        return Ok(());
    }

    run("/usr/bin/pacman", &args(&["-Q", "pam-manager"]))?;
    if !matches!(
        run("/usr/bin/pacman-conf", &args(&["DBPath"]))?.as_slice(),
        b"/var/lib/pacman/\n" | b"/var/lib/pacman\n"
    ) || read_root(
        &format!("/usr/share/libalpm/hooks/{ARCH_HOOK}"),
        false,
        16384,
    )? != ARCH_GUARD.as_bytes()
    {
        return Err(
            "SSH editing requires the installed Arch package and stock pacman database".into(),
        );
    }
    let directories = String::from_utf8(run("/usr/bin/pacman-conf", &args(&["HookDir"]))?)?;
    for directory in directories.lines() {
        match std::fs::symlink_metadata(Path::new(directory).join(ARCH_HOOK)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err("pacman SSH package protection is overridden".into()),
        }
    }
    Ok(())
}

const SSH_SERVICE: &str = if cfg!(feature = "arch-package") {
    "sshd.service"
} else {
    "ssh.service"
};
const SSH_PROGRAM: &str = if cfg!(feature = "arch-package") {
    "/usr/bin/sshd"
} else {
    "/usr/sbin/sshd"
};

pub(super) fn boot_id() -> Result<String, Error> {
    let id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .replace('-', "");
    if !super::engine::valid_id(&id) {
        return Err("invalid system boot ID".into());
    }
    Ok(id)
}

fn console_login() -> Result<u32, Error> {
    let uid: u32 = std::fs::read_to_string("/proc/self/loginuid")?
        .trim()
        .parse()?;
    if uid == u32::MAX {
        return Err("sign in on a Linux virtual console before using sudo".into());
    }
    let mut pid = std::process::id();
    while pid > 1 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
        let (_, fields) = stat.rsplit_once(") ").ok_or("invalid process stat")?;
        let fields: Vec<_> = fields.split_whitespace().collect();
        let tty: u32 = fields
            .get(4)
            .ok_or("missing controlling terminal")?
            .parse::<i32>()? as u32;
        // Major 4, minors 1..63 are Linux virtual consoles. sudo can insert a PTY.
        if (1025..=1087).contains(&tty) {
            let ancestor_uid: u32 = std::fs::read_to_string(format!("/proc/{pid}/loginuid"))?
                .trim()
                .parse()?;
            if ancestor_uid == uid {
                return Ok(uid);
            }
        }
        let parent: u32 = fields.get(1).ok_or("missing parent PID")?.parse()?;
        if parent == pid {
            break;
        }
        pid = parent;
    }
    Err(
        "SSH apply and confirmation require an independent local virtual console (tty1-tty63)"
            .into(),
    )
}

pub fn package_targets() -> Result<Vec<(String, String)>, Error> {
    supported_package()?;
    if !rustix::process::geteuid().is_root() {
        return Err("use sudo from a local virtual console to select an enrolled token".into());
    }
    let recovery_uid = console_login()?;
    let passwd = String::from_utf8(read_root("/etc/passwd", false, 1024 * 1024)?)?;
    let groups = String::from_utf8(read_root("/etc/group", false, 1024 * 1024)?)?;
    let login_defs = String::from_utf8(read_root("/etc/login.defs", false, 1024 * 1024)?)?;
    let minimum = login_defs
        .lines()
        .find_map(|line| {
            let mut words = line.split_whitespace();
            (words.next() == Some("UID_MIN"))
                .then(|| words.next()?.parse::<u32>().ok())
                .flatten()
        })
        .unwrap_or(1000)
        .max(1000);
    let store = usb_auth::system_store()?;
    let _lock = store.lock("usb.lock")?;
    let policy = usb_auth::Policy::load(&store)?;
    let mut targets = Vec::new();
    for token in policy
        .tokens
        .iter()
        .filter(|token| !token.revoked && !token.test_medium)
    {
        let Some(row) = passwd
            .lines()
            .find(|line| line.split(':').next() == Some(&token.user))
        else {
            continue;
        };
        let row: Vec<_> = row.split(':').collect();
        let [_, _, uid, gid, _, _, shell] = row.as_slice() else {
            continue;
        };
        let (Ok(uid), Ok(gid)) = (uid.parse::<u32>(), gid.parse::<u32>()) else {
            continue;
        };
        let unique_uid = passwd
            .lines()
            .filter(|line| {
                line.split(':')
                    .nth(2)
                    .and_then(|field| field.parse::<u32>().ok())
                    == Some(uid)
            })
            .count()
            == 1;
        if !unique_uid
            || !(minimum..65534).contains(&uid)
            || uid == recovery_uid
            || gid == 0
            || shell.ends_with("/nologin")
            || shell.ends_with("/false")
        {
            continue;
        }
        if groups.lines().any(|line| {
            let parts: Vec<_> = line.split(':').collect();
            let [name, _, group_id, members] = parts.as_slice() else {
                return false;
            };
            [
                "root",
                "sudo",
                "wheel",
                "disk",
                "docker",
                "lxd",
                "incus-admin",
            ]
            .contains(name)
                && (group_id.parse::<u32>() == Ok(gid)
                    || members.split(',').any(|user| user == token.user))
        }) {
            continue;
        }
        targets.push((token.user.clone(), token.id.clone()));
    }
    targets.sort();
    Ok(targets)
}

fn reject_sudoer(user: &str) -> Result<(), Error> {
    let path = "/usr/bin/sudo";
    if !Path::new(path).try_exists()? {
        return Ok(());
    }
    Directory::open(Path::new("/usr/bin"), false, 0)?;
    let sudo = std::fs::symlink_metadata(path)?;
    if !sudo.is_file()
        || sudo.uid() != 0
        || sudo.gid() != 0
        || sudo.mode() & 0o2022 != 0
        || sudo.mode() & 0o111 == 0
    {
        return Err("untrusted sudo executable".into());
    }
    let output = crate::actions::privileged_process(
        path,
        &["-n".into(), "-l".into(), "-U".into(), user.into()],
        Duration::from_secs(5),
    )?;
    // Debian sudo can exit successfully when root lists another user's empty policy.
    let denial = format!("User {user} is not allowed to run sudo on ");
    let stdout = std::str::from_utf8(&output.stdout)?;
    if !output.stderr.is_empty()
        || !stdout.strip_prefix(&denial).is_some_and(|host| {
            host.strip_suffix(".\n").is_some_and(|host| {
                !host.is_empty() && !host.chars().any(|c| c.is_whitespace() || c.is_control())
            })
        })
    {
        return Err("select a non-administrative user whose sudo rights can be checked".into());
    }
    Ok(())
}

pub(super) struct PackageValidator<'a>(pub &'a str);
impl Validator for PackageValidator<'_> {
    fn prerequisites(&self, user: &str) -> Result<(), Error> {
        if !package_targets()?
            .iter()
            .any(|(name, id)| name == user && id == self.0)
        {
            return Err("select an eligible local account with an enrolled USB token and a separate recovery login".into());
        }
        reject_sudoer(user)?;
        if std::env::current_exe()? != Path::new(PACKAGED_CLI) {
            return Err("SSH editing requires the installed package executable".into());
        }
        verify_package_protection()?;
        trusted_executable(Path::new(PACKAGED_CLI))?;
        trusted_executable(Path::new(PACKAGED_USB_HELPER))?;
        if hash(&read_root(PACKAGED_CLI, false, 64 * 1024 * 1024)?)
            != hash(&read_root(PACKAGED_USB_HELPER, false, 64 * 1024 * 1024)?)
        {
            return Err("installed SSH helper does not match PAM Manager".into());
        }
        verify_pam_exec_module()?;
        verify_pam_module("pam_succeed_if.so")?;
        let ssh = String::from_utf8(run(
            "/usr/bin/systemctl",
            &args(&[
                "show",
                SSH_SERVICE,
                "-p",
                "After",
                "-p",
                "Requires",
                "-p",
                "ActiveState",
                "-p",
                "FragmentPath",
                "-p",
                "TriggeredBy",
                "-p",
                "NeedDaemonReload",
                "-p",
                "ExecStart",
                "-p",
                "DropInPaths",
                "-p",
                "Environment",
                "-p",
                "EnvironmentFiles",
            ]),
        )?)?;
        let dependency = |key| {
            ssh.lines()
                .find_map(|line| line.strip_prefix(key))
                .is_some_and(|units| units.split_whitespace().any(|unit| unit == RECOVERY_UNIT))
        };
        let env_files = ssh
            .lines()
            .find(|line| line.starts_with("EnvironmentFiles="));
        let stock_env = if cfg!(feature = "arch-package") {
            env_files.is_none_or(|line| line == "EnvironmentFiles=")
        } else {
            env_files == Some("EnvironmentFiles=/etc/default/ssh (ignore_errors=yes)")
        };
        if !dependency("After=")
            || !dependency("Requires=")
            || !ssh
                .lines()
                .any(|line| line == format!("FragmentPath=/usr/lib/systemd/system/{SSH_SERVICE}"))
            || !ssh.lines().any(|line| line == "TriggeredBy=")
            || !ssh.lines().any(|line| line == "ActiveState=active")
            || !ssh.lines().any(|line| line == "NeedDaemonReload=no")
            || !ssh.lines().any(|line| line == "Environment=")
            || !stock_env
            || !ssh.lines().any(|line| {
                line == format!(
                "DropInPaths=/usr/lib/systemd/system/{SSH_SERVICE}.d/pam-manager-ssh-recovery.conf"
            )
            })
            || !ssh.lines().any(|line| {
                line.starts_with(if cfg!(feature = "arch-package") {
                    "ExecStart={ path=/usr/bin/sshd ; argv[]=/usr/bin/sshd -D ;"
                } else {
                    "ExecStart={ path=/usr/sbin/sshd ; argv[]=/usr/sbin/sshd -D $SSHD_OPTS ;"
                })
            })
        {
            return Err(
                "SSH requires the stock active OpenSSH systemd service with boot recovery ordering"
                    .into(),
            );
        }
        if !cfg!(feature = "arch-package") {
            let options = String::from_utf8(read_root("/etc/default/ssh", false, 16384)?)?;
            if options.lines().map(str::trim).any(|line| {
                !line.is_empty()
                    && !line.starts_with('#')
                    && !matches!(line, "SSHD_OPTS=" | "SSHD_OPTS=\"\"")
            }) {
                return Err("custom SSHD_OPTS are unsupported for SSH editing".into());
            }
        }
        let recovery = run("/usr/bin/systemctl", &args(&["cat", RECOVERY_UNIT]))?;
        let installed_unit = read_root(
            "/usr/lib/systemd/system/pam-manager-ssh-recovery.service",
            false,
            16384,
        )?;
        let expected = [
            b"# /usr/lib/systemd/system/pam-manager-ssh-recovery.service\n".as_slice(),
            &installed_unit,
        ]
        .concat();
        if recovery != expected {
            return Err("SSH boot recovery unit has unsupported overrides".into());
        }
        let store = usb_auth::system_store()?;
        let _lock = store.lock("usb.lock")?;
        if !usb_auth::ssh_gate::verify_registration(&store, user, self.0)?.success {
            return Err("connect the selected USB token before applying or confirming".into());
        }
        self.authenticate(user)
    }

    fn authenticate(&self, _: &str) -> Result<(), Error> {
        run(SSH_PROGRAM, &args(&["-t"]))?;
        let effective = String::from_utf8(run(SSH_PROGRAM, &args(&["-T"]))?)?;
        if !effective
            .lines()
            .any(|line| line.eq_ignore_ascii_case("usepam yes"))
            || effective.lines().any(|line| {
                line.split_once(' ').is_some_and(|(key, value)| {
                    key.eq_ignore_ascii_case("PAMServiceName") && value != "sshd"
                })
            })
        {
            return Err("the running SSH service must use the sshd PAM stack".into());
        }
        Ok(())
    }
}

pub struct SshValidator;
impl Validator for SshValidator {
    fn prerequisites(&self, user: &str) -> Result<(), Error> {
        lab_marker()?;
        run("/usr/bin/systemd-detect-virt", &args(&["--vm"]))?;
        let distro = String::from_utf8(read_root("/usr/lib/os-release", false, 16384)?)?;
        if !distro
            .lines()
            .any(|line| matches!(line, "ID=debian" | "ID=\"debian\""))
        {
            return Err("the experimental SSH USB gate requires the Debian PAM layout".into());
        }
        if user != "usbssh" {
            return Err(
                "SSH target must be dedicated usbssh; recovery/root/wildcards forbidden".into(),
            );
        }
        trusted_executable(Path::new(LEGACY_USB_HELPER))?;
        verify_pam_exec_module()?;
        verify_pam_module("pam_succeed_if.so")?;
        let passwd = String::from_utf8(read_root("/etc/passwd", false, 1024 * 1024)?)?;
        let account_ids = |name: &str| -> Result<(u32, u32), Error> {
            let row = passwd
                .lines()
                .find(|l| l.split(':').next() == Some(name))
                .ok_or("required local account missing")?;
            let mut ids = row.split(':').skip(2);
            Ok((
                ids.next().ok_or("local uid missing")?.parse()?,
                ids.next().ok_or("local gid missing")?.parse()?,
            ))
        };
        let (target_uid, target_gid) = account_ids("usbssh")?;
        let (recovery_uid, _) = account_ids("pamtest")?;
        if target_uid == 0 || recovery_uid == 0 || target_uid == recovery_uid || target_gid == 0 {
            return Err("root aliases forbidden for test/recovery users".into());
        }
        let groups = String::from_utf8(read_root("/etc/group", false, 1024 * 1024)?)?;
        if groups.lines().any(|l| {
            let v: Vec<_> = l.split(':').collect();
            v.len() == 4
                && ["sudo", "wheel"].contains(&v[0])
                && (v[2].parse::<u32>() == Ok(target_gid) || v[3].split(',').any(|u| u == "usbssh"))
        }) {
            return Err("usbssh must not be a sudoer".into());
        }
        let store = usb_auth::system_store()?;
        {
            let _lock = store.lock("usb.lock")?;
            let binding = Binding::load(&store)?;
            let policy = usb_auth::Policy::load(&store)?;
            let registration = binding.registration(&policy)?;
            if !usb_auth::verify(&usb_auth::linux::LinuxProvider, registration, user, "sshd")
                .success
            {
                return Err("SSH apply/confirm requires the valid test token to be present".into());
            }
        }
        if std::env::current_exe()? != Path::new(LEGACY_CLI) {
            return Err(format!("SSH apply requires installed trusted {LEGACY_CLI}").into());
        }
        let cli = read_root(LEGACY_CLI, false, 64 * 1024 * 1024)?;
        let helper = read_root(LEGACY_USB_HELPER, false, 64 * 1024 * 1024)?;
        if hash(&cli) != hash(&helper) {
            return Err("CLI/helper build mismatch; SSH gate mode must exist in both".into());
        }
        run("/usr/sbin/sshd", &args(&["-t"]))?;
        let effective = String::from_utf8(run(
            "/usr/sbin/sshd",
            &args(&[
                "-T",
                "-C",
                "user=usbssh,host=localhost,addr=127.0.0.1,laddr=127.0.0.1,lport=22",
            ]),
        )?)?;
        if !effective.lines().any(|l| l == "usepam yes")
            || !effective.lines().any(|l| l == "pubkeyauthentication yes")
        {
            return Err("scoped SSH key/PAM flow is not enabled".into());
        }
        recovery_probe()?;
        Ok(())
    }
    fn authenticate(&self, _: &str) -> Result<(), Error> {
        run("/usr/sbin/sshd", &args(&["-t"]))?;
        recovery_probe()
    }
}
#[cfg(not(test))]
fn unit(id: &str) -> Result<String, Error> {
    if !super::engine::valid_id(id) {
        return Err("invalid timer transaction ID".into());
    }
    Ok(format!("pam-manager-rollback-{id}"))
}
pub fn arm(id: &str, seconds: u64) -> Result<(), Error> {
    #[cfg(test)]
    {
        let _ = (id, seconds);
        Ok(())
    }
    #[cfg(not(test))]
    {
        if !(5..=120).contains(&seconds) {
            return Err("invalid confirmation duration".into());
        }
        let a = vec![
            format!("--unit={}", unit(id)?),
            format!("--on-active={seconds}s"),
            "--timer-property=AccuracySec=1s".into(),
            "--property=Type=oneshot".into(),
            "--property=User=root".into(),
            "--property=NoNewPrivileges=yes".into(),
            "--property=Restart=on-failure".into(),
            "--property=RestartSec=2s".into(),
            crate::paths::CLI_PATH.into(),
            "--lang".into(),
            "en".into(),
            "pam".into(),
            "expire".into(),
            id.into(),
        ];
        run("/usr/bin/systemd-run", &a)?;
        Ok(())
    }
}
pub fn disarm(id: &str) -> Result<(), Error> {
    #[cfg(test)]
    {
        let _ = id;
        Ok(())
    }
    #[cfg(not(test))]
    {
        let _ = run(
            "/usr/bin/systemctl",
            &["stop".into(), format!("{}.timer", unit(id)?)],
        );
        Ok(())
    }
}
