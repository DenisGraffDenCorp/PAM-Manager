//! Root-only, absolute subprocesses; systemd timer is armed BEFORE the PAM rename.
use super::{
    engine::{trusted_executable, verify_pam_exec_module, verify_pam_module, Validator},
    filesystem::Directory,
    hash,
};
use crate::{
    paths::{LEGACY_CLI, LEGACY_USB_HELPER},
    state::Error,
    usb_auth::{self, ssh_gate::Binding},
};
use std::{ffi::OsString, path::Path, time::Duration};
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
            LEGACY_CLI.into(),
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
