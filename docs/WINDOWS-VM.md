# Windows development / VirtualBox integration checks

Canonical checkout: `%USERPROFILE%\Desktop\PAM-Manager`.
Edit all code on Windows. Linux in VirtualBox is the authoritative build/runtime
environment; `src/lib.rs` intentionally rejects Windows builds.

Current test VM: `PAM-Manager-Test`, Debian 13.7 amd64 server, 2 CPUs,
4096 MiB RAM, 30 GiB dynamic VDI, NAT, no desktop/Guest Additions.
SSH forwards **127.0.0.1:2222** to guest port 22. User: `pamtest`.
Separate key: `%USERPROFILE%\.ssh\pam-manager-test`.
Host-key file: `%USERPROFILE%\.ssh\pam-manager-test-known-hosts`.
The Windows SSH config defines alias `pam-manager-test` with strict host checking.

```powershell
ssh pam-manager-test
ssh -i "$env:USERPROFILE\.ssh\pam-manager-test" -p 2222 pamtest@127.0.0.1
& "$env:USERPROFILE\Desktop\PAM-Manager\scripts\vm\Sync-Project.ps1"
& "$env:USERPROFILE\Desktop\PAM-Manager\scripts\vm\Invoke-Checks.ps1"
```

`Sync-Project.ps1` archives the current working tree, including uncommitted/new
source files, excluding `.git` and `target`. It uploads a release directory and
atomically changes `/home/pamtest/pam-manager-build/current`. Old source releases
are retained for inspection. They contain no Git repository and are never edited.
Cargo artifacts remain in `/home/pamtest/pam-manager-build/target`.
Extraction uses receipt-time mtimes so differing host/guest clocks cannot make
Cargo reuse an old build after newer Windows changes.

`Invoke-Checks.ps1` syncs and checks formatting, locked dependencies, build,
all-target tests, strict clippy, and installer shell checks. No sudo is used.
Rustfmt for development can run in Linux on stdin and return formatted bytes to
the Windows file; do not format a second editable source tree in the VM.
`.gitattributes` preserves LF endings for shell scripts copied from Windows.

Inside VM:

```sh
. ~/.cargo/env
export CARGO_TARGET_DIR=/home/pamtest/pam-manager-build/target
cd /home/pamtest/pam-manager-build/current
cargo install --path . --locked
pam-manager events --service sudo --since '-1h'
pam-manager events --service sshd --user pamtest --json
```

`pam-manager` is installed in `/home/pamtest/.cargo/bin`. For a full-system event
view use an explicitly authorized command with that full path; sudo's default
secure PATH does not include the user's Cargo bin directory. Ordinary users see
only accessible journal records and a partial-access warning when applicable.

## Recovery snapshot

`clean-pam-test` was taken with the VM powered off after Linux, SSH, sudo,
network, Rust, dependencies, source transfer, and baseline were verified. UUID:
`068cb5fe-1c38-4d54-97b0-56af3f900114`. It precedes the Events implementation.
Restoring it discards subsequent **VM** state; Windows source remains canonical.
After restoring, start the VM and sync/build the Windows tree again.

```powershell
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' snapshot PAM-Manager-Test list
# Restore only when the current VM state should be discarded, with VM powered off:
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' snapshot PAM-Manager-Test restore clean-pam-test
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' startvm PAM-Manager-Test --type headless
```

The SATA controller must keep `portcount=1`. Initially 30 default SATA ports caused
long detection delays and a root-device timeout at boot. Linux loaded reliably
after limiting the controller to the one disk. Windows Hyper-V remains enabled;
VirtualBox uses its NEM backend. Firmware/Windows virtualization settings were
not changed.

Setup evidence and protected VM password files are outside the repository:
`%USERPROFILE%\Documents\PAM-Manager-Test-Setup`. No private keys/passwords are
stored in Git. Do not change `/etc/pam.d`, `/etc/pam.conf`, or sudoers as part of
these read-only event checks.
