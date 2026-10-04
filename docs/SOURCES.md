# Реестр источников PAM Manager v0.2

Этот файл перечисляет статические первичные источники, на которых основаны
встроенные пояснения. PAM Manager не обращается к сети во время анализа.
Короткий текст в UI является пересказом, а не цитатой. Если назначение не
подтверждено источником, metadata явно содержит `Unverified`. Основной UI
показывает для такого краткого описания `—`; provenance остаётся доступным коду,
tests и документации.

## Source registry

| ID / project | What it supports | Authoritative reference |
|---|---|---|
| Linux-PAM configuration | management groups, controls, `@include`, leading `-`, fallback `other` | [pam.conf syntax](https://github.com/linux-pam/linux-pam/blob/master/doc/man/pam.conf-syntax.xml) |
| Linux-PAM modules | purpose of modules shipped by Linux-PAM | [upstream modules and manuals](https://github.com/linux-pam/linux-pam/tree/master/modules) |
| shadow | meaning and defaults of UID ranges in `login.defs` | [login.defs(5)](https://man7.org/linux/man-pages/man5/login.defs.5.html) |
| util-linux login | selection of `login` and `remote` (`login -h`) service names | [login.c](https://github.com/util-linux/util-linux/blob/master/login-utils/login.c) |
| util-linux su/runuser | selection of `su`, `su-l`, `runuser`, `runuser-l` | [su-common.c](https://github.com/util-linux/util-linux/blob/master/login-utils/su-common.c) |
| util-linux lastlog2 | purpose of `pam_lastlog2.so` | [pam_lastlog2](https://github.com/util-linux/util-linux/tree/master/pam_lastlog2) |
| systemd | purpose of `pam_systemd.so` | [pam_systemd(8)](https://www.freedesktop.org/software/systemd/man/latest/pam_systemd.html) |
| systemd journal | structured journal fields, logger UID, realtime timestamps, JSON output and journal access | [journal fields](https://manpages.debian.org/trixie/systemd/systemd.journal-fields.7.en.html), [journalctl(1)](https://man7.org/linux/man-pages/man1/journalctl.1.html) |
| OpenSSH / Linux-PAM | explicit authentication and session message evidence used by events | [OpenSSH auth.c](https://github.com/openssh/openssh-portable/blob/master/auth.c), [pam_unix_sess.c](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_unix/pam_unix_sess.c) |
| systemd | purpose of `pam_systemd_home.so` | [pam_systemd_home(8)](https://www.freedesktop.org/software/systemd/man/latest/pam_systemd_home.html) |
| SDDM | `sddm`, `sddm-autologin`, `sddm-greeter` configurations | [upstream service templates](https://github.com/sddm/sddm/tree/develop/services) |
| OpenSSH | PAM service name used by sshd when PAM is enabled | [auth-pam.c](https://github.com/openssh/openssh-portable/blob/master/auth-pam.c) |
| sudo | default PAM service selection | [sudoers defaults source](https://github.com/sudo-project/sudo/blob/main/plugins/sudoers/defaults.c) |
| Arch Linux | files supplied by Arch `pambase` | [official package file list](https://archlinux.org/packages/core/any/pambase/files/) |
| Linux kernel | USB descriptor/sysfs attributes and host topology fields | [stable sysfs ABI](https://www.kernel.org/doc/html/latest/admin-guide/abi-stable.html) |
| Linux kernel | block layer and queue attributes | [block documentation](https://www.kernel.org/doc/html/latest/block/index.html) |
| systemd | meaning and read-only query interface for udev properties | [udevadm(8)](https://www.freedesktop.org/software/systemd/man/latest/udevadm.html) |
| systemd | construction of `/dev/disk/by-id`, `by-path`, `by-uuid` and related links | [60-persistent-storage.rules](https://github.com/systemd/systemd/blob/main/rules.d/60-persistent-storage.rules.in) |
| util-linux | filesystem/partition signature probing and output caveats | [blkid(8)](https://man7.org/linux/man-pages/man8/blkid.8.html) |
| util-linux | UUID/PARTUUID/LABEL addressing semantics | [mount(8)](https://man7.org/linux/man-pages/man8/mount.8.html) |
| USB-IF | USB class-code names | [Defined Class Codes](https://usb.org/defined-class-codes) |
| USB-IF | VID/PID, descriptors and string descriptor semantics | [USB specifications](https://www.usb.org/documents) |
| FIDO Alliance | authenticator model and protected key operations | [FIDO specifications](https://fidoalliance.org/specifications/) |
| NIST workshop paper | definition and evaluation concerns for PUFs | [PUF evaluation framework](https://csrc.nist.gov/csrc/media/events/workshop-on-cryptography-for-emerging-technologies/documents/abstracts/maiti_ceta_workshop_abstract_abhranil_maiti.pdf) |

## Module metadata audit

| Modules | Source | Confidence / scope |
|---|---|---|
| `pam_unix`, `pam_faillock`, `pam_env`, `pam_access`, `pam_limits`, `pam_nologin`, `pam_rootok`, `pam_permit`, `pam_deny`, `pam_succeed_if`, `pam_shells`, `pam_wheel`, `pam_time`, `pam_mkhomedir`, `pam_namespace`, `pam_keyinit`, `pam_loginuid` | Linux-PAM module manuals | verified, generic |
| `pam_systemd` | systemd `pam_systemd(8)` | verified, generic |
| `pam_systemd_home` | systemd `pam_systemd_home(8)` | verified, generic |
| `pam_lastlog2` | util-linux upstream | verified, generic |
| `pam_phone`, `pam_device` | доступные project sources проверены для access logic; внешнего authoritative description source нет | purpose metadata остаётся explicitly unverified |
| every other module | none registered | explicitly unverified; no inference from filename |

## Service metadata audit

| Service | Source | Confidence / scope |
|---|---|---|
| `login`, `remote` | util-linux `login.c` | verified, generic; `remote` is specifically the service selected in remote-host (`-h`) mode |
| `su`, `su-l`, `runuser`, `runuser-l` | util-linux `su-common.c` | verified, generic |
| `sddm`, `sddm-autologin`, `sddm-greeter` | SDDM service templates | verified, generic to SDDM |
| `sshd` | OpenSSH `auth-pam.c` | verified when PAM support/use is enabled |
| `sudo` | sudo upstream defaults | verified default; a build can override it |
| `other` | Linux-PAM configuration manual | verified fallback semantics |
| `system-auth`, `system-login`, `system-local-login`, `system-remote-login`, `system-services` | official Arch `pambase` file list plus locally parsed includes | verified as Arch package files only; Arch-specific |
| `newusers`, `vlock`, `hyprlock`, `chfn`, `chsh`, `passwd`, `remote` on non-util-linux implementations, and every unknown name | no sufficiently specific registered source | explicitly unverified unless covered by a row above |

The analyzer does not infer that a configuration file has been selected at
runtime. It reports that the file exists and parses its direct contents.

## Device interpretation audit

| Fact/interpretation | Source | Confidence / scope |
|---|---|---|
| USB descriptor attributes, bus/device number and topology | Linux USB sysfs ABI + USB specification | verified for attributes exposed by the running kernel/device |
| interface class names | USB-IF class codes | verified mapping; unknown codes stay unknown |
| block size, removable/read-only and queue sector values | Linux block sysfs | verified local kernel state when readable |
| `ID_*` properties and persistent symlink composition | systemd udev docs/rules | verified udev-derived data; not independent hardware proof |
| filesystem UUID/LABEL and partition IDs | util-linux `blkid`/`mount` docs | verified metadata when probing succeeds; non-root cache limitations apply |
| USB/storage serial and WWN as device-reported identifiers | USB descriptor + systemd storage rules | useful recognition signal; secrecy, uniqueness and anti-spoofing are not inferred |
| `/dev/sdX`, USB bus/device number | Linux kernel enumeration | ephemeral host identifiers |
| USB topology and `by-path` | Linux sysfs + systemd rules | host/port-dependent, not physical identity |
| hardware-backed challenge-response | FIDO specifications | cryptographic category only; never inferred from Mass Storage class |
| PUF | NIST research definition | capability must be documented for specific hardware; ordinary NAND/controller is not assumed to be a PUF |

Read-only collectors perform no network access. Explicit SSH notification Actions use configured network targets. URLs are static provenance
references, and UI wording is a concise paraphrase rather than copied text.


Live implementation references: [journalctl manual](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html)
(`--cursor`, `--after-cursor`, `--lines=+N`); verified additionally against Debian 13
installed `journalctl --help` and real cursor reads. [TOML crate](https://docs.rs/toml/latest/toml/)
provides strict typed parsing; [signal-hook](https://docs.rs/signal-hook/latest/signal_hook/)
provides safe signal flags; [rustix fs](https://docs.rs/rustix/latest/rustix/fs/index.html)
provides descriptor-relative NOFOLLOW filesystem operations. SSH target options
were verified with the VM's OpenSSH client and an authenticated loopback receiver.

USB factor references: [Linux-PAM pam_exec](https://github.com/linux-pam/linux-pam/blob/master/modules/pam_exec/pam_exec.8.xml),
[systemd native journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html),
[RustCrypto SHA-2](https://docs.rs/sha2/latest/sha2/),
[subtle constant-time comparison](https://docs.rs/subtle/latest/subtle/trait.ConstantTimeEq.html),
[getrandom](https://docs.rs/getrandom/latest/getrandom/). Installed pam_exec manual
and native journal records were checked on Debian VM. USB flash bearer-secret
authentication does not imply anti-cloning hardware support.
