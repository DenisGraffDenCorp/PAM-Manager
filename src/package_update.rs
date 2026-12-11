//! Native update planning and installation for the published package channel.
use crate::actions::{privileged_process, privileged_process_limit};
use crate::update::{install_source, trusted_system_command, InstallSource};
use std::ffi::OsString;
use std::fmt;
use std::io::{IsTerminal, Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const BASE: &str = "https://denisgraffdencorp.github.io/PAM-Manager";
const APT_SOURCE: &str = "/etc/apt/sources.list.d/pam-manager.sources";
const APT: &str = "/usr/bin/apt-get";
const APT_CACHE: &str = "/usr/bin/apt-cache";
const PACMAN: &str = "/usr/bin/pacman";
const SUDO: &str = "/usr/bin/sudo";
const PACKAGE: &str = "pam-manager";
pub const GUI_EXECUTABLE: &str = "/usr/bin/pam-manager-gui";
pub const NO_GRAPHICAL_DISPLAY: i32 = 78;
const UPDATE_HELPER: &str = "/usr/lib/pam-manager/pam-manager-update";
const PKEXEC: &str = "/usr/bin/pkexec";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageUpdate {
    source: InstallSource,
    installed: String,
    pub available: Option<String>,
    target: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageError {
    Unsupported(InstallSource),
    Tool(&'static str),
    Source,
    Network,
    Trust,
    Locked,
    Authorization,
    Cancelled,
    SshRule,
    CandidateChanged,
    Failed,
    Verification,
    Unchanged,
}

impl fmt::Display for PackageError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{self:?}")
    }
}

fn args(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

fn require_tool(program: &'static str) -> Result<(), PackageError> {
    if !trusted_system_command(program) {
        return Err(PackageError::Tool(program));
    }
    Ok(())
}

fn diagnosis(text: &str) -> Option<PackageError> {
    let line = text.to_ascii_lowercase();
    let matches = |needles: &[&str]| needles.iter().any(|needle| line.contains(needle));
    if matches(&[
        "restore the original sshd",
        "restore pam configurations",
        "unfinished ssh transaction",
    ]) {
        Some(PackageError::SshRule)
    } else if matches(&[
        "unable to lock",
        "could not get lock",
        "failed to lock",
        "database is locked",
        "locked by another process",
        "unable to lock database",
        "could not lock",
    ]) {
        Some(PackageError::Locked)
    } else if matches(&[
        "signature",
        "not signed",
        "no_pubkey",
        "not valid yet",
        "is expired",
        "unknown trust",
        "not authenticated",
        "certificate verification",
        "checksum",
        "hash sum mismatch",
        "keyring",
        "signing key",
    ]) {
        Some(PackageError::Trust)
    } else if matches(&[
        "could not resolve",
        "could not connect",
        "couldn't connect",
        "couldn't resolve",
        "temporary failure resolving",
        "failed retrieving file",
        "connection timed out",
        "network is unreachable",
        "connection refused",
        "failed to fetch",
    ]) {
        Some(PackageError::Network)
    } else if line.starts_with("sudo:")
        || matches(&[
            "not in the sudoers",
            "not allowed to execute",
            "a password is required",
            "incorrect password",
        ])
    {
        Some(PackageError::Authorization)
    } else if matches(&[
        "target not found",
        "was not found",
        "version not found",
        "no installation candidate",
    ]) {
        Some(PackageError::CandidateChanged)
    } else {
        None
    }
}

fn query(
    program: &'static str,
    arguments: &[OsString],
    seconds: u64,
    limit: usize,
    fallback: PackageError,
) -> Result<Vec<u8>, PackageError> {
    require_tool(program)?;
    let result = privileged_process_limit(program, arguments, Duration::from_secs(seconds), limit)
        .map_err(|_| fallback)?;
    if !result.success {
        let diagnostic = format!(
            "{}\n{}",
            String::from_utf8_lossy(&result.stdout),
            String::from_utf8_lossy(&result.stderr)
        );
        return Err(diagnosis(&diagnostic).unwrap_or(fallback));
    }
    Ok(result.stdout)
}

fn installed_version(source: InstallSource) -> Result<String, PackageError> {
    let (program, flags) = match source {
        InstallSource::Dpkg => (
            "/usr/bin/dpkg-query",
            args(&["-W", "-f=${db:Status-Status}\t${Version}\n", PACKAGE]),
        ),
        InstallSource::Pacman => (PACMAN, args(&["-Q", "--", PACKAGE])),
        other => return Err(PackageError::Unsupported(other)),
    };
    let raw = query(program, &flags, 5, 4096, PackageError::Verification)?;
    let text = std::str::from_utf8(&raw).map_err(|_| PackageError::Verification)?;
    let version = text.trim_end().strip_prefix(match source {
        InstallSource::Dpkg => "installed\t",
        _ => "pam-manager ",
    });
    version
        .filter(|s| valid_version_arg(s))
        .map(str::to_owned)
        .ok_or(PackageError::Verification)
}

fn valid_version_arg(value: &str) -> bool {
    value.len() <= 96
        && value.as_bytes().first().is_some_and(u8::is_ascii_digit)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".+~:_-".contains(&byte))
}

fn published_package(version: &str, source: InstallSource) -> bool {
    let Some(core) = version.strip_suffix("-1") else {
        return false;
    };
    let marker = if source == InstallSource::Dpkg {
        "~rc"
    } else {
        "rc"
    };
    let numeric = |s: &str| !s.is_empty() && s.bytes().all(|byte| byte.is_ascii_digit());
    let core = match core.split_once(marker) {
        Some((base, rc)) if numeric(rc) && env!("CARGO_PKG_VERSION").contains("-rc.") => base,
        Some(_) => return false,
        None => core,
    };
    core.split('.').count() == 3 && core.split('.').all(numeric)
}

fn newer(source: InstallSource, installed: &str, offered: &str) -> Result<bool, PackageError> {
    let (program, flags) = match source {
        InstallSource::Dpkg => (
            "/usr/bin/dpkg",
            args(&["--compare-versions", installed, "lt", offered]),
        ),
        _ => ("/usr/bin/vercmp", args(&[offered, installed])),
    };
    require_tool(program)?;
    let output = privileged_process(program, &flags, Duration::from_secs(5))
        .map_err(|_| PackageError::Verification)?;
    if source == InstallSource::Dpkg {
        if !output.stderr.is_empty() {
            return Err(PackageError::Verification);
        }
        return Ok(output.success);
    }
    match (output.success, output.stdout.as_slice()) {
        (true, b"1\n") => Ok(true),
        (true, b"0\n" | b"-1\n") => Ok(false),
        _ => Err(PackageError::Verification),
    }
}

// Scratch files are for discovery only. No path from here is passed to sudo.
struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Result<Self, PackageError> {
        let id = crate::policy::filesystem::random_id().map_err(|_| PackageError::Failed)?;
        let path = Path::new("/tmp").join(format!("pam-manager-update-{id}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| PackageError::Failed)?;
        Ok(Self(path))
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn apt_source_matches(contents: &str) -> bool {
    let mut fields: Vec<&str> = contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    fields.sort_unstable();
    fields
        == [
            "Architectures: amd64",
            "Components: main",
            "Signed-By: /etc/apt/keyrings/pam-manager.asc",
            "Suites: preview",
            "Types: deb",
            "URIs: https://denisgraffdencorp.github.io/PAM-Manager/apt",
        ]
}

fn ensure_apt_source() -> Result<(), PackageError> {
    use std::os::unix::fs::MetadataExt;
    let path = Path::new(APT_SOURCE);
    for path in [path, Path::new("/etc/apt/keyrings/pam-manager.asc")] {
        if !std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.len() <= 16384)
        {
            return Err(PackageError::Source);
        }
    }
    if !std::fs::read_to_string(path).is_ok_and(|contents| apt_source_matches(&contents)) {
        return Err(PackageError::Source);
    }
    Ok(())
}

fn apt_options() -> Vec<OsString> {
    args(&[
        "-o",
        "Dir::Etc::sourcelist=/etc/apt/sources.list.d/pam-manager.sources",
        "-o",
        "Dir::Etc::sourceparts=-",
        "-o",
        "Acquire::AllowInsecureRepositories=false",
        "-o",
        "Acquire::AllowDowngradeToInsecureRepositories=false",
        "-o",
        "Acquire::Check-Date=true",
        "-o",
        "Acquire::Check-Valid-Until=true",
        "-o",
        "APT::Get::AllowUnauthenticated=false",
        "-o",
        "Acquire::Retries=0",
        "-o",
        "Acquire::https::Timeout=15",
        "-o",
        "Acquire::https::Verify-Peer=true",
        "-o",
        "Acquire::https::Verify-Host=true",
    ])
}

fn apt_refresh(mut options: Vec<OsString>) -> Vec<OsString> {
    options.extend(args(&[
        "-o",
        "APT::Update::Error-Mode=any",
        "-o",
        "APT::Get::List-Cleanup=false",
        "update",
    ]));
    options
}

fn apt_candidate() -> Result<Option<String>, PackageError> {
    ensure_apt_source()?;
    let scratch = Scratch::new()?;
    let lists = scratch.0.join("lists");
    std::fs::create_dir(&lists).map_err(|_| PackageError::Failed)?;
    let mut options = apt_options();
    options.extend(args(&[
        "-o",
        &format!("Dir::State::lists={}", lists.display()),
        "-o",
        "Dir::Cache::pkgcache=",
        "-o",
        "Dir::Cache::srcpkgcache=",
        // A read-only check must not run the system APT update hooks. The
        // standalone APT config below clears them before reading the index.
    ]));
    let config = scratch.0.join("discovery.conf");
    std::fs::write(&config, "#clear APT::Update::Pre-Invoke;\n#clear APT::Update::Post-Invoke;\n#clear APT::Update::Post-Invoke-Success;\n")
        .map_err(|_| PackageError::Failed)?;
    options.extend(args(&["-c", config.to_str().ok_or(PackageError::Failed)?]));
    query(
        APT,
        &apt_refresh(options.clone()),
        35,
        32768,
        PackageError::Network,
    )?;
    options.extend(args(&["policy", PACKAGE]));
    let output = query(APT_CACHE, &options, 5, 32768, PackageError::Verification)?;
    let text = std::str::from_utf8(&output).map_err(|_| PackageError::Verification)?;
    let index = format!("{BASE}/apt");
    // Match the index entry rather than the installed version under /var/lib/dpkg.
    Ok(text
        .lines()
        .scan(None, |version, line| {
            let line = line.trim();
            let words: Vec<_> = line.trim_start_matches("*** ").split_whitespace().collect();
            if let [value, priority] = words.as_slice() {
                if valid_version_arg(value) && priority.parse::<i32>().is_ok() {
                    *version = Some(*value);
                }
            }
            Some(words.get(1).filter(|uri| **uri == index).and(*version))
        })
        .flatten()
        .next()
        .map(str::to_owned))
}

fn ensure_arch_source() -> Result<(), PackageError> {
    const CONFIG: &str = "/usr/bin/pacman-conf";
    let server = query(
        CONFIG,
        &args(&["--repo", PACKAGE, "Server"]),
        5,
        4096,
        PackageError::Source,
    )?;
    if server != format!("{BASE}/arch/x86_64\n").as_bytes() {
        return Err(PackageError::Source);
    }
    let level = query(
        CONFIG,
        &args(&["--repo", PACKAGE, "SigLevel"]),
        5,
        4096,
        PackageError::Source,
    )?;
    let level = String::from_utf8_lossy(&level);
    let mut policy: Vec<_> = level.split_whitespace().collect();
    policy.sort_unstable();
    if policy
        != [
            "DatabaseRequired",
            "DatabaseTrustedOnly",
            "PackageRequired",
            "PackageTrustedOnly",
        ]
    {
        return Err(PackageError::Trust);
    }
    Ok(())
}

fn arch_candidate() -> Result<Option<String>, PackageError> {
    ensure_arch_source()?;
    let scratch = Scratch::new()?;
    let path = |name| scratch.0.join(name);
    let at = |name| format!("{}/{}", scratch.0.display(), name);
    let url = format!("{BASE}/arch/x86_64");
    for name in ["pam-manager.db", "pam-manager.db.sig"] {
        let bytes = query(
            "/usr/bin/curl",
            &args(&[
                "--disable",
                "--silent",
                "--show-error",
                "--fail",
                "--proto",
                "=https",
                "--connect-timeout",
                "6",
                "--max-time",
                "15",
                "--max-filesize",
                "1048576",
                "--",
                &format!("{url}/{name}"),
            ]),
            17,
            1048576,
            PackageError::Network,
        )?;
        std::fs::write(path(name), bytes).map_err(|_| PackageError::Failed)?;
    }
    std::fs::write(
        path("arch.asc"),
        include_bytes!("../packaging/keys/arch.asc"),
    )
    .map_err(|_| PackageError::Failed)?;
    let home = scratch.0.to_str().ok_or(PackageError::Failed)?;
    query(
        "/usr/bin/gpg",
        &args(&[
            "--no-options",
            "--batch",
            "--homedir",
            home,
            "--output",
            &at("arch.gpg"),
            "--dearmor",
            &at("arch.asc"),
        ]),
        5,
        4096,
        PackageError::Trust,
    )?;
    query(
        "/usr/bin/gpgv",
        &args(&[
            "--homedir",
            home,
            "--keyring",
            &at("arch.gpg"),
            &at("pam-manager.db.sig"),
            &at("pam-manager.db"),
        ]),
        5,
        4096,
        PackageError::Trust,
    )?;
    let bytes = query(
        "/usr/bin/bsdtar",
        &args(&[
            "-xOf",
            &at("pam-manager.db"),
            "--include",
            "pam-manager-[0-9]*/desc",
        ]),
        5,
        32768,
        PackageError::Verification,
    )?;
    let text = std::str::from_utf8(&bytes).map_err(|_| PackageError::Verification)?;
    let mut version = text.lines().peekable();
    if !text.contains("%NAME%\npam-manager\n") {
        return Err(PackageError::Verification);
    }
    let found = version
        .find(|line| *line == "%VERSION%")
        .and_then(|_| version.next());
    found
        .filter(|value| valid_version_arg(value))
        .map(|v| Some(v.to_owned()))
        .ok_or(PackageError::Verification)
}

pub fn current_source() -> Result<InstallSource, PackageError> {
    let path = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|_| PackageError::Verification)?;
    let source = install_source(&path);
    if matches!(source, InstallSource::Dpkg | InstallSource::Pacman) {
        require_tool(crate::paths::PACKAGED_CLI)?;
    }
    Ok(source)
}

fn packaged_source() -> Result<InstallSource, PackageError> {
    let cli = crate::paths::PACKAGED_CLI;
    require_tool(cli)?;
    match install_source(Path::new(cli)) {
        source @ (InstallSource::Dpkg | InstallSource::Pacman) => Ok(source),
        source => Err(PackageError::Unsupported(source)),
    }
}

pub fn graphical_source() -> Result<InstallSource, PackageError> {
    if std::env::current_exe().ok().as_deref() != Some(Path::new(GUI_EXECUTABLE)) {
        return Err(PackageError::Unsupported(InstallSource::Unmanaged));
    }
    require_tool(GUI_EXECUTABLE)?;
    packaged_source()
}

pub fn repository(source: InstallSource) -> Option<&'static str> {
    match source {
        InstallSource::Dpkg => Some("https://denisgraffdencorp.github.io/PAM-Manager/apt"),
        InstallSource::Pacman => {
            Some("https://denisgraffdencorp.github.io/PAM-Manager/arch/x86_64")
        }
        _ => None,
    }
}

pub fn package_version(source: InstallSource) -> Result<String, PackageError> {
    installed_version(source)
}

pub fn check(source: InstallSource) -> Result<PackageUpdate, PackageError> {
    let installed = installed_version(source)?;
    let available = match source {
        InstallSource::Dpkg => apt_candidate()?,
        InstallSource::Pacman => arch_candidate()?,
        other => return Err(PackageError::Unsupported(other)),
    };
    let mut target = None;
    if let Some(version) = &available {
        if published_package(version, source) && newer(source, &installed, version)? {
            target = Some(version.clone());
        }
    }
    Ok(PackageUpdate {
        source,
        installed,
        available,
        target,
    })
}

impl PackageUpdate {
    pub fn can_install(&self) -> bool {
        self.target.is_some()
    }

    pub fn install(&self) -> Result<String, PackageError> {
        if current_source()? != self.source {
            return Err(PackageError::CandidateChanged);
        }
        self.install_native(false)
    }

    pub fn install_graphical(&self) -> Result<String, PackageError> {
        let target = self.target.as_ref().ok_or(PackageError::CandidateChanged)?;
        if rustix::process::geteuid().is_root() || graphical_source()? != self.source {
            return Err(PackageError::Authorization);
        }
        require_tool(PKEXEC)?;
        require_tool(UPDATE_HELPER)?;
        let status = Command::new(PKEXEC)
            .args([
                "--disable-internal-agent",
                UPDATE_HELPER,
                &self.installed,
                target,
            ])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| PackageError::Authorization)?;
        match status.code() {
            Some(0) => {}
            Some(126) => return Err(PackageError::Cancelled),
            Some(127) => return Err(PackageError::Authorization),
            Some(code) => return Err(helper_error(code)),
            None => return Err(PackageError::Failed),
        }
        let installed = installed_version(self.source)?;
        verify_result(&self.installed, target, &installed)?;
        Ok(installed)
    }

    fn install_native(&self, graphical: bool) -> Result<String, PackageError> {
        let target = self.target.as_ref().ok_or(PackageError::CandidateChanged)?;
        if installed_version(self.source)? != self.installed {
            return Err(PackageError::CandidateChanged);
        }
        // Native package hooks remain authoritative, including races after this check.
        let sshd = std::fs::read_to_string("/etc/pam.d/sshd");
        if sshd.is_ok_and(|text| {
            text.contains(crate::policy::ssh_block::BEGIN)
                || text.contains(crate::paths::PACKAGED_USB_HELPER)
        }) {
            return Err(PackageError::SshRule);
        }
        match self.source {
            InstallSource::Dpkg => {
                ensure_apt_source()?;
                authorized(APT, &apt_refresh(apt_options()), graphical)?;
                let mut options = apt_options();
                options.extend(args(&[
                    "--only-upgrade",
                    "--no-remove",
                    "--assume-yes",
                    "--no-allow-downgrades",
                    "--no-allow-change-held-packages",
                    "--no-install-recommends",
                    "install",
                    &format!("{PACKAGE}={target}"),
                ]));
                authorized(APT, &options, graphical)?;
            }
            InstallSource::Pacman => {
                ensure_arch_source()?;
                let mut options = args(&["-Syu", "--needed"]);
                if graphical {
                    options.push("--noconfirm".into());
                }
                options.extend(args(&["--", &format!("{PACKAGE}/{PACKAGE}={target}")]));
                authorized(PACMAN, &options, graphical)?;
            }
            other => return Err(PackageError::Unsupported(other)),
        }
        let installed = installed_version(self.source)?;
        verify_result(&self.installed, target, &installed)?;
        Ok(installed)
    }
}

/// Entry point used only by the installed polkit executable. The two versions
/// confirm the user's preview. The helper resolves the signed candidate again.
pub fn privileged_graphical_update(arguments: &[String]) -> u8 {
    let result = (|| {
        if !rustix::process::geteuid().is_root()
            || std::env::current_exe().ok().as_deref() != Some(Path::new(UPDATE_HELPER))
        {
            return Err(PackageError::Authorization);
        }
        let [before, target] = arguments else {
            return Err(PackageError::CandidateChanged);
        };
        let source = packaged_source()?;
        if !valid_version_arg(before)
            || !valid_version_arg(target)
            || !published_package(target, source)
        {
            return Err(PackageError::CandidateChanged);
        }
        let plan = check(source)?;
        if &plan.installed != before || plan.target.as_ref() != Some(target) {
            return Err(PackageError::CandidateChanged);
        }
        plan.install_native(true)
    })();
    result.map_or_else(helper_status, |_| 0)
}

const HELPER_ERRORS: &[PackageError] = &[
    PackageError::Source,
    PackageError::Network,
    PackageError::Trust,
    PackageError::Locked,
    PackageError::Authorization,
    PackageError::SshRule,
    PackageError::CandidateChanged,
    PackageError::Failed,
    PackageError::Verification,
    PackageError::Unchanged,
];

fn helper_status(error: PackageError) -> u8 {
    20 + HELPER_ERRORS
        .iter()
        .position(|value| *value == error)
        .unwrap_or(7) as u8
}

fn helper_error(code: i32) -> PackageError {
    code.checked_sub(20)
        .and_then(|index| usize::try_from(index).ok())
        .and_then(|index| HELPER_ERRORS.get(index))
        .copied()
        .unwrap_or(PackageError::Failed)
}

fn verify_result(before: &str, target: &str, after: &str) -> Result<(), PackageError> {
    if after == before {
        Err(PackageError::Unchanged)
    } else if after != target {
        Err(PackageError::Verification)
    } else {
        Ok(())
    }
}

fn authorized(
    program: &'static str,
    arguments: &[OsString],
    graphical: bool,
) -> Result<(), PackageError> {
    require_tool(program)?;
    if !graphical && !std::io::stdin().is_terminal() {
        return Err(PackageError::Authorization);
    }
    let mut command = if rustix::process::geteuid().is_root() {
        Command::new(program)
    } else {
        require_tool(SUDO)?;
        let mut sudo = Command::new(SUDO);
        sudo.args(["--", program]);
        sudo
    };
    if graphical {
        command.stdin(Stdio::null()).stdout(Stdio::null());
    }
    let mut child = command
        .args(arguments)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("TERM", "dumb")
        .envs(graphical.then_some(("DEBIAN_FRONTEND", "noninteractive")))
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| PackageError::Failed)?;
    let mut diagnostic = None;
    if let Some(mut stderr) = child.stderr.take() {
        let mut terminal = std::io::stderr().lock();
        let mut chunk = [0; 4096];
        let mut line = Vec::new();
        // Pacman and sudo can prompt on stderr without a newline.
        while let Ok(count @ 1..) = stderr.read(&mut chunk) {
            if !graphical {
                let _ = terminal.write_all(&chunk[..count]);
                let _ = terminal.flush();
            }
            for byte in &chunk[..count] {
                if *byte == b'\n' {
                    diagnostic = diagnosis(&String::from_utf8_lossy(&line)).or(diagnostic);
                    line.clear();
                } else if line.len() < 4096 {
                    line.push(*byte);
                }
            }
        }
        diagnostic = diagnosis(&String::from_utf8_lossy(&line)).or(diagnostic);
    }
    if child.wait().map_err(|_| PackageError::Failed)?.success() {
        Ok(())
    } else {
        Err(diagnostic.unwrap_or(PackageError::Failed))
    }
}

pub fn message(tr: crate::locale::Translator, error: PackageError) -> String {
    let message = match error {
        PackageError::Unsupported(_) => tr.choose("Установка из меню доступна для системного пакета APT или Pacman.", "Installation from the menu requires an APT or Pacman system package."),
        PackageError::Tool(tool) => return format!("{}: {tool}", tr.choose("Системная утилита отсутствует или не прошла проверку", "System tool is missing or failed its trust check")),
        PackageError::Source => tr.choose("Подключите официальный подписанный репозиторий PAM Manager по инструкции проекта.", "Connect the official signed PAM Manager repository using the project instructions."),
        PackageError::Network => tr.choose("Репозиторий недоступен. Проверьте подключение и повторите проверку.", "The repository is unreachable. Check your connection and try again."),
        PackageError::Trust => tr.choose("Проверка подписи или срока действия не прошла. Проверьте часы, ключ и состояние репозитория. Сохраните проверку подписей включённой.", "Signature or expiry verification failed. Check the clock, key and repository status. Keep signature verification enabled."),
        PackageError::Locked => tr.choose("Менеджер пакетов занят. Дождитесь окончания другой операции и повторите проверку.", "The package manager is busy. Wait for the other operation and try again."),
        PackageError::Authorization => tr.choose("Система не предоставила права администратора.", "Administrator authorization failed."),
        PackageError::Cancelled => tr.choose("Авторизация отменена.", "Authorization was cancelled."),
        PackageError::SshRule => tr.choose("Замена пакета заблокирована USB-правилом. Восстановите исходную конфигурацию из независимой локальной консоли и повторите обновление.", "A USB rule blocked package replacement. Restore the original configuration from an independent local console and retry."),
        PackageError::CandidateChanged => tr.choose("Установленный пакет или доступная версия изменились. Проверьте обновления заново.", "The installed package or available version changed. Check for updates again."),
        PackageError::Failed => tr.choose("Операция пакетного менеджера не завершилась. Устраните причину из его сообщения и повторите проверку.", "The package operation failed. Resolve the package manager's reported error and check again."),
        PackageError::Verification => tr.choose("Не удалось подтвердить ожидаемую версию пакета.", "Could not verify the expected package version."),
        PackageError::Unchanged => tr.choose("Менеджер пакетов завершился успешно, но установленная версия не изменилась.", "The package manager reported success, but the installed version did not change."),
    };
    message.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn successful_native_command_must_install_the_exact_new_version() {
        assert_eq!(verify_result("1", "2", "1"), Err(PackageError::Unchanged));
        assert_eq!(
            verify_result("1", "2", "3"),
            Err(PackageError::Verification)
        );
        assert_eq!(verify_result("1", "2", "2"), Ok(()));
    }

    #[test]
    fn production_package_versions_exclude_develop_artifacts_and_untrusted_arguments() {
        for source in [InstallSource::Dpkg, InstallSource::Pacman] {
            assert!(published_package("1.2.3-1", source));
            assert!(!published_package("0.3.0~rc4~develop.4.1-1", source));
            assert!(!published_package("0.3.0rc4.develop.4.1-1", source));
        }
        assert!(!valid_version_arg("--config=x"));
        assert!(!valid_version_arg("1.2.3\npacman"));
    }

    #[test]
    fn apt_connection_requires_the_scoped_source_and_rejects_trust_overrides() {
        let source = "Types: deb\nURIs: https://denisgraffdencorp.github.io/PAM-Manager/apt\nSuites: preview\nComponents: main\nArchitectures: amd64\nSigned-By: /etc/apt/keyrings/pam-manager.asc\n";
        assert!(apt_source_matches(source));
        assert!(!apt_source_matches(&format!("{source}Trusted: yes\n")));
        assert!(!apt_source_matches(&source.replace("https:", "http:")));
    }

    #[test]
    fn maps_native_failures_to_actionable_categories() {
        for (text, error) in [
            ("E: Could not get lock /var/lib/dpkg/lock-frontend", PackageError::Locked),
            ("error: database 'pam-manager' is not valid (invalid or corrupted database (PGP signature))", PackageError::Trust),
            ("Temporary failure resolving 'denisgraffdencorp.github.io'", PackageError::Network),
            ("sudo: a password is required", PackageError::Authorization),
            ("Restore the original sshd PAM rule before changing the PAM Manager package.", PackageError::SshRule),
            ("error: target not found: pam-manager/pam-manager=0.3.0rc4-1", PackageError::CandidateChanged),
        ] { assert_eq!(diagnosis(text), Some(error)); }
    }
}
