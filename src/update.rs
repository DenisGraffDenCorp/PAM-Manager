//! Release discovery. Native package updates use the separate package updater.
use crate::actions::{privileged_process, privileged_process_limit};
use serde::Deserialize;
use std::cmp::Ordering;
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::Duration;

const REPOSITORY: &str = "https://github.com/DenisGraffDenCorp/PAM-Manager";
const RELEASES_API: &str =
    "https://api.github.com/repos/DenisGraffDenCorp/PAM-Manager/releases?per_page=20";
const RELEASE_RESPONSE_LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InstallSource {
    Pacman,
    Dpkg,
    Cargo,
    Unmanaged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateChannel {
    Stable,
    Preview,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Release {
    pub version: String,
    pub url: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateStatus {
    pub install_source: InstallSource,
    pub channel: UpdateChannel,
    pub current: String,
    pub latest: Option<Release>,
    pub update_available: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateError {
    MissingCommand(&'static str),
    RequestFailed,
    InvalidResponse,
    ExecutableUnavailable,
    InvalidCurrentVersion,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingCommand(command) => {
                write!(f, "required system command unavailable: {command}")
            }
            Self::RequestFailed => f.write_str("GitHub HTTPS request failed"),
            Self::InvalidResponse => f.write_str("invalid GitHub release response"),
            Self::ExecutableUnavailable => f.write_str("unable to identify the running executable"),
            Self::InvalidCurrentVersion => f.write_str("unsupported installed version format"),
        }
    }
}

impl std::error::Error for UpdateError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Version<'a> {
    core: [u64; 3],
    preview: Option<&'a str>,
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn canonical_number(s: &str) -> bool {
    digits(s) && (s.len() == 1 || !s.starts_with('0'))
}

impl<'a> Version<'a> {
    fn parse(s: &'a str) -> Option<Self> {
        // This release process accepts numeric triplets and SemVer prerelease
        // identifiers. The tag builder does not need build metadata or quoting.
        if s.len() > 96 {
            return None;
        }
        let (core, preview) = s
            .split_once('-')
            .map_or((s, None), |(core, pre)| (core, Some(pre)));
        let mut parts = core.split('.');
        let mut numbers = [0; 3];
        for number in &mut numbers {
            let part = parts.next()?;
            if !canonical_number(part) {
                return None;
            }
            *number = part.parse().ok()?;
        }
        if parts.next().is_some() {
            return None;
        }
        if preview.is_some_and(|pre| {
            pre.split('.').any(|part| {
                part.is_empty()
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    || (digits(part) && !canonical_number(part))
            })
        }) {
            return None;
        }
        Some(Self {
            core: numbers,
            preview,
        })
    }

    fn precedence(&self, other: &Self) -> Ordering {
        self.core
            .cmp(&other.core)
            .then_with(|| match (self.preview, other.preview) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(left), Some(right)) => compare_preview(left, right),
            })
    }
}

fn compare_preview(left: &str, right: &str) -> Ordering {
    let mut left = left.split('.');
    let mut right = right.split('.');
    loop {
        let part_order = match (left.next(), right.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(a), Some(b)) => match (digits(a), digits(b)) {
                (true, true) => a.len().cmp(&b.len()).then_with(|| a.cmp(b)),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => a.cmp(b),
            },
        };
        if part_order != Ordering::Equal {
            return part_order;
        }
    }
}

#[derive(Deserialize)]
struct GitHubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
}

fn release_status(
    current: &str,
    install_source: InstallSource,
    response: &[u8],
) -> Result<UpdateStatus, UpdateError> {
    let installed = Version::parse(current).ok_or(UpdateError::InvalidCurrentVersion)?;
    let channel = if installed.preview.is_some() {
        UpdateChannel::Preview
    } else {
        UpdateChannel::Stable
    };
    let releases: Vec<GitHubRelease> =
        serde_json::from_slice(response).map_err(|_| UpdateError::InvalidResponse)?;
    let latest = releases
        .iter()
        .filter_map(|release| {
            let tag = release.tag_name.as_str();
            let version_text = tag.strip_prefix('v')?;
            let version = Version::parse(version_text)?;
            if release.draft
                || release.prerelease != version.preview.is_some()
                || (release.prerelease && channel == UpdateChannel::Stable)
            {
                return None;
            }
            Some((version, version_text, tag))
        })
        .max_by(|(a, _, _), (b, _, _)| a.precedence(b));

    let update_available =
        latest.is_some_and(|(version, _, _)| version.precedence(&installed).is_gt());
    Ok(UpdateStatus {
        install_source,
        channel,
        current: current.to_owned(),
        latest: latest.map(|(_, version, tag)| Release {
            version: version.to_owned(),
            // No URL, description, or command from the response is used.
            url: format!("{REPOSITORY}/releases/tag/{tag}"),
        }),
        update_available,
    })
}

pub(crate) fn trusted_system_command(path: &str) -> bool {
    let path = Path::new(path);
    std::fs::symlink_metadata(path).is_ok_and(|meta| {
        meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0 && meta.mode() & 0o111 != 0
    }) && path.ancestors().skip(1).all(|parent| {
        std::fs::symlink_metadata(parent)
            .is_ok_and(|meta| meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o022 == 0)
    })
}

fn pacman_owns(executable: &Path) -> bool {
    const PACMAN: &str = "/usr/bin/pacman";
    if executable != Path::new(crate::paths::PACKAGED_CLI) || !trusted_system_command(PACMAN) {
        return false;
    }
    let args = [
        OsString::from("-Qqo"),
        OsString::from("--"),
        executable.as_os_str().to_os_string(),
    ];
    privileged_process(PACMAN, &args, Duration::from_secs(5))
        .is_ok_and(|out| out.success && out.stdout == b"pam-manager\n")
}

fn dpkg_owns(executable: &Path) -> bool {
    const DPKG_QUERY: &str = "/usr/bin/dpkg-query";
    if executable != Path::new(crate::paths::PACKAGED_CLI) || !trusted_system_command(DPKG_QUERY) {
        return false;
    }
    let args = [
        OsString::from("--search"),
        OsString::from("--"),
        executable.as_os_str().to_os_string(),
    ];
    privileged_process(DPKG_QUERY, &args, Duration::from_secs(5))
        .is_ok_and(|out| out.success && dpkg_owner_matches(&out.stdout))
}

fn dpkg_owner_matches(output: &[u8]) -> bool {
    matches!(
        output,
        b"pam-manager: /usr/bin/pam-manager\n" | b"pam-manager:amd64: /usr/bin/pam-manager\n"
    )
}

fn cargo_owns(executable: &Path, root: &Path) -> bool {
    if std::fs::canonicalize(root.join("bin/pam-manager"))
        .ok()
        .as_deref()
        != Some(executable)
    {
        return false;
    }
    // Require Cargo installation metadata in addition to a match on the binary path.
    // Read only a bounded regular file, even if elevated with an inherited HOME.
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::CLOEXEC
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::NONBLOCK;
    let Ok(fd) = rustix::fs::open(root.join(".crates2.json"), flags, rustix::fs::Mode::empty())
    else {
        return false;
    };
    let file = std::fs::File::from(fd);
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return false;
    }
    let mut bytes = Vec::new();
    let limit = 256 * 1024;
    if file.take(limit + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > limit {
        return false;
    }
    let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    manifest["installs"].as_object().is_some_and(|installs| {
        installs.iter().any(|(name, info)| {
            name.starts_with("pam-manager ")
                && info["bins"]
                    .as_array()
                    .is_some_and(|bins| bins.iter().any(|bin| bin.as_str() == Some("pam-manager")))
        })
    })
}

pub(crate) fn install_source(executable: &Path) -> InstallSource {
    if pacman_owns(executable) {
        return InstallSource::Pacman;
    }
    if dpkg_owns(executable) {
        return InstallSource::Dpkg;
    }
    // Cargo installations in a custom --root also place metadata next to bin/.
    let cargo_root = executable.parent().and_then(Path::parent);
    if cargo_root.is_some_and(|root| cargo_owns(executable, root)) {
        return InstallSource::Cargo;
    }
    InstallSource::Unmanaged
}

fn curl_arguments() -> Vec<OsString> {
    [
        "--disable",
        "--silent",
        "--show-error",
        "--fail",
        "--proto",
        "=https",
        "--connect-timeout",
        "5",
        "--max-time",
        "12",
        "--max-filesize",
        "1048576",
        "--user-agent",
        "pam-manager-release-check",
        "--header",
        "Accept: application/vnd.github+json",
        "--header",
        "X-GitHub-Api-Version: 2022-11-28",
        "--",
        RELEASES_API,
    ]
    .into_iter()
    .map(OsString::from)
    .collect()
}

pub fn check_update() -> Result<UpdateStatus, UpdateError> {
    const CURL: &str = "/usr/bin/curl";
    let executable = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|_| UpdateError::ExecutableUnavailable)?;
    if !trusted_system_command(CURL) {
        return Err(UpdateError::MissingCommand(CURL));
    }
    let result = privileged_process_limit(
        CURL,
        &curl_arguments(),
        Duration::from_secs(14),
        RELEASE_RESPONSE_LIMIT,
    )
    .map_err(|_| UpdateError::RequestFailed)?;
    if !result.success {
        return Err(UpdateError::RequestFailed);
    }
    release_status(
        env!("CARGO_PKG_VERSION"),
        install_source(&executable),
        &result.stdout,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_only_dpkg_package_owner() {
        assert!(dpkg_owner_matches(b"pam-manager: /usr/bin/pam-manager\n"));
        assert!(dpkg_owner_matches(
            b"pam-manager:amd64: /usr/bin/pam-manager\n"
        ));
        assert!(!dpkg_owner_matches(b"other: /usr/bin/pam-manager\n"));
    }

    const RELEASES: &[u8] = br#"[
        {"tag_name":"v2.0.0-rc.2","draft":false,"prerelease":true},
        {"tag_name":"v1.10.0","draft":false,"prerelease":false,"html_url":"https://example.invalid/tempting"},
        {"tag_name":"v4.0.0","draft":true,"prerelease":false},
        {"tag_name":"v2.0.0-rc.10","draft":false,"prerelease":true},
        {"tag_name":"v1.9.0","draft":false,"prerelease":false},
        {"tag_name":"v9.0.0-rc.1","draft":false,"prerelease":false},
        {"tag_name":"v18.0.0", "draft":false,"prerelease":true},
        {"tag_name":"v90.0.0/../../", "draft":false,"prerelease":false}
    ]"#;

    #[test]
    fn stable_channel_only_offers_stable_release_and_builds_canonical_url() {
        let result = release_status("1.9.3", InstallSource::Pacman, RELEASES).unwrap();
        assert_eq!(result.install_source, InstallSource::Pacman);
        assert_eq!(result.channel, UpdateChannel::Stable);
        assert!(result.update_available);
        assert_eq!(
            result.latest.unwrap(),
            Release {
                version: "1.10.0".to_owned(),
                url: format!("{REPOSITORY}/releases/tag/v1.10.0"),
            }
        );
    }

    #[test]
    fn preview_numbers_are_compared_numerically_and_stable_can_succeed_preview() {
        let result = release_status("2.0.0-rc.2", InstallSource::Cargo, RELEASES).unwrap();
        assert_eq!(result.channel, UpdateChannel::Preview);
        assert_eq!(result.latest.unwrap().version, "2.0.0-rc.10");
        assert!(result.update_available);
        let stable = br#"[{"tag_name":"v2.0.0","draft":false,"prerelease":false}]"#;
        assert!(
            release_status("2.0.0-rc.10", InstallSource::Cargo, stable)
                .unwrap()
                .update_available
        );
    }

    #[test]
    fn empty_invalid_and_non_newer_checks_have_distinct_results() {
        let source = InstallSource::Unmanaged;
        let empty = release_status("1.0.0", source, b"[]").unwrap();
        assert_eq!(empty.latest, None);
        assert!(!empty.update_available);
        assert_eq!(
            release_status("1.0.0", source, b"{}"),
            Err(UpdateError::InvalidResponse)
        );
        assert!(
            !release_status("1.10.0", source, RELEASES)
                .unwrap()
                .update_available
        );
        assert!(
            !release_status("1.10.1", source, RELEASES)
                .unwrap()
                .update_available
        );
    }

    #[test]
    fn version_has_strict_path_safe_grammar() {
        for value in [
            "0",
            "1.01.3",
            "1.2.3-a.01",
            "1.2.3-a..1",
            "1.2.3%",
            "1.2.3+x",
            "1.2.3-\x1b",
        ] {
            assert!(Version::parse(value).is_none(), "{value:?}");
        }
    }

    #[test]
    fn curl_ignores_user_config_and_uses_only_fixed_https_api() {
        let arguments = curl_arguments();
        assert_eq!(arguments[0], "--disable");
        assert_eq!(arguments.last().unwrap(), RELEASES_API);
        assert!(arguments
            .windows(2)
            .any(|pair| pair[0] == "--proto" && pair[1] == "=https"));
        assert!(!arguments
            .iter()
            .any(|arg| arg == "--location" || arg == "--insecure"));
    }

    #[test]
    fn cargo_source_requires_install_metadata_for_running_binary() {
        let temp =
            std::env::temp_dir().join(format!("pam-manager-update-test-{}", std::process::id()));
        std::fs::create_dir(&temp).unwrap();
        let bins = temp.join("bin");
        std::fs::create_dir(&bins).unwrap();
        let exe = bins.join("pam-manager");
        std::fs::write(&exe, b"fixture").unwrap();
        let exe = exe.canonicalize().unwrap();
        assert!(!cargo_owns(&exe, &temp));
        std::fs::write(
            temp.join(".crates2.json"),
            br#"{"installs":{"pam-manager 1.0.0 (git+...)":{"bins":["pam-manager"]}}}"#,
        )
        .unwrap();
        assert!(cargo_owns(&exe, &temp));
        assert!(!cargo_owns(&bins.join("other"), &temp));
        std::fs::remove_dir_all(temp).unwrap();
    }
}
