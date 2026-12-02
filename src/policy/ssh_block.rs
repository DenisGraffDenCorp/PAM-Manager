//! Keep the Debian stack byte-for-byte, with a fixed scoped account prefix.
use crate::state::Error;
pub const BEGIN: &str = "# BEGIN PAM MANAGER SSH USB GATE";
pub const END: &str = "# END PAM MANAGER SSH USB GATE";
const LEGACY_BLOCK:&str="# BEGIN PAM MANAGER SSH USB GATE\n# Managed user: usbssh; PAM phase: account\naccount required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb account ssh-usb\n# END PAM MANAGER SSH USB GATE\n";
pub const BLOCK:&str="# BEGIN PAM MANAGER SSH USB GATE\n# Managed user: usbssh; PAM phase: account\naccount [success=1 default=ignore] pam_succeed_if.so quiet user != usbssh\naccount required pam_exec.so seteuid /usr/local/libexec/pam-manager-usb account ssh-usb\n# END PAM MANAGER SSH USB GATE\n";
pub fn render(original: &str) -> Result<String, Error> {
    render_version(original, false)
}

fn render_version(original: &str, legacy: bool) -> Result<String, Error> {
    if original.len() > super::LIMIT || original.contains('\0') {
        return Err("invalid/oversized SSH PAM content".into());
    }
    let eol = if original.contains("\r\n") {
        if original.replace("\r\n", "").contains('\n') {
            return Err("mixed PAM line endings refused".into());
        }
        "\r\n"
    } else {
        "\n"
    };
    let block = BLOCK.replace('\n', eol);
    let legacy_block = LEGACY_BLOCK.replace('\n', eol);
    let starts = original.matches(BEGIN).count();
    let ends = original.matches(END).count();
    if starts > 1 || ends > 1 || starts != ends {
        return Err("duplicate/nested/malformed SSH managed markers".into());
    }
    let (stripped, inserted) = if starts == 1 {
        let pos = original.find(BEGIN).ok_or("managed marker missing")?;
        let is_legacy = original[pos..].starts_with(&legacy_block);
        if (pos != 0 && !original[..pos].ends_with('\n'))
            || !(is_legacy || original[pos..].starts_with(&block))
        {
            return Err("unknown or malformed SSH managed block".into());
        }
        let mut s = original.to_string();
        let old_len = if is_legacy {
            legacy_block.len()
        } else {
            block.len()
        };
        s.replace_range(pos..pos + old_len, "");
        (s, Some((pos, is_legacy)))
    } else {
        (original.to_string(), None)
    };
    // Both Debian account anchors must be unique; insert before the FIRST account
    // rule so earlier sufficient/done controls cannot skip the gate.
    let mut offset = 0;
    let mut anchor = None;
    let mut accounts = 0;
    let mut include = 0;
    for line in stripped.split_inclusive('\n') {
        if anchor.is_none() && line.trim_end().ends_with('\\') {
            return Err("continued lines before the SSH gate anchor are unsupported".into());
        }
        let code = line.split('#').next().unwrap_or("").trim();
        let words: Vec<_> = code.split_whitespace().collect();
        if matches!(words.first(), Some(&"account" | &"-account")) {
            accounts += 1;
            if words == ["account", "required", "pam_nologin.so"] {
                if anchor.is_some() || accounts != 1 {
                    return Err("ambiguous first account anchor".into());
                }
                anchor = Some(offset);
            }
        }
        if words.first() == Some(&"@include")
            && anchor.is_none()
            && words != ["@include", "common-auth"]
        {
            return Err("unrecognized include before account gate anchor".into());
        }
        if words == ["@include", "common-account"] {
            include += 1;
            if anchor.is_none() {
                return Err("common-account precedes gate anchor".into());
            }
        }
        offset += line.len();
    }
    if include != 1 {
        return Err("expected unique Debian common-account anchor missing".into());
    }
    let pos = anchor.ok_or("expected first Debian pam_nologin account anchor missing")?;
    if inserted.is_some_and(|(offset, old_layout)| offset != if old_layout { pos } else { 0 }) {
        return Err("managed block outside its first-account anchor".into());
    }
    let mut result = stripped;
    let (offset, candidate) = if legacy {
        (pos, legacy_block)
    } else {
        (0, block)
    };
    if result.len() + candidate.len() > super::LIMIT {
        return Err("SSH PAM candidate exceeds the size limit".into());
    }
    // Ставим фильтр до любых включений. Для остальных пользователей PAM
    // перепрыгивает helper, поэтому им не нужны ни helper, ни USB-политика.
    result.insert_str(offset, &candidate);
    Ok(result)
}
pub fn validate_candidate(bytes: &[u8]) -> Result<(), Error> {
    let s = std::str::from_utf8(bytes)?;
    if !s.contains(BEGIN)
        || ![false, true].into_iter().any(|legacy| {
            render_version(s, legacy).is_ok_and(|candidate| candidate.as_bytes() == bytes)
        })
    {
        return Err("SSH candidate block roundtrip failed".into());
    }
    Ok(())
}
pub(crate) fn matches_rendered_hash(original: &str, expected: &str) -> bool {
    [false, true].into_iter().any(|legacy| {
        render_version(original, legacy)
            .is_ok_and(|candidate| super::hash(candidate.as_bytes()) == expected)
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    const PAM:&str="# untouched\n@include common-auth\n# account comment\naccount    required pam_nologin.so\n# keep\n@include common-account\nsession optional pam_test.so\n# EOF without newline";
    #[test]
    fn inserts_before_first_account() {
        let r = render(PAM).unwrap();
        assert!(r.find(BEGIN).unwrap() < r.find("account    required pam_nologin.so").unwrap());
        assert_eq!(r.replacen(BLOCK, "", 1), PAM);
        assert!(r.starts_with(BLOCK));
    }
    #[test]
    fn legacy_manifest_hash_and_candidate_remain_recoverable() {
        let old = render_version(PAM, true).unwrap();
        validate_candidate(old.as_bytes()).unwrap();
        assert!(matches_rendered_hash(
            PAM,
            &super::super::hash(old.as_bytes())
        ));
        assert_eq!(render(&old).unwrap(), render(PAM).unwrap());
    }
    #[test]
    fn exact_comments_and_eof_preserved() {
        let r = render(PAM).unwrap();
        assert!(r.ends_with("# EOF without newline"));
        assert_eq!(render(&r).unwrap(), r);
        validate_candidate(r.as_bytes()).unwrap();
    }
    #[test]
    fn crlf_preserved() {
        let p = PAM.replace('\n', "\r\n");
        let r = render(&p).unwrap();
        assert_eq!(r.replacen(&BLOCK.replace('\n', "\r\n"), "", 1), p);
        assert!(!r.replace("\r\n", "").contains('\n'));
    }
    #[test]
    fn duplicate_markers_rejected() {
        let r = render(PAM).unwrap();
        assert!(render(&(r.clone() + BLOCK)).is_err());
        assert!(render(&(BLOCK.to_string() + &r)).is_err());
    }
    #[test]
    fn malformed_nested_marker_rejected() {
        for r in [
            BEGIN.to_string() + PAM,
            END.to_string() + PAM,
            format!("{BEGIN}\n{BEGIN}\n{END}\n{PAM}"),
            render(PAM).unwrap().replace(
                "account required pam_exec.so",
                "account sufficient pam_exec.so",
            ),
        ] {
            assert!(render(&r).is_err());
        }
    }
    #[test]
    fn anchor_missing_or_changed() {
        for p in [
            PAM.replace("pam_nologin.so", "pam_permit.so"),
            PAM.replace("@include common-account", "@include other"),
            PAM.replace("account    required", "account sufficient"),
            format!("account sufficient pam_permit.so\n{PAM}"),
            format!("-account sufficient pam_permit.so\n{PAM}"),
            PAM.replace(
                "# account comment",
                "auth required pam_unix.so \\\\\n  option",
            ),
        ] {
            assert!(render(&p).is_err());
        }
    }
    #[test]
    fn misplaced_existing_block() {
        assert!(render(&(PAM.to_string() + BLOCK)).is_err());
    }
    #[test]
    fn mixed_eol_and_nul() {
        assert!(render(&(PAM.to_string() + "\0")).is_err());
        assert!(render(&PAM.replacen('\n', "\r\n", 1)).is_err());
    }
}
