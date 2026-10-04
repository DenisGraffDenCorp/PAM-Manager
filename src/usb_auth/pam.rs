use super::*;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

pub fn request(user: &str, service: &str, kind: &str) -> Result<(), Error> {
    if !valid_user(user) || service != "pam-manager-test" || kind != "auth" {
        return Err("PAM environment invalid; only isolated auth service is enabled".into());
    }
    Ok(())
}
fn audit(user: &str, service: &str) -> Audit {
    let failure = Audit {
        version: 1,
        user: user.into(),
        service: service.into(),
        success: false,
        token_id: None,
        reason: Reason::ConfigurationInvalid,
    };
    let Ok(store) = system_store() else {
        return failure;
    };
    let Ok(_lock) = store.lock("usb.lock") else {
        return failure;
    };
    let Ok(policy) = Policy::load(&store) else {
        return failure;
    };
    let registrations: Vec<_> = policy.tokens.iter().filter(|r| r.user == user).collect();
    if registrations.is_empty() || !linux::local_user_exists(user) {
        return Audit {
            reason: Reason::TokenUserMismatch,
            ..failure
        };
    }
    let mut result = failure;
    for r in registrations {
        result = verify(&linux::LinuxProvider, r, user, service);
        if result.success {
            break;
        }
    }
    result
}
fn journal_record(audit: &Audit) -> Result<String, Error> {
    let payload = serde_json::to_string(audit)?;
    if payload.len() > 2048 {
        return Err("USB audit payload limit".into());
    }
    Ok(format!(
        "SYSLOG_IDENTIFIER=pam-manager-usb\nPRIORITY=5\nMESSAGE={payload}\n"
    ))
}
pub fn journal(audit: &Audit) -> Result<(), Error> {
    let record = journal_record(audit)?;
    let socket = UnixDatagram::unbound()?;
    socket.set_write_timeout(Some(Duration::from_millis(500)))?;
    socket.connect("/run/systemd/journal/socket")?;
    socket.send(record.as_bytes())?;
    // Keep /proc identity available while journald collects trusted _EXE.
    std::thread::sleep(Duration::from_millis(50));
    Ok(())
}
pub fn helper() -> bool {
    // PAM-controlled HOME/PATH/XDG/etc never select policy, binaries, or token paths.
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(4));
        std::process::exit(1);
    });
    let user = std::env::var("PAM_USER").unwrap_or_default();
    let service = std::env::var("PAM_SERVICE").unwrap_or_default();
    let kind = std::env::var("PAM_TYPE").unwrap_or_default();
    if request(&user, &service, &kind).is_err() || !rustix::process::geteuid().is_root() {
        return false;
    }
    let result = audit(&user, &service);
    // No success without local journal submission; socket acceptance is not a
    // guarantee of durable storage by journald.
    journal(&result).is_ok() && result.success
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_journal_record_has_final_newline_and_allowlisted_json() {
        let a = Audit {
            version: 1,
            user: "pamtest".into(),
            service: "pam-manager-test".into(),
            success: true,
            token_id: Some("a".repeat(32)),
            reason: Reason::Valid,
        };
        let text = journal_record(&a).unwrap();
        assert!(text.ends_with('\n'));
        let message = text
            .lines()
            .find_map(|l| l.strip_prefix("MESSAGE="))
            .unwrap();
        let decoded: Audit = serde_json::from_str(message).unwrap();
        assert!(decoded.success);
        assert!(!text.contains("secret"));
        assert!(!text.contains("verifier"));
    }
}
