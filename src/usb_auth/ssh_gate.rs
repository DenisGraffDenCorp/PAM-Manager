//! Fixed sshd/account/usbssh scope. Non-target bypass is never a USB success Event.
use super::*;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub version: u32,
    pub user: String,
    pub service: String,
    pub pam_type: String,
    pub token_id: String,
}
impl Binding {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 2048 {
            return Err("SSH binding too large".into());
        }
        let b: Self =
            toml::from_str(std::str::from_utf8(bytes)?).map_err(|_| "invalid SSH gate binding")?;
        b.validate()?;
        Ok(b)
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.version != 1
            || self.user != "usbssh"
            || self.service != "sshd"
            || self.pam_type != "account"
            || !valid_id(&self.token_id)
        {
            return Err("only explicit usbssh/sshd/account binding is allowed".into());
        }
        Ok(())
    }
    pub fn registration<'a>(&self, p: &'a Policy) -> Result<&'a Registration, Error> {
        self.validate()?;
        p.validate()?;
        let r = p
            .tokens
            .iter()
            .find(|r| r.id == self.token_id)
            .ok_or("bound token missing")?;
        if r.user != "usbssh" || !r.test_medium || r.revoked {
            return Err("SSH bound token user/test-medium/revocation invalid".into());
        }
        Ok(r)
    }
    pub fn load(store: &State) -> Result<Self, Error> {
        Self::parse(&store.read_private("ssh-gate.toml", 2048)?)
    }
}
#[derive(Clone, Debug)]
pub enum Decision {
    NotApplicable,
    Verified(Audit),
}
pub fn evaluate<P: TokenProvider>(
    user: &str,
    service: &str,
    kind: &str,
    binding: Option<&Binding>,
    policy: Option<&Policy>,
    provider: &P,
) -> Result<Decision, Error> {
    if service != "sshd" || kind != "account" || !valid_user(user) {
        return Err("invalid SSH gate environment".into());
    }
    // Scope is immutable even if a root-owned configuration is missing/corrupt.
    // Never make recovery accounts depend on the target token or binding parser.
    if user != "usbssh" {
        return Ok(Decision::NotApplicable);
    }
    let mut failed = Audit {
        version: 1,
        user: user.into(),
        service: "sshd".into(),
        success: false,
        token_id: None,
        reason: Reason::ConfigurationInvalid,
    };
    if let (Some(b), Some(p)) = (binding, policy) {
        if b.validate().is_ok() {
            failed.token_id = Some(b.token_id.clone());
            if let Some(r) = p.tokens.iter().find(|r| r.id == b.token_id) {
                if p.validate().is_ok() && r.user == "usbssh" && r.test_medium {
                    return Ok(Decision::Verified(verify(provider, r, user, "sshd")));
                }
            }
        }
    }
    Ok(Decision::Verified(failed))
}
pub(crate) fn verify_registration(store: &State, user: &str, id: &str) -> Result<Audit, Error> {
    let policy = Policy::load(store)?;
    let registration = policy
        .tokens
        .iter()
        .find(|token| token.id == id && token.user == user && !token.test_medium)
        .ok_or("SSH token registration missing")?;
    Ok(verify(&linux::LinuxProvider, registration, user, "sshd"))
}

pub fn helper(scoped: Option<(&str, &str)>) -> bool {
    std::thread::spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(4));
        std::process::exit(1);
    });
    if !rustix::process::geteuid().is_root() {
        return false;
    }
    let user = std::env::var("PAM_USER").unwrap_or_default();
    let service = std::env::var("PAM_SERVICE").unwrap_or_default();
    let kind = std::env::var("PAM_TYPE").unwrap_or_default();
    if service != "sshd" || kind != "account" || !valid_user(&user) {
        return false;
    }
    if scoped.is_some_and(|(target, id)| target != user || !valid_id(id)) {
        return false;
    }
    if scoped.is_none() && user != "usbssh" {
        return true;
    }
    let check = || -> Result<Decision, Error> {
        let store = system_store()?;
        let _lock = store.lock("usb.lock")?;
        if let Some((_, id)) = scoped {
            return Ok(Decision::Verified(verify_registration(&store, &user, id)?));
        }
        let binding = Binding::load(&store)?;
        let policy = Policy::load(&store)?;
        evaluate(
            &user,
            &service,
            &kind,
            Some(&binding),
            Some(&policy),
            &linux::LinuxProvider,
        )
    };
    let decision = check().unwrap_or_else(|_| {
        Decision::Verified(Audit {
            version: 1,
            user: user.clone(),
            service: service.clone(),
            success: false,
            token_id: None,
            reason: Reason::ConfigurationInvalid,
        })
    });
    match decision {
        Decision::NotApplicable => false,
        Decision::Verified(a) => pam::journal(&a).is_ok() && a.success,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Provider;
    impl TokenProvider for Provider {
        fn read(&self, r: &Registration) -> Result<Token, ProviderError> {
            Token::parse(format!("version=1\nid='{}'", r.id).as_bytes(), vec![7; 32])
                .map_err(|_| ProviderError::Invalid)
        }
    }
    fn fixture() -> (Binding, Policy) {
        let t = Token::parse(
            format!("version=1\nid='{}'", "a".repeat(32)).as_bytes(),
            vec![7; 32],
        )
        .unwrap();
        (
            Binding {
                version: 1,
                user: "usbssh".into(),
                service: "sshd".into(),
                pam_type: "account".into(),
                token_id: t.metadata.id.clone(),
            },
            Policy {
                version: 1,
                tokens: vec![Registration {
                    id: t.metadata.id.clone(),
                    user: "usbssh".into(),
                    path: "/mnt/ssh-test".into(),
                    verifier: t.verifier(),
                    revoked: false,
                    test_medium: true,
                }],
            },
        )
    }
    #[test]
    fn non_target_bypass_even_corrupt_or_missing_policy() {
        for u in ["pamtest", "pamadmin", "root", "other"] {
            assert!(matches!(
                evaluate(u, "sshd", "account", None, None, &Provider).unwrap(),
                Decision::NotApplicable
            ));
        }
    }
    #[test]
    fn scope_never_applies_other_services_or_phases() {
        for (s, k) in [("sudo", "account"), ("sshd", "auth"), ("login", "account")] {
            assert!(evaluate("usbssh", s, k, None, None, &Provider).is_err());
        }
    }
    #[test]
    fn target_missing_binding_fail_closed() {
        let d = evaluate("usbssh", "sshd", "account", None, None, &Provider).unwrap();
        assert!(matches!(
            d,
            Decision::Verified(Audit { success: false, .. })
        ));
    }
    #[test]
    fn actual_token_success_event_account() {
        let (b, p) = fixture();
        let Decision::Verified(a) =
            evaluate("usbssh", "sshd", "account", Some(&b), Some(&p), &Provider).unwrap()
        else {
            panic!()
        };
        assert!(a.success);
        let e = a.event(None).unwrap();
        assert_eq!(e.event_type, EventType::UsbAuthenticationSuccess);
        assert_eq!(e.source_fields["pam_type"], "account");
        assert_eq!(e.username.as_deref(), Some("usbssh"));
        assert!(!serde_json::to_string(&a).unwrap().contains("verifier"));
    }
    #[test]
    fn revoked_token_fail_closed() {
        let (b, mut p) = fixture();
        p.tokens[0].revoked = true;
        assert!(b.registration(&p).is_err());
        assert!(matches!(
            evaluate("usbssh", "sshd", "account", Some(&b), Some(&p), &Provider).unwrap(),
            Decision::Verified(Audit {
                success: false,
                reason: Reason::TokenRevoked,
                ..
            })
        ));
    }
    #[test]
    fn wrong_user_and_secret_fail() {
        let (b, mut p) = fixture();
        p.tokens[0].user = "pamtest".into();
        assert!(b.registration(&p).is_err());
        assert!(matches!(
            evaluate("usbssh", "sshd", "account", Some(&b), Some(&p), &Provider).unwrap(),
            Decision::Verified(Audit { success: false, .. })
        ));
        p.tokens[0].user = "usbssh".into();
        p.tokens[0].verifier = "0".repeat(64);
        assert!(matches!(
            evaluate("usbssh", "sshd", "account", Some(&b), Some(&p), &Provider).unwrap(),
            Decision::Verified(Audit {
                success: false,
                reason: Reason::TokenInvalid,
                ..
            })
        ));
    }
    #[test]
    fn bindings_root_recovery_wildcard_rejected() {
        for user in ["root", "pamtest", "pamadmin", "*", "", "other"] {
            let (mut b, _) = fixture();
            b.user = user.into();
            assert!(b.validate().is_err());
        }
    }
    #[test]
    fn binding_strict_unknown_duplicate() {
        let (b, _) = fixture();
        let s = toml::to_string(&b).unwrap();
        assert!(Binding::parse((s.clone() + "executable='/bin/sh'").as_bytes()).is_err());
        assert!(Binding::parse((s + "user='usbssh'").as_bytes()).is_err());
    }
}
