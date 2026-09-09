pub const UNKNOWN_MODULE_DESCRIPTION: &str =
    "Description unavailable. Inspect the owning package or module documentation.";

pub fn module_description(name: &str) -> &'static str {
    match name {
        "pam_unix.so" => "Authenticates local accounts using the system password database.",
        "pam_faillock.so" => {
            "Tracks failed authentication attempts and can lock accounts temporarily."
        }
        "pam_env.so" => "Sets environment variables for a PAM session.",
        "pam_access.so" => "Applies login access rules from access.conf.",
        "pam_limits.so" => "Applies resource limits when a user session starts.",
        "pam_systemd.so" => "Registers user sessions with systemd-logind.",
        "pam_systemd_home.so" => "Authenticates and activates systemd-homed user accounts.",
        "pam_nologin.so" => "Blocks non-root logins while the system is in nologin mode.",
        "pam_rootok.so" => "Succeeds when the authenticating process already runs as root.",
        "pam_permit.so" => "Always succeeds; commonly used as an explicit permissive rule.",
        "pam_deny.so" => "Always fails; commonly used as a final deny rule.",
        "pam_succeed_if.so" => "Conditionally succeeds based on account attributes.",
        "pam_shells.so" => "Checks that the user's shell is listed in /etc/shells.",
        "pam_wheel.so" => "Restricts access according to membership in an administrative group.",
        "pam_time.so" => "Applies time-based access rules.",
        "pam_mkhomedir.so" => "Creates a user's home directory at session start when absent.",
        "pam_namespace.so" => "Creates per-user or per-session mount namespaces.",
        "pam_keyinit.so" => "Initializes a kernel keyring for the user session.",
        "pam_loginuid.so" => "Sets the audit login UID for the session.",
        "pam_lastlog2.so" => "Records and reports previous login information using lastlog2.",
        "pam_phone.so" => {
            "Custom USB-device authentication module developed for the PAM Manager project."
        }
        "pam_device.so" => {
            "Custom device-authentication module developed for the PAM Manager project."
        }
        _ => UNKNOWN_MODULE_DESCRIPTION,
    }
}

pub fn module_configuration_references(name: &str) -> &'static [&'static str] {
    match name {
        "pam_phone.so" => &["/etc/security/pam_phone.conf"],
        "pam_device.so" => &["/etc/security/pam_device.conf"],
        "pam_access.so" => &["/etc/security/access.conf"],
        "pam_env.so" => &["/etc/security/pam_env.conf"],
        "pam_limits.so" => &["/etc/security/limits.conf"],
        "pam_time.so" => &["/etc/security/time.conf"],
        "pam_namespace.so" => &["/etc/security/namespace.conf"],
        _ => &[],
    }
}

pub fn service_description(name: &str) -> &'static str {
    match name {
        "login" => "Console login.",
        "sddm" => "Graphical login through SDDM display manager.",
        "sddm-autologin" => "Automatic graphical login through SDDM.",
        "sddm-greeter" => "SDDM greeter session setup.",
        "sshd" => "Remote login through OpenSSH.",
        "sudo" => "Privilege elevation with sudo.",
        "su" | "su-l" => "Switch to another user account.",
        "passwd" | "chpasswd" => "Password changes.",
        "chfn" => "Change user information.",
        "chsh" => "Change login shell.",
        "hyprlock" => "Screen unlock through Hyprlock.",
        "system-auth" => "Shared system authentication policy.",
        "system-login" => "Shared local login policy.",
        "system-local-login" => "Shared local interactive login policy.",
        "system-remote-login" => "Shared remote login policy.",
        "system-services" => "Shared policy for system services.",
        "remote" => "Generic remote login policy.",
        "vlock" => "Virtual console locking.",
        "pam_phone_test" | "pam_device" => "Custom/test PAM service.",
        _ => "Unknown/custom PAM service.",
    }
}
