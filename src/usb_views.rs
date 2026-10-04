use pam_manager::locale::Translator;
use pam_manager::usb_auth::{self, linux, Policy};
use std::path::PathBuf;
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UsbCommand {
    Enroll {
        path: PathBuf,
        user: String,
        test_medium: bool,
    },
    Verify {
        path: PathBuf,
        user: String,
    },
    List,
    Revoke(String),
}
pub fn parse(args: &[String], tr: Translator) -> Result<UsbCommand, String> {
    if args == ["list"] {
        return Ok(UsbCommand::List);
    }
    if args.len() == 2 && args[0] == "revoke" && usb_auth::valid_id(&args[1]) {
        return Ok(UsbCommand::Revoke(args[1].clone()));
    }
    let mut path = None;
    let mut user = None;
    let mut test = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--path" | "--user" => {
                let name = &args[i];
                i += 1;
                let value = args.get(i).ok_or_else(|| {
                    format!("{name}: {}", tr.choose("нужно значение", "value required"))
                })?;
                if name == "--path" {
                    if path.is_some() {
                        return Err("--path: duplicate".into());
                    }
                    path = Some(PathBuf::from(value));
                } else {
                    if user.is_some() {
                        return Err("--user: duplicate".into());
                    }
                    user = Some(value.clone());
                }
            }
            "--test-medium" if args.first().is_some_and(|a| a == "enroll") && !test => test = true,
            _ => {
                return Err(tr
                    .choose("Недопустимый параметр USB", "Invalid USB option")
                    .into())
            }
        }
        i += 1;
    }
    let path = path.ok_or_else(|| tr.choose("Нужен --path", "--path required").to_owned())?;
    let user = user.filter(|u| usb_auth::valid_user(u)).ok_or_else(|| {
        tr.choose("Нужен корректный --user", "Valid --user required")
            .to_owned()
    })?;
    if !usb_auth::safe_mount(&path) {
        return Err(tr
            .choose("Небезопасный путь token medium", "Unsafe token medium path")
            .into());
    }
    match args.first().map(String::as_str) {
        Some("enroll") => Ok(UsbCommand::Enroll {
            path,
            user,
            test_medium: test,
        }),
        Some("verify") => Ok(UsbCommand::Verify { path, user }),
        _ => Err(tr
            .choose(
                "usb: enroll | verify | list | revoke ID",
                "usb: enroll | verify | list | revoke ID",
            )
            .into()),
    }
}
pub fn run(command: &UsbCommand, tr: Translator) -> Result<(), String> {
    let result = (|| -> Result<(), pam_manager::state::Error> {
        match command {
            UsbCommand::Enroll {
                path,
                user,
                test_medium,
            } => {
                let id = linux::enroll(path, user, *test_medium)?;
                println!(
                    "{}: {id}",
                    tr.choose("Токен зарегистрирован", "Token enrolled")
                );
            }
            UsbCommand::Verify { path, user } => {
                let store = usb_auth::system_store()?;
                let _lock = store.lock("usb.lock")?;
                let policy = Policy::load(&store)?;
                let r = policy
                    .tokens
                    .iter()
                    .find(|r| r.path == *path)
                    .ok_or("token not registered")?;
                let audit = usb_auth::verify(&linux::LinuxProvider, r, user, "pam-manager-test");
                if !audit.success {
                    return Err(format!("USB authentication failed: {:?}", audit.reason).into());
                }
                println!(
                    "{}: {}",
                    tr.choose("Токен действителен", "Token valid"),
                    r.id
                );
            }
            UsbCommand::List => {
                let policy = Policy::load(&usb_auth::system_store()?)?;
                for r in policy.tokens {
                    println!(
                        "{} | {} | {}",
                        r.id,
                        r.user,
                        tr.choose(
                            if r.revoked {
                                "отозван"
                            } else {
                                "действует"
                            },
                            if r.revoked { "revoked" } else { "active" }
                        )
                    );
                }
            }
            UsbCommand::Revoke(id) => {
                let store = usb_auth::system_store()?;
                let _lock = store.lock("usb.lock")?;
                let mut policy = Policy::load(&store)?;
                policy.revoke(id)?;
                policy.save(&store)?;
                println!("{}: {id}", tr.choose("Токен отозван", "Token revoked"));
            }
        }
        Ok(())
    })();
    result.map_err(|_|tr.choose("USB операция отклонена: проверьте medium, token, user, policy и права root; секрет не выводится", "USB operation rejected: check medium, token, user, policy and root permissions; secret is redacted").into())
}
