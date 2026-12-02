use pam_manager::locale::Translator;
use pam_manager::usb_auth::{self, linux, Policy, Reason};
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
    if !rustix::process::geteuid().is_root() {
        if matches!(command, UsbCommand::List) {
            return Err(tr.choose(
                "Список регистраций хранится вместе с защищёнными данными проверки токенов. Для просмотра выполните sudo pam-manager usb list. Подключённые носители доступны без root.",
                "Registered tokens share a protected store with token verification data. Run sudo pam-manager usb list to view registrations. Connected drives are available without root.",
            ).into());
        }
        return Err(tr
            .choose(
                "Нужны права root. Запустите команду через sudo.",
                "Root is required. Run the command with sudo.",
            )
            .into());
    }
    match command {
        UsbCommand::Enroll {
            path,
            user,
            test_medium,
        } => {
            if !linux::local_user_exists(user) {
                return Err(tr
                    .choose(
                        "Локальная учётная запись не найдена.",
                        "Local account not found.",
                    )
                    .into());
            }
            let id = linux::enroll(path, user, *test_medium).map_err(|error| {
                if io_kind(&error) == Some(std::io::ErrorKind::AlreadyExists) {
                    tr.choose(
                        "На носителе уже есть каталог токена. Выберите другой носитель.",
                        "A token directory already exists. Choose another medium.",
                    )
                    .into()
                } else {
                    operation_error(&error, tr)
                }
            })?;
            println!(
                "{}: {id}",
                tr.choose("Токен зарегистрирован", "Token enrolled")
            );
        }
        UsbCommand::Verify { path, user } => {
            let store = usb_auth::system_store().map_err(|error| policy_error(&error, tr))?;
            let _lock = store
                .lock("usb.lock")
                .map_err(|error| operation_error(&error, tr))?;
            let policy = Policy::load(&store).map_err(|error| policy_error(&error, tr))?;
            let r = policy
                .tokens
                .iter()
                .find(|r| r.path == *path)
                .ok_or_else(|| {
                    tr.choose(
                        "Для этого пути токен не зарегистрирован.",
                        "No token is enrolled at this path.",
                    )
                })?;
            if r.user == *user && !r.revoked {
                linux::medium(path, r.test_medium).map_err(|error| operation_error(&error, tr))?;
            }
            let audit = usb_auth::verify(&linux::LinuxProvider, r, user, "pam-manager-test");
            if !audit.success {
                return Err(reason(audit.reason, tr).into());
            }
            println!(
                "{}: {}",
                tr.choose("Токен действителен", "Token valid"),
                r.id
            );
        }
        UsbCommand::List => {
            let policy = usb_auth::system_store()
                .and_then(|store| Policy::load(&store))
                .map_err(|error| policy_error(&error, tr))?;
            if policy.tokens.is_empty() {
                println!(
                    "{}",
                    tr.choose("Зарегистрированных токенов нет.", "No tokens are enrolled.")
                );
            }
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
            let store = usb_auth::system_store().map_err(|error| policy_error(&error, tr))?;
            let _lock = store
                .lock("usb.lock")
                .map_err(|error| operation_error(&error, tr))?;
            let mut policy = Policy::load(&store).map_err(|error| policy_error(&error, tr))?;
            policy
                .revoke(id)
                .map_err(|_| reason(Reason::TokenNotRegistered, tr))?;
            policy
                .save(&store)
                .map_err(|error| operation_error(&error, tr))?;
            println!("{}: {id}", tr.choose("Токен отозван", "Token revoked"));
        }
    }
    Ok(())
}

fn io_kind(error: &pam_manager::state::Error) -> Option<std::io::ErrorKind> {
    error
        .downcast_ref::<std::io::Error>()
        .map(std::io::Error::kind)
        .or_else(|| {
            error
                .downcast_ref::<rustix::io::Errno>()
                .map(|errno| std::io::Error::from_raw_os_error(errno.raw_os_error()).kind())
        })
}

fn policy_error(error: &pam_manager::state::Error, tr: Translator) -> String {
    match io_kind(error) {
        Some(std::io::ErrorKind::NotFound) => tr
            .choose(
                "Настройки USB-токенов отсутствуют. Сначала зарегистрируйте токен.",
                "USB token configuration is missing. Enroll a token first.",
            )
            .into(),
        Some(std::io::ErrorKind::PermissionDenied) => operation_error(error, tr),
        _ => tr
            .choose(
                "Не удалось прочитать защищённые настройки USB-токенов.",
                "Could not read the protected USB token configuration.",
            )
            .into(),
    }
}

fn operation_error(error: &pam_manager::state::Error, tr: Translator) -> String {
    // Используем только фиксированные сообщения: ошибки чтения токена и policy
    // могут содержать путь или фрагмент конфигурации, которые не нужны оператору.
    match error.downcast_ref::<linux::MediumError>() {
        Some(linux::MediumError::NotMounted) => tr.choose("Носитель не смонтирован. Подключите USB и укажите точку монтирования.", "The medium is not mounted. Connect the USB drive and enter its mount point."),
        Some(linux::MediumError::Unsupported) => tr.choose("В указанной точке смонтирован неподдерживаемый носитель. Нужен съёмный USB-накопитель.", "Unsupported medium at this mount point. Use a removable USB drive."),
        Some(linux::MediumError::Unsafe) => tr.choose("У точки монтирования небезопасные права, владелец или устройство.", "The mount point has unsafe permissions, ownership, or device."),
        None if io_kind(error) == Some(std::io::ErrorKind::PermissionDenied) => tr.choose("Доступ к носителю или настройкам запрещён.", "Permission denied accessing the medium or configuration."),
        None => tr.choose("Не удалось выполнить операцию с USB-токеном.", "The USB token operation failed."),
    }.into()
}

fn reason(reason: Reason, tr: Translator) -> &'static str {
    match reason {
        Reason::TokenMissing => tr.choose(
            "Токен не найден. Подключите зарегистрированный носитель и повторите проверку.",
            "Token missing. Connect the enrolled drive and retry.",
        ),
        Reason::TokenInvalid => tr.choose(
            "Данные токена отсутствуют или не прошли проверку.",
            "Token data is missing or invalid.",
        ),
        Reason::TokenNotRegistered => {
            tr.choose("Токен не зарегистрирован.", "Token is not enrolled.")
        }
        Reason::TokenUserMismatch => tr.choose(
            "Токен зарегистрирован для другого пользователя.",
            "Token belongs to another user.",
        ),
        Reason::TokenRevoked => tr.choose("Токен отозван.", "Token has been revoked."),
        _ => tr.choose(
            "Проверка токена отклонена.",
            "Token verification was rejected.",
        ),
    }
}
