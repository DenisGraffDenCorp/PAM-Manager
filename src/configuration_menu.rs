use crate::{
    cli::CliError,
    device_views,
    operations_menu::{terminal_text, Menu},
    pam_browser,
};
use pam_manager::{
    analysis::detect_distribution,
    components,
    device_model::UsbStorageDevice,
    device_profiles::{self, UsbIdentity},
    devices::{collect_devices, refresh_device},
    model::UserCategory,
    paths::{SystemRoot, PACKAGED_USB_HELPER},
    policy::{self, Service},
    state::Error,
    usb_auth::{self, linux, Policy},
};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;

trait MenuResult<T> {
    fn in_menu(self, menu: &Menu) -> Result<T, CliError>;
}
impl<T, E: std::fmt::Display> MenuResult<T> for Result<T, E> {
    fn in_menu(self, menu: &Menu) -> Result<T, CliError> {
        self.map_err(|error| CliError::new(menu.tr.language(), terminal_text(&error.to_string())))
    }
}

pub fn modules(root: &SystemRoot, menu: &Menu) -> Result<(), CliError> {
    if !root.is_real_system() {
        return pam_browser::modules_menu(root, menu.tr, menu.color);
    }
    loop {
        match menu
            .choose(
                menu.t("PAM-модули", "PAM modules"),
                &[
                    menu.t("Добавить компонент", "Add component"),
                    menu.t("Установленные PAM-модули", "Installed PAM modules"),
                    menu.t("Компонент USB PAM Manager", "PAM Manager USB component"),
                    menu.t("Удалить компонент USB", "Remove USB component"),
                ],
            )?
            .as_str()
        {
            "1" => {
                package_action(root, menu, false)?;
            }
            "2" => pam_browser::modules_menu(root, menu.tr, menu.color)?,
            "3" => usb_component(root, menu)?,
            "4" => {
                if package_action(root, menu, true)? {
                    return Ok(());
                }
            }
            "" | "0" | "b" | "q" | "quit" => return Ok(()),
            _ => {}
        }
    }
}

fn package_action(root: &SystemRoot, menu: &Menu, remove: bool) -> Result<bool, CliError> {
    if !remove && components::usb_installed(root) {
        println!(
            "{}",
            menu.t(
                "USB-помощник уже установлен пакетом pam-manager.",
                "The pam-manager package already supplies the USB helper."
            )
        );
        menu.wait()?;
        return Ok(false);
    }
    println!("{}", menu.t("Компонент для съёмных USB-накопителей поставляется пакетом pam-manager вместе с приложением.", "The pam-manager package provides the application and its removable USB helper."));
    let command = match components::package_command(
        detect_distribution(root),
        remove,
        components::usb_package_owns_helper(root),
    ) {
        Ok((program, args)) => format!("{program} {}", args.join(" ")),
        Err(error) => {
            menu.finish(Err(error.to_string()))?;
            return Ok(false);
        }
    };
    println!("{command}");
    if !menu.root() {
        menu.wait()?;
        return Ok(false);
    }
    let explanation = if remove {
        menu.t("Будет удалён весь пакет PAM Manager. Сначала отключите правила, использующие USB-помощник.", "This removes the PAM Manager package. Restore rules that reference the USB helper first.")
    } else {
        menu.t("Установка компонента не включает ограничений входа. Используются настроенные подписанные источники пакетного менеджера.", "Installation uses configured package sources and leaves sign-in rules unchanged.")
    };
    if !menu.confirm(explanation, if remove { "REMOVE" } else { "INSTALL" })? {
        return Ok(false);
    }
    let result = components::manage_usb_package(remove).map_err(|error| error.to_string());
    let removed = result.is_ok() && remove;
    menu.finish(result)?;
    Ok(removed)
}

fn usb_component(root: &SystemRoot, menu: &Menu) -> Result<(), CliError> {
    println!("{} {PACKAGED_USB_HELPER}", menu.t("Путь:", "Path:"));
    println!(
        "{}",
        if components::usb_installed(root) {
            menu.t(
                "USB-помощник установлен пакетом pam-manager.",
                "USB helper installed by the pam-manager package.",
            )
        } else {
            menu.t(
                "Установка USB-помощника пакетом не подтверждена.",
                "USB helper package installation could not be verified.",
            )
        }
    );
    println!(
        "{}",
        menu.t(
            "Зависимость: системный pam_exec.so. Устройства: съёмные USB-накопители.",
            "Dependency: system pam_exec.so. Devices: removable USB storage."
        )
    );
    match components::usb_references(root) {
        Ok(references) if !references.is_empty() => println!(
            "{} {}",
            menu.t("Ссылки из PAM:", "PAM references:"),
            terminal_text(&references.join(", "))
        ),
        Ok(_) => println!(
            "{}",
            menu.t(
                "В просматриваемых конфигурациях ссылок нет.",
                "The inspected PAM configurations contain no references."
            )
        ),
        Err(error) => println!("{}", terminal_text(&error.to_string())),
    }
    match menu
        .choose(
            menu.t("Действия", "Actions"),
            &[
                menu.t("Токены и пользователи", "Tokens and users"),
                menu.t("Настроить вход SSH", "Configure SSH sign-in"),
            ],
        )?
        .as_str()
    {
        "1" => {
            menu.tokens()?;
        }
        "2" => sign_in(root, menu)?,
        _ => {}
    }
    Ok(())
}

pub fn sign_in(root: &SystemRoot, menu: &Menu) -> Result<(), CliError> {
    if !root.is_real_system() {
        return menu.finish(Err(menu
            .t(
                "Настройка входа доступна только в текущей системе.",
                "Sign-in configuration requires the running system.",
            )
            .into()));
    }
    loop {
        match menu
            .choose(
                menu.t("Настройка входа", "Configure sign-in"),
                &[
                    menu.t("SSH — USB-защита", "SSH USB protection"),
                    menu.t("Подготовить USB-токен", "Prepare USB token"),
                    menu.t("Создать локальную учётную запись", "Create local account"),
                ],
            )?
            .as_str()
        {
            "1" => {
                let ready = policy::ssh_editing_readiness().and_then(|_| {
                    let file =
                        pam_manager::services::read_service_file(root, Service::Sshd.name())?;
                    if !Service::Sshd.recognizes_managed_stack(&file.text) {
                        return Err("unsupported sshd PAM configuration".into());
                    }
                    Ok(())
                });
                match ready {
                    Ok(()) => menu.ssh_policy()?,
                    Err(error) => menu.finish(Err(error.to_string()))?,
                }
            }
            "2" => enroll_usb(menu)?,
            "3" => create_user(menu)?,
            "" | "0" | "b" | "q" | "quit" => return Ok(()),
            _ => {}
        }
    }
}

pub fn phone(menu: &Menu) -> Result<(), CliError> {
    println!("{}", menu.t(
        "Поддерживаемого телефонного компонента нет. ADB-авторизация разрешает отладку с компьютера. Для входа нужен отдельно проверенный протокол подтверждения подлинности телефона.",
        "A supported phone component is unavailable. ADB authorization permits debugging from a computer. Sign-in requires a separately verified phone authentication protocol.",
    ));
    menu.wait()
}

fn pick(menu: &Menu, title: &str, labels: &[String]) -> Result<Option<usize>, CliError> {
    let labels: Vec<_> = labels.iter().map(String::as_str).collect();
    Ok(menu
        .choose(title, &labels)?
        .parse::<usize>()
        .ok()
        .and_then(|i| i.checked_sub(1))
        .filter(|&i| i < labels.len()))
}

fn pick_usb(menu: &Menu) -> Result<Option<UsbStorageDevice>, CliError> {
    let root = SystemRoot::real_system();
    let inventory = match collect_devices(&root) {
        Ok(inventory) => inventory,
        Err(error) => {
            menu.finish(Err(error.to_string()))?;
            return Ok(None);
        }
    };
    if inventory.devices.is_empty() {
        menu.finish(Err(menu
            .t(
                "USB-накопители не обнаружены.",
                "No USB storage devices detected.",
            )
            .into()))?;
        return Ok(None);
    }
    let profiles = device_profiles::profiles()
        .map_err(|error| CliError::new(menu.tr.language(), error.to_string()))?;
    let labels: Vec<_> = inventory
        .devices
        .iter()
        .map(|device| {
            let registration = UsbIdentity::from_device(device).ok().and_then(|identity| {
                profiles
                    .iter()
                    .find(|profile| profile.identity.matches(&identity))
            });
            let name = registration.map_or_else(
                || menu.t("без профиля", "no profile"),
                |profile| profile.label.as_str(),
            );
            format!(
                "{} · {} · {}",
                terminal_text(&device.name),
                terminal_text(&device.scan_id),
                terminal_text(name)
            )
        })
        .collect();
    let selected = pick(
        menu,
        menu.t("Выберите USB-накопитель", "Select USB storage"),
        &labels,
    )?;
    if let Some(selected) = selected {
        let original = &inventory.devices[selected];
        let refreshed = refresh_device(&root, &original.scan_id)
            .map_err(|error| CliError::new(menu.tr.language(), error.to_string()))?;
        if refreshed.as_ref().is_some_and(|device| {
            device.usb == original.usb && device.block_devices == original.block_devices
        }) {
            return Ok(refreshed);
        }
        menu.finish(Err(menu
            .t(
                "Устройство изменилось. Повторите выбор.",
                "The device changed. Select it again.",
            )
            .into()))?;
    }
    Ok(None)
}

pub fn profiles(menu: &Menu) -> Result<(), CliError> {
    if !menu.root() {
        return menu.wait();
    }
    loop {
        match menu
            .choose(
                menu.t("Профили устройств", "Device profiles"),
                &[
                    menu.t(
                        "Сохранить профиль подключённого USB",
                        "Save profile for connected USB",
                    ),
                    menu.t(
                        "Просмотреть, переименовать или удалить профиль",
                        "View, rename or remove profile",
                    ),
                ],
            )?
            .as_str()
        {
            "1" => {
                let Some(device) = pick_usb(menu)? else {
                    continue;
                };
                let identity = match UsbIdentity::from_device(&device) {
                    Ok(identity) => identity,
                    Err(error) => {
                        menu.finish(Err(error.to_string()))?;
                        continue;
                    }
                };
                if device_profiles::profiles()
                    .in_menu(menu)?
                    .iter()
                    .any(|profile| profile.identity.matches(&identity))
                {
                    menu.finish(Err(menu
                        .t(
                            "Профиль уже существует.",
                            "The device already has a profile.",
                        )
                        .into()))?;
                    continue;
                }
                println!(
                    "{}",
                    device_views::device_detail(&device, menu.tr, crate::cli::terminal_width())
                );
                println!(
                    "{} {}",
                    menu.t("Имя устройства:", "Device name:"),
                    terminal_text(&device.name)
                );
                let Some(label) = menu.input(menu.t("Имя профиля: ", "Profile name: "))?
                else {
                    continue;
                };
                println!(
                    "{} {:?} | {:?} | {} | {}",
                    menu.t("Локальный профиль:", "Local profile:"),
                    identity.vendor_id,
                    identity.product_id,
                    terminal_text(identity.serial.as_deref().unwrap_or("—")),
                    terminal_text(&identity.volume_ids.join(", "))
                );
                if menu.confirm(menu.t("Имя и идентификаторы сохранятся только в PAM Manager. Правила входа не изменятся.", "The name and identifiers are stored locally by PAM Manager. Sign-in rules stay unchanged."), "SAVE")? {
                    let refreshed = refresh_device(&SystemRoot::real_system(), &device.scan_id).in_menu(menu)?
                        .as_ref().map(UsbIdentity::from_device).transpose().in_menu(menu)?;
                    if refreshed.as_ref() != Some(&identity) {
                        menu.finish(Err(menu.t("Устройство изменилось. Повторите выбор.", "The device changed. Select it again.").into()))?;
                        continue;
                    }
                    menu.finish(device_profiles::save_profile(identity, None, Some(label)).map_err(|error| error.to_string()))?;
                }
            }
            "2" => {
                let profiles = device_profiles::profiles().in_menu(menu)?;
                if profiles.is_empty() {
                    println!(
                        "{}",
                        menu.t(
                            "Профили ещё не созданы.",
                            "No device profiles have been saved."
                        )
                    );
                    menu.wait()?;
                    continue;
                }
                let labels: Vec<_> = profiles
                    .iter()
                    .map(|profile| terminal_text(&profile.label))
                    .collect();
                let Some(index) = pick(
                    menu,
                    menu.t("Сохранённые USB-профили", "Saved USB profiles"),
                    &labels,
                )?
                else {
                    continue;
                };
                let profile = &profiles[index];
                println!(
                    "{}  USB  {:04x?}:{:04x?}  {}  {}",
                    terminal_text(&profile.label),
                    profile.identity.vendor_id,
                    profile.identity.product_id,
                    terminal_text(profile.identity.serial.as_deref().unwrap_or("—")),
                    terminal_text(&profile.identity.volume_ids.join(", "))
                );
                let choice = menu.choose(
                    menu.t("Действия с профилем", "Profile actions"),
                    &[
                        menu.t("Переименовать", "Rename"),
                        menu.t("Удалить профиль", "Remove profile"),
                    ],
                )?;
                let label = match choice.as_str() {
                    "1" => match menu.input(menu.t("Новое имя: ", "New name: "))? {
                        Some(label) => Some(label),
                        None => continue,
                    },
                    "2" => None,
                    _ => continue,
                };
                if menu.confirm(menu.t("Действие меняет только локальный профиль. Зарегистрированный токен останется действующим.", "This changes the local profile only. An enrolled token remains valid."), "SAVE")? {
                    menu.finish(device_profiles::save_profile(profile.identity.clone(), Some(profile), label).map_err(|error| error.to_string()))?;
                }
            }
            "" | "0" | "b" | "q" | "quit" => return Ok(()),
            _ => {}
        }
    }
}

fn available_mounts(device: &UsbStorageDevice) -> Result<Vec<PathBuf>, Error> {
    let mut block_numbers = Vec::new();
    for block in &device.block_devices {
        for node in std::iter::once(&block.device_node)
            .chain(block.partitions.iter().map(|part| &part.device_node))
        {
            let metadata = std::fs::metadata(node)?;
            if !metadata.file_type().is_block_device() {
                return Err("USB inventory entry is not a block device".into());
            }
            let dev = metadata.rdev();
            block_numbers.push(format!(
                "{}:{}",
                rustix::fs::major(dev),
                rustix::fs::minor(dev)
            ));
        }
    }
    let mut paths: Vec<_> = linux::mounts()?
        .into_iter()
        .filter(|mount| {
            block_numbers.contains(&mount.device) && linux::medium(&mount.path, false).is_ok()
        })
        .map(|mount| mount.path)
        .collect();
    paths.sort_unstable();
    paths.dedup();
    Ok(paths)
}

pub fn enroll_usb(menu: &Menu) -> Result<(), CliError> {
    if !menu.root() {
        return menu.wait();
    }
    let Some(device) = pick_usb(menu)? else {
        return Ok(());
    };
    let paths = available_mounts(&device).in_menu(menu)?;
    if paths.is_empty() {
        return menu.finish(Err(menu.t("Нет безопасной точки монтирования выбранного накопителя. Смонтируйте его с правами администратора.", "No safe mount point for the selected storage. Mount it as an administrator.").into()));
    }
    let labels: Vec<_> = paths
        .iter()
        .map(|path| terminal_text(&path.display().to_string()))
        .collect();
    let Some(index) = pick(menu, menu.t("Точка монтирования", "Mount point"), &labels)?
    else {
        return Ok(());
    };
    let path = &paths[index];
    let (_, users) = pam_manager::users::read_users(&SystemRoot::real_system()).in_menu(menu)?;
    let accounts: Vec<_> = users
        .iter()
        .filter(|user| {
            user.category == UserCategory::RegularUidRange && usb_auth::valid_user(&user.username)
        })
        .collect();
    let labels: Vec<_> = accounts
        .iter()
        .map(|user| terminal_text(&user.username))
        .collect();
    let Some(index) = pick(
        menu,
        menu.t("Локальная учётная запись", "Local account"),
        &labels,
    )?
    else {
        return Ok(());
    };
    let username = &accounts[index].username;
    if let Ok(store) = usb_auth::system_store() {
        if let Ok(policy) = Policy::load(&store) {
            if policy
                .tokens
                .iter()
                .any(|token| !token.revoked && token.path == *path)
            {
                return menu.finish(Err(menu
                    .t(
                        "В этой точке уже зарегистрирован токен.",
                        "A token is already enrolled at this mount point.",
                    )
                    .into()));
            }
        }
    }
    println!(
        "{} → {}",
        terminal_text(&path.display().to_string()),
        terminal_text(username)
    );
    if menu.confirm(menu.t("Секрет токена будет записан на флешку. Ограничение входа включается отдельным действием.", "This writes a token secret to the USB drive. Apply the sign-in rule separately."), "ENROLL")? {
        let refreshed = refresh_device(&SystemRoot::real_system(), &device.scan_id).in_menu(menu)?;
        if refreshed.as_ref() != Some(&device) || !available_mounts(&device).in_menu(menu)?.contains(path) {
            return menu.finish(Err(menu.t("Носитель или точка монтирования изменились.", "The device or mount point changed.").into()));
        }
        let result = linux::enroll(path, username, false).map(|id| {
            println!("{} {id}",menu.t("Токен зарегистрирован.", "Token enrolled."));
        });
        menu.finish(result.map_err(|error| error.to_string()))?;
    }
    Ok(())
}

pub fn create_user(menu: &Menu) -> Result<(), CliError> {
    if !menu.root() {
        return menu.wait();
    }
    let Some(user) = menu.input(menu.t("Имя новой учётной записи: ", "New account name: "))?
    else {
        return Ok(());
    };
    if !components::valid_account_name(&user) {
        return menu.finish(Err(menu.t("Введите до 32 строчных латинских букв, цифр, дефисов или подчёркиваний. Первый символ — буква.", "Use up to 32 lowercase ASCII letters, digits, hyphens or underscores. Start with a letter.").into()));
    }
    println!("{} {user}", menu.t("Пользователь:", "User:"));
    if !menu.confirm(menu.t("Будет создана обычная учётная запись с домашним каталогом, собственной группой и /bin/bash. Система выберет свободный UID.", "Create a regular account with a home directory, private group and /bin/bash. The system selects an available UID."), "CREATE")? { return Ok(()); }
    if let Err(error) = components::create_local_account(&user) {
        return menu.finish(Err(error.to_string()));
    }
    let (_, users) = pam_manager::users::read_users(&SystemRoot::real_system()).in_menu(menu)?;
    if let Some(account) = users.iter().find(|account| account.username == user) {
        println!(
            "{}  UID={}  GID={}  {}",
            terminal_text(&account.username),
            account.uid,
            account.primary_gid,
            terminal_text(&account.home)
        );
    }
    if menu.confirm(menu.t("Задать пароль через системную команду passwd? Без пароля вход по паролю останется закрытым.", "Set a password through the system passwd command? Password sign-in remains locked without one."), "PASSWD")? {
        menu.finish(components::set_new_account_password(&user).map_err(|error| error.to_string()))?;
    }
    Ok(())
}
