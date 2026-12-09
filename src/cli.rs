use crate::device_views;
use crate::event_views::{self, EventOptions};
use crate::pam_browser;
use crate::preferences::PreferenceStore;
use crate::render::{table, Color, Column};
use crate::runtime_views::{self, RuntimeCommand};
use crate::usb_views::{self, UsbCommand};
use pam_manager::analysis::{analyze, analyze_with, detect_distribution};
use pam_manager::devices::{collect_devices, refresh_device};
use pam_manager::locale::{Language, Translator};
use pam_manager::metadata::MetadataScope;
use pam_manager::model::*;

use pam_manager::package_update::{self, PackageError};
use pam_manager::paths::SystemRoot;
use pam_manager::update::{check_update, InstallSource, UpdateChannel};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

#[derive(Debug)]
pub struct CliError {
    language: Language,
    message: String,
}

impl CliError {
    pub(crate) fn new(language: Language, message: impl Into<String>) -> Self {
        Self {
            language,
            message: message.into(),
        }
    }
}
impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}: {}",
            Translator::new(self.language).choose("Ошибка", "Error"),
            self.message
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Command {
    Interactive,
    Status,
    Users(bool),
    Access,
    Modules,
    Module(String),
    Services,
    Service(String),
    Devices,
    Device(String),
    Update,
    Events(EventOptions),
    Runtime(RuntimeCommand),
    Usb(UsbCommand),
    Pam(crate::policy_views::PamCommand),
    Help,
    Version,
}

struct Options {
    command: Command,
    root: PathBuf,
    no_color: bool,
    language: Language,
}

pub fn run(args: Vec<String>) -> Result<(), CliError> {
    let preferences = PreferenceStore::from_environment();
    // Privileged policy operations do not consult HOME/XDG-controlled preferences.
    let persisted = if args.iter().any(|a| a == "pam") {
        Language::Russian
    } else {
        preferences.load()
    };
    let language = language_override(&args, persisted)?.unwrap_or(persisted);
    let options = parse_args(args, language)?;
    let translator = Translator::new(options.language);
    if options.command == Command::Help {
        println!("{}", help(translator));
        return Ok(());
    }
    if options.command == Command::Version {
        println!("pam-manager {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if options.command == Command::Update {
        return run_update(translator);
    }
    if let Command::Events(events) = &options.command {
        if options.root != std::path::Path::new("/") {
            return Err(CliError::new(
                language,
                translator.choose(
                    "events читает journal текущей системы и не поддерживает --root",
                    "events reads the running system journal and does not support --root",
                ),
            ));
        }
        return event_views::run(events, translator, terminal_width())
            .map_err(|message| CliError::new(language, message));
    }
    if let Command::Runtime(command) = &options.command {
        if options.root != std::path::Path::new("/") {
            return Err(CliError::new(
                language,
                translator.choose(
                    "Эта команда не поддерживает --root",
                    "This command does not support --root",
                ),
            ));
        }
        return runtime_views::run(command, translator).map_err(|e| CliError::new(language, e));
    }
    if let Command::Usb(command) = &options.command {
        if options.root != std::path::Path::new("/") {
            return Err(CliError::new(
                language,
                translator.choose(
                    "USB auth не поддерживает --root",
                    "USB auth does not support --root",
                ),
            ));
        }
        return usb_views::run(command, translator).map_err(|e| CliError::new(language, e));
    }
    if let Command::Pam(command) = &options.command {
        if options.root != std::path::Path::new("/") {
            return Err(CliError::new(language, "policy does not support --root"));
        }
        return crate::policy_views::run(command, translator)
            .map_err(|e| CliError::new(language, e));
    }
    let root = SystemRoot::new(&options.root);
    let color = Color::new(
        !options.no_color && env::var_os("NO_COLOR").is_none() && io::stdout().is_terminal(),
    );
    if options.command == Command::Devices {
        let inventory = collect_devices(&root).map_err(|error| read_error(language, error))?;
        println!(
            "{}",
            device_views::devices_view(&inventory, false, translator, terminal_width())
        );
        return Ok(());
    }
    if let Command::Device(id) = &options.command {
        let device = refresh_device(&root, id)
            .map_err(|error| read_error(language, error))?
            .ok_or_else(|| {
                CliError::new(
                    language,
                    translator.choose(
                        "устройство не обнаружено; обновите список",
                        "device is no longer detected; refresh the list",
                    ),
                )
            })?;
        println!(
            "{}",
            device_views::device_detail(&device, translator, terminal_width())
        );
        return Ok(());
    }
    match options.command {
        Command::Interactive => interactive(&root, language, color, &preferences),
        Command::Services => pam_browser::list_services(&root, translator),
        Command::Service(name) => pam_browser::service(&root, &name, translator),
        Command::Modules => pam_browser::list_modules(&root, translator),
        Command::Module(name) => pam_browser::module(&root, &name, translator),
        Command::Users(all) => {
            let (_, users) = pam_manager::users::read_users(&root)
                .map_err(|error| read_error(language, error))?;
            println!("{}", users_view(&users, all, false, translator));
            Ok(())
        }
        Command::Status | Command::Access => {
            let analysis = quick_analysis(&root).map_err(|error| read_error(language, error))?;
            if options.command == Command::Access {
                println!("{}", access_view(&analysis, translator));
            } else {
                println!(
                    "{}",
                    status_view(
                        &root,
                        &analysis,
                        pam_manager::devices::collect_devices_basic(&root)
                            .ok()
                            .map(|value| value.devices.len()),
                        translator,
                        color
                    )
                );
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn language_override(args: &[String], fallback: Language) -> Result<Option<Language>, CliError> {
    let mut result = None;
    let mut index = 0;
    while index < args.len() {
        let value = if args[index] == "--lang" {
            index += 1;
            args.get(index).map(String::as_str)
        } else {
            args[index].strip_prefix("--lang=")
        };
        if let Some(value) = value {
            result =
                Some(Language::parse(value).ok_or_else(|| {
                    CliError::new(fallback, format!("unknown language '{value}'"))
                })?);
        }
        index += 1;
    }
    Ok(result)
}

fn parse_args(args: Vec<String>, language: Language) -> Result<Options, CliError> {
    let mut root = PathBuf::from("/");
    let mut no_color = false;
    let mut positional = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--root" | "--lang" => {
                let option = args[index].clone();
                index += 1;
                let value = args
                    .get(index)
                    .ok_or_else(|| CliError::new(language, format!("{option} requires a value")))?;
                if option == "--root" {
                    root = value.into();
                }
            }
            "--no-color" => no_color = true,
            "--yes" => {}
            "-h" | "--help" => positional.push("help".into()),
            "-V" | "--version" => positional.push("version".into()),
            value if value.starts_with("--root=") => {
                root = value.trim_start_matches("--root=").into()
            }
            value if value.starts_with("--lang=") => {}
            value => positional.push(value.into()),
        }
        index += 1;
    }
    let command = match positional.first().map(String::as_str) {
        None => Command::Interactive,
        Some("status" | "overview") if positional.len() == 1 => Command::Status,
        Some("users") if positional.len() == 1 => Command::Users(false),
        Some("users")
            if positional.as_slice().get(1).map(String::as_str) == Some("--all")
                && positional.len() == 2 =>
        {
            Command::Users(true)
        }
        Some("access" | "sign-in") if positional.len() == 1 => Command::Access,
        Some("modules") if positional.len() == 1 => Command::Modules,
        Some("module") if positional.len() == 2 => Command::Module(positional[1].clone()),
        Some("services" | "configurations") if positional.len() == 1 => Command::Services,
        Some("service") if positional.len() == 2 => Command::Service(positional[1].clone()),
        Some("devices" | "usb") if positional.len() == 1 => Command::Devices,
        Some("usb") => Command::Usb(
            usb_views::parse(&positional[1..], Translator::new(language))
                .map_err(|e| CliError::new(language, e))?,
        ),
        Some("pam") => Command::Pam(
            crate::policy_views::parse(&positional[1..], Translator::new(language))
                .map_err(|e| CliError::new(language, e))?,
        ),
        Some("device") if positional.len() == 2 => Command::Device(positional[1].clone()),
        Some("update") if positional.len() == 1 => Command::Update,
        Some("events") => Command::Events(
            event_views::parse(&positional[1..], Translator::new(language))
                .map_err(|message| CliError::new(language, message))?,
        ),
        Some("monitor" | "rules" | "notify") => Command::Runtime(
            runtime_views::parse(&positional, Translator::new(language))
                .map_err(|e| CliError::new(language, e))?,
        ),
        Some("help") if positional.len() == 1 => Command::Help,
        Some("version") if positional.len() == 1 => Command::Version,
        Some(value) => {
            return Err(CliError::new(
                language,
                format!(
                    "{} '{value}'\n\n{}",
                    Translator::new(language).choose("неожиданный аргумент", "unexpected argument"),
                    help(Translator::new(language))
                ),
            ))
        }
    };
    Ok(Options {
        command,
        root,
        no_color,
        language,
    })
}

fn interactive(
    root: &SystemRoot,
    initial_language: Language,
    color: Color,
    preferences: &PreferenceStore,
) -> Result<(), CliError> {
    let mut language = initial_language;
    loop {
        let tr = Translator::new(language);
        let menu = crate::operations_menu::Menu { tr, color };
        separate_screen();
        println!("{}", main_menu(tr));
        let choice = normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), language)?;
        let result = match choice.as_str() {
            "1" => pam_browser::services_menu(root, tr, color),
            "2" => crate::configuration_menu::modules(root, &menu),
            "3" => interactive_users(root, &menu),
            "4" => usb_menu(root, tr, color),
            "5" if root.is_real_system() => menu.activity().map(|_| ()),
            "5" => pause_view(
                tr.choose(
                    "Журнал доступен для текущей системы.",
                    "Journal access requires the running system.",
                ),
                language,
            ),
            "6" => tools_menu(root, tr, color),
            "7" => {
                println!("{}", tr.language_menu());
                match normalized_prompt(
                    tr.choose("Выберите язык: ", "Select a language: "),
                    language,
                )?
                .as_str()
                {
                    "1" => language = Language::Russian,
                    "2" => language = Language::English,
                    _ => continue,
                }
                if preferences.save(language).is_err() {
                    println!(
                        "{}",
                        Translator::new(language)
                            .choose("Не удалось сохранить язык.", "Could not save language.")
                    );
                }
                Ok(())
            }
            "8" => interactive_update(tr, color, root.is_real_system()),
            "9" => crate::configuration_menu::sign_in(root, &menu),
            "0" | "q" | "quit" => return Ok(()),
            _ => continue,
        };
        if let Err(error) = result {
            pause_view(&error.to_string(), language)?;
        }
    }
}

fn simple_menu(tr: Translator, entries: &[&str]) -> Result<String, CliError> {
    for (index, label) in entries.iter().enumerate() {
        println!("  {}  {label}", index + 1);
    }
    println!("  0  {}", tr.choose("Назад", "Back"));
    normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), tr.language())
}

fn usb_menu(root: &SystemRoot, tr: Translator, color: Color) -> Result<(), CliError> {
    let entries = [
        tr.choose("Подключённые USB-носители", "Connected USB storage"),
        tr.choose("USB-токены", "USB tokens"),
        tr.choose("Профили устройств", "Device profiles"),
        tr.choose("Телефон Android", "Android phone"),
    ];
    loop {
        println!(
            "\n{}",
            tr.choose("USB-аутентификация", "USB authentication")
        );
        let entries = if root.is_real_system() {
            &entries[..]
        } else {
            &entries[..1]
        };
        match simple_menu(tr, entries)?.as_str() {
            "1" => {
                interactive_devices(root, tr)?;
            }
            "2" if root.is_real_system() => {
                (crate::operations_menu::Menu { tr, color }).tokens()?;
            }
            "3" if root.is_real_system() => {
                crate::configuration_menu::profiles(&crate::operations_menu::Menu { tr, color })?;
            }
            "4" if root.is_real_system() => {
                crate::configuration_menu::phone(&crate::operations_menu::Menu { tr, color })?
            }
            "0" | "" | "b" | "q" | "quit" => return Ok(()),
            _ => {}
        }
    }
}

fn tools_menu(root: &SystemRoot, tr: Translator, color: Color) -> Result<(), CliError> {
    let entries = [
        tr.choose("Статус системы", "System status"),
        tr.choose("Диагностика PAM", "PAM diagnostics"),
        tr.choose("Способы входа", "Sign-in methods"),
        tr.choose("Инвентаризация модулей", "Module inventory"),
        tr.choose("Инвентаризация конфигураций", "Configuration inventory"),
        tr.choose("Транзакции и TOML policy", "Transactions and TOML policy"),
    ];
    let entries = if root.is_real_system() {
        &entries[..]
    } else {
        &entries[..5]
    };
    loop {
        println!(
            "\n{}",
            tr.choose("Дополнительные инструменты", "Additional tools")
        );
        let option = simple_menu(tr, entries)?;
        match option.as_str() {
            "0" | "" | "b" | "q" | "quit" => return Ok(()),
            "6" if root.is_real_system() => {
                (crate::operations_menu::Menu { tr, color }).policy()?;
            }
            "1" | "2" | "3" | "4" | "5" => {
                let analyzed = if option == "4" {
                    analyze(root)
                } else {
                    quick_analysis(root)
                };
                let analysis = analyzed.map_err(|error| read_error(tr.language(), error))?;
                let view = match option.as_str() {
                    "1" => status_view(
                        root,
                        &analysis,
                        pam_manager::devices::collect_devices_basic(root)
                            .ok()
                            .map(|data| data.devices.len()),
                        tr,
                        color,
                    ),
                    "2" => configuration_check_view(&analysis, tr, color),
                    "3" => access_view(&analysis, tr),
                    "4" => modules_view(&analysis, false, tr, color),
                    _ => services_view(&analysis, false, tr, color),
                };
                pause_view(&view, tr.language())?;
            }
            _ => {}
        }
    }
}

fn interactive_update(tr: Translator, color: Color, real_system: bool) -> Result<(), CliError> {
    separate_screen();
    println!("{}", update_view(tr));
    if real_system {
        if let Err(error) = run_package_update(tr, color) {
            println!("{error}");
        }
    } else {
        println!(
            "{}",
            tr.choose(
                "Обновление доступно только для текущей системы.",
                "Updates require the running system."
            )
        );
    }
    let _ = prompt(tr.choose("0 — назад: ", "0 — back: "), tr.language())?;
    Ok(())
}

fn run_package_update(tr: Translator, color: Color) -> Result<(), CliError> {
    let explain = |error| package_update_message(tr, error);
    let source = match package_update::current_source() {
        Ok(InstallSource::Dpkg) => InstallSource::Dpkg,
        Ok(InstallSource::Pacman) => InstallSource::Pacman,
        Ok(other) => {
            run_update(tr)?;
            println!("{}", explain(PackageError::Unsupported(other)));
            return Ok(());
        }
        Err(error) => {
            println!("{}", explain(error));
            return Ok(());
        }
    };
    let manager = if source == InstallSource::Dpkg {
        "APT"
    } else {
        "Pacman"
    };
    let installed = match package_update::package_version(source) {
        Ok(version) => version,
        Err(error) => {
            println!("{}", explain(error));
            return Ok(());
        }
    };
    println!(
        "{}: {installed} ({manager})",
        tr.choose("Установленный пакет", "Installed package")
    );
    println!(
        "{}",
        tr.choose(
            "Проверяю подписанный репозиторий PAM Manager…",
            "Checking the signed PAM Manager repository…"
        )
    );
    let plan = match package_update::check(source) {
        Ok(plan) => plan,
        Err(error) => {
            println!("{}", explain(error));
            return Ok(());
        }
    };
    if let Some(version) = &plan.available {
        println!(
            "{}: {version}",
            tr.choose("Версия в репозитории", "Repository version")
        );
    }
    if !plan.can_install() {
        println!("{}", tr.choose(
            "В подписанном репозитории нет более новой версии для вашего канала. Версия в GitHub Releases может появиться раньше пакетной публикации.",
            "The signed repository has no newer version for your channel. A GitHub Release can appear before its packages reach the repository."
        ));
        return Ok(());
    }
    println!(
        "\n  1  {}\n  0  {}",
        tr.choose("Установить обновление", "Install update"),
        tr.choose("Назад", "Back")
    );
    if normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), tr.language())? != "1"
    {
        return Ok(());
    }
    println!(
        "{}",
        if source == InstallSource::Dpkg {
            tr.choose("APT обновит пакет pam-manager. Система может запросить пароль администратора.",
                  "APT will upgrade the pam-manager package. The system may prompt for administrator authorization.")
        } else {
            tr.choose("Pacman выполнит полное обновление Arch (pacman -Syu), включая pam-manager. Проверьте список пакетов перед подтверждением Pacman.",
                  "Pacman will perform a full Arch upgrade (pacman -Syu), including pam-manager. Review the package list before confirming in Pacman.")
        }
    );
    let menu = crate::operations_menu::Menu { tr, color };
    if !menu.confirm(
        tr.choose("Подтвердите установку.", "Confirm installation."),
        "UPDATE",
    )? {
        return Ok(());
    }
    match plan.install() {
        Ok(version) => println!(
            "{} {version}. {}",
            tr.choose("Установлена версия", "Installed version"),
            tr.choose(
                "Закройте и заново откройте PAM Manager.",
                "Close and reopen PAM Manager."
            )
        ),
        Err(error) => println!("{}", explain(error)),
    }
    Ok(())
}

fn package_update_message(tr: Translator, error: PackageError) -> String {
    let message = match error {
        PackageError::Unsupported(_) => tr.choose("Установка из меню доступна для системного пакета APT или Pacman.", "Installation from the menu requires an APT or Pacman system package."),
        PackageError::Tool(tool) => return format!("{}: {tool}", tr.choose("Системная утилита отсутствует или не прошла проверку", "System tool is missing or failed its trust check")),
        PackageError::Source => tr.choose("Подключите официальный подписанный репозиторий PAM Manager по инструкции проекта.", "Connect the official signed PAM Manager repository using the project instructions."),
        PackageError::Network => tr.choose("Репозиторий недоступен. Проверьте подключение и повторите проверку.", "The repository is unreachable. Check your connection and try again."),
        PackageError::Trust => tr.choose("Проверка подписи или срока действия не прошла. Проверьте часы, ключ и состояние репозитория. Сохраните проверку подписей включённой.", "Signature or expiry verification failed. Check the clock, key and repository status. Keep signature verification enabled."),
        PackageError::Locked => tr.choose("Менеджер пакетов занят. Дождитесь окончания другой операции и повторите проверку.", "The package manager is busy. Wait for the other operation and try again."),
        PackageError::Authorization => tr.choose("Система не предоставила права администратора. Запустите обновление в терминале с доступом к sudo.", "Administrator authorization failed. Run the updater from a terminal with sudo access."),
        PackageError::SshRule => tr.choose("Замена пакета заблокирована USB-правилом. Восстановите исходную конфигурацию из независимой локальной консоли и повторите обновление.", "A USB rule blocked package replacement. Restore the original configuration from an independent local console and retry."),
        PackageError::CandidateChanged => tr.choose("Установленный пакет или доступная версия изменились. Проверьте обновления заново.", "The installed package or available version changed. Check for updates again."),
        PackageError::Failed => tr.choose("Операция пакетного менеджера не завершилась. Устраните причину из его сообщения и повторите проверку.", "The package operation failed. Resolve the package manager's reported error and check again."),
        PackageError::Verification => tr.choose("Не удалось подтвердить ожидаемую версию пакета.", "Could not verify the expected package version."),
        PackageError::Unchanged => tr.choose("Менеджер пакетов завершился успешно, но установленная версия не изменилась.", "The package manager reported success, but the installed version did not change."),
    };
    message.to_owned()
}

fn run_update(tr: Translator) -> Result<(), CliError> {
    let result = check_update().map_err(|error| {
        CliError::new(
            tr.language(),
            format!(
                "{}: {error}",
                tr.choose("Не удалось проверить релизы", "Could not check releases")
            ),
        )
    })?;
    println!(
        "{}: {}",
        tr.choose("Текущая версия", "Current version"),
        result.current
    );
    let source = match result.install_source {
        InstallSource::Pacman => "pacman",
        InstallSource::Dpkg => "apt/dpkg",
        InstallSource::Cargo => "Cargo",
        InstallSource::Unmanaged => {
            tr.choose("самостоятельная установка", "unmanaged installation")
        }
    };
    let channel = match result.channel {
        UpdateChannel::Stable => tr.choose("стабильный", "stable"),
        UpdateChannel::Preview => tr.choose("предварительный", "preview"),
    };
    println!(
        "{}: {source}",
        tr.choose("Установлено через", "Installed via")
    );
    println!("{}: {channel}", tr.choose("Канал", "Channel"));
    let Some(release) = result.latest else {
        println!(
            "{}",
            tr.choose(
                "В этом канале пока нет релизов.",
                "No releases yet in this channel."
            )
        );
        return Ok(());
    };
    println!(
        "{}: {}\n{}",
        tr.choose("Релиз на GitHub", "GitHub release"),
        release.version,
        release.url
    );
    if result.update_available {
        println!(
            "{}",
            tr.choose(
                "Доступна более новая версия.",
                "A newer version is available."
            )
        );
        match result.install_source {
            InstallSource::Pacman | InstallSource::Dpkg => println!("{}", tr.choose(
                "Откройте «Обновление» в меню. Установить можно ту версию, которая уже появилась в подписанном репозитории.",
                "Open Update in the menu to install the version available in the signed repository."
            )),
            InstallSource::Cargo => println!("{}", tr.choose(
                "Следуйте инструкции для вашей системы и уберите старый Cargo executable из PATH.",
                "Follow the instructions for your system and remove the old Cargo executable from PATH."
            )),
            InstallSource::Unmanaged => println!("{}", tr.choose(
                "Для обновления следуйте инструкции релиза для вашей системы.",
                "Follow the release instructions for your system to update."
            )),
        }
    } else {
        println!(
            "{}",
            tr.choose(
                "Более новой версии в этом канале нет.",
                "No newer version is available in this channel."
            )
        );
    }
    Ok(())
}

fn update_view(tr: Translator) -> String {
    format!(
        "{}\n{}\n\n{}: {}\n",
        tr.choose("Обновление", "Update"),
        line(),
        tr.choose("Текущая версия", "Current version"),
        env!("CARGO_PKG_VERSION")
    )
}

fn interactive_users(
    root: &SystemRoot,
    menu: &crate::operations_menu::Menu,
) -> Result<(), CliError> {
    let tr = menu.tr;
    let mut all = false;
    loop {
        let (_, users) = pam_manager::users::read_users(root)
            .map_err(|error| read_error(tr.language(), error))?;
        if root.is_real_system() {
            println!(
                "{}",
                tr.choose(
                    "n  Создать локальную учётную запись",
                    "n  Create local account"
                )
            );
        }

        separate_screen();
        println!("{}", users_view(&users, all, true, tr));
        let prompt = if all {
            tr.choose(
                "Номер, a — обычные, 0 — назад: ",
                "Number, a — regular, 0 — back: ",
            )
        } else {
            tr.choose(
                "Номер, a — системные, 0 — назад: ",
                "Number, a — system accounts, 0 — back: ",
            )
        };
        let selection = normalized_prompt(prompt, tr.language())?;
        match selection.as_str() {
            "n" if root.is_real_system() => {
                crate::configuration_menu::create_user(menu)?;
                continue;
            }
            "a" => {
                all = !all;
                continue;
            }
            "" | "0" | "b" | "q" | "quit" => return Ok(()),
            _ => {}
        }
        let users = selected_users(&users, all);
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(user) = users.get(index.saturating_sub(1)) {
                pause_view(&user_detail(user, tr), tr.language())?;
            }
        }
    }
}

fn interactive_devices(root: &SystemRoot, tr: Translator) -> Result<bool, CliError> {
    loop {
        let inventory = collect_devices(root).map_err(|error| read_error(tr.language(), error))?;
        separate_screen();
        println!(
            "{}",
            device_views::devices_view(&inventory, true, tr, terminal_width())
        );
        let selection = normalized_prompt(
            tr.choose(
                "Номер, r — обновить, 0 — назад: ",
                "Number, r — refresh, 0 — back: ",
            ),
            tr.language(),
        )?;
        match selection.as_str() {
            "r" => continue,
            "" | "b" => return Ok(false),
            "0" | "q" | "quit" => return Ok(true),
            _ => {}
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(selected) = inventory.devices.get(index.saturating_sub(1)) {
                let id = selected.scan_id.clone();
                match refresh_device(root, &id).map_err(|error| read_error(tr.language(), error))? {
                    Some(device) => {
                        let mut view = device_views::device_detail(&device, tr, terminal_width());
                        if root.is_real_system() {
                            let identity =
                                pam_manager::device_profiles::UsbIdentity::from_device(&device);
                            let status = match (pam_manager::device_profiles::profiles(), identity)
                            {
                                (Ok(profiles), Ok(identity)) => profiles
                                    .iter()
                                    .find(|profile| profile.identity.matches(&identity))
                                    .map(|profile| {
                                        crate::operations_menu::terminal_text(&profile.label)
                                    })
                                    .unwrap_or_else(|| {
                                        tr.choose("не сохранён", "not saved").into()
                                    }),
                                _ => tr
                                    .choose("сведения недоступны", "status unavailable")
                                    .into(),
                            };
                            view.push_str(&format!(
                                "\n{} {}",
                                tr.choose("Локальный профиль:", "Local profile:"),
                                status
                            ));
                        }
                        pause_view(&view, tr.language())?
                    }
                    None => println!(
                        "{}",
                        tr.choose(
                            "Устройство отключено. Обновите список.",
                            "Device disconnected. Refresh the list."
                        )
                    ),
                }
            }
        }
    }
}

fn quick_analysis(root: &SystemRoot) -> pam_manager::Result<PamAnalysis> {
    let resolver =
        pam_manager::packages::SystemPackageOwnerResolver::detect(detect_distribution(root), false);
    analyze_with(root, &resolver)
}

fn status_view(
    root: &SystemRoot,
    analysis: &PamAnalysis,
    storage_count: Option<usize>,
    tr: Translator,
    color: Color,
) -> String {
    let errors = analysis
        .status
        .module_findings
        .iter()
        .filter(|finding| finding.severity == FindingSeverity::Error)
        .count()
        + analysis.status.parse_issue_count;
    let project = if pam_manager::components::usb_installed(root) {
        color.green(tr.choose(
            "установлен пакетом pam-manager",
            "installed by the pam-manager package",
        ))
    } else {
        tr.choose(
            "установка пакетом не подтверждена",
            "package installation unverified",
        )
        .into()
    };
    let distribution = match analysis.distribution {
        Distribution::Arch => "Arch Linux",
        Distribution::Kali => "Kali Linux",
        Distribution::Debian => "Debian",
        Distribution::Unknown => tr.choose("Не определён", "Unknown"),
    };
    format!("{}\n{}\n{}: {}\n\n{}\n  {:<30} {}\n\n{}\n  {:<30} {}\n  {:<30} {}\n\nPAM\n  {}\n    {}\n\n  {:<30} {}\n\nUSB\n  {:<30} {}",
        tr.choose("Статус", "Status"), line(), tr.choose("Дистрибутив", "Distribution"), distribution, tr.choose("Пользователи", "Users"), tr.choose("Обычные учётные записи", "Regular accounts"), analysis.status.regular_accounts,
        tr.choose("Вход", "Sign-in"), tr.choose("Точки входа", "Entry points"), analysis.status.entry_points, tr.choose("Пользователи с USB", "Users with USB"), analysis.status.users_with_usb,
        tr.choose("USB-помощник PAM Manager", "PAM Manager USB helper"), project, tr.choose("Ошибки", "Errors"), if errors == 0 { color.green("0") } else { color.red(errors.to_string()) },
        tr.choose("Доступные накопители", "Available storage devices"), storage_count.map(|value| value.to_string()).unwrap_or_else(|| "—".into()))
}

fn selected_users(users: &[UserInfo], system: bool) -> Vec<&UserInfo> {
    users
        .iter()
        .filter(|user| {
            let regular =
                user.category == UserCategory::RegularUidRange && user.shell_listed != Some(false);
            if system {
                !regular
            } else {
                regular
            }
        })
        .collect()
}

fn users_view(users: &[UserInfo], system: bool, numbered: bool, tr: Translator) -> String {
    let users = selected_users(users, system);
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required_with_max(tr.choose("ИМЯ", "NAME"), 32),
        Column::required("UID"),
        Column::required_with_max(tr.choose("ГРУППЫ", "GROUPS"), 44),
    ]);
    let rows = users
        .iter()
        .enumerate()
        .map(|(index, user)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.extend([
                user.username.clone(),
                user.uid.to_string(),
                list_or_dash(&user.groups),
            ]);
            row
        })
        .collect::<Vec<_>>();
    format!(
        "{}\n{}\n\n{}",
        if system {
            tr.choose("Системные учётные записи", "System accounts")
        } else {
            tr.choose("Пользователи", "Users")
        },
        line(),
        table(&columns, &rows, terminal_width())
    )
}

fn user_detail(user: &UserInfo, tr: Translator) -> String {
    format!(
        "{}\n  UID {}\n  {}  {} (GID {})\n  {}  {}\n  {}  {}\n  {}  {}",
        user.username,
        user.uid,
        tr.choose("Основная группа", "Primary group"),
        user.primary_group.as_deref().unwrap_or("—"),
        user.primary_gid,
        tr.choose("Дополнительные группы", "Supplementary groups"),
        list_or_dash(&user.supplementary_groups),
        tr.choose("Домашний каталог", "Home"),
        user.home,
        tr.choose("Оболочка", "Shell"),
        user.shell
    )
}

fn access_view(analysis: &PamAnalysis, tr: Translator) -> String {
    let users = selected_users(&analysis.users, false)
        .into_iter()
        .filter_map(|user| {
            analysis
                .access
                .iter()
                .find(|summary| summary.username == user.username)
                .map(|summary| {
                    format!(
                        "{}\n{}",
                        user.username,
                        entry_points_block(&summary.entry_points, tr)
                    )
                })
        })
        .collect::<Vec<_>>();
    format!(
        "{}\n{}\n{}\n\n{}",
        tr.choose("Способы входа", "Sign-in methods"),
        line(),
        tr.choose(
            "Ссылки из PAM-конфигураций. Доступность входа и результат аутентификации не проверялись.",
            "References from PAM configurations. Sign-in availability and authentication outcomes were not tested.",
        ),
        if users.is_empty() {
            "  —".into()
        } else {
            users.join("\n\n")
        }
    )
}

fn entry_points_block(points: &[AccessEntryPoint], tr: Translator) -> String {
    if points.is_empty() {
        return "  —".into();
    }
    points
        .iter()
        .map(|point| {
            let label = entry_label(point.kind, tr);
            let title = if label.eq_ignore_ascii_case(&point.service) {
                label.to_owned()
            } else {
                format!("{label} ({})", point.service)
            };
            let checks = if point.checks.is_empty() {
                "    —".to_owned()
            } else {
                point
                    .checks
                    .iter()
                    .map(|check| {
                        format!(
                            "    {}  ({})",
                            factor_label(&check.factor, tr),
                            check.module
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            let relationship = match point.relationship {
                CheckRelationship::AllRequired => {
                    format!(
                        "    {}",
                        tr.choose(
                            "В показанных строках указаны обязательные проверки",
                            "The listed rules specify required checks"
                        )
                    )
                }
                CheckRelationship::Complex => format!(
                    "    {}\n      {}",
                    tr.choose("Схема PAM", "PAM scheme"),
                    tr.choose(
                        "Требует просмотра конфигурации",
                        "Requires configuration review"
                    )
                ),
                CheckRelationship::Single => String::new(),
            };
            format!(
                "  {title}\n{}{}",
                checks,
                if relationship.is_empty() {
                    "".into()
                } else {
                    format!("\n{relationship}")
                }
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn entry_label(kind: EntryPointKind, tr: Translator) -> &'static str {
    match kind {
        EntryPointKind::Graphical => tr.choose("Графический вход", "Graphical sign-in"),
        EntryPointKind::Console => tr.choose("Консольный вход", "Console sign-in"),
        EntryPointKind::PrivilegeElevation => "sudo",
        EntryPointKind::RemoteShell => "SSH",
    }
}
fn factor_label(factor: &AuthenticationFactor, tr: Translator) -> String {
    match factor {
        AuthenticationFactor::Password => tr.choose("Пароль", "Password").into(),
        AuthenticationFactor::UsbDevice => tr.choose("USB-устройство", "USB device").into(),
        AuthenticationFactor::Phone => tr.choose("Телефон", "Phone").into(),
        AuthenticationFactor::UnknownModule(_) => {
            tr.choose("Другая PAM-проверка", "Other PAM check").into()
        }
    }
}

fn modules_view(analysis: &PamAnalysis, numbered: bool, tr: Translator, color: Color) -> String {
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required_with_max(tr.choose("МОДУЛЬ", "MODULE"), 40),
        Column::optional(tr.choose("ПРОИСХОЖДЕНИЕ", "ORIGIN")),
        Column::required_with_max(tr.choose("СОСТОЯНИЕ", "STATE"), 20),
        Column::required_with_max(tr.choose("УКАЗАН В", "REFERENCED IN"), 40),
    ]);
    let rows = analysis
        .modules
        .iter()
        .enumerate()
        .map(|(index, module)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.extend([
                module.name.clone(),
                styled_origin(module, tr, color),
                styled_state(module, analysis, tr, color),
                referenced_services(module),
            ]);
            row
        })
        .collect::<Vec<_>>();
    format!(
        "{}\n{}\n\n{}\n\n{}\n{}",
        tr.choose("PAM-модули", "PAM modules"),
        line(),
        table(&columns, &rows, terminal_width()),
        tr.choose("Замечания", "Findings"),
        aggregated_findings(&analysis.status.module_findings, tr, color)
    )
}

fn aggregated_findings(findings: &[ModuleFinding], tr: Translator, color: Color) -> String {
    if findings.is_empty() {
        return "  —".into();
    }
    let mut grouped = BTreeMap::<(&str, FindingSeverity), BTreeSet<&str>>::new();
    for finding in findings {
        grouped
            .entry((&finding.module, finding.severity))
            .or_default()
            .insert(&finding.service);
    }
    grouped
        .into_iter()
        .map(|((module, severity), services)| {
            let meaning = match severity {
                FindingSeverity::Information => {
                    tr.choose("optional module unavailable", "optional module unavailable")
                }
                FindingSeverity::Review => {
                    tr.choose("влияние требует проверки", "impact needs review")
                }
                FindingSeverity::Error => tr.choose(
                    "обязательный модуль недоступен",
                    "required module unavailable",
                ),
            };
            let text = format!(
                "  {module:<28} {meaning:<32} {}",
                services.into_iter().collect::<Vec<_>>().join(", ")
            );
            match severity {
                FindingSeverity::Information => color.dim(text),
                FindingSeverity::Review => color.yellow(text),
                FindingSeverity::Error => color.red(text),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn services_view(analysis: &PamAnalysis, numbered: bool, tr: Translator, color: Color) -> String {
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required(tr.choose("КОНФИГУРАЦИЯ", "CONFIGURATION")),
        Column::optional_with_max(tr.choose("НАЗНАЧЕНИЕ", "PURPOSE"), 52),
    ]);
    let rows = analysis
        .services
        .configurations
        .iter()
        .enumerate()
        .map(|(index, service)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.push(service.name.clone());
            row.push(if service.description.scope == MetadataScope::Unverified {
                "—".into()
            } else {
                tr.metadata(service.description).into()
            });
            row
        })
        .collect::<Vec<_>>();
    let parse = analysis
        .services
        .configurations
        .iter()
        .flat_map(|service| {
            service.parse_issues.iter().map(move |issue| {
                format!(
                    "  {} {}:{}",
                    color.red(tr.choose("Ошибка разбора", "Parse error")),
                    service.name,
                    issue.line_number
                )
            })
        })
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "{}\n{}\n{}\n\n{}{}",
        tr.choose("Конфигурации входа", "Sign-in configurations"),
        tr.choose("PAM-сервисы (/etc/pam.d)", "PAM services (/etc/pam.d)"),
        line(),
        table(&columns, &rows, terminal_width()),
        if parse.is_empty() {
            "".into()
        } else {
            format!("\n\n{parse}")
        }
    )
}

fn configuration_check_view(analysis: &PamAnalysis, tr: Translator, color: Color) -> String {
    let errors = analysis
        .status
        .module_findings
        .iter()
        .filter(|finding| finding.severity == FindingSeverity::Error)
        .count();
    format!(
        "{}\n{}\n\n{:<30} {}\n{:<30} {}",
        tr.choose("Проверка конфигурации", "Configuration check"),
        line(),
        tr.choose("Ошибки разбора", "Parse errors"),
        analysis.status.parse_issue_count,
        tr.choose(
            "Недоступные required-модули",
            "Unavailable required modules"
        ),
        if errors == 0 {
            color.green("0")
        } else {
            color.red(errors.to_string())
        }
    )
}

fn styled_origin(module: &PamModuleInfo, tr: Translator, color: Color) -> String {
    let value = tr.origin(&module.origin);
    if matches!(
        module.origin,
        ModuleOrigin::CustomUnmanaged | ModuleOrigin::Unknown
    ) {
        color.yellow(value)
    } else {
        value.into()
    }
}
fn styled_state(
    module: &PamModuleInfo,
    analysis: &PamAnalysis,
    tr: Translator,
    color: Color,
) -> String {
    let value = tr.state(&module.state);
    match module.state {
        ModuleState::Referenced => color.green(value),
        ModuleState::Unavailable => {
            let severity = analysis
                .status
                .module_findings
                .iter()
                .filter(|finding| finding.module == module.name)
                .map(|finding| finding.severity)
                .max()
                .unwrap_or(FindingSeverity::Review);
            match severity {
                FindingSeverity::Information => color.dim(value),
                FindingSeverity::Review => color.yellow(value),
                FindingSeverity::Error => color.red(value),
            }
        }
        _ => value.into(),
    }
}
fn referenced_services(module: &PamModuleInfo) -> String {
    let values = module
        .references
        .iter()
        .map(|value| value.service.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("\n");
    if values.is_empty() {
        "—".into()
    } else {
        values
    }
}
pub(crate) fn group(kind: PamStackKind) -> &'static str {
    match kind {
        PamStackKind::Auth => "auth",
        PamStackKind::Account => "account",
        PamStackKind::Password => "password",
        PamStackKind::Session => "session",
        PamStackKind::Include => "include",
    }
}
fn list_or_dash(values: &[String]) -> String {
    if values.is_empty() {
        "—".into()
    } else {
        values.join(", ")
    }
}
fn line() -> String {
    "─".repeat(40)
}
fn main_menu(tr: Translator) -> String {
    let mut output = format!("PAM Manager {}\n{}\n", env!("CARGO_PKG_VERSION"), line());
    for (index, label) in [
        tr.choose("Управление PAM", "Manage PAM"),
        tr.choose("PAM-модули", "PAM modules"),
        tr.choose("Пользователи и группы", "Users and groups"),
        tr.choose("Устройства и токены", "Devices and tokens"),
        tr.choose("События и журнал", "Events and journal"),
        tr.choose("Дополнительные инструменты", "Additional tools"),
        tr.choose("Язык", "Language"),
        tr.choose("Обновление", "Update"),
        tr.choose("Настройка входа", "Configure sign-in"),
    ]
    .into_iter()
    .enumerate()
    {
        output.push_str(&format!("  {}  {label}\n", index + 1));
    }
    output.push_str(&format!("  0  {}\n", tr.choose("Выход", "Exit")));
    output
}
fn help(tr: Translator) -> String {
    format!("PAM Manager {} — {}\n\n{}: pam-manager [OPTIONS] [COMMAND]\n\nstatus | users [--all] | access | modules | module NAME\nservices | service NAME | usb | device ID | update\nevents [--user NAME] [--service NAME] [--limit 1..1000]\n       [--since TIME] [--failed | --success] [--json] [--follow]\nrules validate PATH | monitor [--rules PATH] | notify receive\npam plan --policy PATH [--json] | pam apply --policy PATH --expect-hash HASH --expect-plan HASH\npam transactions | pam recovery | pam rollback ID | pam confirm ID | pam recover-expired\nusb enroll|verify --path PATH --user NAME | usb list | usb revoke ID\n\n--root PATH  --lang ru|en  --no-color", env!("CARGO_PKG_VERSION"), tr.choose("просмотр и явное управление PAM в Linux", "Linux PAM inspection and explicit policy operations"), tr.choose("Использование", "Usage"))
}
fn pause_view(view: &str, language: Language) -> Result<(), CliError> {
    separate_screen();
    println!("{view}\n");
    let _ = prompt(
        Translator::new(language).choose("0 — назад: ", "0 — back: "),
        language,
    )?;
    Ok(())
}
pub(crate) fn normalized_prompt(label: &str, language: Language) -> Result<String, CliError> {
    read_prompt(label, language)
        .map(|value| value.unwrap_or_else(|| "q".into()).to_ascii_lowercase())
}
pub(crate) fn prompt(label: &str, language: Language) -> Result<String, CliError> {
    read_prompt(label, language).map(Option::unwrap_or_default)
}
fn read_prompt(label: &str, language: Language) -> Result<Option<String>, CliError> {
    print!("{label}");
    io::stdout()
        .flush()
        .map_err(|error| CliError::new(language, error.to_string()))?;
    let mut input = String::new();
    let bytes = io::stdin()
        .read_line(&mut input)
        .map_err(|error| CliError::new(language, error.to_string()))?;
    Ok((bytes > 0).then(|| input.trim().into()))
}
fn separate_screen() {
    if io::stdout().is_terminal() {
        print!("\x1b[2J\x1b[H");
    } else {
        println!();
    }
}
pub(crate) fn terminal_width() -> usize {
    env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value| *value >= 20)
        .unwrap_or(120)
}
fn read_error(language: Language, error: pam_manager::ReadError) -> CliError {
    CliError::new(
        language,
        format!("{}: {}", error.path().display(), error.io_error()),
    )
}

#[cfg(test)]
mod tests {
    use super::{language_override, parse_args, update_view, Command};
    use pam_manager::locale::{Language, Translator};
    #[test]
    fn parses_product_commands() {
        assert_eq!(
            parse_args(vec!["users".into()], Language::Russian)
                .unwrap()
                .command,
            Command::Users(false)
        );
        assert_eq!(
            parse_args(vec!["access".into()], Language::Russian)
                .unwrap()
                .command,
            Command::Access
        );
    }
    #[test]
    fn language_override_is_case_insensitive() {
        assert_eq!(
            language_override(&["--lang=EN".into()], Language::Russian).unwrap(),
            Some(Language::English)
        );
    }

    #[test]
    fn update_command_and_messages_are_bilingual() {
        assert_eq!(
            parse_args(vec!["update".into(), "--yes".into()], Language::Russian)
                .unwrap()
                .command,
            Command::Update
        );
        assert!(update_view(Translator::new(Language::Russian)).contains("Текущая версия"));
        assert!(update_view(Translator::new(Language::English)).contains("Current version"));
    }
}
