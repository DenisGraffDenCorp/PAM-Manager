use crate::device_views;
use crate::event_views::{self, EventOptions};
use crate::preferences::PreferenceStore;
use crate::render::{table, Color, Column};
use crate::runtime_views::{self, RuntimeCommand};
use crate::usb_views::{self, UsbCommand};
use pam_manager::analysis::analyze;
use pam_manager::devices::{collect_devices, refresh_device};
use pam_manager::locale::{Language, Translator};
use pam_manager::metadata::{source, MetadataScope};
use pam_manager::model::*;
use pam_manager::modules::PROJECT_MODULES;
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
    let analysis = analyze(&root).map_err(|error| read_error(language, error))?;
    match options.command {
        Command::Interactive => interactive(&analysis, &root, language, color, &preferences),
        Command::Status => {
            println!(
                "{}",
                status_view(
                    &analysis,
                    collect_devices(&root).ok().map(|value| value.devices.len()),
                    translator,
                    color
                )
            );
            Ok(())
        }
        Command::Users(all) => {
            println!("{}", users_view(&analysis, all, false, translator));
            Ok(())
        }
        Command::Access => {
            println!("{}", access_view(&analysis, translator));
            Ok(())
        }
        Command::Modules => {
            println!("{}", modules_view(&analysis, false, translator, color));
            Ok(())
        }
        Command::Module(name) => {
            let module = analysis
                .modules
                .iter()
                .find(|value| value.name == name)
                .ok_or_else(|| {
                    CliError::new(
                        language,
                        translator.choose("PAM-модуль не найден", "PAM module not found"),
                    )
                })?;
            println!("{}", module_detail(module, &analysis, translator, color));
            Ok(())
        }
        Command::Services => {
            println!("{}", services_view(&analysis, false, translator, color));
            Ok(())
        }
        Command::Service(name) => {
            let service = analysis
                .services
                .configurations
                .iter()
                .find(|value| value.name == name)
                .ok_or_else(|| {
                    CliError::new(
                        language,
                        translator.choose(
                            "конфигурация входа не найдена",
                            "sign-in configuration not found",
                        ),
                    )
                })?;
            println!("{}", service_detail(service, &analysis, translator, color));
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
    analysis: &PamAnalysis,
    root: &SystemRoot,
    initial_language: Language,
    color: Color,
    preferences: &PreferenceStore,
) -> Result<(), CliError> {
    let mut language = initial_language;
    loop {
        let tr = Translator::new(language);
        separate_screen();
        println!("{}", main_menu(tr));
        let choice = normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), language)?;
        match choice.as_str() {
            "1" => pause_view(
                &status_view(
                    analysis,
                    collect_devices(root).ok().map(|value| value.devices.len()),
                    tr,
                    color,
                ),
                language,
            )?,
            "2" => {
                if interactive_users(analysis, tr)? {
                    return Ok(());
                }
            }
            "3" => pause_view(&access_view(analysis, tr), language)?,
            "4" => {
                if interactive_devices(root, tr)? {
                    return Ok(());
                }
            }
            "5" => {
                if interactive_pam(analysis, root, tr, color)? {
                    return Ok(());
                }
            }
            "6" => {
                separate_screen();
                println!("{}", tr.language_menu());
                match normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), language)?
                    .as_str()
                {
                    "1" => language = Language::Russian,
                    "2" => language = Language::English,
                    "0" | "q" | "quit" => return Ok(()),
                    _ => continue,
                }
                if preferences.save(language).is_err() {
                    println!(
                        "{}",
                        Translator::new(language)
                            .choose("Не удалось сохранить язык.", "Could not save language.")
                    );
                }
            }
            "7" => interactive_update(tr)?,
            "8" | "9" => {
                if root.resolve("/") != std::path::Path::new("/") {
                    pause_view(
                        tr.choose(
                            "Операции доступны для текущей системы.",
                            "Operations require the running system.",
                        ),
                        language,
                    )?;
                    continue;
                }
                let menu = crate::operations_menu::Menu { tr, color };
                let exit = if choice == "8" {
                    menu.activity()?
                } else {
                    menu.tokens()?
                };
                if exit {
                    return Ok(());
                }
            }
            "0" | "q" | "quit" => return Ok(()),
            _ => {}
        }
    }
}

fn interactive_update(tr: Translator) -> Result<(), CliError> {
    loop {
        separate_screen();
        println!("{}", update_view(tr));
        match normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), tr.language())?.as_str()
        {
            "1" => {
                if let Err(error) = run_update(tr) {
                    println!("{error}");
                }
                let _ = prompt(
                    tr.choose("Enter — назад: ", "Enter — back: "),
                    tr.language(),
                )?;
            }
            "" | "b" | "0" | "q" | "quit" => return Ok(()),
            _ => {}
        }
    }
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
            InstallSource::Pacman => println!("{}", tr.choose(
                "С подключённым репозиторием PAM Manager выполните sudo pacman -Syu. Без него установите проверенный пакет релиза через pacman -U.",
                "With the PAM Manager repository enabled, run sudo pacman -Syu. Otherwise, install the verified release package with pacman -U."
            )),
            InstallSource::Dpkg => println!("{}", tr.choose(
                "С подключённым репозиторием PAM Manager выполните sudo apt update && sudo apt upgrade. Без него установите проверенный .deb из релиза.",
                "With the PAM Manager repository enabled, run sudo apt update && sudo apt upgrade. Otherwise, install the verified .deb from the release."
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
        "{}\n{}\n\n{}: {}\n\n  1  {}\n  Enter/b  {}",
        tr.choose("Обновление", "Update"),
        line(),
        tr.choose("Текущая версия", "Current version"),
        env!("CARGO_PKG_VERSION"),
        tr.choose("Проверить релизы GitHub", "Check GitHub releases"),
        tr.choose("Назад", "Back")
    )
}

fn interactive_users(analysis: &PamAnalysis, tr: Translator) -> Result<bool, CliError> {
    let mut all = false;
    loop {
        separate_screen();
        println!("{}", users_view(analysis, all, true, tr));
        let prompt = if all {
            tr.choose(
                "Номер, a — обычные, Enter/b — назад: ",
                "Number, a regular, Enter/b — back: ",
            )
        } else {
            tr.choose(
                "Номер, a — системные, Enter/b — назад: ",
                "Number, a system accounts, Enter/b — back: ",
            )
        };
        let selection = normalized_prompt(prompt, tr.language())?;
        match selection.as_str() {
            "a" => {
                all = !all;
                continue;
            }
            "" | "b" => return Ok(false),
            "0" | "q" | "quit" => return Ok(true),
            _ => {}
        }
        let users = selected_users(analysis, all);
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(user) = users.get(index.saturating_sub(1)) {
                pause_view(&user_detail(user, analysis, tr), tr.language())?;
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
                "Номер, r — обновить, Enter/b — назад: ",
                "Number, r refresh, Enter/b — back: ",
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
                    Some(device) => pause_view(
                        &device_views::device_detail(&device, tr, terminal_width()),
                        tr.language(),
                    )?,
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

fn interactive_pam(
    analysis: &PamAnalysis,
    root: &SystemRoot,
    tr: Translator,
    color: Color,
) -> Result<bool, CliError> {
    loop {
        separate_screen();
        println!("{}", pam_menu(tr));
        match normalized_prompt(tr.choose("Выберите пункт: ", "Select: "), tr.language())?.as_str()
        {
            "1" => {
                if interactive_modules(analysis, tr, color)? {
                    return Ok(true);
                }
            }
            "2" => {
                if interactive_services(analysis, tr, color)? {
                    return Ok(true);
                }
            }
            "3" => pause_view(
                &configuration_check_view(analysis, tr, color),
                tr.language(),
            )?,
            "4" => {
                if root.resolve("/") != std::path::Path::new("/") {
                    pause_view(
                        tr.choose(
                            "Операции доступны для текущей системы.",
                            "Operations require the running system.",
                        ),
                        tr.language(),
                    )?;
                } else if (crate::operations_menu::Menu { tr, color }).policy()? {
                    return Ok(true);
                }
            }
            "" | "b" => return Ok(false),
            "0" | "q" | "quit" => return Ok(true),
            _ => {}
        }
    }
}

fn interactive_modules(
    analysis: &PamAnalysis,
    tr: Translator,
    color: Color,
) -> Result<bool, CliError> {
    loop {
        separate_screen();
        println!("{}", modules_view(analysis, true, tr, color));
        let value = normalized_prompt(
            tr.choose(
                "Номер модуля, Enter/b — назад: ",
                "Module number, Enter/b — back: ",
            ),
            tr.language(),
        )?;
        if matches!(value.as_str(), "" | "b") {
            return Ok(false);
        }
        if matches!(value.as_str(), "0" | "q" | "quit") {
            return Ok(true);
        }
        if let Ok(index) = value.parse::<usize>() {
            if let Some(module) = analysis.modules.get(index.saturating_sub(1)) {
                pause_view(&module_detail(module, analysis, tr, color), tr.language())?;
            }
        }
    }
}

fn interactive_services(
    analysis: &PamAnalysis,
    tr: Translator,
    color: Color,
) -> Result<bool, CliError> {
    loop {
        separate_screen();
        println!("{}", services_view(analysis, true, tr, color));
        let value = normalized_prompt(
            tr.choose(
                "Номер конфигурации, Enter/b — назад: ",
                "Configuration number, Enter/b — back: ",
            ),
            tr.language(),
        )?;
        if matches!(value.as_str(), "" | "b") {
            return Ok(false);
        }
        if matches!(value.as_str(), "0" | "q" | "quit") {
            return Ok(true);
        }
        if let Ok(index) = value.parse::<usize>() {
            if let Some(service) = analysis
                .services
                .configurations
                .get(index.saturating_sub(1))
            {
                pause_view(&service_detail(service, analysis, tr, color), tr.language())?;
            }
        }
    }
}

fn status_view(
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
    let project = PROJECT_MODULES
        .iter()
        .map(|name| {
            let installed = analysis
                .modules
                .iter()
                .any(|module| module.name == *name && module.path.is_some());
            let state = if installed {
                color.green(tr.choose("установлен", "installed"))
            } else {
                tr.choose("не установлен", "not installed").into()
            };
            format!("{name:<20} {state}")
        })
        .collect::<Vec<_>>()
        .join("\n    ");
    let distribution = match analysis.distribution {
        Distribution::Arch => "Arch Linux",
        Distribution::Kali => "Kali Linux",
        Distribution::Debian => "Debian",
        Distribution::Unknown => tr.choose("Не определён", "Unknown"),
    };
    format!("{}\n{}\n{}: {}\n\n{}\n  {:<30} {}\n\n{}\n  {:<30} {}\n  {:<30} {}\n\nPAM\n  {}\n    {}\n\n  {:<30} {}\n\nUSB\n  {:<30} {}",
        tr.choose("Статус", "Status"), line(), tr.choose("Дистрибутив", "Distribution"), distribution, tr.choose("Пользователи", "Users"), tr.choose("Обычные учётные записи", "Regular accounts"), analysis.status.regular_accounts,
        tr.choose("Вход", "Sign-in"), tr.choose("Точки входа", "Entry points"), analysis.status.entry_points, tr.choose("Пользователи с USB", "Users with USB"), analysis.status.users_with_usb,
        tr.choose("Модули проекта", "Project modules"), project, tr.choose("Ошибки", "Errors"), if errors == 0 { color.green("0") } else { color.red(errors.to_string()) },
        tr.choose("Доступные накопители", "Available storage devices"), storage_count.map(|value| value.to_string()).unwrap_or_else(|| "—".into()))
}

fn selected_users(analysis: &PamAnalysis, system: bool) -> Vec<&UserInfo> {
    analysis
        .users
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

fn users_view(analysis: &PamAnalysis, system: bool, numbered: bool, tr: Translator) -> String {
    let users = selected_users(analysis, system);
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

fn user_detail(user: &UserInfo, analysis: &PamAnalysis, tr: Translator) -> String {
    let summary = analysis
        .access
        .iter()
        .find(|value| value.username == user.username);
    let devices = summary
        .into_iter()
        .flat_map(|value| &value.entry_points)
        .flat_map(|point| &point.checks)
        .flat_map(|check| {
            check.devices.iter().map(move |device| {
                let factor = match check.factor {
                    AuthenticationFactor::Phone => tr.choose("Телефон", "Phone"),
                    _ => "USB",
                };
                format!(
                    "  {factor} {:<9} {}",
                    format!("{}:{}", device.vendor_id, device.product_id),
                    device.serial
                )
            })
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>()
        .join("\n");
    format!(
        "{}\n{}\n\n{}\n\n  {:<10} {}\n  {:<10} {}\n  {:<10} {}\n  {:<10} {}\n\n{}\n{}\n\n{}\n{}",
        user.username,
        line(),
        tr.choose("Учётная запись", "Account"),
        "UID",
        user.uid,
        tr.choose("Группы", "Groups"),
        list_or_dash(&user.groups),
        "Home",
        user.home,
        "Shell",
        user.shell,
        tr.choose("Способы входа", "Sign-in methods"),
        summary
            .map(|value| entry_points_block(&value.entry_points, tr))
            .unwrap_or_else(|| "  —".into()),
        tr.choose("Привязанные устройства", "Linked devices"),
        if devices.is_empty() {
            "  —"
        } else {
            &devices
        }
    )
}

fn access_view(analysis: &PamAnalysis, tr: Translator) -> String {
    let users = selected_users(analysis, false)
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
        "{}\n{}\n\n{}",
        tr.choose("Способы входа", "Sign-in methods"),
        line(),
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
                format!(
                    "    {}",
                    tr.choose(
                        "Проверки для пользователя не подтверждены",
                        "No checks proven for this user"
                    )
                )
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
                        tr.choose("Все факторы обязательны", "All factors are required")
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
            let additional = if point.has_additional_pam_checks {
                format!(
                    "    {}",
                    tr.choose("Дополнительные PAM-проверки", "Additional PAM checks")
                )
            } else {
                String::new()
            };
            format!(
                "  {title}\n{}{}{}",
                checks,
                if additional.is_empty() {
                    "".into()
                } else {
                    format!("\n{additional}")
                },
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

fn module_detail(
    module: &PamModuleInfo,
    analysis: &PamAnalysis,
    tr: Translator,
    color: Color,
) -> String {
    let references = module
        .references
        .iter()
        .map(|reference| {
            format!(
                "  {}  {}{}  {}  {}:{}",
                reference.service,
                if reference.suppress_missing_log {
                    "-"
                } else {
                    ""
                },
                group(reference.management_group),
                reference.control,
                reference.service_path.display(),
                reference.line_number
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let source_text = module
        .description
        .source
        .map(|id| {
            let item = source(id);
            format!("{} — {}\n  {}", item.project, item.title, item.url)
        })
        .unwrap_or_else(|| "—".into());
    format!(
        "{}\n{}\n\n{}  {}\n{}  {}\n{}  {}\n\n{}\n{}\n\n{}\n  {}\n\n{}\n  {}",
        module.name,
        line(),
        tr.choose("Происхождение", "Origin"),
        styled_origin(module, tr, color),
        tr.choose("Состояние", "State"),
        styled_state(module, analysis, tr, color),
        tr.choose("Путь", "Path"),
        module
            .path
            .as_ref()
            .map(|value| value.display().to_string())
            .unwrap_or_else(|| "—".into()),
        tr.choose("Прямые ссылки", "Direct references"),
        if references.is_empty() {
            "  —"
        } else {
            &references
        },
        tr.choose("Назначение", "Purpose"),
        if module.description.scope == MetadataScope::Unverified {
            "—"
        } else {
            tr.metadata(module.description)
        },
        tr.choose("Источник", "Source"),
        source_text
    )
}

fn service_detail(
    service: &PamServiceInfo,
    analysis: &PamAnalysis,
    tr: Translator,
    color: Color,
) -> String {
    let findings = analysis
        .status
        .module_findings
        .iter()
        .filter(|finding| finding.service == service.name)
        .cloned()
        .collect::<Vec<_>>();
    let includes = pam_manager::services::direct_includes(service);
    let mut output = format!(
        "{}\n{}\n\n{}\n  {}\n\n{}",
        service.name,
        line(),
        tr.choose("Путь", "Path"),
        service.path.display(),
        tr.choose(
            "Эта конфигурация определяет проверки PAM для выбранной точки входа.",
            "This configuration defines PAM checks for the selected entry point."
        ),
    );
    if !includes.is_empty() {
        output.push_str(&format!(
            "\n{}",
            tr.choose(
                "Часть правил подключается из других PAM-конфигураций.",
                "Some rules are included from other PAM configurations."
            )
        ));
    }
    for kind in [
        PamStackKind::Auth,
        PamStackKind::Account,
        PamStackKind::Password,
        PamStackKind::Session,
        PamStackKind::Include,
    ] {
        let entries = service
            .entries
            .iter()
            .filter(|entry| entry.kind == kind)
            .collect::<Vec<_>>();
        if entries.is_empty() {
            continue;
        }
        let rows = entries
            .iter()
            .map(|entry| {
                vec![
                    format!(
                        "{}{}",
                        if entry.suppress_missing_log { "-" } else { "" },
                        group(entry.kind)
                    ),
                    entry.control.clone(),
                    entry.module.clone(),
                    if entry.options.is_empty() {
                        "—".into()
                    } else {
                        entry.options.join(" ")
                    },
                ]
            })
            .collect::<Vec<_>>();
        output.push_str(&format!(
            "\n\n{} — {}\n\n{}",
            group(kind).to_ascii_uppercase(),
            pam_group_explanation(kind, tr),
            table(
                &[
                    Column::required("TYPE"),
                    Column::required("CONTROL"),
                    Column::required("MODULE"),
                    Column::required_with_max("OPTIONS", 60)
                ],
                &rows,
                terminal_width()
            )
        ));
    }
    output.push_str(&format!(
        "\n\n{}\n{}",
        tr.choose("Замечания", "Findings"),
        aggregated_findings(&findings, tr, color)
    ));
    output
}

fn pam_group_explanation(kind: PamStackKind, tr: Translator) -> &'static str {
    match kind {
        PamStackKind::Auth => tr.choose(
            "проверка личности пользователя при входе",
            "user authentication checks",
        ),
        PamStackKind::Account => tr.choose(
            "проверка состояния и ограничений учётной записи",
            "account state and access restrictions",
        ),
        PamStackKind::Password => tr.choose("правила изменения пароля", "password change rules"),
        PamStackKind::Session => tr.choose(
            "действия при открытии и закрытии сеанса",
            "session setup and cleanup",
        ),
        PamStackKind::Include => tr.choose(
            "подключение другой PAM-конфигурации",
            "included PAM configuration",
        ),
    }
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
fn group(kind: PamStackKind) -> &'static str {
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
    format!(
        "PAM Manager {}\n{}\n\n  1  {}\n  2  {}\n  3  {}\n  4  {}\n  5  PAM\n  6  {}\n  7  {}\n  8  {}\n  9  {}\n  0  {}\n",
        env!("CARGO_PKG_VERSION"),
        line(),
        tr.choose("Статус", "Status"),
        tr.choose("Пользователи", "Users"),
        tr.choose("Способы входа", "Sign-in methods"),
        tr.choose("USB-устройства", "USB devices"),
        tr.choose("Язык", "Language"),
        tr.choose("Обновление", "Update"),
        tr.choose("Журнал, правила и уведомления", "Events, rules and notifications"),
        tr.choose("Управление USB-токенами", "USB token management"),
        tr.choose("Выход", "Exit")
    )
}
fn pam_menu(tr: Translator) -> String {
    format!(
        "PAM\n{}\n\n  1  {}\n  2  {}\n  3  {}\n  4  {}\n  Enter/b  {}",
        line(),
        tr.choose("Модули", "Modules"),
        tr.choose("Конфигурации входа", "Sign-in configurations"),
        tr.choose("Проверка конфигурации", "Configuration check"),
        tr.choose("Управление PAM Policy", "Manage PAM policy"),
        tr.choose("Назад", "Back")
    )
}
fn help(tr: Translator) -> String {
    format!("PAM Manager {} — {}\n\n{}: pam-manager [OPTIONS] [COMMAND]\n\nstatus | users [--all] | access | modules | module NAME\nservices | service NAME | usb | device ID | update\nevents [--user NAME] [--service NAME] [--limit 1..1000]\n       [--since TIME] [--failed | --success] [--json] [--follow]\nrules validate PATH | monitor [--rules PATH] | notify receive\npam plan --policy PATH [--json] | pam apply --policy PATH --expect-hash HASH --expect-plan HASH\npam transactions | pam recovery | pam rollback ID | pam confirm ID | pam recover-expired\nusb enroll|verify --path PATH --user NAME | usb list | usb revoke ID\n\n--root PATH  --lang ru|en  --no-color", env!("CARGO_PKG_VERSION"), tr.choose("просмотр и явное управление PAM в Linux", "Linux PAM inspection and explicit policy operations"), tr.choose("Использование", "Usage"))
}
fn pause_view(view: &str, language: Language) -> Result<(), CliError> {
    separate_screen();
    println!("{view}\n");
    let _ = prompt(
        Translator::new(language).choose("Enter — назад: ", "Enter — back: "),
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
        assert!(update_view(Translator::new(Language::Russian)).contains("Проверить релизы GitHub"));
        assert!(update_view(Translator::new(Language::English)).contains("Check GitHub releases"));
    }
}
