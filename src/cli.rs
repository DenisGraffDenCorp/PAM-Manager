use crate::preferences::PreferenceStore;
use crate::render::{table, Color, Column};
use crate::{device_views, device_views::DeviceViewMode};
use pam_manager::analysis::analyze;
use pam_manager::device_model::{DeviceInfo, DeviceInventory};
use pam_manager::devices::{collect_devices, refresh_device};
use pam_manager::locale::{Language, Message, Translator};
use pam_manager::metadata::{source, MetadataScope, MetadataText};
use pam_manager::model::{
    FindingSeverity, ModuleFinding, ModuleOrigin, ModuleState, PamAnalysis, PamModuleInfo,
    PamServiceInfo, PamStackKind, RangeSource, UserInfo,
};
use pam_manager::paths::SystemRoot;
use std::collections::BTreeSet;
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
    fn new(language: Language, message: impl Into<String>) -> Self {
        Self {
            language,
            message: message.into(),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let translator = Translator::new(self.language);
        write!(
            formatter,
            "{}: {}",
            translator.text(Message::Error),
            self.message
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Command {
    Interactive,
    Status,
    Users,
    Modules(ModuleFilters),
    Module(String),
    Services { filter: Option<String> },
    Service(String),
    AdditionalFiles,
    Devices { all: bool },
    Device { id: String, mode: DeviceViewMode },
    Help,
    Version,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ModuleFilters {
    custom: bool,
    referenced: bool,
    not_referenced: bool,
    origin: Option<String>,
    text: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Options {
    command: Command,
    root: PathBuf,
    no_color: bool,
    language: Language,
}

enum LanguageMenuResult {
    Selected(Language),
    Back,
    Exit,
}

pub fn run(args: Vec<String>) -> Result<(), CliError> {
    let preferences = PreferenceStore::from_environment();
    let persisted_language = preferences.load();
    let language = language_override(&args, persisted_language)
        .map_err(|message| CliError::new(persisted_language, message))?
        .unwrap_or(persisted_language);
    let translator = Translator::new(language);
    let options = parse_args(args, language).map_err(|message| CliError::new(language, message))?;

    if options.command == Command::Help {
        println!("{}", translator.help());
        return Ok(());
    }
    if options.command == Command::Version {
        println!("pam-manager {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let color = Color::new(
        !options.no_color && env::var_os("NO_COLOR").is_none() && io::stdout().is_terminal(),
    );
    if let Command::Devices { all } = options.command {
        let inventory = collect_devices(&SystemRoot::new(&options.root), all)
            .map_err(|error| read_error(language, translator, error))?;
        return print_view(device_views::devices_view(
            &inventory,
            all,
            false,
            translator,
            terminal_width(),
        ));
    }
    if let Command::Device { ref id, mode } = options.command {
        let root = SystemRoot::new(&options.root);
        let inventory = collect_devices(&root, true)
            .map_err(|error| read_error(language, translator, error))?;
        let device = all_devices(&inventory)
            .into_iter()
            .find(|device| device.scan_id == *id)
            .ok_or_else(|| {
                CliError::new(
                    language,
                    translator.choose(
                        "устройство не обнаружено; обновите список",
                        "device is no longer detected; refresh the list",
                    ),
                )
            })?;
        return print_view(device_views::device_detail(
            device,
            mode,
            translator,
            color,
            terminal_width(),
        ));
    }
    let analysis = analyze(&SystemRoot::new(&options.root))
        .map_err(|error| read_error(language, translator, error))?;

    match options.command {
        Command::Interactive => interactive(
            &analysis,
            &SystemRoot::new(&options.root),
            language,
            color,
            &preferences,
        ),
        Command::Status => print_view(status_view(
            &analysis,
            collect_devices(&SystemRoot::new(&options.root), false)
                .ok()
                .map(|inventory| inventory.devices.len()),
            translator,
            color,
        )),
        Command::Users => print_view(users_view(&analysis, false, translator)),
        Command::Modules(filters) => {
            validate_origin(&filters, translator)
                .map_err(|message| CliError::new(language, message))?;
            print_view(modules_view(&analysis, &filters, false, translator, color))
        }
        Command::Module(name) => print_view(module_detail(
            find_module(&analysis, &name, translator)
                .map_err(|message| CliError::new(language, message))?,
            &analysis,
            translator,
            color,
        )),
        Command::Services { filter } => print_view(services_view(
            &analysis,
            filter.as_deref(),
            false,
            translator,
            color,
        )),
        Command::Service(name) => print_view(service_detail(
            find_service(&analysis, &name, translator)
                .map_err(|message| CliError::new(language, message))?,
            &analysis,
            translator,
            color,
        )),
        Command::AdditionalFiles => print_view(additional_files_view(&analysis, translator, color)),
        Command::Devices { .. } | Command::Device { .. } | Command::Help | Command::Version => {
            unreachable!()
        }
    }
}

fn read_error(
    language: Language,
    translator: Translator,
    error: pam_manager::ReadError,
) -> CliError {
    CliError::new(
        language,
        format!(
            "{} {}\n{}: {}",
            translator.choose("не удалось прочитать", "unable to read"),
            error.path().display(),
            translator.text(Message::Reason),
            error.io_error()
        ),
    )
}

fn print_view(view: String) -> Result<(), CliError> {
    println!("{view}");
    Ok(())
}

fn language_override(args: &[String], fallback: Language) -> Result<Option<Language>, String> {
    let translator = Translator::new(fallback);
    let mut result = None;
    let mut index = 0;
    while index < args.len() {
        let value = if args[index] == "--lang" {
            index += 1;
            Some(
                args.get(index)
                    .ok_or_else(|| format!("{}: --lang", translator.text(Message::MissingValue)))?
                    .as_str(),
            )
        } else {
            args[index].strip_prefix("--lang=")
        };
        if let Some(value) = value {
            result = Some(Language::parse(value).ok_or_else(|| {
                format!(
                    "{} '{value}'; {} ru/en",
                    translator.text(Message::InvalidLanguage),
                    translator.choose("ожидается", "expected")
                )
            })?);
        }
        index += 1;
    }
    Ok(result)
}

fn parse_args(args: Vec<String>, language: Language) -> Result<Options, String> {
    let translator = Translator::new(language);
    let mut root = PathBuf::from("/");
    let mut no_color = false;
    let mut positional = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--root" | "--lang" => {
                let option = args[index].clone();
                index += 1;
                let value = args.get(index).ok_or_else(|| {
                    format!("{}: {option}", translator.text(Message::MissingValue))
                })?;
                if option == "--root" {
                    root = PathBuf::from(value);
                }
            }
            "--no-color" => no_color = true,
            "-h" | "--help" => positional.push("help".into()),
            "-V" | "--version" => positional.push("version".into()),
            value if value.starts_with("--root=") => {
                let value = value.trim_start_matches("--root=");
                if value.is_empty() {
                    return Err(format!(
                        "{}: --root",
                        translator.text(Message::MissingValue)
                    ));
                }
                root = PathBuf::from(value);
            }
            value if value.starts_with("--lang=") => {}
            value => positional.push(value.to_owned()),
        }
        index += 1;
    }
    Ok(Options {
        command: parse_command(&positional, translator)?,
        root,
        no_color,
        language,
    })
}

fn parse_command(args: &[String], translator: Translator) -> Result<Command, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Ok(Command::Interactive);
    };
    match command {
        "status" | "overview" if args.len() == 1 => Ok(Command::Status),
        "users" if args.len() == 1 || (args.len() == 2 && args[1] == "--all") => Ok(Command::Users),
        "modules" => Ok(Command::Modules(parse_module_filters(
            &args[1..],
            translator,
        )?)),
        "module" => Ok(Command::Module(single_value(args, "module", translator)?)),
        "services" => Ok(Command::Services {
            filter: parse_filter(&args[1..], translator)?,
        }),
        "service" => Ok(Command::Service(single_value(args, "service", translator)?)),
        "backups" if args.len() == 1 => Ok(Command::AdditionalFiles),
        "devices" if args.len() == 1 => Ok(Command::Devices { all: false }),
        "devices" if args.len() == 2 && args[1] == "--all" => Ok(Command::Devices { all: true }),
        "device" => parse_device_command(args, translator),
        "help" if args.len() == 1 => Ok(Command::Help),
        "version" if args.len() == 1 => Ok(Command::Version),
        value => Err(format!(
            "{} '{value}'\n\n{}",
            translator.text(Message::UnexpectedArgument),
            translator.help()
        )),
    }
}

fn parse_device_command(args: &[String], translator: Translator) -> Result<Command, String> {
    if !(2..=3).contains(&args.len()) {
        return Err(format!(
            "device: {}",
            translator.text(Message::MissingValue)
        ));
    }
    let mode = match args.get(2).map(String::as_str) {
        None => DeviceViewMode::Normal,
        Some("--raw") => DeviceViewMode::Raw,
        Some("--security") => DeviceViewMode::Security,
        Some(argument) => {
            return Err(format!(
                "{} '{argument}'",
                translator.text(Message::UnexpectedArgument)
            ))
        }
    };
    Ok(Command::Device {
        id: args[1].clone(),
        mode,
    })
}

fn single_value(args: &[String], command: &str, translator: Translator) -> Result<String, String> {
    if args.len() == 2 {
        Ok(args[1].clone())
    } else {
        Err(format!(
            "{command}: {}",
            translator.text(Message::MissingValue)
        ))
    }
}

fn parse_filter(args: &[String], translator: Translator) -> Result<Option<String>, String> {
    if args.is_empty() {
        Ok(None)
    } else if args.len() == 2 && args[0] == "--filter" {
        Ok(Some(args[1].clone()))
    } else {
        Err(format!(
            "{}: services --filter TEXT",
            translator.text(Message::UnexpectedArgument)
        ))
    }
}

fn parse_module_filters(args: &[String], translator: Translator) -> Result<ModuleFilters, String> {
    let mut filters = ModuleFilters::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--custom" => filters.custom = true,
            "--referenced" | "--used" => filters.referenced = true,
            "--not-referenced" | "--unused" => filters.not_referenced = true,
            "--origin" => {
                index += 1;
                filters.origin = Some(
                    args.get(index)
                        .ok_or_else(|| {
                            format!("{}: --origin", translator.text(Message::MissingValue))
                        })?
                        .clone(),
                );
            }
            "--filter" => {
                index += 1;
                filters.text = Some(
                    args.get(index)
                        .ok_or_else(|| {
                            format!("{}: --filter", translator.text(Message::MissingValue))
                        })?
                        .clone(),
                );
            }
            argument => {
                return Err(format!(
                    "{} '{argument}'",
                    translator.text(Message::UnexpectedArgument)
                ))
            }
        }
        index += 1;
    }
    if filters.referenced && filters.not_referenced {
        return Err(translator
            .choose(
                "--referenced и --not-referenced нельзя объединять",
                "--referenced and --not-referenced cannot be combined",
            )
            .into());
    }
    Ok(filters)
}

fn validate_origin(filters: &ModuleFilters, translator: Translator) -> Result<(), String> {
    if let Some(origin) = &filters.origin {
        if ![
            "pam-core",
            "core",
            "packaged",
            "custom",
            "unmanaged",
            "unavailable",
            "missing",
            "unknown",
        ]
        .contains(&origin.as_str())
        {
            return Err(format!(
                "{} '{origin}'",
                translator.text(Message::UnexpectedArgument)
            ));
        }
    }
    Ok(())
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
        let translator = Translator::new(language);
        println!("{}", translator.menu());
        let selection = normalized_prompt(translator.text(Message::Choose), language)?;
        match selection.as_str() {
            "1" => pause_view(
                &status_view(
                    analysis,
                    collect_devices(root, false)
                        .ok()
                        .map(|inventory| inventory.devices.len()),
                    translator,
                    color,
                ),
                language,
            )?,
            "2" => {
                if interactive_users(analysis, translator)? {
                    return Ok(());
                }
            }
            "3" => {
                if interactive_modules(analysis, translator, color)? {
                    return Ok(());
                }
            }
            "4" => {
                if interactive_services(analysis, translator, color)? {
                    return Ok(());
                }
            }
            "5" => {
                if interactive_devices(root, translator, color)? {
                    return Ok(());
                }
            }
            "6" => match select_language(language)? {
                LanguageMenuResult::Selected(selected) => {
                    language = selected;
                    if preferences.save(selected).is_err() {
                        println!(
                            "{}",
                            Translator::new(selected).text(Message::PreferenceNotSaved)
                        );
                    }
                }
                LanguageMenuResult::Back => {}
                LanguageMenuResult::Exit => return Ok(()),
            },
            "0" | "q" | "quit" => return Ok(()),
            _ => println!("{}\n", translator.text(Message::InvalidChoice)),
        }
    }
}

fn interactive_devices(
    root: &SystemRoot,
    translator: Translator,
    color: Color,
) -> Result<bool, CliError> {
    let mut include_all = false;
    loop {
        let inventory = collect_devices(root, include_all)
            .map_err(|error| read_error(translator.language(), translator, error))?;
        println!(
            "\n{}",
            device_views::devices_view(&inventory, include_all, true, translator, terminal_width())
        );
        let prompt_text = translator.choose(
            "\nНомер устройства, r — обновить, a — все объекты, b — назад, 0 — выход: ",
            "\nDevice number, r refresh, a all objects, b back, 0 exit: ",
        );
        let selection = normalized_prompt(prompt_text, translator.language())?;
        match selection.as_str() {
            "r" | "refresh" => continue,
            "a" | "all" => {
                include_all = !include_all;
                continue;
            }
            "b" => return Ok(false),
            "0" | "q" | "quit" => return Ok(true),
            _ => {}
        }
        let Ok(index) = selection.parse::<usize>() else {
            continue;
        };
        let listed = all_devices_for_mode(&inventory, include_all);
        let Some(selected) = listed.get(index.saturating_sub(1)) else {
            continue;
        };
        let scan_id = selected.scan_id.clone();
        match refresh_device(root, &scan_id, include_all)
            .map_err(|error| read_error(translator.language(), translator, error))?
        {
            Some(device) => pause_view(
                &device_views::device_detail(
                    &device,
                    DeviceViewMode::Normal,
                    translator,
                    color,
                    terminal_width(),
                ),
                translator.language(),
            )?,
            None => println!(
                "\n{}\n",
                translator.choose(
                    "Устройство больше не обнаружено. Обновите список.",
                    "The device is no longer detected. Refresh the list."
                )
            ),
        }
    }
}

fn all_devices(inventory: &DeviceInventory) -> Vec<&DeviceInfo> {
    inventory
        .devices
        .iter()
        .chain(inventory.hidden_supported_objects.iter())
        .collect()
}

fn all_devices_for_mode(inventory: &DeviceInventory, include_all: bool) -> Vec<&DeviceInfo> {
    if include_all {
        all_devices(inventory)
    } else {
        inventory.devices.iter().collect()
    }
}

fn select_language(language: Language) -> Result<LanguageMenuResult, CliError> {
    let translator = Translator::new(language);
    loop {
        println!("\n{}\n", translator.language_menu());
        match normalized_prompt(translator.text(Message::Choose), language)?.as_str() {
            "1" => return Ok(LanguageMenuResult::Selected(Language::Russian)),
            "2" => return Ok(LanguageMenuResult::Selected(Language::English)),
            "b" => return Ok(LanguageMenuResult::Back),
            "0" | "q" | "quit" => return Ok(LanguageMenuResult::Exit),
            _ => println!("{}", translator.text(Message::InvalidChoice)),
        }
    }
}

fn interactive_users(analysis: &PamAnalysis, translator: Translator) -> Result<bool, CliError> {
    loop {
        println!("\n{}", users_view(analysis, true, translator));
        let selection = normalized_prompt(
            &format!("\n{}", translator.text(Message::UserPrompt)),
            translator.language(),
        )?;
        if selection == "b" {
            return Ok(false);
        }
        if matches!(selection.as_str(), "0" | "q" | "quit") {
            return Ok(true);
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(user) = analysis.users.get(index.saturating_sub(1)) {
                pause_view(
                    &user_detail(user, &analysis.uid_ranges, translator),
                    translator.language(),
                )?;
            }
        }
    }
}

fn interactive_modules(
    analysis: &PamAnalysis,
    translator: Translator,
    color: Color,
) -> Result<bool, CliError> {
    loop {
        println!(
            "\n{}",
            modules_view(analysis, &ModuleFilters::default(), true, translator, color)
        );
        let selection = normalized_prompt(
            &format!("\n{}", translator.text(Message::ModulePrompt)),
            translator.language(),
        )?;
        if selection == "b" {
            return Ok(false);
        }
        if matches!(selection.as_str(), "0" | "q" | "quit") {
            return Ok(true);
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(module) = analysis.modules.get(index.saturating_sub(1)) {
                pause_view(
                    &module_detail(module, analysis, translator, color),
                    translator.language(),
                )?;
            }
        }
    }
}

fn interactive_services(
    analysis: &PamAnalysis,
    translator: Translator,
    color: Color,
) -> Result<bool, CliError> {
    loop {
        println!(
            "\n{}",
            services_view(analysis, None, true, translator, color)
        );
        let selection = normalized_prompt(
            &format!("\n{}", translator.text(Message::ServicePrompt)),
            translator.language(),
        )?;
        if selection == "b" {
            return Ok(false);
        }
        if matches!(selection.as_str(), "0" | "q" | "quit") {
            return Ok(true);
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(service) = analysis
                .services
                .configurations
                .get(index.saturating_sub(1))
            {
                pause_view(
                    &service_detail(service, analysis, translator, color),
                    translator.language(),
                )?;
            }
        }
    }
}

fn pause_view(view: &str, language: Language) -> Result<(), CliError> {
    let translator = Translator::new(language);
    println!("\n{view}\n");
    let _ = prompt(translator.text(Message::PressEnter), language)?;
    Ok(())
}

fn normalized_prompt(label: &str, language: Language) -> Result<String, CliError> {
    prompt(label, language).map(|input| input.to_ascii_lowercase())
}

fn prompt(label: &str, language: Language) -> Result<String, CliError> {
    print!("{label}");
    io::stdout()
        .flush()
        .map_err(|error| CliError::new(language, error.to_string()))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|error| CliError::new(language, error.to_string()))?;
    Ok(input.trim().to_owned())
}

fn terminal_width() -> usize {
    env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|width| *width >= 20)
        .unwrap_or(120)
}

fn status_view(
    analysis: &PamAnalysis,
    detected_device_count: Option<usize>,
    translator: Translator,
    color: Color,
) -> String {
    let status = &analysis.status;
    let mut output = format!(
        "{}\n\n{}\n  {:<30} {}\n\n{}\n  {:<30} {}\n  {:<30} {}\n",
        translator.text(Message::StatusTitle),
        translator.text(Message::Users),
        translator.text(Message::LocalAccounts),
        status.local_accounts,
        translator.text(Message::Pam),
        translator.text(Message::ModulesFound),
        status.modules_found,
        translator.text(Message::ServiceConfigurations),
        status.service_configurations,
    );
    output.push_str(&format!("\n{}\n", translator.text(Message::ProjectModules)));
    if status.project_modules.is_empty() {
        output.push_str(&format!("  {}\n", translator.text(Message::None)));
    }
    for module in &status.project_modules {
        output.push_str(&format!(
            "  {:<22} {}\n",
            module.name,
            styled_state(module, analysis, translator, color)
        ));
    }
    output.push_str(&format!(
        "\n{}\n  {:<30} {}\n\n{}\n",
        translator.choose("Устройства", "Devices"),
        translator.choose("Обнаруженные устройства", "Detected devices"),
        detected_device_count
            .map(|value| value.to_string())
            .unwrap_or_else(|| translator.text(Message::Unavailable).into()),
        translator.text(Message::Findings),
    ));
    if status.module_findings.is_empty() && status.parse_issue_count == 0 {
        output.push_str(&format!(
            "  {}\n",
            color.green(translator.text(Message::NoFindings))
        ));
    } else if !status.module_findings.is_empty() {
        output.push_str(&format_status_findings(
            &status.module_findings,
            translator,
            color,
        ));
    }
    if status.parse_issue_count > 0 {
        output.push_str(&format!(
            "  {}: {}\n",
            color.red(translator.text(Message::ParseIssues)),
            status.parse_issue_count
        ));
    }
    output.trim_end().to_owned()
}

fn users_view(analysis: &PamAnalysis, numbered: bool, translator: Translator) -> String {
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required_with_max(translator.text(Message::User), 32),
        Column::required("UID"),
        Column::required_with_max(translator.text(Message::Category), 25),
        Column::optional(translator.text(Message::PrimaryGroup)),
        Column::optional(translator.text(Message::Shell)),
        Column::optional_with_max(translator.text(Message::Home), 40),
    ]);
    let rows = analysis
        .users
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
                translator.category(user.category).to_owned(),
                user.primary_group
                    .clone()
                    .unwrap_or_else(|| user.primary_gid.to_string()),
                user.shell.clone(),
                user.home.clone(),
            ]);
            row
        })
        .collect::<Vec<_>>();
    format!(
        "{}\n{}",
        translator.users_preamble(),
        table(&columns, &rows, terminal_width())
    )
}

fn user_detail(
    user: &UserInfo,
    ranges: &pam_manager::model::UidRanges,
    translator: Translator,
) -> String {
    let shell_listed = match user.shell_listed {
        Some(true) => translator.text(Message::Yes),
        Some(false) => translator.text(Message::No),
        None => translator.text(Message::Unknown),
    };
    let source_note = match ranges.source {
        RangeSource::LoginDefs => "/etc/login.defs",
        RangeSource::FallbackDefaults => {
            translator.choose("резервные значения shadow", "shadow fallback defaults")
        }
    };
    format!(
        "{}\n\nUID\n  {}\n\n{}\n  {}\n\n{}\n  {}\n\n{}\n  {}\n\n{}\n  {}\n\n{}\n  {}\n\n{}\n  {}–{}; SYS {}–{} ({})",
        user.username,
        user.uid,
        translator.text(Message::Category),
        translator.category(user.category),
        translator.text(Message::PrimaryGroup),
        user.primary_group.as_deref().unwrap_or("—"),
        translator.text(Message::Shell),
        user.shell,
        translator.text(Message::ListedInShells),
        shell_listed,
        translator.text(Message::Groups),
        list_or_dash(&user.groups),
        translator.text(Message::UidRanges),
        ranges.regular_min,
        ranges.regular_max,
        ranges.system_min,
        ranges.system_max,
        source_note,
    )
}

fn modules_view(
    analysis: &PamAnalysis,
    filters: &ModuleFilters,
    numbered: bool,
    translator: Translator,
    color: Color,
) -> String {
    let modules = analysis
        .modules
        .iter()
        .filter(|module| module_matches(module, filters))
        .collect::<Vec<_>>();
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required_with_max(translator.text(Message::Module), 40),
        Column::optional(translator.text(Message::Origin)),
        Column::required_with_max(translator.text(Message::State), 20),
        Column::required_with_max(translator.text(Message::ReferencedIn), 40),
    ]);
    let rows = modules
        .iter()
        .enumerate()
        .map(|(index, module)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.extend([
                module.name.clone(),
                styled_origin(module, translator, color),
                styled_state(module, analysis, translator, color),
                referenced_services(module).join("\n"),
            ]);
            if module.references.is_empty() {
                *row.last_mut().unwrap() = "—".into();
            }
            row
        })
        .collect::<Vec<_>>();
    let findings = findings_for_modules(
        &analysis.status.module_findings,
        &modules.iter().map(|module| module.name.as_str()).collect(),
    );
    let mut output = format!(
        "{}\n{}",
        translator.modules_preamble(),
        table(&columns, &rows, terminal_width())
    );
    output.push_str(&format!(
        "\n\n{}\n",
        translator.text(Message::ModuleFindings)
    ));
    if findings.is_empty() {
        output.push_str(&format!("  {}", translator.text(Message::NoFindings)));
    } else if !findings.is_empty() {
        output.push_str(&format_findings(&findings, translator, color));
    }
    output
}

fn module_matches(module: &PamModuleInfo, filters: &ModuleFilters) -> bool {
    if filters.custom && module.origin != ModuleOrigin::CustomUnmanaged {
        return false;
    }
    if filters.referenced && module.state != ModuleState::Referenced {
        return false;
    }
    if filters.not_referenced && module.state != ModuleState::NotReferenced {
        return false;
    }
    if let Some(origin) = &filters.origin {
        let expected = match origin.as_str() {
            "pam-core" | "core" => ModuleOrigin::PamCore,
            "packaged" => ModuleOrigin::Packaged,
            "custom" | "unmanaged" => ModuleOrigin::CustomUnmanaged,
            "unavailable" | "missing" => ModuleOrigin::Unavailable,
            "unknown" => ModuleOrigin::Unknown,
            _ => return false,
        };
        if module.origin != expected {
            return false;
        }
    }
    filters.text.as_ref().is_none_or(|text| {
        module
            .name
            .to_ascii_lowercase()
            .contains(&text.to_ascii_lowercase())
    })
}

fn module_detail(
    module: &PamModuleInfo,
    analysis: &PamAnalysis,
    translator: Translator,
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
                management_group(reference.management_group),
                reference.control,
                reference.service_path.display(),
                reference.line_number
            )
        })
        .collect::<Vec<_>>();
    let findings = analysis
        .status
        .module_findings
        .iter()
        .filter(|finding| finding.module == module.name)
        .cloned()
        .collect::<Vec<_>>();
    format!(
        "{}\n\n{}\n  {}\n\n{}\n  {}\n\n{}\n{}\n\n{}\n  {}\n\n{}\n  {}\n\n{}\n{}\n\n{}\n  {}\n\n{}\n{}\n\n{}\n{}\n\n{}\n{}",
        module.name,
        translator.choose("Происхождение", "Origin"),
        styled_origin(module, translator, color),
        translator.choose("Состояние", "State"),
        styled_state(module, analysis, translator, color),
        translator.text(Message::Meaning),
        indent_lines(module_meaning(module, translator)),
        translator.text(Message::Path),
        module
            .path
            .as_ref()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|| translator.text(Message::NotFound).into()),
        translator.text(Message::PackageOwner),
        package_owner_label(module, translator),
        translator.text(Message::DirectReferences),
        if references.is_empty() {
            "  —".into()
        } else {
            references.join("\n")
        },
        translator.text(Message::Purpose),
        translator.metadata(module.description),
        translator.text(Message::DescriptionSource),
        metadata_source(module.description, translator),
        translator.text(Message::ConfigurationReferences),
        path_list(&module.configuration_references),
        translator.text(Message::ModuleFindings),
        if findings.is_empty() {
            format!("  {}", translator.text(Message::NoFindings))
        } else {
            format_findings(&findings, translator, color)
        },
    )
}

fn services_view(
    analysis: &PamAnalysis,
    filter: Option<&str>,
    numbered: bool,
    translator: Translator,
    color: Color,
) -> String {
    let services = analysis
        .services
        .configurations
        .iter()
        .filter(|service| {
            filter.is_none_or(|text| {
                service
                    .name
                    .to_ascii_lowercase()
                    .contains(&text.to_ascii_lowercase())
            })
        })
        .collect::<Vec<_>>();
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required(translator.text(Message::Service)),
        Column::optional_with_max(translator.text(Message::Purpose), 48),
        Column::optional_with_max(translator.text(Message::Important), 40),
    ]);
    let rows = services
        .iter()
        .enumerate()
        .map(|(index, service)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.extend([
                service.name.clone(),
                translator.metadata(service.description).into(),
                important_modules(analysis, service).join("\n"),
            ]);
            if row.last().is_some_and(String::is_empty) {
                *row.last_mut().unwrap() = "—".into();
            }
            row
        })
        .collect::<Vec<_>>();
    let service_names = services
        .iter()
        .map(|service| service.name.as_str())
        .collect::<BTreeSet<_>>();
    let findings = analysis
        .status
        .module_findings
        .iter()
        .filter(|finding| service_names.contains(finding.service.as_str()))
        .cloned()
        .collect::<Vec<_>>();
    let mut output = format!(
        "{}\n{}",
        translator.services_preamble(),
        table(&columns, &rows, terminal_width())
    );
    output.push_str(&format!(
        "\n\n{}\n{}",
        translator.text(Message::AdditionalFiles),
        additional_files_table(analysis, translator, color)
    ));
    output.push_str(&format!(
        "\n  {}\n\n{}\n",
        translator.text(Message::AdditionalCaveat),
        translator.text(Message::ServiceFindings)
    ));
    let has_parse_issues = services
        .iter()
        .any(|service| !service.parse_issues.is_empty());
    if findings.is_empty() && !has_parse_issues {
        output.push_str(&format!("  {}", translator.text(Message::NoFindings)));
    } else if !findings.is_empty() {
        output.push_str(&format_findings(&findings, translator, color));
    }
    for service in &services {
        output.push_str(&format_parse_issues(service, translator, color));
    }
    output
}

fn service_detail(
    service: &PamServiceInfo,
    analysis: &PamAnalysis,
    translator: Translator,
    color: Color,
) -> String {
    let mut output = format!(
        "{}\n{}\n\n{}\n  {}\n\n{}\n{}\n\n{}\n  {}",
        service.name,
        translator.metadata(service.description),
        translator.text(Message::DescriptionSource),
        metadata_source(service.description, translator),
        translator.text(Message::DirectIncludes),
        direct_include_block(service, translator),
        translator.text(Message::Path),
        service.path.display(),
    );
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
        output.push_str(&format!("\n\n{}\n", management_group(kind).to_uppercase()));
        if entries.is_empty() {
            output.push_str(&format!("  {}", translator.text(Message::NoEntries)));
            continue;
        }
        let rows = entries
            .iter()
            .map(|entry| {
                vec![
                    format!(
                        "{}{}",
                        if entry.suppress_missing_log { "-" } else { "" },
                        management_group(entry.kind)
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
        output.push_str(&table(
            &[
                Column::required(translator.text(Message::Type)),
                Column::required(translator.text(Message::Control)),
                Column::required(translator.text(Message::Module)),
                Column::required_with_max(translator.text(Message::Options), 60),
            ],
            &rows,
            terminal_width(),
        ));
    }
    let findings = analysis
        .status
        .module_findings
        .iter()
        .filter(|finding| finding.service == service.name)
        .cloned()
        .collect::<Vec<_>>();
    output.push_str(&format!(
        "\n\n{}\n",
        translator.text(Message::ServiceFindings)
    ));
    if findings.is_empty() && service.parse_issues.is_empty() {
        output.push_str(&format!("  {}", translator.text(Message::NoFindings)));
    } else if !findings.is_empty() {
        output.push_str(&format_findings(&findings, translator, color));
    }
    output.push_str(&format_parse_issues(service, translator, color));
    output
}

fn format_parse_issues(service: &PamServiceInfo, translator: Translator, color: Color) -> String {
    let mut output = String::new();
    for issue in &service.parse_issues {
        output.push_str(&format!(
            "\n  {}: {} {}:{}: {}",
            color.red(translator.text(Message::Error)),
            translator.choose("не удалось разобрать", "unable to parse"),
            service.name,
            issue.line_number,
            issue.line
        ));
    }
    output
}

fn direct_include_block(service: &PamServiceInfo, translator: Translator) -> String {
    let includes = pam_manager::services::direct_includes(service);
    let mut output = if includes.is_empty() {
        format!("  {}", translator.text(Message::NoDirectIncludes))
    } else {
        includes
            .iter()
            .map(|name| format!("  → {name}"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    output.push_str(&format!(
        "\n  {}",
        translator.text(Message::DirectIncludesCaveat)
    ));
    output
}

fn important_modules(analysis: &PamAnalysis, service: &PamServiceInfo) -> Vec<String> {
    service
        .entries
        .iter()
        .filter_map(|entry| entry.module.rsplit('/').next())
        .filter(|name| {
            analysis.modules.iter().any(|module| {
                module.name == *name
                    && matches!(
                        module.origin,
                        ModuleOrigin::CustomUnmanaged
                            | ModuleOrigin::Unavailable
                            | ModuleOrigin::Unknown
                    )
            })
        })
        .map(|name| name.trim_end_matches(".so").to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn additional_files_view(analysis: &PamAnalysis, translator: Translator, color: Color) -> String {
    format!(
        "{}\n{}\n\n{}",
        translator.text(Message::AdditionalFiles),
        additional_files_table(analysis, translator, color),
        translator.text(Message::AdditionalCaveat)
    )
}

fn additional_files_table(analysis: &PamAnalysis, translator: Translator, color: Color) -> String {
    if analysis.services.additional_files.is_empty() {
        return format!("  {}", translator.text(Message::NoFindings));
    }
    let rows = analysis
        .services
        .additional_files
        .iter()
        .map(|file| {
            vec![
                color.dim(&file.name),
                color.cyan(translator.additional_kind(file.kind)),
                file.path.display().to_string(),
            ]
        })
        .collect::<Vec<_>>();
    table(
        &[
            Column::required(translator.text(Message::File)),
            Column::required(translator.text(Message::Classification)),
            Column::optional(translator.text(Message::Path)),
        ],
        &rows,
        terminal_width(),
    )
}

fn format_findings(findings: &[ModuleFinding], translator: Translator, color: Color) -> String {
    let mut output = String::new();
    for finding in findings {
        let label = translator.severity(finding.severity);
        let line = format!("{}: {}", label, translator.finding(finding));
        let styled = match finding.severity {
            FindingSeverity::Information => color.cyan(line),
            FindingSeverity::Review => color.yellow(line),
            FindingSeverity::Error => color.red(line),
        };
        output.push_str(&format!("  {styled}\n"));
    }
    output
}

fn format_status_findings(
    findings: &[ModuleFinding],
    translator: Translator,
    color: Color,
) -> String {
    let modules = findings
        .iter()
        .map(|finding| finding.module.as_str())
        .collect::<BTreeSet<_>>();
    let mut output = String::new();
    for module in modules {
        let related = findings
            .iter()
            .filter(|finding| finding.module == module)
            .collect::<Vec<_>>();
        let severity = related
            .iter()
            .map(|finding| finding.severity)
            .max()
            .unwrap_or(FindingSeverity::Review);
        let services = related
            .iter()
            .map(|finding| finding.service.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let meaning = match severity {
            FindingSeverity::Information => translator.choose(
                "необязательный модуль недоступен",
                "optional module unavailable",
            ),
            FindingSeverity::Review => translator.choose(
                "модуль недоступен; влияние требует проверки",
                "module unavailable; impact needs review",
            ),
            FindingSeverity::Error => translator.choose(
                "обязательный модуль недоступен",
                "required module unavailable",
            ),
        };
        let line = format!(
            "{}: {module} — {meaning} ({services})",
            translator.severity(severity)
        );
        let styled = match severity {
            FindingSeverity::Information => color.cyan(line),
            FindingSeverity::Review => color.yellow(line),
            FindingSeverity::Error => color.red(line),
        };
        output.push_str(&format!("  {styled}\n"));
    }
    output
}

fn findings_for_modules(
    findings: &[ModuleFinding],
    module_names: &BTreeSet<&str>,
) -> Vec<ModuleFinding> {
    findings
        .iter()
        .filter(|finding| module_names.contains(finding.module.as_str()))
        .cloned()
        .collect()
}

fn find_module<'a>(
    analysis: &'a PamAnalysis,
    name: &str,
    translator: Translator,
) -> Result<&'a PamModuleInfo, String> {
    analysis
        .modules
        .iter()
        .find(|module| module.name == name)
        .ok_or_else(|| {
            format!(
                "{}: {name}",
                translator.choose("PAM-модуль не найден", "PAM module not found")
            )
        })
}

fn find_service<'a>(
    analysis: &'a PamAnalysis,
    name: &str,
    translator: Translator,
) -> Result<&'a PamServiceInfo, String> {
    analysis
        .services
        .configurations
        .iter()
        .find(|service| service.name == name)
        .ok_or_else(|| {
            format!(
                "{}: {name}",
                translator.choose(
                    "конфигурация PAM-сервиса не найдена",
                    "PAM service configuration not found"
                )
            )
        })
}

fn styled_origin(module: &PamModuleInfo, translator: Translator, color: Color) -> String {
    let value = translator.origin(&module.origin);
    match module.origin {
        ModuleOrigin::CustomUnmanaged | ModuleOrigin::Unknown => color.yellow(value),
        ModuleOrigin::Unavailable | ModuleOrigin::PamCore | ModuleOrigin::Packaged => {
            value.to_owned()
        }
    }
}

fn styled_state(
    module: &PamModuleInfo,
    analysis: &PamAnalysis,
    translator: Translator,
    color: Color,
) -> String {
    let value = translator.state(&module.state);
    match module.state {
        ModuleState::Referenced => color.green(value),
        ModuleState::NotReferenced | ModuleState::Unknown => value.to_owned(),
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
                FindingSeverity::Information => color.cyan(value),
                FindingSeverity::Review => color.yellow(value),
                FindingSeverity::Error => color.red(value),
            }
        }
    }
}

fn package_owner_label(module: &PamModuleInfo, translator: Translator) -> &str {
    module
        .package_owner
        .as_deref()
        .unwrap_or(match module.origin {
            ModuleOrigin::CustomUnmanaged => translator.text(Message::NoPackageOwner),
            ModuleOrigin::Unknown => translator.text(Message::Unavailable),
            ModuleOrigin::Unavailable => translator.text(Message::NotApplicable),
            ModuleOrigin::PamCore | ModuleOrigin::Packaged => translator.text(Message::Unknown),
        })
}

fn module_meaning(module: &PamModuleInfo, translator: Translator) -> &'static str {
    match module.state {
        ModuleState::Referenced => translator.choose(
            "Файл модуля найден. В прочитанных PAM-конфигурациях есть прямые ссылки; это не доказывает выполнение во время работы.",
            "The module file was found. Read PAM configurations contain direct references; this does not prove runtime execution.",
        ),
        ModuleState::NotReferenced => translator.choose(
            "Файл модуля найден, но прямых ссылок нет. Include chain рекурсивно не разворачивается.",
            "The module file was found, but no direct references were found. Include chains are not expanded recursively.",
        ),
        ModuleState::Unavailable => translator.choose(
            "Конфигурация содержит прямую ссылку, но анализатор не нашёл файл в поддерживаемых каталогах PAM-модулей.",
            "A configuration contains a direct reference, but the analyzer did not find the file in supported PAM module directories.",
        ),
        ModuleState::Unknown => translator.choose(
            "Analyzer не смог достоверно определить состояние.",
            "The analyzer could not determine the state reliably.",
        ),
    }
}

fn metadata_source(metadata: MetadataText, translator: Translator) -> String {
    match metadata.source {
        Some(id) => {
            let source = source(id);
            let scope = if metadata.scope == MetadataScope::ArchSpecific {
                translator.choose(" [только Arch]", " [Arch-specific]")
            } else {
                ""
            };
            format!(
                "  {} — {}{}\n  {}",
                source.project, source.title, scope, source.url
            )
        }
        None => format!(
            "  {}",
            translator.choose(
                "Авторитетный источник не зарегистрирован.",
                "No authoritative source is registered."
            )
        ),
    }
}

fn referenced_services(module: &PamModuleInfo) -> Vec<String> {
    module
        .references
        .iter()
        .map(|reference| reference.service.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn management_group(kind: PamStackKind) -> &'static str {
    match kind {
        PamStackKind::Auth => "auth",
        PamStackKind::Account => "account",
        PamStackKind::Password => "password",
        PamStackKind::Session => "session",
        PamStackKind::Include => "include",
    }
}

fn path_list(paths: &[PathBuf]) -> String {
    if paths.is_empty() {
        "  —".into()
    } else {
        paths
            .iter()
            .map(|path| format!("  {}", path.display()))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn list_or_dash(values: &[String]) -> String {
    if values.is_empty() {
        "—".into()
    } else {
        values.join(", ")
    }
}

fn indent_lines(value: &str) -> String {
    value
        .lines()
        .map(|line| format!("  {line}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::{language_override, parse_args, Command};
    use pam_manager::locale::Language;
    use std::path::PathBuf;

    #[test]
    fn defaults_to_interactive_russian_and_accepts_global_options_anywhere() {
        let default = parse_args(Vec::new(), Language::Russian).unwrap();
        assert_eq!(default.command, Command::Interactive);
        assert_eq!(default.language, Language::Russian);

        let options = parse_args(
            vec![
                "status".into(),
                "--root=fixture".into(),
                "--no-color".into(),
                "--lang".into(),
                "en".into(),
            ],
            Language::English,
        )
        .unwrap();
        assert_eq!(options.command, Command::Status);
        assert_eq!(options.root, PathBuf::from("fixture"));
        assert!(options.no_color);
    }

    #[test]
    fn language_override_supports_both_forms() {
        assert_eq!(
            language_override(&["--lang".into(), "en".into()], Language::Russian).unwrap(),
            Some(Language::English)
        );
        assert_eq!(
            language_override(&["--lang=ru".into()], Language::English).unwrap(),
            Some(Language::Russian)
        );
        assert!(language_override(&["--lang=xx".into()], Language::Russian).is_err());
    }
}
