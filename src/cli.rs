use crate::render::{table, Color, Column};
use pam_manager::analysis::analyze;
use pam_manager::model::{
    FindingLevel, ModuleOrigin, ModuleState, PamAnalysis, PamModuleInfo, PamServiceInfo,
    PamStackKind, UserInfo,
};
use pam_manager::paths::SystemRoot;
use std::env;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

const HELP: &str = "PAM Manager v0.1 - read-only Linux PAM analyzer

Usage: pam-manager [OPTIONS] [COMMAND]

Commands:
  status                         Show the system overview
  users [--all]                  List interactive users (or every local account)
  modules [FILTERS]              List every discovered or referenced PAM module
  module <NAME>                  Show module details
  services [--filter TEXT]       List every active PAM service
  service <NAME>                 Show a service stack
  backups                        List ignored PAM backup files

Module filters:
  --custom  --used  --unused  --origin <pam-core|packaged|custom|missing|unknown>
  --filter TEXT

Global options:
  --root PATH                    Read an alternative filesystem tree
  --no-color                     Disable ANSI colors
  -h, --help                     Show help
  -V, --version                  Show version

With no command, pam-manager opens the interactive interface.";

#[derive(Clone, Debug, Eq, PartialEq)]
enum Command {
    Interactive,
    Status,
    Users { all: bool },
    Modules(ModuleFilters),
    Module(String),
    Services { filter: Option<String> },
    Service(String),
    Backups,
    Help,
    Version,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct ModuleFilters {
    custom: bool,
    used: bool,
    unused: bool,
    origin: Option<String>,
    text: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Options {
    command: Command,
    root: PathBuf,
    no_color: bool,
}

pub fn run(args: Vec<String>) -> Result<(), String> {
    let options = parse_args(args)?;
    if options.command == Command::Help {
        println!("{HELP}");
        return Ok(());
    }
    if options.command == Command::Version {
        println!("pam-manager {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let color = Color::new(
        !options.no_color && env::var_os("NO_COLOR").is_none() && io::stdout().is_terminal(),
    );
    let analysis = analyze(&SystemRoot::new(options.root)).map_err(|error| error.to_string())?;
    match options.command {
        Command::Interactive => interactive(&analysis, color),
        Command::Status => print_view(overview(&analysis, color)),
        Command::Users { all } => print_view(users_view(&analysis, all, false)),
        Command::Modules(filters) => {
            validate_origin(&filters)?;
            print_view(modules_view(&analysis, &filters, false, color))
        }
        Command::Module(name) => print_view(module_detail(find_module(&analysis, &name)?, color)),
        Command::Services { filter } => {
            print_view(services_view(&analysis, filter.as_deref(), false))
        }
        Command::Service(name) => print_view(service_detail(find_service(&analysis, &name)?)),
        Command::Backups => print_view(backups_view(&analysis, color)),
        Command::Help | Command::Version => unreachable!(),
    }
}

fn print_view(view: String) -> Result<(), String> {
    println!("{view}");
    Ok(())
}

fn parse_args(args: Vec<String>) -> Result<Options, String> {
    let mut root = PathBuf::from("/");
    let mut no_color = false;
    let mut positional = Vec::new();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--root" => {
                index += 1;
                root = PathBuf::from(args.get(index).ok_or("--root requires a path")?);
            }
            "--no-color" => no_color = true,
            "-h" | "--help" => positional.push("help".into()),
            "-V" | "--version" => positional.push("version".into()),
            value if value.starts_with("--root=") => {
                let value = value.trim_start_matches("--root=");
                if value.is_empty() {
                    return Err("--root requires a path".into());
                }
                root = PathBuf::from(value);
            }
            value => positional.push(value.to_owned()),
        }
        index += 1;
    }
    Ok(Options {
        command: parse_command(&positional)?,
        root,
        no_color,
    })
}

fn parse_command(args: &[String]) -> Result<Command, String> {
    let Some(command) = args.first().map(String::as_str) else {
        return Ok(Command::Interactive);
    };
    match command {
        "status" | "overview" if args.len() == 1 => Ok(Command::Status),
        "users" => {
            let switches = parse_switches(&args[1..], &["--all"])?;
            Ok(Command::Users {
                all: switches.contains(&"--all"),
            })
        }
        "modules" => Ok(Command::Modules(parse_module_filters(&args[1..])?)),
        "module" => Ok(Command::Module(single_value(args, "module")?)),
        "services" => Ok(Command::Services {
            filter: parse_filter(&args[1..])?,
        }),
        "service" => Ok(Command::Service(single_value(args, "service")?)),
        "backups" if args.len() == 1 => Ok(Command::Backups),
        "help" if args.len() == 1 => Ok(Command::Help),
        "version" if args.len() == 1 => Ok(Command::Version),
        unknown => Err(format!(
            "unknown command or arguments '{unknown}'\n\n{HELP}"
        )),
    }
}

fn single_value(args: &[String], command: &str) -> Result<String, String> {
    if args.len() == 2 {
        Ok(args[1].clone())
    } else {
        Err(format!("{command} requires exactly one name"))
    }
}

fn parse_switches<'a>(args: &'a [String], allowed: &[&str]) -> Result<Vec<&'a str>, String> {
    args.iter()
        .map(String::as_str)
        .map(|argument| {
            allowed
                .contains(&argument)
                .then_some(argument)
                .ok_or_else(|| format!("unexpected argument '{argument}'"))
        })
        .collect()
}

fn parse_filter(args: &[String]) -> Result<Option<String>, String> {
    if args.is_empty() {
        Ok(None)
    } else if args.len() == 2 && args[0] == "--filter" {
        Ok(Some(args[1].clone()))
    } else {
        Err("services accepts only --filter TEXT".into())
    }
}

fn parse_module_filters(args: &[String]) -> Result<ModuleFilters, String> {
    let mut filters = ModuleFilters::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--custom" => filters.custom = true,
            "--used" => filters.used = true,
            "--unused" => filters.unused = true,
            "--origin" => {
                index += 1;
                filters.origin = Some(args.get(index).ok_or("--origin requires a value")?.clone());
            }
            "--filter" => {
                index += 1;
                filters.text = Some(args.get(index).ok_or("--filter requires text")?.clone());
            }
            argument => return Err(format!("unexpected argument '{argument}'")),
        }
        index += 1;
    }
    if filters.used && filters.unused {
        return Err("--used and --unused cannot be combined".into());
    }
    Ok(filters)
}

fn validate_origin(filters: &ModuleFilters) -> Result<(), String> {
    if let Some(origin) = &filters.origin {
        if ![
            "pam-core",
            "core",
            "packaged",
            "custom",
            "unmanaged",
            "missing",
            "unknown",
        ]
        .contains(&origin.as_str())
        {
            return Err(format!("unknown module origin '{origin}'"));
        }
    }
    Ok(())
}

fn interactive(analysis: &PamAnalysis, color: Color) -> Result<(), String> {
    loop {
        println!(
            "PAM Manager v0.1\nRead-only Linux PAM analyzer\n\n  1  Overview\n  2  Users\n  3  PAM modules\n  4  PAM services\n  0  Exit\n"
        );
        match prompt("Select: ")?.as_str() {
            "1" => pause_view(&overview(analysis, color))?,
            "2" => interactive_users(analysis)?,
            "3" => interactive_modules(analysis, color)?,
            "4" => interactive_services(analysis)?,
            "0" | "q" | "quit" => return Ok(()),
            _ => println!("Choose 0-4.\n"),
        }
    }
}

fn interactive_users(analysis: &PamAnalysis) -> Result<(), String> {
    let users = analysis
        .users
        .iter()
        .filter(|user| user.interactive)
        .collect::<Vec<_>>();
    loop {
        println!("\n{}", users_view(analysis, false, true));
        let selection = prompt("\nUser number, b back, 0 exit: ")?;
        if selection == "b" {
            return Ok(());
        }
        if selection == "0" {
            std::process::exit(0);
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(user) = users.get(index.saturating_sub(1)) {
                pause_view(&user_detail(user))?;
            }
        }
    }
}

fn interactive_modules(analysis: &PamAnalysis, color: Color) -> Result<(), String> {
    loop {
        println!(
            "\n{}",
            modules_view(analysis, &ModuleFilters::default(), true, color)
        );
        let selection = prompt("\nModule number, b back, 0 exit: ")?;
        if selection == "b" {
            return Ok(());
        }
        if selection == "0" {
            std::process::exit(0);
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(module) = analysis.modules.get(index.saturating_sub(1)) {
                pause_view(&module_detail(module, color))?;
            }
        }
    }
}

fn interactive_services(analysis: &PamAnalysis) -> Result<(), String> {
    loop {
        println!("\n{}", services_view(analysis, None, true));
        let selection = prompt("\nService number, b back, 0 exit: ")?;
        if selection == "b" {
            return Ok(());
        }
        if selection == "0" {
            std::process::exit(0);
        }
        if let Ok(index) = selection.parse::<usize>() {
            if let Some(service) = analysis.services.active.get(index.saturating_sub(1)) {
                pause_view(&service_detail(service))?;
            }
        }
    }
}

fn pause_view(view: &str) -> Result<(), String> {
    println!("\n{view}\n");
    let _ = prompt("Press Enter to go back: ")?;
    Ok(())
}

fn prompt(label: &str) -> Result<String, String> {
    print!("{label}");
    io::stdout()
        .flush()
        .map_err(|error| format!("unable to write prompt: {error}"))?;
    let mut input = String::new();
    io::stdin()
        .read_line(&mut input)
        .map_err(|error| format!("unable to read input: {error}"))?;
    Ok(input.trim().to_owned())
}

fn terminal_width() -> usize {
    env::var("COLUMNS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|width| *width >= 20)
        .unwrap_or(120)
}

fn overview(analysis: &PamAnalysis, color: Color) -> String {
    let overview = &analysis.overview;
    let backup_count = if overview.backups_ignored > 0 {
        color.yellow(overview.backups_ignored.to_string())
    } else {
        overview.backups_ignored.to_string()
    };
    let mut output = format!(
        "PAM Manager v0.1\nSystem overview\n\nUsers\n  Interactive users     {}\n  UID range starts at   {}\n\nPAM\n  Modules               {}\n  Active services       {}\n  Backup files ignored  {}\n",
        overview.interactive_users,
        analysis.uid_min,
        overview.modules,
        overview.active_services,
        backup_count
    );
    output.push_str("\nProject modules\n");
    if overview.project_modules.is_empty() {
        output.push_str("  No project modules discovered or referenced.\n");
    }
    for module in &overview.project_modules {
        output.push_str(&format!(
            "  {}\n    State     {}\n    Path      {}\n    Services  {}\n",
            module.name,
            styled_state(module, color),
            path_or_dash(module),
            list_or_dash(&module.used_by)
        ));
    }
    output.push_str("\nWarnings\n");
    if overview.findings.is_empty() {
        output.push_str(&format!("  {}\n", color.green("None")));
    } else {
        for finding in &overview.findings {
            let message = match finding.level {
                FindingLevel::Warning => color.yellow(&finding.message),
                FindingLevel::Error => color.red(&finding.message),
            };
            output.push_str(&format!("  {message}\n"));
        }
    }
    output.trim_end().to_owned()
}

fn users_view(analysis: &PamAnalysis, all: bool, numbered: bool) -> String {
    let users = analysis
        .users
        .iter()
        .filter(|user| all || user.interactive)
        .collect::<Vec<_>>();
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required_with_max("USER", 32),
        Column::required("UID"),
        Column::required("PRIMARY GROUP"),
        Column::optional("SHELL"),
        Column::optional_with_max("HOME", 40),
        Column::optional_with_max("GROUPS", 40),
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
                user.primary_group
                    .clone()
                    .unwrap_or_else(|| user.primary_gid.to_string()),
                user.shell.clone(),
                user.home.clone(),
                list_or_dash(&user.groups),
            ]);
            row
        })
        .collect::<Vec<_>>();
    let title = if all {
        "Local accounts"
    } else {
        "Interactive users"
    };
    format!("{title}\n{}", table(&columns, &rows, terminal_width()))
}

fn modules_view(
    analysis: &PamAnalysis,
    filters: &ModuleFilters,
    numbered: bool,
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
        Column::required_with_max("MODULE", 40),
        Column::optional("ORIGIN"),
        Column::required("STATE"),
        Column::optional_with_max("USED BY", 50),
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
                styled_origin(module, color),
                styled_state(module, color),
                list_or_dash(&module.used_by),
            ]);
            row
        })
        .collect::<Vec<_>>();
    let installed = modules
        .iter()
        .filter(|module| module.path.is_some())
        .count();
    let missing = modules.len() - installed;
    let summary = if missing == 0 {
        format!("{installed} installed")
    } else {
        format!("{installed} installed, {missing} missing")
    };
    format!(
        "PAM modules ({summary})\n{}",
        table(&columns, &rows, terminal_width())
    )
}

fn module_matches(module: &PamModuleInfo, filters: &ModuleFilters) -> bool {
    if filters.custom && module.origin != ModuleOrigin::CustomUnmanaged {
        return false;
    }
    if filters.used && module.state != ModuleState::InstalledUsed {
        return false;
    }
    if filters.unused && module.state != ModuleState::InstalledUnused {
        return false;
    }
    if let Some(origin) = &filters.origin {
        let expected = match origin.as_str() {
            "pam-core" | "core" => ModuleOrigin::PamCore,
            "packaged" => ModuleOrigin::Packaged,
            "custom" | "unmanaged" => ModuleOrigin::CustomUnmanaged,
            "missing" => ModuleOrigin::Missing,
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

fn services_view(analysis: &PamAnalysis, filter: Option<&str>, numbered: bool) -> String {
    let services = analysis
        .services
        .active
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
        Column::required("SERVICE"),
        Column::optional_with_max("PURPOSE", 44),
        Column::optional_with_max("CUSTOM / IMPORTANT", 50),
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
                service.description.to_owned(),
                important_modules(analysis, service),
            ]);
            row
        })
        .collect::<Vec<_>>();
    format!(
        "Active PAM services ({})\n{}",
        services.len(),
        table(&columns, &rows, terminal_width())
    )
}

fn important_modules(analysis: &PamAnalysis, service: &PamServiceInfo) -> String {
    let names = service
        .entries
        .iter()
        .filter_map(|entry| entry.module.rsplit('/').next())
        .filter(|name| {
            analysis.modules.iter().any(|module| {
                module.name == *name
                    && matches!(
                        module.origin,
                        ModuleOrigin::CustomUnmanaged
                            | ModuleOrigin::Missing
                            | ModuleOrigin::Unknown
                    )
            })
        })
        .map(|name| name.trim_end_matches(".so").to_owned())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    list_or_dash(&names)
}

fn module_detail(module: &PamModuleInfo, color: Color) -> String {
    format!(
        "{}\n\nOrigin\n  {}\n\nPath\n  {}\n\nPackage owner\n  {}\n\nState\n  {}\n\nUsed by\n  {}\n\nPurpose\n  {}\n\nConfiguration references\n{}\n\nPAM references\n{}",
        module.name,
        styled_origin(module, color),
        path_or_dash(module),
        package_owner_label(module),
        styled_state(module, color),
        list_or_dash(&module.used_by),
        module.description,
        path_list(&module.configuration_references),
        path_list(&module.pam_references)
    )
}

fn service_detail(service: &PamServiceInfo) -> String {
    let mut output = format!(
        "{}\n{}\n\nPath\n  {}",
        service.name,
        service.description,
        service.path.display()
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
        let heading = match kind {
            PamStackKind::Auth => "AUTH",
            PamStackKind::Account => "ACCOUNT",
            PamStackKind::Password => "PASSWORD",
            PamStackKind::Session => "SESSION",
            PamStackKind::Include => "INCLUDES",
        };
        output.push_str(&format!("\n\n{heading}\n"));
        if entries.is_empty() {
            output.push_str("  (no entries)");
            continue;
        }
        let rows = entries
            .iter()
            .map(|entry| {
                vec![
                    entry.control.clone(),
                    entry.module.clone(),
                    if entry.options.is_empty() {
                        "-".into()
                    } else {
                        entry.options.join(" ")
                    },
                ]
            })
            .collect::<Vec<_>>();
        output.push_str(&table(
            &[
                Column::required("CONTROL"),
                Column::required("MODULE"),
                Column::required_with_max("OPTIONS", 60),
            ],
            &rows,
            terminal_width(),
        ));
    }
    output
}

fn user_detail(user: &UserInfo) -> String {
    format!(
        "{}\n\nUID\n  {}\n\nPrimary group\n  {}\n\nShell\n  {}\n\nHome\n  {}\n\nGroups\n  {}",
        user.username,
        user.uid,
        user.primary_group.as_deref().unwrap_or("unknown"),
        user.shell,
        user.home,
        list_or_dash(&user.groups)
    )
}

fn backups_view(analysis: &PamAnalysis, color: Color) -> String {
    if analysis.services.backups.is_empty() {
        return "Ignored PAM backup files\nNone".into();
    }
    let rows = analysis
        .services
        .backups
        .iter()
        .map(|backup| {
            vec![
                color.yellow(&backup.name),
                backup.path.display().to_string(),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "Ignored PAM backup files\n{}",
        table(
            &[Column::required("FILE"), Column::optional("PATH")],
            &rows,
            terminal_width()
        )
    )
}

fn find_module<'a>(analysis: &'a PamAnalysis, name: &str) -> Result<&'a PamModuleInfo, String> {
    analysis
        .modules
        .iter()
        .find(|module| module.name == name)
        .ok_or_else(|| format!("PAM module '{name}' was not discovered or referenced"))
}

fn find_service<'a>(analysis: &'a PamAnalysis, name: &str) -> Result<&'a PamServiceInfo, String> {
    analysis
        .services
        .active
        .iter()
        .find(|service| service.name == name)
        .ok_or_else(|| format!("active PAM service '{name}' was not found"))
}

fn styled_origin(module: &PamModuleInfo, color: Color) -> String {
    let value = module.origin.to_string();
    match module.origin {
        ModuleOrigin::CustomUnmanaged | ModuleOrigin::Unknown => color.yellow(value),
        ModuleOrigin::Missing => color.red(value),
        ModuleOrigin::PamCore | ModuleOrigin::Packaged => value,
    }
}

fn styled_state(module: &PamModuleInfo, color: Color) -> String {
    let value = module.state.to_string();
    match module.state {
        ModuleState::InstalledUsed => color.green(value),
        ModuleState::InstalledUnused | ModuleState::Unknown => color.yellow(value),
        ModuleState::ReferencedMissing => color.red(value),
    }
}

fn path_or_dash(module: &PamModuleInfo) -> String {
    module
        .path
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "not found".into())
}

fn package_owner_label(module: &PamModuleInfo) -> &str {
    module
        .package_owner
        .as_deref()
        .unwrap_or(match module.origin {
            ModuleOrigin::CustomUnmanaged => "none",
            ModuleOrigin::Unknown => "unavailable",
            ModuleOrigin::Missing => "not applicable",
            ModuleOrigin::PamCore | ModuleOrigin::Packaged => "unknown",
        })
}

fn path_list(paths: &[PathBuf]) -> String {
    if paths.is_empty() {
        "  -".into()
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
        "-".into()
    } else {
        values.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_args, Command};
    use std::path::PathBuf;

    #[test]
    fn accepts_root_before_or_after_command_and_no_color() {
        let before = parse_args(vec![
            "--root".into(),
            "fixture".into(),
            "--no-color".into(),
            "status".into(),
        ])
        .unwrap();
        let after = parse_args(vec!["status".into(), "--root=fixture".into()]).unwrap();
        assert_eq!(before.command, Command::Status);
        assert_eq!(before.root, PathBuf::from("fixture"));
        assert!(before.no_color);
        assert_eq!(after.root, before.root);
    }

    #[test]
    fn no_arguments_selects_interactive_mode() {
        assert_eq!(
            parse_args(Vec::new()).unwrap().command,
            Command::Interactive
        );
    }
}
