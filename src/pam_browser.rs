use crate::{
    cli::{normalized_prompt, CliError},
    operations_menu::Menu,
    render::Color,
};
use pam_manager::{
    locale::Translator,
    model::PamStackEntry,
    modules::discover_module_files,
    paths::SystemRoot,
    services::{read_service_file, service_names, trace_service, ServiceFile},
    ReadError,
};
use std::collections::{BTreeMap, BTreeSet};

fn visible(value: &str) -> String {
    let mut output = String::new();
    for ch in value.chars() {
        if ch.is_control() && ch != '\t' {
            output.extend(ch.escape_default());
        } else {
            output.push(ch);
        }
    }
    output
}

fn read_error(tr: Translator, error: ReadError) -> CliError {
    CliError::new(tr.language(), visible(&error.to_string()))
}

fn select(tr: Translator, items: &[String], label: &str) -> Result<Option<usize>, CliError> {
    for (index, item) in items.iter().enumerate() {
        println!("  {}  {item}", index + 1);
    }
    if items.is_empty() {
        println!("{}", tr.choose("Список пуст.", "The list is empty."));
    }
    println!("  0  {}", tr.choose("Назад", "Back"));
    loop {
        let value = normalized_prompt(label, tr.language())?;
        if matches!(value.as_str(), "" | "0" | "b" | "q" | "quit") {
            return Ok(None);
        }
        if let Some(index) = value
            .parse::<usize>()
            .ok()
            .and_then(|value| value.checked_sub(1))
            .filter(|&value| value < items.len())
        {
            return Ok(Some(index));
        }
    }
}

pub fn list_services(root: &SystemRoot, tr: Translator) -> Result<(), CliError> {
    for name in service_names(root).map_err(|error| read_error(tr, error))? {
        println!("{}", visible(&name));
    }
    Ok(())
}

fn describe_service(
    root: &SystemRoot,
    name: &str,
    tr: Translator,
) -> Result<Vec<String>, CliError> {
    let file = read_service_file(root, name).map_err(|error| read_error(tr, error))?;
    println!(
        "{}  {}",
        visible(name),
        visible(&file.path.display().to_string())
    );
    for (index, line) in file.text.lines().enumerate() {
        println!("{:>4} | {}", index + 1, visible(line));
    }
    if file.text.is_empty() {
        println!("{}", tr.choose("Файл пуст.", "The file is empty."));
    } else if !file.text.ends_with('\n') {
        println!(
            "{}",
            tr.choose(
                "В конце файла нет перевода строки.",
                "No newline at end of file."
            )
        );
    }
    let mut files = BTreeMap::from([(name.into(), Ok(file))]);
    let trace = trace_service(name, |target| {
        files
            .entry(target.to_owned())
            .or_insert_with(|| read_service_file(root, target))
            .as_ref()
            .ok()
            .map(|file| file.entries.clone())
    });
    if !trace.links.is_empty() {
        println!("\n{}", tr.choose("Связи", "Includes"));
        let mut lines = BTreeSet::new();
        for link in trace.links {
            let scope = link.scope.map_or("", crate::cli::group);
            lines.insert(format!(
                "  {}:{}  {} {} → {}",
                visible(&link.from),
                link.line,
                link.directive,
                scope,
                visible(&link.target)
            ));
        }
        for line in lines {
            println!("{line}");
        }
        for (target, result) in &files {
            if let Err(error) = result {
                println!("  {}  {}", visible(target), visible(&error.to_string()));
            }
        }
    }
    if !trace.modules.is_empty() {
        println!(
            "\n{}",
            tr.choose("Модули в конфигурации", "Module references")
        );
        for ((source, line), entry) in trace.modules {
            println!(
                "  {}:{}  {} {} {} {}",
                visible(&source),
                line,
                crate::cli::group(entry.kind),
                visible(&entry.control),
                visible(&entry.module),
                visible(&entry.options.join(" "))
            );
        }
    }
    Ok(files
        .into_iter()
        .filter_map(|(target, result)| (target != name && result.is_ok()).then_some(target))
        .collect())
}

pub fn service(root: &SystemRoot, name: &str, tr: Translator) -> Result<(), CliError> {
    describe_service(root, name, tr).map(|_| ())
}

fn browse_service(
    root: &SystemRoot,
    mut name: String,
    tr: Translator,
    color: Color,
) -> Result<(), CliError> {
    loop {
        let related = match describe_service(root, &name, tr) {
            Ok(related) => related,
            Err(error) => {
                println!("{error}");
                return Ok(());
            }
        };
        let editable = root.is_real_system() && name == "pam-manager-test";
        let mut items: Vec<_> = related.iter().map(|name| visible(name)).collect();
        if editable {
            items.push(
                tr.choose("Действия с тестовым стеком", "Test stack actions")
                    .into(),
            );
        } else {
            println!("{}", tr.choose("Просмотр файла", "Read-only service view"));
        }
        println!();
        match select(tr, &items, tr.choose("Открыть: ", "Open: "))? {
            Some(index) if editable && index == related.len() => {
                Menu { tr, color }.test_policy()?;
            }
            Some(index) => name.clone_from(&related[index]),
            None => return Ok(()),
        }
    }
}

pub fn services_menu(root: &SystemRoot, tr: Translator, color: Color) -> Result<(), CliError> {
    loop {
        let mut names = service_names(root).map_err(|error| read_error(tr, error))?;
        let mut items: Vec<_> = names.iter().map(|name| visible(name)).collect();
        let create = root.is_real_system() && !names.iter().any(|name| name == "pam-manager-test");
        if create {
            items.push(
                tr.choose("Настроить pam-manager-test", "Set up pam-manager-test")
                    .into(),
            );
        }
        println!("\n/etc/pam.d");
        match select(tr, &items, tr.choose("Сервис: ", "Service: "))? {
            Some(index) if create && index == names.len() => Menu { tr, color }.test_policy()?,
            Some(index) => browse_service(root, names.swap_remove(index), tr, color)?,
            None => return Ok(()),
        }
    }
}

fn matches_module(entry: &PamStackEntry, name: &str) -> bool {
    entry.module.rsplit('/').next() == Some(name)
}

fn module_paths(
    root: &SystemRoot,
    tr: Translator,
) -> Result<BTreeMap<String, Vec<String>>, CliError> {
    let mut modules = BTreeMap::<String, Vec<String>>::new();
    for path in discover_module_files(root).map_err(|error| read_error(tr, error))? {
        if let Some(name) = path.file_name().and_then(|name| name.to_str()) {
            modules
                .entry(name.into())
                .or_default()
                .push(visible(&root.display_path(&path).display().to_string()));
        }
    }
    Ok(modules)
}

pub fn list_modules(root: &SystemRoot, tr: Translator) -> Result<(), CliError> {
    for (name, paths) in module_paths(root, tr)? {
        println!("{}  {}", visible(&name), paths.join(", "));
    }
    Ok(())
}

fn describe_module(
    name: &str,
    paths: &[String],
    files: &BTreeMap<String, ServiceFile>,
    tr: Translator,
) -> Vec<String> {
    println!("\n{}", visible(name));
    for path in paths {
        println!("  {path}");
    }
    let mut related = Vec::new();
    for service in files.keys() {
        let trace = trace_service(service, |target| {
            files.get(target).map(|f| f.entries.as_slice())
        });
        for ((source, line), entry) in trace.modules {
            if !matches_module(&entry, name) {
                continue;
            }
            if related.last() != Some(service) {
                related.push(service.clone());
            }
            let origin = if service == &source {
                visible(&source)
            } else {
                format!("{} → {}", visible(service), visible(&source))
            };
            println!(
                "  {origin}:{line}  {} {} {}",
                crate::cli::group(entry.kind),
                visible(&entry.module),
                visible(&entry.options.join(" "))
            );
        }
    }
    if related.is_empty() {
        println!(
            "{}",
            tr.choose(
                "Ссылок в прочитанных файлах нет.",
                "No references in the files read."
            )
        );
    }
    related
}

fn readable_services(
    root: &SystemRoot,
    tr: Translator,
) -> Result<BTreeMap<String, ServiceFile>, CliError> {
    let mut files = BTreeMap::new();
    for name in service_names(root).map_err(|error| read_error(tr, error))? {
        match read_service_file(root, &name) {
            Ok(file) => {
                files.insert(name, file);
            }
            Err(error) => eprintln!("{}", read_error(tr, error)),
        }
    }
    Ok(files)
}

pub fn module(root: &SystemRoot, name: &str, tr: Translator) -> Result<(), CliError> {
    let paths = module_paths(root, tr)?;
    let files = readable_services(root, tr)?;
    let detected = paths.get(name).map(Vec::as_slice).unwrap_or_default();
    let related = describe_module(name, detected, &files, tr);
    if detected.is_empty() && related.is_empty() {
        return Err(CliError::new(
            tr.language(),
            tr.choose("PAM-модуль не найден", "PAM module not found"),
        ));
    }
    Ok(())
}

pub fn modules_menu(root: &SystemRoot, tr: Translator, color: Color) -> Result<(), CliError> {
    let modules = module_paths(root, tr)?;
    let entries: Vec<_> = modules.iter().collect();
    let items: Vec<_> = entries.iter().map(|(name, _)| visible(name)).collect();
    loop {
        println!("\n{}", tr.choose("PAM-модули", "PAM modules"));
        let Some(index) = select(tr, &items, tr.choose("Модуль: ", "Module: "))? else {
            return Ok(());
        };
        let (name, paths) = entries[index];
        let related = describe_module(name, paths, &readable_services(root, tr)?, tr);
        let items: Vec<_> = related.iter().map(|name| visible(name)).collect();
        if let Some(index) = select(
            tr,
            &items,
            tr.choose("Связанный сервис: ", "Related service: "),
        )? {
            browse_service(root, related[index].clone(), tr, color)?;
        }
    }
}
