use crate::{
    cli::{normalized_prompt, CliError},
    operations_menu::Menu,
    render::Color,
};
use pam_manager::{
    locale::Translator,
    model::{PamStackEntry, PamStackKind},
    modules::discover_module_files,
    paths::SystemRoot,
    policy::Service,
    services::{include_directive, read_service_file, service_names, trace_service, ServiceFile},
    ReadError,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
    select_sections(tr, items, label, None)
}

fn select_sections(
    tr: Translator,
    items: &[String],
    label: &str,
    divider: Option<(usize, &str)>,
) -> Result<Option<usize>, CliError> {
    for (index, item) in items.iter().enumerate() {
        if let Some((_, title)) = divider.filter(|(line, _)| *line == index) {
            println!("\n{title}");
        }
        println!("  {}  {item}", index + 1);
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

type ServiceFiles = BTreeMap<String, Result<ServiceFile, ReadError>>;

#[derive(Clone, Copy)]
enum ServiceView {
    All,
    Source,
    Links,
    Modules,
}

fn describe_service(
    root: &SystemRoot,
    name: &str,
    tr: Translator,
    files: &mut ServiceFiles,
    view: ServiceView,
) -> Result<Vec<String>, CliError> {
    let file = files
        .entry(name.into())
        .or_insert_with(|| read_service_file(root, name))
        .as_ref()
        .map_err(|error| CliError::new(tr.language(), visible(&error.to_string())))?;
    println!(
        "{}  {}",
        visible(name),
        visible(&file.path.display().to_string())
    );
    if matches!(view, ServiceView::All | ServiceView::Source) {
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
    }
    if matches!(view, ServiceView::Source) {
        return Ok(Vec::new());
    }
    let trace = trace_service(name, |target| {
        files
            .entry(target.to_owned())
            .or_insert_with(|| read_service_file(root, target))
            .as_ref()
            .ok()
            .map(|file| file.entries.clone())
    });
    let targets: BTreeSet<_> = trace
        .links
        .iter()
        .map(|link| link.target.as_str())
        .collect();
    if matches!(view, ServiceView::All | ServiceView::Links) && !trace.links.is_empty() {
        println!("\n{}", tr.choose("Связи", "Includes"));
        let mut lines = BTreeSet::new();
        for link in &trace.links {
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
        if matches!(view, ServiceView::Links) {
            println!(
                "{}",
                tr.choose(
                    "Стрелка показывает, из какого файла включаются правила.",
                    "An arrow points to the configuration whose rules are included."
                )
            );
        }
        for target in &targets {
            if let Some(Err(error)) = files.get(*target) {
                println!("  {}  {}", visible(target), visible(&error.to_string()));
            }
        }
    }
    if matches!(view, ServiceView::All | ServiceView::Modules) && !trace.modules.is_empty() {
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
    Ok(targets
        .into_iter()
        .filter(|target| *target != name && files.get(*target).is_some_and(Result::is_ok))
        .map(str::to_owned)
        .collect())
}

pub fn service(root: &SystemRoot, name: &str, tr: Translator) -> Result<(), CliError> {
    describe_service(root, name, tr, &mut BTreeMap::new(), ServiceView::All).map(|_| ())
}

fn managed_service(name: &str) -> Option<Service> {
    [Service::Test, Service::LocalAccount, Service::Sshd]
        .into_iter()
        .find(|service| service.name() == name)
}

fn manage(service: Service, tr: Translator, color: Color) -> Result<(), CliError> {
    let menu = Menu { tr, color };
    match service {
        Service::Test => menu.test_policy(),
        Service::LocalAccount => menu.local_account_policy(),
        Service::Sshd => menu.ssh_policy(),
    }
}

fn browse_service(
    root: &SystemRoot,
    name: String,
    tr: Translator,
    color: Color,
) -> Result<bool, CliError> {
    let mut history = vec![name];
    let mut files = BTreeMap::new();
    let mut managed = false;
    while let Some(name) = history.last() {
        let file = match files
            .entry(name.clone())
            .or_insert_with(|| read_service_file(root, name))
        {
            Ok(file) => file,
            Err(error) => {
                println!("{}", visible(&error.to_string()));
                history.pop();
                continue;
            }
        };
        println!(
            "\n{}  {}",
            visible(name),
            visible(&file.path.display().to_string())
        );
        let editable = root
            .is_real_system()
            .then(|| managed_service(name))
            .flatten()
            .filter(|service| {
                *service != Service::Sshd || pam_manager::policy::ssh_editing_readiness().is_ok()
            })
            .filter(|service| {
                files
                    .get(name)
                    .and_then(|file| file.as_ref().ok())
                    .is_some_and(|file| service.recognizes_managed_stack(&file.text))
            });
        let mut items = vec![
            tr.choose("Связанные конфигурации", "Related configurations")
                .to_owned(),
            tr.choose("Открыть исходный файл", "Open source file")
                .to_owned(),
            tr.choose("Модули в конфигурации", "Module references")
                .to_owned(),
        ];
        if let Some(service) = editable {
            items.push(
                match service {
                    Service::Test => tr.choose("Действия с тестовым стеком", "Test stack actions"),
                    Service::LocalAccount => tr.choose(
                        "Действия с проверкой учётных записей",
                        "Local account check actions",
                    ),
                    Service::Sshd => tr.choose("Изменить правила входа", "Change sign-in rules"),
                }
                .into(),
            );
        } else if name == "sshd" && root.is_real_system() && cfg!(feature = "system-package") {
            println!("{}", tr.choose(
                "Изменение sshd требует поддерживаемого пакета PAM Manager и поддерживаемой конфигурации SSH/PAM.",
                "Editing sshd requires a supported PAM Manager package and a supported SSH/PAM configuration.",
            ));
        } else {
            println!(
                "{}",
                tr.choose(
                    "Просмотр файла. Изменение из этого меню недоступно.",
                    "Read-only service view. Changes are unavailable from this menu."
                )
            );
        }
        println!();
        match select(tr, &items, tr.choose("Открыть: ", "Open: "))? {
            Some(0) => {
                let related = describe_service(root, name, tr, &mut files, ServiceView::Links)?;
                if let Some(index) = select(
                    tr,
                    &related.iter().map(|name| visible(name)).collect::<Vec<_>>(),
                    tr.choose("Связанный файл: ", "Related file: "),
                )? {
                    history.push(related[index].clone());
                }
            }
            Some(index @ (1 | 2)) => {
                let view = if index == 1 {
                    ServiceView::Source
                } else {
                    ServiceView::Modules
                };
                describe_service(root, name, tr, &mut files, view)?;
                Menu { tr, color }.wait()?;
            }
            Some(3) => {
                if let Some(service) = editable {
                    manage(service, tr, color)?;
                    files.clear();
                    managed = true;
                    if root
                        .pam_dir()
                        .join(name)
                        .try_exists()
                        .is_ok_and(|exists| !exists)
                    {
                        history.pop();
                    }
                }
            }
            Some(_) => unreachable!(),
            None => {
                history.pop();
            }
        }
    }
    Ok(managed)
}

pub fn services_menu(root: &SystemRoot, tr: Translator, color: Color) -> Result<(), CliError> {
    loop {
        let names = service_names(root).map_err(|error| read_error(tr, error))?;
        let mut items: Vec<_> = names.iter().map(|name| visible(name)).collect();
        let mut create = Vec::new();
        if root.is_real_system() {
            for (service, label) in [
                (
                    Service::Test,
                    tr.choose("Настроить pam-manager-test", "Set up pam-manager-test"),
                ),
                (
                    Service::LocalAccount,
                    tr.choose(
                        "Создать pam-manager-local-account",
                        "Create pam-manager-local-account",
                    ),
                ),
            ] {
                if !names.iter().any(|name| name == service.name()) {
                    items.push(label.into());
                    create.push(service);
                }
            }
        }
        println!("\n/etc/pam.d");
        let divider = (!create.is_empty()).then_some((
            names.len(),
            tr.choose(
                "Прикладные сервисы PAM Manager",
                "PAM Manager application services",
            ),
        ));
        match select_sections(tr, &items, tr.choose("Сервис: ", "Service: "), divider)? {
            Some(index) if index >= names.len() => manage(create[index - names.len()], tr, color)?,
            Some(index) => {
                browse_service(root, names[index].clone(), tr, color)?;
            }
            None => return Ok(()),
        }
    }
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

#[derive(Default)]
struct ModuleIndex {
    direct: BTreeMap<String, Vec<(String, PamStackEntry)>>,
    parents: BTreeMap<String, Vec<(String, PamStackKind)>>,
}

impl ModuleIndex {
    fn read(root: &SystemRoot, tr: Translator) -> Result<Self, CliError> {
        let mut index = Self::default();
        for service in service_names(root).map_err(|error| read_error(tr, error))? {
            let file = match read_service_file(root, &service) {
                Ok(file) => file,
                Err(error) => {
                    eprintln!("{}", read_error(tr, error));
                    continue;
                }
            };
            for entry in file.entries {
                if include_directive(&entry).is_some() {
                    index
                        .parents
                        .entry(entry.module)
                        .or_default()
                        .push((service.clone(), entry.kind));
                } else if let Some(name) = entry.module.rsplit('/').next() {
                    index
                        .direct
                        .entry(name.into())
                        .or_default()
                        .push((service.clone(), entry));
                }
            }
        }
        Ok(index)
    }

    fn describe(&self, name: &str, paths: &[String], tr: Translator) -> Vec<String> {
        println!("\n{}", visible(name));
        for path in paths {
            println!("  {path}");
        }
        let mut rows = BTreeMap::new();
        for (source, entry) in self.direct.get(name).into_iter().flatten() {
            // От строки модуля поднимаемся только к тем сервисам, которые
            // включают её тип PAM. Каждый сервис обходим один раз на строку.
            let mut queue = VecDeque::from([source.as_str()]);
            let mut visited = BTreeSet::new();
            while let Some(service) = queue.pop_front() {
                if !visited.insert(service) {
                    continue;
                }
                rows.insert((service, source.as_str(), entry.line_number), entry);
                for (parent, kind) in self.parents.get(service).into_iter().flatten() {
                    if *kind == PamStackKind::Include || *kind == entry.kind {
                        queue.push_back(parent);
                    }
                }
            }
        }
        let mut related = Vec::new();
        for ((service, source, line), entry) in rows {
            if related.last().is_none_or(|last| last != service) {
                related.push(service.to_owned());
            }
            let origin = if service == source {
                visible(source)
            } else {
                format!("{} → {}", visible(service), visible(source))
            };
            println!(
                "  {origin}:{line}  {} {} {}",
                crate::cli::group(entry.kind),
                visible(&entry.module),
                visible(&entry.options.join(" "))
            );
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
}

pub fn module(root: &SystemRoot, name: &str, tr: Translator) -> Result<(), CliError> {
    let paths = module_paths(root, tr)?;
    let index = ModuleIndex::read(root, tr)?;
    let detected = paths.get(name).map(Vec::as_slice).unwrap_or_default();
    let related = index.describe(name, detected, tr);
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
    let mut references = None;
    loop {
        println!("\n{}", tr.choose("PAM-модули", "PAM modules"));
        let Some(index) = select(tr, &items, tr.choose("Модуль: ", "Module: "))? else {
            return Ok(());
        };
        let (name, paths) = entries[index];
        loop {
            let catalog = match &mut references {
                Some(catalog) => catalog,
                missing => missing.insert(ModuleIndex::read(root, tr)?),
            };
            let related = catalog.describe(name, paths, tr);
            let items: Vec<_> = related.iter().map(|name| visible(name)).collect();
            let Some(index) = select(
                tr,
                &items,
                tr.choose("Связанный сервис: ", "Related service: "),
            )?
            else {
                break;
            };
            if browse_service(root, related[index].clone(), tr, color)? {
                references = None;
            }
        }
    }
}
