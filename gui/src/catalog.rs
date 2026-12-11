use crate::{configuration, widgets::*};
use gtk::prelude::*;
use pam_manager::{
    analysis::analyze,
    components,
    locale::Translator,
    model::{PamAnalysis, PamServiceInfo, UserCategory},
    paths::{SystemRoot, PACKAGED_USB_HELPER},
    services::{direct_includes, read_service_file, trace_service},
};
use std::{collections::BTreeSet, rc::Rc};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Catalog {
    Services,
    Modules,
    Users,
    Diagnostics,
}

fn diagnostic(name: &str) -> bool {
    matches!(name, "pam-manager-test" | "pam-manager-local-account")
}

pub fn page(area: &gtk::Box, tr: Translator, open: Open, follow: Follow, catalog: Catalog) {
    load(
        area,
        tr,
        || {
            let root = SystemRoot::real_system();
            Ok((
                analyze(&root).map_err(|e| e.to_string())?,
                components::usb_installed(&root),
            ))
        },
        move |area, (data, helper)| {
            render(
                area,
                LinkContext {
                    tr,
                    open,
                    follow,
                    data: Rc::new(data),
                },
                catalog,
                helper,
            )
        },
    );
}

fn render(area: &gtk::Box, links: LinkContext, catalog: Catalog, helper: bool) {
    let tr = links.tr;
    let open = &links.open;
    let toolbar = row(8);
    toolbar.add_css_class("page-toolbar");
    let body = column(10);
    body.add_css_class("inset");
    let content = column(0);
    if matches!(catalog, Catalog::Modules | Catalog::Users) {
        content.append(&toolbar);
    }
    content.append(&scrolled(&body));
    let groups = groups(tr, catalog, &links.data, helper);
    let initial = match catalog {
        Catalog::Services => groups
            .first()
            .and_then(|(_, items)| items.iter().find(|(_, id)| id == "sshd"))
            .map(|(_, id)| id.clone()),
        _ => None,
    }
    .or_else(|| {
        groups
            .iter()
            .find_map(|(_, items)| items.first().map(|(_, id)| id.clone()))
    });
    let display = {
        let body = body.downgrade();
        let links = links.clone();
        move |selected: Option<String>| {
            let Some(body) = body.upgrade() else { return };
            clear(&body);
            if let Some(key) = selected {
                details(&body, catalog, &key, &links, None);
            } else if catalog == Catalog::Diagnostics {
                show_health(&body, tr, &links.data);
            } else {
                note(
                    &body,
                    tr.choose(
                        "В разделе пока нет объектов.",
                        "No objects are available in this section.",
                    ),
                );
            }
        }
    };
    display(initial.clone());
    let panel = navigator(tr, groups, initial.as_deref(), display);
    let layout = split(&panel, &content, tr);
    layout.set_vexpand(true);
    match catalog {
        Catalog::Modules => {
            let button = gtk::Button::with_label(
                tr.choose("Компоненты PAM Manager", "PAM Manager components"),
            );
            let links = links.clone();
            button.connect_clicked(move |_| {
                let page = column(10);
                page.append(&heading("pam-manager-usb"));
                note(&page, tr.choose("USB-помощник запускается системным модулем pam_exec.so. Установка сама по себе не изменяет PAM.", "The system pam_exec.so module launches this USB helper. Installing it alone leaves PAM unchanged."));
                note(&page, if helper { tr.choose("Установлен пакетом pam-manager.", "Installed by the pam-manager package.") } else { tr.choose("Установка пакетом pam-manager не подтверждена.", "Installation by the pam-manager package could not be verified.") });
                note(&page, tr.choose("Установка и удаление доступны через CLI.", "Installation and removal are available through the CLI."));
                (links.follow)(page);
            });
            toolbar.append(&button);
        }
        Catalog::Users => action(
            &toolbar,
            tr.choose("Создать пользователя", "Create user"),
            open,
            tr.choose(
                "Создание пользователя через GUI пока недоступно.",
                "Creating a user is currently unavailable in the GUI.",
            ),
        ),
        _ => {}
    }
    area.append(&layout);
}

#[derive(Clone)]
struct LinkContext {
    tr: Translator,
    open: Open,
    follow: Follow,
    data: Rc<PamAnalysis>,
}

impl LinkContext {
    fn connect(
        &self,
        tree: &gtk::TreeView,
        catalog: Catalog,
        destinations: Vec<(String, Option<usize>)>,
    ) {
        let link = self.clone();
        tree.connect_row_activated(move |_, path, _| {
            let Some((key, line)) = path
                .indices()
                .first()
                .and_then(|index| destinations.get(*index as usize))
            else {
                return;
            };
            let page = column(10);
            details(&page, catalog, key, &link, *line);
            if page.first_child().is_none() {
                page.append(&heading(key));
                note(
                    &page,
                    link.tr.choose(
                        "Объект не найден в прочитанных конфигурациях.",
                        "The object was not found in the configurations read.",
                    ),
                );
            }
            (link.follow)(page);
        });
    }
}

pub fn action(area: &gtk::Box, title: &'static str, open: &Open, message: &'static str) {
    let button = gtk::Button::with_label(title);
    let open = open.clone();
    button.connect_clicked(move |_| open(title, message));
    area.append(&button);
}

fn groups(tr: Translator, catalog: Catalog, d: &PamAnalysis, helper: bool) -> Vec<Group> {
    match catalog {
        Catalog::Services => vec![
            (
                "/etc/pam.d",
                d.services
                    .configurations
                    .iter()
                    .filter(|s| !diagnostic(&s.name))
                    .map(|s| (s.name.clone(), s.name.clone()))
                    .collect(),
            ),
            (
                tr.choose("Дополнительные файлы", "Additional files"),
                d.services
                    .additional_files
                    .iter()
                    .map(|f| (f.name.clone(), format!("file:{}", f.name)))
                    .collect(),
            ),
        ],
        Catalog::Modules => vec![
            (
                tr.choose("Установленные", "Installed"),
                d.modules
                    .iter()
                    .filter(|m| {
                        m.path.is_some() && m.package_owner.as_deref() != Some("pam-manager")
                    })
                    .map(|m| (m.name.clone(), m.name.clone()))
                    .collect(),
            ),
            (
                tr.choose("Компоненты PAM Manager", "PAM Manager components"),
                d.modules
                    .iter()
                    .filter(|m| m.package_owner.as_deref() == Some("pam-manager"))
                    .map(|m| (m.name.clone(), m.name.clone()))
                    .chain(helper.then(|| ("pam-manager-usb".to_owned(), "helper".to_owned())))
                    .collect(),
            ),
            (
                tr.choose(
                    "Ссылки без найденного файла",
                    "References without a located file",
                ),
                d.modules
                    .iter()
                    .filter(|m| m.path.is_none())
                    .map(|m| (m.name.clone(), m.name.clone()))
                    .collect(),
            ),
        ],
        Catalog::Users => {
            let regular =
                |u: &pam_manager::model::UserInfo| u.category == UserCategory::RegularUidRange;
            vec![
                (
                    tr.choose("Локальные", "Local"),
                    d.users
                        .iter()
                        .filter(|u| regular(u))
                        .map(|u| (u.username.clone(), u.username.clone()))
                        .collect(),
                ),
                (
                    tr.choose("Системные и прочие", "System and other"),
                    d.users
                        .iter()
                        .filter(|u| !regular(u))
                        .map(|u| (u.username.clone(), u.username.clone()))
                        .collect(),
                ),
                (
                    tr.choose("Группы пользователей", "Observed user groups"),
                    d.users
                        .iter()
                        .flat_map(|u| u.groups.iter().chain(u.primary_group.iter()))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .map(|g| (g.clone(), format!("group:{g}")))
                        .collect(),
                ),
            ]
        }
        Catalog::Diagnostics => vec![
            (
                tr.choose("Диагностика", "Diagnostics"),
                vec![(
                    tr.choose("Сводка разбора", "Configuration parsing").into(),
                    "summary".into(),
                )],
            ),
            (
                tr.choose("Проверочные конфигурации", "Test configurations"),
                ["pam-manager-test", "pam-manager-local-account"]
                    .into_iter()
                    .map(|name| (name.into(), name.into()))
                    .collect(),
            ),
        ],
    }
}

fn details(body: &gtk::Box, catalog: Catalog, key: &str, links: &LinkContext, line: Option<usize>) {
    let tr = links.tr;
    let data = &links.data;
    match catalog {
        Catalog::Services | Catalog::Diagnostics => {
            if key == "summary" {
                show_health(body, tr, data);
            } else if let Some(name) = key.strip_prefix("file:") {
                if let Some(file) = data
                    .services
                    .additional_files
                    .iter()
                    .find(|f| f.name == name)
                {
                    body.append(&heading(name));
                    artifact(body, tr, file);
                }
            } else if let Some(service) =
                data.services.configurations.iter().find(|s| s.name == key)
            {
                service_details(body, service, links, line);
            } else if diagnostic(key) {
                body.append(&heading(key));
                note(body, diagnostic_description(tr, key));
                note(
                    body,
                    tr.choose("Файл не обнаружен.", "The file was not found."),
                );
            }
        }
        Catalog::Modules => module_details(body, key, links),
        Catalog::Users => user_details(body, tr, key, data),
    }
}

fn artifact(body: &gtk::Box, tr: Translator, file: &pam_manager::model::AdditionalPamFile) {
    body.append(&muted(&file.path.display().to_string()));
    let known = [
        (
            ".dpkg-dist",
            tr.choose(
                "Новая версия файла, сохранённая dpkg при обновлении.",
                "New configuration saved by dpkg during an upgrade.",
            ),
        ),
        (
            ".dpkg-old",
            tr.choose(
                "Предыдущая версия файла, сохранённая dpkg.",
                "Previous configuration saved by dpkg.",
            ),
        ),
        (
            ".pacnew",
            tr.choose(
                "Новая версия файла, сохранённая Pacman при обновлении.",
                "New configuration saved by Pacman during an upgrade.",
            ),
        ),
        (
            ".pacsave",
            tr.choose(
                "Предыдущая конфигурация, сохранённая Pacman при замене или удалении пакета.",
                "Previous configuration saved by Pacman during package replacement or removal.",
            ),
        ),
    ]
    .into_iter()
    .find_map(|(suffix, description)| {
        file.name
            .strip_suffix(suffix)
            .map(|name| (name, description))
    });
    note(
        body,
        known.map_or_else(
            || tr.additional_kind(file.kind),
            |(_, description)| description,
        ),
    );
    let text = match configuration::read_artifact(&file.path) {
        Ok(text) => text,
        Err(error) => {
            note(body, &error.to_string());
            return;
        }
    };
    let tabs = tabs();
    tab(
        &tabs,
        tr.choose("Содержимое", "Contents"),
        &configuration::viewer(tr, &text, None),
    );
    if let Some((base, _)) = known {
        if let Ok(current) = read_service_file(&SystemRoot::real_system(), base) {
            let comparison = column(6);
            note(
                &comparison,
                if current.text == text {
                    tr.choose("Содержимое совпадает.", "The contents match.")
                } else {
                    tr.choose("Файлы различаются.", "The files differ.")
                },
            );
            let pair = gtk::Paned::builder()
                .orientation(gtk::Orientation::Horizontal)
                .position(350)
                .wide_handle(true)
                .vexpand(true)
                .build();
            for (index, (title, contents)) in [
                (base, current.text.as_str()),
                (file.name.as_str(), text.as_str()),
            ]
            .into_iter()
            .enumerate()
            {
                let pane = column(6);
                pane.append(&label(title));
                pane.append(&configuration::viewer(tr, contents, None));
                if index == 0 {
                    pair.set_start_child(Some(&pane));
                } else {
                    pair.set_end_child(Some(&pane));
                }
            }
            comparison.append(&pair);
            tab(
                &tabs,
                tr.choose("Сравнить с текущим", "Compare with current"),
                &comparison,
            );
        }
    }
    body.append(&tabs);
}

fn diagnostic_description(tr: Translator, key: &str) -> &'static str {
    if key == "pam-manager-test" {
        tr.choose(
            "Изолированный PAM-стек для проверки USB-аутентификации.",
            "Isolated PAM stack for USB authentication tests.",
        )
    } else {
        tr.choose(
            "Отдельный PAM-сервис проверки локальной учётной записи в фазе account.",
            "Separate PAM service for checking local accounts during the account phase.",
        )
    }
}

fn service_details(
    body: &gtk::Box,
    service: &PamServiceInfo,
    context: &LinkContext,
    line: Option<usize>,
) {
    let tr = context.tr;
    let data = &context.data;
    let title = row(12);
    let name = heading(&service.name);
    name.set_hexpand(true);
    title.append(&name);
    if service.name == "sshd" {
        action(&title, tr.choose("Настроить аутентификацию", "Configure authentication"), &context.open,
            tr.choose("Дополнительная проверка SSH с USB-токеном настраивается через CLI. Применение правил через GUI пока недоступно.",
                "The additional SSH USB token check is configured through the CLI. Applying rules is currently unavailable in the GUI."));
    }
    body.append(&title);
    body.append(&muted(&service.path.display().to_string()));
    let tabs = tabs();
    let overview = column(10);
    let mut includes = direct_includes(service);
    includes.sort();
    includes.dedup();
    note(
        &overview,
        if diagnostic(&service.name) {
            diagnostic_description(tr, &service.name)
        } else {
            tr.metadata(service.description)
        },
    );
    overview.append(&properties(&[
        (
            tr.choose("Записи PAM", "PAM entries"),
            service.entries.len().to_string(),
        ),
        (
            tr.choose("Подключённые конфигурации", "Included configurations"),
            if includes.is_empty() {
                "—".into()
            } else {
                includes.join("\n")
            },
        ),
        (
            tr.choose("Предупреждения при чтении", "Read warnings"),
            service.parse_issues.len().to_string(),
        ),
    ]));
    tab(&tabs, tr.choose("Обзор", "Overview"), &framed(&overview));
    let configuration = column(0);
    tab(
        &tabs,
        tr.choose("Конфигурация", "Configuration"),
        &configuration,
    );
    let file = read_service_file(&SystemRoot::real_system(), &service.name);
    match file {
        Ok(file) => configuration.append(&configuration::viewer(tr, &file.text, line)),
        Err(error) => note(&configuration, &error.to_string()),
    }
    let trace = trace_service(&service.name, |name| {
        data.services
            .configurations
            .iter()
            .find(|s| s.name == name)
            .map(|s| s.entries.as_slice())
    });
    let (links, link_store) = table(&[
        tr.choose("Из файла", "From"),
        tr.choose("Подключает", "Includes"),
        tr.choose("Директива", "Directive"),
    ]);
    for link in &trace.links {
        add_row(
            &link_store,
            &[
                &format!("{}:{}", link.from, link.line),
                &link.target,
                link.directive,
            ],
        );
    }
    context.connect(
        &links,
        Catalog::Services,
        trace
            .links
            .into_iter()
            .map(|link| (link.target, Some(1)))
            .collect(),
    );
    let links_page = column(8);
    if link_store.iter_n_children(None) == 0 {
        note(
            &links_page,
            tr.choose("Включения не обнаружены.", "No includes were found."),
        );
    }
    links_page.append(&scrolled(&links));
    tab(&tabs, tr.choose("Связи", "Includes"), &links_page);
    let (modules, module_store) = table(&[
        tr.choose("Модуль", "Module"),
        tr.choose("Конфигурация", "Configuration"),
        tr.choose("Управляющий флаг", "Control flag"),
    ]);
    let mut destinations = Vec::new();
    for ((name, line), entry) in trace.modules {
        add_row(
            &module_store,
            &[&entry.module, &format!("{name}:{line}"), &entry.control],
        );
        destinations.push((
            entry
                .module
                .rsplit('/')
                .next()
                .unwrap_or(&entry.module)
                .to_owned(),
            None,
        ));
    }
    context.connect(&modules, Catalog::Modules, destinations);
    tab(&tabs, tr.choose("Модули", "Modules"), &scrolled(&modules));
    body.append(&tabs);
    if line.is_some() {
        tabs.set_current_page(Some(1));
    }
}

fn module_details(body: &gtk::Box, key: &str, context: &LinkContext) {
    let tr = context.tr;
    let d = &context.data;
    if key == "helper" {
        body.append(&heading("pam-manager-usb"));
        note(
            body,
            tr.choose(
                "Исполняемый USB-помощник PAM Manager. Его вызывает системный модуль pam_exec.so.",
                "PAM Manager USB helper executable, invoked by the system pam_exec.so module.",
            ),
        );
        body.append(&label(PACKAGED_USB_HELPER));
        match components::usb_references(&SystemRoot::real_system()) {
            Ok(files) if !files.is_empty() => body.append(&label(&files.join("\n"))),
            Ok(_) => note(
                body,
                tr.choose(
                    "Использование в прочитанных конфигурациях не обнаружено.",
                    "No references were found in the configurations read.",
                ),
            ),
            Err(error) => note(body, &error.to_string()),
        }
        return;
    }
    let Some(m) = d.modules.iter().find(|m| m.name == key) else {
        return;
    };
    body.append(&heading(&m.name));
    note(body, tr.metadata(m.description));
    let unknown = tr.choose("Не определён", "Unknown");
    body.append(&properties(&[
        (
            tr.choose("Файл", "File"),
            m.path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| tr.choose("Не обнаружен", "Not found").into()),
        ),
        (
            tr.choose("Пакет", "Package"),
            m.package_owner.as_deref().unwrap_or(unknown).into(),
        ),
    ]));
    if m.references.is_empty() {
        note(
            body,
            tr.choose(
                "Использование в прочитанных конфигурациях не обнаружено.",
                "No references were found in the configurations read.",
            ),
        );
    } else {
        let (tree, store) = table(&[
            tr.choose("Конфигурация", "Configuration"),
            tr.choose("Строка", "Line"),
            tr.choose("Управляющий флаг", "Control flag"),
        ]);
        for r in &m.references {
            add_row(
                &store,
                &[&r.service, &r.line_number.to_string(), &r.control],
            );
        }
        context.connect(
            &tree,
            Catalog::Services,
            m.references
                .iter()
                .map(|r| (r.service.clone(), Some(r.line_number)))
                .collect(),
        );
        body.append(&scrolled(&tree));
    }
}

fn user_details(body: &gtk::Box, tr: Translator, key: &str, d: &PamAnalysis) {
    if let Some(group) = key.strip_prefix("group:") {
        body.append(&heading(group));
        let members: Vec<_> = d
            .users
            .iter()
            .filter(|u| {
                u.groups.iter().any(|g| g == group) || u.primary_group.as_deref() == Some(group)
            })
            .map(|u| u.username.as_str())
            .collect();
        body.append(&properties(&[(
            tr.choose("Обнаруженные участники", "Observed members"),
            members.join("\n"),
        )]));
    } else if let Some(user) = d.users.iter().find(|u| u.username == key) {
        body.append(&heading(&user.username));
        body.append(&properties(&[
            ("UID", user.uid.to_string()),
            (tr.choose("Тип", "Type"), tr.category(user.category).into()),
            (
                tr.choose("Основная группа", "Primary group"),
                user.primary_group
                    .as_ref()
                    .map(|g| format!("{g} ({})", user.primary_gid))
                    .unwrap_or_else(|| user.primary_gid.to_string()),
            ),
            (
                tr.choose("Домашний каталог", "Home directory"),
                user.home.clone(),
            ),
            (
                tr.choose("Командная оболочка", "Login shell"),
                user.shell.clone(),
            ),
            (
                tr.choose("Дополнительные группы", "Supplementary groups"),
                if user.supplementary_groups.is_empty() {
                    tr.choose("Нет", "None").into()
                } else {
                    user.supplementary_groups.join(", ")
                },
            ),
        ]));
    }
}

fn show_health(body: &gtk::Box, tr: Translator, data: &PamAnalysis) {
    body.append(&heading(
        tr.choose("Разбор конфигураций PAM", "PAM configuration parsing"),
    ));
    body.append(&properties(&[
        (
            tr.choose("Прочитано конфигураций", "Configurations read"),
            data.status.service_configurations.to_string(),
        ),
        (
            tr.choose("Предупреждения при чтении", "Read warnings"),
            data.status.parse_issue_count.to_string(),
        ),
    ]));
    let (tree, store) = table(&[
        tr.choose("Конфигурация", "Configuration"),
        tr.choose("Строка", "Line"),
        tr.choose("Замечание", "Finding"),
    ]);
    for service in &data.services.configurations {
        for issue in &service.parse_issues {
            add_row(
                &store,
                &[&service.name, &issue.line_number.to_string(), &issue.line],
            );
        }
    }
    for finding in &data.status.module_findings {
        add_row(
            &store,
            &[
                &finding.service,
                &finding.line_number.to_string(),
                &tr.finding(finding),
            ],
        );
    }
    body.append(&scrolled(&tree));
}
