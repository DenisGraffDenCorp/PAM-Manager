use crate::widgets::*;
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

pub fn page(area: &gtk::Box, tr: Translator, open: Open, catalog: Catalog) {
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
        move |area, (data, helper)| render(area, tr, open, catalog, Rc::new(data), helper),
    );
}

fn render(
    area: &gtk::Box,
    tr: Translator,
    open: Open,
    catalog: Catalog,
    data: Rc<PamAnalysis>,
    helper: bool,
) {
    let toolbar = row(8);
    toolbar.add_css_class("page-toolbar");
    let body = column(10);
    body.add_css_class("inset");
    let content = column(0);
    content.append(&toolbar);
    content.append(&scrolled(&body));
    let groups = groups(tr, catalog, &data, helper);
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
        let data = data.clone();
        let open = open.clone();
        move |selected: Option<String>| {
            let Some(body) = body.upgrade() else { return };
            clear(&body);
            if let Some(key) = selected {
                details(&body, tr, catalog, &key, &data, &open);
            } else if catalog == Catalog::Diagnostics {
                show_health(&body, tr, &data);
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
    let layout = split(&panel, &content, &toolbar, tr);
    layout.set_vexpand(true);
    match catalog {
        Catalog::Modules => action(&toolbar, tr.choose("Добавить компонент", "Add component"), &open,
            tr.choose("Установка USB-помощника PAM Manager пока доступна через CLI.", "Installation of the PAM Manager USB helper is currently available through the CLI.")),
        Catalog::Users => action(&toolbar, tr.choose("Создать пользователя", "Create user"), &open,
            tr.choose("Создание пользователя через GUI пока недоступно.", "Creating a user is currently unavailable in the GUI.")),
        _ => {}
    }
    area.append(&layout);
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

fn details(
    body: &gtk::Box,
    tr: Translator,
    catalog: Catalog,
    key: &str,
    data: &PamAnalysis,
    open: &Open,
) {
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
                    body.append(&properties(&[
                        (tr.choose("Путь", "Path"), file.path.display().to_string()),
                        (
                            tr.choose("Тип файла", "File type"),
                            tr.additional_kind(file.kind).into(),
                        ),
                    ]));
                }
            } else if let Some(service) =
                data.services.configurations.iter().find(|s| s.name == key)
            {
                service_details(body, tr, service, data, open);
            } else if diagnostic(key) {
                body.append(&heading(key));
                note(body, diagnostic_description(tr, key));
                note(
                    body,
                    tr.choose("Файл не обнаружен.", "The file was not found."),
                );
            }
        }
        Catalog::Modules => module_details(body, tr, key, data),
        Catalog::Users => user_details(body, tr, key, data),
    }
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
    tr: Translator,
    service: &PamServiceInfo,
    data: &PamAnalysis,
    open: &Open,
) {
    let title = row(12);
    let name = heading(&service.name);
    name.set_hexpand(true);
    title.append(&name);
    if service.name == "sshd" {
        action(&title, tr.choose("Настроить аутентификацию", "Configure authentication"), open,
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
            tr.choose("Прямые включения", "Direct includes"),
            if includes.is_empty() {
                "—".into()
            } else {
                includes.join("\n")
            },
        ),
        (
            tr.choose("Замечания разбора", "Parse issues"),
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
        Ok(file) => configuration.append(&text_view(&file.text)),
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
    for link in trace.links {
        add_row(
            &link_store,
            &[
                &format!("{}:{}", link.from, link.line),
                &link.target,
                link.directive,
            ],
        );
    }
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
        tr.choose("Управление", "Control"),
    ]);
    for ((name, line), entry) in trace.modules {
        add_row(
            &module_store,
            &[&entry.module, &format!("{name}:{line}"), &entry.control],
        );
    }
    tab(&tabs, tr.choose("Модули", "Modules"), &scrolled(&modules));
    body.append(&tabs);
}

fn module_details(body: &gtk::Box, tr: Translator, key: &str, d: &PamAnalysis) {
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
            tr.choose("Управление", "Control"),
        ]);
        for r in &m.references {
            add_row(
                &store,
                &[&r.service, &r.line_number.to_string(), &r.control],
            );
        }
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
            tr.choose("Замечания разбора", "Parse issues"),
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
