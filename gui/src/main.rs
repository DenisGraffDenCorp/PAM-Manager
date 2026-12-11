#![forbid(unsafe_code)]

mod activity;
mod catalog;
mod hardware;
mod widgets;

use gtk::{gio, glib, prelude::*};
use pam_manager::locale::{Language, Translator};
use std::rc::Rc;
use widgets::*;

const ID: &str = "io.github.denisgraffdencorp.PamManager";

fn main() -> gtk::glib::ExitCode {
    if rustix::process::geteuid().is_root() {
        eprintln!("Запустите pam-manager-gui от обычного пользователя. Run pam-manager-gui as a regular user.");
        return gtk::glib::ExitCode::FAILURE;
    }
    let app = gtk::Application::builder().application_id(ID).build();
    app.connect_activate(|app| {
        if let Some(window) = app.active_window() {
            window.present();
            return;
        }
        let window = gtk::ApplicationWindow::builder()
            .application(app)
            .title("PAM Manager")
            .default_width(1020)
            .default_height(680)
            .build();
        window.set_size_request(640, 410);
        style(&window);
        build(&window, Language::Russian);
        window.present();
    });
    app.run_with_args(&std::env::args().take(1).collect::<Vec<_>>())
}

fn style(window: &gtk::ApplicationWindow) {
    if let Some(settings) = gtk::Settings::default() {
        set_dark(&settings, true);
    }
    let css = gtk::CssProvider::new();
    css.load_from_data(include_str!("style.css"));
    gtk::style_context_add_provider_for_display(
        &gtk::prelude::WidgetExt::display(window),
        &css,
        gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
}

fn set_dark(settings: &gtk::Settings, dark: bool) {
    let property = "gtk-interface-color-scheme";
    let nick = if dark { "dark" } else { "default" };
    if let Some(value) = settings
        .find_property(property)
        .and_then(|spec| glib::EnumClass::with_type(spec.value_type()))
        .and_then(|scheme| scheme.to_value_by_nick(nick))
    {
        settings.set_property_from_value(property, &value);
    } else {
        settings.set_gtk_application_prefer_dark_theme(dark);
    }
}

fn is_dark(settings: &gtk::Settings) -> bool {
    let property = "gtk-interface-color-scheme";
    if settings.find_property(property).is_some() {
        glib::EnumValue::from_value(&settings.property_value(property))
            .is_some_and(|(_, value)| value.nick() == "dark")
    } else {
        settings.is_gtk_application_prefer_dark_theme()
    }
}

fn build(window: &gtk::ApplicationWindow, language: Language) {
    let tr = Translator::new(language);
    let surface = gtk::Stack::new();
    let main = column(0);
    surface.add_named(&main, Some("main"));
    let operation = column(12);
    operation.add_css_class("inset");
    surface.add_named(&scrolled(&operation), Some("operation"));
    let back = gtk::Button::with_label(tr.choose("← Назад", "← Back"));
    back.set_halign(gtk::Align::Start);
    let target = column(10);
    operation.append(&back);
    operation.append(&target);
    back.connect_clicked({
        let surface = surface.downgrade();
        move |_| {
            if let Some(surface) = surface.upgrade() {
                surface.set_visible_child_name("main");
            }
        }
    });
    let open: Open = Rc::new({
        let surface = surface.downgrade();
        let target = target.downgrade();
        move |title, description| {
            let (Some(surface), Some(target)) = (surface.upgrade(), target.upgrade()) else {
                return;
            };
            clear(&target);
            target.append(&heading(title));
            target.append(&label(description));
            surface.set_visible_child_name("operation");
        }
    });
    let nav = row(2);
    nav.add_css_class("topbar");
    let pages = gtk::Stack::builder().vexpand(true).hexpand(true).build();
    let select: Rc<dyn Fn(&str)> = Rc::new({
        let pages = pages.downgrade();
        let open = open.clone();
        let surface = surface.downgrade();
        move |key| {
            let (Some(surface), Some(pages)) = (surface.upgrade(), pages.upgrade()) else {
                return;
            };
            surface.set_visible_child_name("main");
            if key == "devices" && pages.visible_child_name().as_deref() != Some("devices") {
                if let Some(page) = pages.child_by_name(key) {
                    pages.remove(&page);
                }
            }
            if pages.child_by_name(key).is_none() {
                let area = column(0);
                area.set_vexpand(true);
                pages.add_named(&area, Some(key));
                match key {
                    "services" => {
                        catalog::page(&area, tr, open.clone(), catalog::Catalog::Services)
                    }
                    "modules" => catalog::page(&area, tr, open.clone(), catalog::Catalog::Modules),
                    "users" => catalog::page(&area, tr, open.clone(), catalog::Catalog::Users),
                    "devices" => hardware::page(&area, tr),
                    "journal" => activity::page(&area, tr),
                    "diagnostics" => {
                        catalog::page(&area, tr, open.clone(), catalog::Catalog::Diagnostics)
                    }
                    _ => {}
                }
            }
            pages.set_visible_child_name(key);
        }
    });

    let mut first: Option<gtk::ToggleButton> = None;
    for (key, title) in [
        ("services", tr.choose("Службы", "Services")),
        ("modules", tr.choose("Модули", "Modules")),
        ("users", tr.choose("Пользователи", "Users")),
        ("devices", tr.choose("Устройства", "Devices")),
        ("journal", tr.choose("Журнал", "Journal")),
    ] {
        let button = gtk::ToggleButton::with_label(title);
        if let Some(first) = &first {
            button.set_group(Some(first));
        } else {
            first = Some(button.clone());
        }
        let select = select.clone();
        button.connect_toggled(move |button| {
            if button.is_active() {
                select(key);
            }
        });
        nav.append(&button);
    }
    let more = gtk::MenuButton::builder()
        .icon_name("view-more-symbolic")
        .tooltip_text(tr.choose("Дополнительные инструменты", "More tools"))
        .build();
    more.update_property(&[gtk::accessible::Property::Label(
        tr.choose("Дополнительные инструменты", "More tools"),
    )]);
    let space = row(0);
    space.set_hexpand(true);
    nav.append(&space);
    nav.append(&more);
    let pop = gtk::Popover::new();
    let menu = column(2);
    menu.add_css_class("popover-content");
    pop.set_child(Some(&menu));
    more.set_popover(Some(&pop));
    let diagnostics = gtk::ToggleButton::with_label(tr.choose("Диагностика", "Diagnostics"));
    diagnostics.set_group(first.as_ref());
    diagnostics.add_css_class("flat");
    diagnostics.connect_toggled({
        let select = select.clone();
        let pop = pop.downgrade();
        move |button| {
            if button.is_active() {
                if let Some(pop) = pop.upgrade() {
                    pop.popdown();
                }
                select("diagnostics");
            }
        }
    });
    menu.append(&diagnostics);
    for (title, message) in [
        (tr.choose("История изменений", "Change history"), tr.choose("История транзакций пока доступна через CLI.", "Transaction history is currently available through the CLI.")),
        (tr.choose("Резервные копии и восстановление", "Backups and recovery"), tr.choose("Проверка резервных копий и восстановление доступны через CLI.", "Backup inspection and recovery are available through the CLI.")),
        (tr.choose("Обновление программы", "Application update"), tr.choose("Обновление подписанных пакетов доступно через CLI.", "Signed package updates are available through the CLI.")),
        (tr.choose("Проверить PAM", "PAM testing"), tr.choose("Запуск проверок PAM доступен через CLI. Конфигурации можно просмотреть в разделе «Диагностика».", "PAM testing is available through the CLI. Test configurations can be inspected under Diagnostics.")),
    ] {
        menu_item(&menu, &pop, title, {
            let open = open.clone();
            move || open(title, message)
        });
    }
    menu.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
    menu_item(&menu, &pop, tr.choose("Настройки", "Settings"), {
        let target = target.downgrade();
        let surface = surface.downgrade();
        move || {
            let (Some(target), Some(surface)) = (target.upgrade(), surface.upgrade()) else {
                return;
            };
            clear(&target);
            target.append(&heading(tr.choose("Настройки", "Settings")));
            if let Some(settings) = gtk::Settings::default() {
                let toggle =
                    gtk::CheckButton::with_label(tr.choose("Тёмная тема", "Dark appearance"));
                toggle.set_active(is_dark(&settings));
                toggle.connect_toggled(move |button| set_dark(&settings, button.is_active()));
                target.append(&toggle);
            }
            surface.set_visible_child_name("operation");
        }
    });
    menu_item(
        &menu,
        &pop,
        tr.choose("Язык · English", "Language · Русский"),
        {
            let window = window.downgrade();
            move || {
                if let Some(window) = window.upgrade() {
                    build(
                        &window,
                        if language == Language::Russian {
                            Language::English
                        } else {
                            Language::Russian
                        },
                    );
                }
            }
        },
    );
    main.append(&nav);
    main.append(&pages);
    window.set_child(Some(&surface));
    if let Some(first) = first {
        first.set_active(true);
    }
    // Window actions are limited to navigation and exit; none request elevation.
    if window.lookup_action("quit").is_none() {
        let quit = gio::SimpleAction::new("quit", None);
        let weak = window.downgrade();
        quit.connect_activate(move |_, _| {
            if let Some(window) = weak.upgrade() {
                window.close();
            }
        });
        window.add_action(&quit);
        if let Some(app) = window.application() {
            app.set_accels_for_action("win.quit", &["<Control>q"]);
        }
    }
}

fn menu_item(area: &gtk::Box, pop: &gtk::Popover, title: &str, action: impl Fn() + 'static) {
    let button = gtk::Button::with_label(title);
    button.add_css_class("flat");
    let pop = pop.downgrade();
    button.connect_clicked(move |_| {
        if let Some(pop) = pop.upgrade() {
            pop.popdown();
        }
        action();
    });
    area.append(&button);
}
