use crate::widgets::*;
use gtk::prelude::*;
use pam_manager::{
    device_model::UsbStorageDevice, devices::collect_devices, locale::Translator, paths::SystemRoot,
};
use std::rc::Rc;

pub fn page(area: &gtk::Box, tr: Translator) {
    let outer = column(8);
    outer.add_css_class("inset");
    outer.append(&heading(tr.choose("Устройства", "Devices")));
    let tabs = tabs();
    let usb = column(0);
    tab(&tabs, tr.choose("USB-накопители", "USB storage"), &usb);
    for (name, message) in [
        (
            tr.choose("Телефоны", "Phones"),
            tr.choose(
                "Эта версия не обнаруживает телефоны для аутентификации.",
                "This version does not detect phones for authentication.",
            ),
        ),
        (
            tr.choose("Профили устройств", "Device profiles"),
            tr.choose(
                "Управление сохранёнными профилями пока доступно через CLI.",
                "Managing saved profiles is currently available through the CLI.",
            ),
        ),
        (
            tr.choose("Токены", "Tokens"),
            tr.choose(
                "Регистрация токенов и просмотр привязок пока доступны через CLI.",
                "Token enrollment and token bindings are currently available through the CLI.",
            ),
        ),
    ] {
        let page = column(8);
        page.add_css_class("inset");
        note(&page, message);
        tab(&tabs, name, &page);
    }
    outer.append(&tabs);
    area.append(&outer);
    usb_page(&usb, tr);
}

fn usb_page(area: &gtk::Box, tr: Translator) {
    clear(area);
    let toolbar = row(8);
    toolbar.add_css_class("page-toolbar");
    let caption = muted(tr.choose("Подключённые накопители", "Connected storage"));
    caption.set_hexpand(true);
    toolbar.append(&caption);
    let refresh = icon_button(
        "view-refresh-symbolic",
        tr.choose("Обновить устройства", "Refresh devices"),
    );
    toolbar.append(&refresh);
    let content = column(10);
    content.add_css_class("side-inset");
    content.set_vexpand(true);
    area.append(&toolbar);
    area.append(&content);
    let update = {
        let content = content.downgrade();
        let refresh = refresh.downgrade();
        move || {
            let (Some(content), Some(refresh)) = (content.upgrade(), refresh.upgrade()) else {
                return;
            };
            refresh.set_sensitive(false);
            let weak = refresh.downgrade();
            load(
                &content,
                tr,
                || Ok(collect_devices(&SystemRoot::real_system())),
                move |content, result| {
                    if let Some(refresh) = weak.upgrade() {
                        refresh.set_sensitive(true);
                    }
                    match result {
                        Ok(data) => device_table(content, tr, Rc::new(data.devices)),
                        Err(error) => note(
                            content,
                            &format!(
                                "{}\n{error}",
                                tr.choose(
                                    "Не удалось прочитать устройства.",
                                    "Could not read the devices."
                                )
                            ),
                        ),
                    }
                },
            );
        }
    };
    update();
    refresh.connect_clicked(move |_| update());
}

fn sizes(device: &UsbStorageDevice) -> String {
    let sizes: Vec<_> = device
        .block_devices
        .iter()
        .filter_map(|b| b.size_bytes)
        .map(|s| gtk::glib::format_size(s).to_string())
        .collect();
    if sizes.is_empty() {
        "—".into()
    } else {
        sizes.join(", ")
    }
}

fn identity(device: &UsbStorageDevice) -> String {
    match (device.usb.vendor_id, device.usb.product_id) {
        (Some(v), Some(p)) => format!("{v:04x}:{p:04x}"),
        _ => "—".into(),
    }
}

fn device_table(content: &gtk::Box, tr: Translator, devices: Rc<Vec<UsbStorageDevice>>) {
    if devices.is_empty() {
        note(
            content,
            tr.choose(
                "Подходящие устройства не обнаружены.",
                "No eligible devices were found.",
            ),
        );
        return;
    }
    let (tree, store) = table(&[
        tr.choose("Устройство", "Device"),
        tr.choose("Размер", "Capacity"),
        tr.choose("Идентификатор", "Identifier"),
    ]);
    for device in devices.iter() {
        add_row(
            &store,
            &[
                &device.name,
                &sizes(device),
                device.usb.serial.as_deref().unwrap_or(&identity(device)),
            ],
        );
    }
    let overview = scrolled(&tree);
    tree.set_activate_on_single_click(true);
    let detail = column(10);
    let stack = gtk::Stack::new();
    stack.add_named(&overview, Some("table"));
    stack.add_named(&scrolled(&detail), Some("detail"));
    stack.set_vexpand(true);
    content.append(&stack);
    tree.connect_row_activated({
        let stack = stack.downgrade();
        let detail = detail.downgrade();
        move |_, path, _| {
            let (Some(stack), Some(detail)) = (stack.upgrade(), detail.upgrade()) else {
                return;
            };
            let Some(device) = path
                .indices()
                .first()
                .and_then(|index| devices.get(*index as usize))
            else {
                return;
            };
            clear(&detail);
            let back = gtk::Button::with_label(tr.choose("← К накопителям", "← Back to storage"));
            back.set_halign(gtk::Align::Start);
            let weak = stack.downgrade();
            back.connect_clicked(move |_| {
                if let Some(stack) = weak.upgrade() {
                    stack.set_visible_child_name("table");
                }
            });
            detail.append(&back);
            detail.append(&heading(&device.name));
            detail.append(&properties(&[
                (tr.choose("Размер", "Capacity"), sizes(device)),
                ("VID:PID", identity(device)),
                (
                    tr.choose("Серийный номер", "Serial number"),
                    device.usb.serial.as_deref().unwrap_or("—").into(),
                ),
            ]));
            let (blocks, list) = table(&[
                tr.choose("Путь", "Path"),
                tr.choose("Файловая система", "Filesystem"),
                "UUID",
            ]);
            for disk in &device.block_devices {
                for (path, fs) in std::iter::once((&disk.device_node, &disk.filesystem)).chain(
                    disk.partitions
                        .iter()
                        .map(|p| (&p.device_node, &p.filesystem)),
                ) {
                    add_row(
                        &list,
                        &[
                            &path.display().to_string(),
                            fs.as_ref()
                                .and_then(|f| f.filesystem_type.as_deref())
                                .unwrap_or("—"),
                            fs.as_ref().and_then(|f| f.uuid.as_deref()).unwrap_or("—"),
                        ],
                    );
                }
            }
            detail.append(&scrolled(&blocks));
            stack.set_visible_child_name("detail");
        }
    });
}
