use crate::widgets::*;
use gtk::{gio, glib, prelude::*};
use pam_manager::usb_auth::linux::{mounts, Mount};
use pam_manager::{
    device_model::UsbStorageDevice, devices::collect_devices, locale::Translator, paths::SystemRoot,
};
use std::{cell::Cell, os::unix::fs::MetadataExt, path::Path, rc::Rc, time::Duration};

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
    let loading = Rc::new(Cell::new(false));
    let update = Rc::new({
        let content = content.downgrade();
        let refresh = refresh.downgrade();
        let loading = loading.clone();
        move || {
            let (Some(content), Some(refresh)) = (content.upgrade(), refresh.upgrade()) else {
                return;
            };
            if loading.replace(true) {
                return;
            }
            if content
                .root()
                .and_then(|root| root.focus())
                .is_some_and(|focused| focused.is_ancestor(&content))
            {
                refresh.grab_focus();
            }
            let loading = loading.clone();
            load(
                &content,
                tr,
                || {
                    Ok((
                        collect_devices(&SystemRoot::real_system()),
                        mounts().map_err(|error| error.to_string()),
                    ))
                },
                move |content, result| {
                    loading.set(false);
                    match result.0 {
                        Ok(data) => {
                            device_table(content, tr, Rc::new(data.devices), Rc::new(result.1))
                        }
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
    });
    update();
    let monitor = gio::File::for_path("/dev/disk/by-id")
        .monitor_directory(gio::FileMonitorFlags::WATCH_MOVES, gio::Cancellable::NONE)
        .ok();
    if let Some(monitor) = &monitor {
        let update = update.clone();
        let refresh = refresh.downgrade();
        let pending = Rc::new(Cell::new(false));
        monitor.connect_changed(move |_, file, other, _| {
            let usb = |file: &gio::File| {
                file.basename()
                    .is_some_and(|name| name.to_string_lossy().starts_with("usb-"))
            };
            if !(usb(file) || other.is_some_and(usb)) || pending.replace(true) {
                return;
            }
            let (pending, update, refresh, loading) = (
                pending.clone(),
                update.clone(),
                refresh.clone(),
                loading.clone(),
            );
            glib::timeout_add_local(Duration::from_millis(450), move || {
                if refresh.upgrade().is_some() {
                    if loading.get() {
                        return glib::ControlFlow::Continue;
                    }
                    update();
                }
                pending.set(false);
                glib::ControlFlow::Break
            });
        });
    }
    refresh.connect_clicked(move |_| {
        let _keep_monitor_for_this_page = &monitor;
        update();
    });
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

fn device_table(
    content: &gtk::Box,
    tr: Translator,
    devices: Rc<Vec<UsbStorageDevice>>,
    mounts: Rc<Result<Vec<Mount>, String>>,
) {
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
        "VID:PID",
    ]);
    for device in devices.iter() {
        add_row(&store, &[&device.name, &sizes(device), &identity(device)]);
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
                tr.choose("Точки монтирования", "Mount points"),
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
                            &mount_points(path, mounts.as_deref().ok(), tr),
                        ],
                    );
                }
            }
            detail.append(&scrolled(&blocks));
            let stack = stack.downgrade();
            let back = back.downgrade();
            glib::idle_add_local_once(move || {
                if let (Some(stack), Some(back)) = (stack.upgrade(), back.upgrade()) {
                    stack.set_visible_child_name("detail");
                    back.grab_focus();
                }
            });
        }
    });
}

fn mount_points(path: &Path, mounts: Option<&[Mount]>, tr: Translator) -> String {
    let (Some(mounts), Ok(metadata)) = (mounts, std::fs::metadata(path)) else {
        return tr.choose("Не определены", "Unknown").into();
    };
    let device = format!(
        "{}:{}",
        rustix::fs::major(metadata.rdev()),
        rustix::fs::minor(metadata.rdev())
    );
    let points = mounts
        .iter()
        .filter(|mount| mount.device == device)
        .map(|mount| mount.path.display().to_string())
        .collect::<Vec<_>>();
    if points.is_empty() {
        "—".into()
    } else {
        points.join(", ")
    }
}
