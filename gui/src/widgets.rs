use gtk::{glib, prelude::*};
use pam_manager::locale::Translator;
use std::{cell::RefCell, rc::Rc, sync::mpsc, time::Duration};

pub type Open = Rc<dyn Fn(&str, &str)>;
pub type Follow = Rc<dyn Fn(gtk::Box)>;

pub fn column(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Vertical, spacing)
}

pub fn row(spacing: i32) -> gtk::Box {
    gtk::Box::new(gtk::Orientation::Horizontal, spacing)
}

pub fn label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_wrap(true);
    label.set_wrap_mode(gtk::pango::WrapMode::WordChar);
    label.set_selectable(true);
    label
}

pub fn muted(text: &str) -> gtk::Label {
    let label = label(text);
    label.add_css_class("dim-label");
    label
}

pub fn heading(text: &str) -> gtk::Label {
    let label = label(text);
    label.add_css_class("object-title");
    label
}

pub fn icon_button(icon: &str, description: &str) -> gtk::Button {
    let button = gtk::Button::from_icon_name(icon);
    button.set_tooltip_text(Some(description));
    button.update_property(&[gtk::accessible::Property::Label(description)]);
    button
}

pub fn clear(area: &gtk::Box) {
    while let Some(child) = area.first_child() {
        area.remove(&child);
    }
}

pub fn scrolled(child: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    gtk::ScrolledWindow::builder()
        .hexpand(true)
        .vexpand(true)
        .child(child)
        .build()
}

pub fn properties(fields: &[(&str, String)]) -> gtk::Grid {
    let grid = gtk::Grid::builder()
        .row_spacing(8)
        .column_spacing(24)
        .build();
    for (index, (name, value)) in fields.iter().enumerate() {
        let title = muted(name);
        let value = label(value);
        title.set_valign(gtk::Align::Start);
        value.set_hexpand(true);
        grid.attach(&title, 0, index as i32, 1, 1);
        grid.attach(&value, 1, index as i32, 1, 1);
    }
    grid
}

pub fn tabs() -> gtk::Notebook {
    gtk::Notebook::builder()
        .hexpand(true)
        .vexpand(true)
        .scrollable(true)
        .build()
}

pub fn tab(tabs: &gtk::Notebook, name: &str, body: &impl IsA<gtk::Widget>) {
    tabs.append_page(body, Some(&gtk::Label::new(Some(name))));
}

pub fn framed(content: &impl IsA<gtk::Widget>) -> gtk::ScrolledWindow {
    content.add_css_class("inset");
    scrolled(content)
}

pub fn note(area: &gtk::Box, message: &str) {
    area.append(&muted(message));
}

fn columns(tree: &gtk::TreeView, titles: &[&str]) {
    for (index, title) in titles.iter().enumerate() {
        let cell = gtk::CellRendererText::new();
        cell.set_ellipsize(gtk::pango::EllipsizeMode::End);
        let column = gtk::TreeViewColumn::new();
        column.set_title(title);
        column.set_resizable(true);
        column.set_min_width(90);
        column.set_expand(true);
        column.pack_start(&cell, true);
        column.add_attribute(&cell, "text", index as i32);
        tree.append_column(&column);
    }
}

pub fn table(titles: &[&str]) -> (gtk::TreeView, gtk::ListStore) {
    let store = gtk::ListStore::new(&vec![String::static_type(); titles.len() + 1]);
    let tree = gtk::TreeView::with_model(&store);
    tree.set_headers_visible(true);
    tree.set_enable_search(false);
    tree.set_grid_lines(gtk::TreeViewGridLines::Horizontal);
    tree.set_tooltip_column(titles.len() as i32);
    columns(&tree, titles);
    (tree, store)
}

pub fn add_row(store: &gtk::ListStore, values: &[&str]) {
    let iter = store.append();
    for (index, value) in values.iter().enumerate() {
        store.set_value(&iter, index as u32, &value.to_value());
    }
    if (values.len() as i32) < store.n_columns() {
        store.set_value(&iter, values.len() as u32, &values.join("\n").to_value());
    }
}

pub type Group = (&'static str, Vec<(String, String)>);

pub fn navigator(
    tr: Translator,
    groups: Vec<Group>,
    initial: Option<&str>,
    changed: impl Fn(Option<String>) + 'static,
) -> gtk::Box {
    let panel = column(8);
    panel.add_css_class("navigation");
    let search = gtk::SearchEntry::builder()
        .placeholder_text(tr.choose("Поиск по списку", "Search this list"))
        .build();
    let store = gtk::TreeStore::new(&[String::static_type(), String::static_type()]);
    let tree = gtk::TreeView::with_model(&store);
    tree.set_headers_visible(false);
    tree.set_enable_search(false);
    tree.set_tooltip_column(0);
    columns(&tree, &[""]);
    tree.selection()
        .set_select_function(|_, model, path, selected| {
            selected
                || model
                    .iter(path)
                    .is_some_and(|iter| !model.get::<String>(&iter, 1).is_empty())
        });
    let selected = Rc::new(RefCell::new(initial.map(str::to_owned)));
    let empty = muted(tr.choose("Совпадений нет.", "No matches."));
    empty.set_visible(false);
    let changing = Rc::new(std::cell::Cell::new(false));
    tree.selection().connect_changed({
        let selected = selected.clone();
        let changing = changing.clone();
        let changed = Rc::new(changed);
        move |selection| {
            if changing.get() {
                return;
            }
            if let Some((model, iter)) = selection.selected() {
                let key: String = model.get(&iter, 1);
                selected.replace(Some(key.clone()));
                changed(Some(key));
            }
        }
    });
    let populate = {
        let tree = tree.downgrade();
        let empty = empty.downgrade();
        let store = store.clone();
        move |query: &str| {
            let Some(tree) = tree.upgrade() else { return };
            changing.set(true);
            store.clear();
            let query = query.trim().to_lowercase();
            for (index, (title, items)) in groups.iter().enumerate() {
                let group_match = title.to_lowercase().contains(&query);
                let items: Vec<_> = items
                    .iter()
                    .filter(|(name, _)| group_match || name.to_lowercase().contains(&query))
                    .collect();
                if items.is_empty() && !query.is_empty() {
                    continue;
                }
                let parent = store.append(None);
                store.set(&parent, &[(0, title), (1, &"")]);
                let mut selected_path = None;
                for (title, id) in items {
                    let child = store.append(Some(&parent));
                    store.set(&child, &[(0, title), (1, id)]);
                    if selected.borrow().as_ref() == Some(id) {
                        selected_path = Some(store.path(&child));
                    }
                }
                if index == 0 || !query.is_empty() || selected_path.is_some() {
                    tree.expand_row(&store.path(&parent), false);
                }
                if let Some(path) = selected_path {
                    tree.selection().select_path(&path);
                    tree.scroll_to_cell(Some(&path), None, false, 0.0, 0.0);
                }
            }
            changing.set(false);
            if let Some(empty) = empty.upgrade() {
                empty.set_visible(!query.is_empty() && store.iter_n_children(None) == 0);
            }
        }
    };
    populate("");
    search.connect_search_changed(move |entry| populate(&entry.text()));
    let bar = row(4);
    search.set_hexpand(true);
    bar.append(&search);
    let objects = column(4);
    objects.set_vexpand(true);
    objects.append(&empty);
    objects.append(&scrolled(&tree));
    panel.append(&bar);
    panel.append(&objects);
    panel
}

pub fn split(panel: &gtk::Box, content: &gtk::Box, tr: Translator) -> gtk::Paned {
    let split = gtk::Paned::builder()
        .orientation(gtk::Orientation::Horizontal)
        .position(250)
        .wide_handle(true)
        .resize_start_child(false)
        .shrink_start_child(false)
        .start_child(panel)
        .end_child(content)
        .build();
    let toggle = gtk::ToggleButton::builder()
        .icon_name("sidebar-show-symbolic")
        .active(true)
        .tooltip_text(tr.choose("Показать или скрыть дерево", "Show or hide the tree"))
        .build();
    toggle.update_property(&[gtk::accessible::Property::Label(
        tr.choose("Показать или скрыть дерево", "Show or hide the tree"),
    )]);
    if let (Some(bar), Some(objects)) = (
        panel.first_child().and_downcast::<gtk::Box>(),
        panel.last_child(),
    ) {
        let search = bar.first_child().expect("search in navigation bar");
        let (panel, split, objects, search) = (
            panel.downgrade(),
            split.downgrade(),
            objects.downgrade(),
            search.downgrade(),
        );
        let width = std::cell::Cell::new(250);
        toggle.connect_toggled(move |button| {
            let (Some(panel), Some(split), Some(objects), Some(search)) = (
                panel.upgrade(),
                split.upgrade(),
                objects.upgrade(),
                search.upgrade(),
            ) else {
                return;
            };
            if button.is_active() {
                panel.remove_css_class("navigation-folded");
                split.set_position(width.get());
            } else {
                width.set(split.position());
                panel.add_css_class("navigation-folded");
                split.set_position(42);
            }
            search.set_visible(button.is_active());
            objects.set_visible(button.is_active());
        });
        bar.prepend(&toggle);
    }
    split
}

/// Keep the GTK main loop responsive while the existing collectors read Linux.
pub fn load<T: Send + 'static>(
    area: &gtk::Box,
    tr: Translator,
    work: impl FnOnce() -> Result<T, String> + Send + 'static,
    render: impl FnOnce(&gtk::Box, T) + 'static,
) {
    clear(area);
    let status = row(8);
    status.add_css_class("inset");
    let spinner = gtk::Spinner::new();
    spinner.start();
    status.append(&spinner);
    status.append(&label(tr.choose("Чтение данных…", "Reading data…")));
    area.append(&status);
    let (sender, receiver) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    let area = area.downgrade();
    let mut render = Some(render);
    glib::timeout_add_local(Duration::from_millis(40), move || {
        let Some(area) = area.upgrade() else {
            return glib::ControlFlow::Break;
        };
        match receiver.try_recv() {
            Ok(Ok(value)) => {
                clear(&area);
                if let Some(render) = render.take() {
                    render(&area, value);
                }
            }
            Ok(Err(reason)) => {
                clear(&area);
                let message = label(&format!(
                    "{}\n{reason}",
                    tr.choose("Не удалось прочитать данные.", "Could not read the data.")
                ));
                message.add_css_class("inset");
                area.append(&message);
            }
            Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
            Err(mpsc::TryRecvError::Disconnected) => {
                clear(&area);
                area.append(&label(
                    tr.choose("Чтение прервано.", "Data collection was interrupted."),
                ));
            }
        }
        glib::ControlFlow::Break
    });
}
