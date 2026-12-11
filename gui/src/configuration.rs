use crate::widgets::{column, row, scrolled};
use gtk::prelude::*;
use pam_manager::locale::Translator;
use std::{
    io::{self, Read},
    path::Path,
};

pub fn read_artifact(path: &Path) -> io::Result<String> {
    use rustix::fs::{openat, Mode, OFlags};
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if parent != Path::new("/etc/pam.d") {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let dir = rustix::fs::open(
        parent,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let fd = openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = std::fs::File::from(fd);
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let limit = 128 * 1024;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("File exceeds 128 KiB"));
    }
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn code(text: &str) -> gtk::TextView {
    let view = gtk::TextView::builder()
        .editable(false)
        .monospace(true)
        .cursor_visible(false)
        .wrap_mode(gtk::WrapMode::None)
        .top_margin(8)
        .bottom_margin(8)
        .left_margin(8)
        .right_margin(8)
        .build();
    view.buffer().set_text(text);
    view
}

pub fn viewer(tr: Translator, text: &str, focus_line: Option<usize>) -> gtk::Box {
    let outer = column(6);
    let controls = row(6);
    let search = gtk::SearchEntry::builder()
        .placeholder_text(tr.choose("Найти в файле", "Find in file"))
        .build();
    let next = gtk::Button::with_label(tr.choose("Найти далее", "Find next"));
    let copy = gtk::Button::with_label(tr.choose("Копировать", "Copy"));
    copy.set_sensitive(false);
    let status = crate::widgets::muted("");
    search.set_hexpand(true);
    for widget in [
        search.upcast_ref::<gtk::Widget>(),
        next.upcast_ref(),
        copy.upcast_ref(),
        status.upcast_ref(),
    ] {
        controls.append(widget);
    }
    outer.append(&controls);
    let view = code(text);
    let buffer = view.buffer();
    highlight(&buffer, text);
    let lines = text.split('\n').count();
    let digits = lines.to_string().len();
    let numbers = (1..=lines)
        .map(|n| format!("{n:>digits$}"))
        .collect::<Vec<_>>()
        .join("\n");
    let gutter = code(&numbers);
    gutter.set_left_margin(6);
    gutter.set_right_margin(4);
    gutter.set_can_focus(false);
    gutter.set_can_target(false);
    gutter.add_css_class("line-numbers");
    let viewport = row(0);
    let scroll = scrolled(&view);
    let margin = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .vscrollbar_policy(gtk::PolicyType::External)
        .width_request(digits as i32 * 12 + 12)
        .vadjustment(&scroll.vadjustment())
        .child(&gutter)
        .build();
    viewport.append(&margin);
    viewport.append(&scroll);
    outer.append(&viewport);
    if let Some(position) = focus_line
        .and_then(|number| number.checked_sub(1))
        .and_then(|index| buffer.iter_at_line(index as i32))
    {
        let marker = buffer.create_mark(None, &position, true);
        let mut end = position;
        end.forward_to_line_end();
        buffer.select_range(&end, &position);
        view.connect_map(move |view| view.scroll_to_mark(&marker, 0.1, true, 0.0, 0.35));
    }
    buffer.connect_notify_local(Some("has-selection"), {
        let copy = copy.downgrade();
        move |buffer, _| {
            if let Some(copy) = copy.upgrade() {
                copy.set_sensitive(buffer.has_selection());
            }
        }
    });
    copy.set_sensitive(buffer.has_selection());
    copy.connect_clicked({
        let view = view.downgrade();
        move |_| {
            if let Some(view) = view.upgrade() {
                view.buffer().copy_clipboard(&view.clipboard());
            }
        }
    });
    let find = std::rc::Rc::new({
        let search = search.downgrade();
        let view = view.downgrade();
        let status = status.downgrade();
        move |restart: bool| {
            let (Some(search), Some(view), Some(status)) =
                (search.upgrade(), view.upgrade(), status.upgrade())
            else {
                return;
            };
            let query = search.text();
            if query.is_empty() {
                status.set_label("");
                return;
            }
            let buffer = view.buffer();
            let start = if restart {
                buffer.start_iter()
            } else {
                buffer
                    .selection_bounds()
                    .map_or_else(|| buffer.start_iter(), |(_, end)| end)
            };
            let flags = gtk::TextSearchFlags::TEXT_ONLY | gtk::TextSearchFlags::CASE_INSENSITIVE;
            if let Some((mut from, to)) = start
                .forward_search(&query, flags, None)
                .or_else(|| buffer.start_iter().forward_search(&query, flags, None))
            {
                buffer.select_range(&to, &from);
                view.scroll_to_iter(&mut from, 0.1, true, 0.0, 0.35);
                status.set_label("");
            } else {
                status.set_label(tr.choose("Не найдено", "No matches"));
            }
        }
    });
    search.connect_search_changed({
        let find = find.clone();
        move |_| find(true)
    });
    search.connect_activate({
        let find = find.clone();
        move |_| find(false)
    });
    next.connect_clicked(move |_| find(false));
    outer
}

fn highlight(buffer: &gtk::TextBuffer, text: &str) {
    let dark = super::dark_appearance();
    let colors = if dark {
        ["#a6afb8", "#9bcced", "#e0c58f", "#b9d8bd", "#c5b9df"]
    } else {
        ["#49575d", "#214f7a", "#704d19", "#225a3a", "#634578"]
    };
    let tags = colors.map(|color| {
        buffer
            .create_tag(None, &[("foreground", &color)])
            .expect("anonymous tag")
    });
    for (line, row) in text.lines().enumerate() {
        let Some(start) = buffer.iter_at_line(line as i32) else {
            continue;
        };
        let apply = |kind: usize, first: usize, last: usize| {
            let mut a = start;
            let mut b = start;
            a.forward_chars(row[..first].chars().count() as i32);
            b.forward_chars(row[..last].chars().count() as i32);
            buffer.apply_tag(&tags[kind], &a, &b);
        };
        let end = row.find('#').unwrap_or(row.len());
        if end < row.len() {
            apply(0, end, row.len());
        }
        let rule = &row[..end];
        let mut position = 0;
        for kind in 1..=4 {
            position += rule[position..].len() - rule[position..].trim_start().len();
            if position == rule.len() {
                break;
            }
            let remaining = &rule[position..];
            let length = if kind == 4 {
                remaining.len()
            } else if remaining.starts_with('[') {
                remaining
                    .find(']')
                    .map_or(remaining.len(), |index| index + 1)
            } else {
                remaining
                    .find(char::is_whitespace)
                    .unwrap_or(remaining.len())
            };
            apply(kind, position, position + length);
            position += length;
        }
    }
}
