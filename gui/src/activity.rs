use crate::widgets::*;
use chrono::{Local, Utc};
use gtk::{glib, prelude::*};
use pam_manager::{
    events::{
        Event, EventResult, EventSource, EventType, EventWarning, Events, JournalEventSource,
        JournalQuery,
    },
    locale::Translator,
};
use std::{cell::RefCell, sync::mpsc, time::Duration};
use std::{collections::BTreeSet, rc::Rc};

pub fn page(area: &gtk::Box, tr: Translator) {
    let outer = column(8);
    outer.add_css_class("inset");
    let toolbar = row(8);
    let title = heading(tr.choose("Журнал", "Journal"));
    title.set_hexpand(true);
    toolbar.append(&title);
    let refresh = icon_button(
        "view-refresh-symbolic",
        tr.choose("Обновить журнал", "Refresh journal"),
    );
    toolbar.append(&refresh);
    outer.append(&toolbar);
    let tabs = tabs();
    let recent = column(0);
    let failures = column(0);
    tab(&tabs, tr.choose("Последние", "Recent"), &recent);
    tab(&tabs, tr.choose("Неудачные", "Failures"), &failures);
    let live = column(8);
    live.add_css_class("inset");
    live_journal(&live, tr);
    tab(&tabs, tr.choose("В реальном времени", "Live"), &live);
    outer.append(&tabs);
    area.append(&outer);
    let update = {
        let recent = recent.downgrade();
        let failures = failures.downgrade();
        let refresh = refresh.downgrade();
        move || {
            let (Some(recent), Some(failures), Some(refresh)) =
                (recent.upgrade(), failures.upgrade(), refresh.upgrade())
            else {
                return;
            };
            refresh.set_sensitive(false);
            let refresh = refresh.downgrade();
            clear(&failures);
            failures.append(&muted(tr.choose("Чтение журнала…", "Reading the journal…")));
            let failures = failures.downgrade();
            // The common source bounds the journal read and reports restricted access.
            load(
                &recent,
                tr,
                || Ok(JournalEventSource::default().read(&JournalQuery::default())),
                move |recent, result| {
                    if let Some(refresh) = refresh.upgrade() {
                        refresh.set_sensitive(true);
                    }
                    let Some(failures) = failures.upgrade() else {
                        return;
                    };
                    clear(&failures);
                    match result {
                        Ok(events) => {
                            let events = Rc::new(events);
                            journal(recent, tr, events.clone(), false);
                            journal(&failures, tr, events, true);
                        }
                        Err(error) => {
                            let message = format!(
                                "{}\n{error}",
                                tr.choose(
                                    "Не удалось прочитать журнал.",
                                    "Could not read the journal."
                                )
                            );
                            note(recent, &message);
                            note(&failures, &message);
                        }
                    }
                },
            );
        }
    };
    update();
    refresh.connect_clicked(move |_| update());
}

fn filter(values: BTreeSet<&str>, all: &str) -> gtk::ComboBoxText {
    let combo = gtk::ComboBoxText::new();
    combo.append(None, all);
    for value in values {
        combo.append(Some(value), value);
    }
    combo.set_active(Some(0));
    combo
}

fn journal(area: &gtk::Box, tr: Translator, events: Rc<Events>, failed: bool) {
    let filter_bar = gtk::FlowBox::builder()
        .selection_mode(gtk::SelectionMode::None)
        .max_children_per_line(4)
        .column_spacing(4)
        .build();
    let users = filter(
        events
            .events
            .iter()
            .filter_map(|e| e.username.as_deref())
            .collect(),
        tr.choose("Все пользователи", "All users"),
    );
    let services = filter(
        events
            .events
            .iter()
            .filter_map(|e| e.service.as_deref())
            .collect(),
        tr.choose("Все службы", "All services"),
    );
    filter_bar.insert(&users, -1);
    filter_bar.insert(&services, -1);
    let types = filter(
        events
            .events
            .iter()
            .map(|event| event_label(tr, event))
            .collect(),
        tr.choose("Все типы", "All types"),
    );
    let background = gtk::CheckButton::with_label(tr.choose("Скрыть фоновые", "Hide background"));
    background.set_tooltip_text(Some(tr.choose(
        "Записи cron и обычные открытия и закрытия сеансов",
        "Cron entries and routine session openings and closings",
    )));
    filter_bar.insert(&types, -1);
    filter_bar.insert(&background, -1);
    area.append(&filter_bar);
    note(
        area,
        tr.choose(
            "До 500 совпадений из последнего окна журнала (до 5000 записей).",
            "Up to 500 matches from the latest journal window (up to 5,000 records).",
        ),
    );
    for warning in &events.warnings {
        let message = match warning {
            EventWarning::PartialAccess => tr
                .choose(
                    "Показаны только записи, доступные текущему пользователю.",
                    "Only entries visible to the current user are shown.",
                )
                .into(),
            EventWarning::ReadWindowReached => tr
                .choose(
                    "Достигнут предел чтения журнала.",
                    "The journal read limit was reached.",
                )
                .into(),
            EventWarning::MalformedEntries(count) => format!(
                "{} {count}",
                tr.choose(
                    "Пропущено повреждённых записей",
                    "Malformed entries skipped"
                )
            ),
        };
        note(area, &message);
    }
    let empty = muted(tr.choose(
        "В доступном журнале нет подходящих событий.",
        "No matching events are visible in the journal.",
    ));
    let (tree, store) = event_table(tr);
    // Keep details visible below the viewport so selecting a row does not resize it.
    tree.set_tooltip_column(-1);
    tree.set_has_tooltip(false);
    let hint = tr.choose(
        "Выберите событие, чтобы увидеть время UTC.",
        "Select an event to see its UTC time.",
    );
    let detail = muted(hint);
    detail.set_margin_start(6);
    detail.set_margin_top(6);
    detail.set_margin_bottom(6);
    detail.set_height_request(34);
    let detail_for_selection = detail.downgrade();
    tree.selection().connect_changed(move |selection| {
        if let Some(detail) = detail_for_selection.upgrade() {
            if let Some((model, iter)) = selection.selected() {
                detail.set_label(&model.get::<String>(&iter, 5));
            } else {
                detail.set_label(hint);
            }
        }
    });
    let update = Rc::new({
        let users = users.downgrade();
        let services = services.downgrade();
        let types = types.downgrade();
        let background = background.downgrade();
        let empty = empty.downgrade();
        move || {
            let (Some(users), Some(services), Some(types), Some(background), Some(empty)) = (
                users.upgrade(),
                services.upgrade(),
                types.upgrade(),
                background.upgrade(),
                empty.upgrade(),
            ) else {
                return;
            };
            let user = users.active_id();
            let service = services.active_id();
            let event_type = types.active_id();
            store.clear();
            let mut count = 0;
            for e in events
                .events
                .iter()
                .filter(|e| {
                    (!failed || e.result == EventResult::Failure)
                        && event_type
                            .as_deref()
                            .is_none_or(|value| value == event_label(tr, e))
                        && !(background.is_active() && is_background(e))
                        && user
                            .as_deref()
                            .is_none_or(|u| e.username.as_deref() == Some(u))
                        && service
                            .as_deref()
                            .is_none_or(|s| e.service.as_deref() == Some(s))
                })
                .take(500)
            {
                add_event(&store, tr, e);
                count += 1;
            }
            empty.set_visible(count == 0);
        }
    });
    update();
    background.connect_toggled({
        let update = update.clone();
        move |_| update()
    });
    for combo in [users, services, types] {
        let update = update.clone();
        combo.connect_changed(move |_| update());
    }
    area.append(&empty);
    let rows = scrolled(&tree);
    rows.set_overflow(gtk::Overflow::Hidden);
    area.append(&rows);
    area.append(&detail);
}

fn event_label(tr: Translator, e: &Event) -> &'static str {
    match e.event_type {
        EventType::SessionOpened => tr.choose("Сеанс открыт", "Session opened"),
        EventType::SessionClosed => tr.choose("Сеанс закрыт", "Session closed"),
        EventType::PolicyApplied => tr.choose("Правило применено", "Policy applied"),
        EventType::PolicyRolledBack => tr.choose("Правило восстановлено", "Policy rolled back"),
        EventType::PolicyPlanCreated => tr.choose("План подготовлен", "Plan created"),
        EventType::PolicyApplyFailed => tr.choose("Сбой применения", "Apply failed"),
        EventType::AuthenticationAttempt => tr.choose("Попытка входа", "Sign-in attempt"),
        EventType::AuthenticationFailure | EventType::AuthenticationSuccess => {
            tr.choose("Аутентификация", "Authentication")
        }
        EventType::UsbAuthenticationFailure | EventType::UsbAuthenticationSuccess => {
            tr.choose("Проверка USB", "USB check")
        }
        _ => tr.choose("Не определён", "Unknown"),
    }
}

fn is_background(event: &Event) -> bool {
    event.result != EventResult::Failure
        && (matches!(event.service.as_deref(), Some("cron" | "crond"))
            || matches!(
                event.event_type,
                EventType::SessionOpened | EventType::SessionClosed
            ))
}

fn event_table(tr: Translator) -> (gtk::TreeView, gtk::ListStore) {
    table(&[
        tr.choose("Местное время", "Local time"),
        tr.choose("Пользователь", "User"),
        tr.choose("Служба", "Service"),
        tr.choose("Событие", "Event"),
        tr.choose("Результат", "Result"),
    ])
}

fn add_event(store: &gtk::ListStore, tr: Translator, e: &Event) {
    let local = e
        .timestamp
        .map(|t| {
            t.with_timezone(&Local)
                .format("%d.%m.%Y %H:%M:%S")
                .to_string()
        })
        .unwrap_or("—".into());
    let utc = e
        .timestamp
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or("—".into());
    let kind = event_label(tr, e);
    let result = match e.result {
        EventResult::Success => tr.choose("Успех", "Success"),
        EventResult::Failure => tr.choose("Отказ", "Failure"),
        EventResult::Unknown => "—",
    };
    let username = e.username.as_deref().unwrap_or("—");
    let service = e.service.as_deref().unwrap_or("—");
    let mut full = format!("{utc} · {username} · {service} · {kind} · {result}");
    for item in [&e.reason, &e.process, &e.tty].into_iter().flatten() {
        full.push_str(" · ");
        full.push_str(item);
    }
    add_row(store, &[&local, username, service, kind, result, &full]);
}

fn live_journal(area: &gtk::Box, tr: Translator) {
    let bar = row(8);
    let start = gtk::Button::with_label(tr.choose("Начать", "Start"));
    let stop = gtk::Button::with_label(tr.choose("Остановить", "Stop"));
    stop.set_sensitive(false);
    let status = muted(tr.choose("Остановлено", "Stopped"));
    bar.append(&start);
    bar.append(&stop);
    bar.append(&status);
    area.append(&bar);
    note(
        area,
        tr.choose(
            "До 500 новых видимых событий. При уходе с вкладки чтение останавливается.",
            "Up to 500 new visible events. Leaving the tab stops reading.",
        ),
    );
    let (tree, store) = event_table(tr);
    area.append(&scrolled(&tree));
    let cancel = Rc::new(RefCell::new(None::<mpsc::Sender<()>>));
    let stop_reading = {
        let cancel = cancel.clone();
        move || {
            if let Some(sender) = cancel.borrow_mut().take() {
                let _ = sender.send(());
            }
        }
    };
    stop.connect_clicked({
        let stop_reading = stop_reading.clone();
        move |_| stop_reading()
    });
    area.connect_unmap(move |_| stop_reading());
    start.connect_clicked({
        let (stop, status, store) = (stop.downgrade(), status.downgrade(), store.downgrade());
        move |start| {
            let (Some(stop), Some(status), Some(store)) =
                (stop.upgrade(), status.upgrade(), store.upgrade())
            else {
                return;
            };
            start.set_sensitive(false);
            stop.set_sensitive(true);
            status.set_label(tr.choose("Чтение журнала…", "Reading the journal…"));
            store.clear();
            let (stop_tx, stop_rx) = mpsc::channel();
            let (updates, receiver) = mpsc::sync_channel::<Result<Vec<Event>, String>>(3);
            cancel.replace(Some(stop_tx));
            std::thread::spawn(move || {
                if let Err(error) = read_live(stop_rx, &updates) {
                    let _ = updates.send(Err(error.to_string()));
                }
            });
            let (start, stop, status, store) = (
                start.downgrade(),
                stop.downgrade(),
                status.downgrade(),
                store.downgrade(),
            );
            glib::timeout_add_local(Duration::from_millis(150), move || {
                let (Some(start), Some(stop), Some(status), Some(store)) = (
                    start.upgrade(),
                    stop.upgrade(),
                    status.upgrade(),
                    store.upgrade(),
                ) else {
                    return glib::ControlFlow::Break;
                };
                match receiver.try_recv() {
                    Ok(Ok(events)) => {
                        for event in events {
                            add_event(&store, tr, &event);
                        }
                        while store.iter_n_children(None) > 500 {
                            if let Some(first) = store.iter_first() {
                                store.remove(&first);
                            }
                        }
                        return glib::ControlFlow::Continue;
                    }
                    Ok(Err(error)) if error.starts_with("journal access is partial") => status
                        .set_label(tr.choose(
                            "Живой журнал требует полного доступа на чтение системного журнала.",
                            "The live view requires full read access to the system journal.",
                        )),
                    Ok(Err(error)) => status.set_label(&error),
                    Err(mpsc::TryRecvError::Empty) => return glib::ControlFlow::Continue,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        status.set_label(tr.choose("Остановлено", "Stopped"))
                    }
                }
                start.set_sensitive(true);
                stop.set_sensitive(false);
                glib::ControlFlow::Break
            });
        }
    });
}

fn read_live(
    stop: mpsc::Receiver<()>,
    updates: &mpsc::SyncSender<Result<Vec<Event>, String>>,
) -> Result<(), pam_manager::state::Error> {
    let source = pam_manager::events::live::CursorSource::default();
    let since = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let mut cursor = source.anchor()?;
    while stop.recv_timeout(Duration::from_secs(2)) == Err(mpsc::RecvTimeoutError::Timeout) {
        let records = source.read_after(cursor.as_deref(), Some(&since))?;
        if let Some(last) = records.last() {
            cursor = Some(last.cursor.clone());
        }
        let events: Vec<_> = records
            .into_iter()
            .filter_map(|record| record.event)
            .collect();
        if !events.is_empty() && updates.send(Ok(events)).is_err() {
            break;
        }
    }
    Ok(())
}
