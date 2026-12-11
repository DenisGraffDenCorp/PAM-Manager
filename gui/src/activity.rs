use crate::widgets::*;
use chrono::Local;
use gtk::prelude::*;
use pam_manager::{
    events::{
        Event, EventResult, EventSource, EventType, EventWarning, Events, JournalEventSource,
        JournalQuery,
    },
    locale::Translator,
};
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
    note(
        &live,
        tr.choose(
            "Наблюдение в реальном времени пока доступно через CLI.",
            "Live journal monitoring is currently available through the CLI.",
        ),
    );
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
    let filter_bar = row(8);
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
    filter_bar.append(&users);
    filter_bar.append(&services);
    area.append(&filter_bar);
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
    let (tree, store) = table(&[
        tr.choose("Местное время", "Local time"),
        tr.choose("Пользователь", "User"),
        tr.choose("Служба", "Service"),
        tr.choose("Результат", "Result"),
    ]);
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
                detail.set_label(&model.get::<String>(&iter, 4));
            } else {
                detail.set_label(hint);
            }
        }
    });
    let update = Rc::new({
        let users = users.downgrade();
        let services = services.downgrade();
        let empty = empty.downgrade();
        move || {
            let (Some(users), Some(services), Some(empty)) =
                (users.upgrade(), services.upgrade(), empty.upgrade())
            else {
                return;
            };
            let user = users.active_id();
            let service = services.active_id();
            store.clear();
            let mut count = 0;
            for e in events
                .events
                .iter()
                .filter(|e| {
                    (!failed || e.result == EventResult::Failure)
                        && user
                            .as_deref()
                            .is_none_or(|u| e.username.as_deref() == Some(u))
                        && service
                            .as_deref()
                            .is_none_or(|s| e.service.as_deref() == Some(s))
                })
                .take(500)
            {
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
                let result = event_label(tr, e);
                let username = e.username.as_deref().unwrap_or("—");
                let service = e.service.as_deref().unwrap_or("—");
                let full = format!("{username} · {service} · {result}\n{utc}");
                add_row(&store, &[&local, username, service, result, &full]);
                count += 1;
            }
            empty.set_visible(count == 0);
        }
    });
    update();
    for combo in [users, services] {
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
    match (e.event_type, e.result) {
        (EventType::SessionOpened, _) => tr.choose("Сеанс открыт", "Session opened"),
        (EventType::SessionClosed, _) => tr.choose("Сеанс закрыт", "Session closed"),
        (EventType::PolicyApplied, _) => tr.choose("Правило применено", "Policy applied"),
        (EventType::PolicyRolledBack, _) => {
            tr.choose("Правило восстановлено", "Policy rolled back")
        }
        (EventType::PolicyPlanCreated, _) => tr.choose("План подготовлен", "Plan created"),
        (EventType::PolicyApplyFailed, _) => tr.choose("Сбой применения", "Apply failed"),
        (_, EventResult::Success) => tr.choose("Успех", "Success"),
        (_, EventResult::Failure) => tr.choose("Отказ", "Failure"),
        (EventType::AuthenticationAttempt, _) => tr.choose("Попытка входа", "Sign-in attempt"),
        _ => tr.choose("Не определён", "Unknown"),
    }
}
