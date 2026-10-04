use crate::render::{table, Column};
use pam_manager::events::{
    EventFilter, EventResult, EventSource, EventType, EventWarning, JournalEventSource,
    JournalQuery, SourceError,
};
use pam_manager::locale::Translator;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct EventOptions {
    pub filter: EventFilter,
    pub query: JournalQuery,
    pub json: bool,
    pub follow: bool,
    pub follow_limit: Option<usize>,
}

pub fn parse(args: &[String], tr: Translator) -> Result<EventOptions, String> {
    let mut options = EventOptions::default();
    let mut index = 0;
    while index < args.len() {
        let (name, inline) = args[index]
            .split_once('=')
            .map_or((args[index].as_str(), None), |(name, value)| {
                (name, Some(value))
            });
        match name {
            "--json" if inline.is_none() => options.json = true,
            "--follow" if inline.is_none() => options.follow = true,
            "--failed" | "--success" if inline.is_none() => {
                let result = if name == "--failed" {
                    EventResult::Failure
                } else {
                    EventResult::Success
                };
                if options
                    .filter
                    .result
                    .is_some_and(|previous| previous != result)
                {
                    return Err(tr
                        .choose(
                            "--failed и --success несовместимы",
                            "--failed and --success conflict",
                        )
                        .into());
                }
                options.filter.result = Some(result);
            }
            "--user" | "--service" | "--limit" | "--since" => {
                let value = if let Some(value) = inline {
                    value
                } else {
                    index += 1;
                    args.get(index).map(String::as_str).ok_or_else(|| {
                        format!(
                            "{name}: {}",
                            tr.choose("нужно значение", "a value is required")
                        )
                    })?
                };
                if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
                    return Err(format!(
                        "{name}: {}",
                        tr.choose("недопустимое значение", "invalid value")
                    ));
                }
                match name {
                    "--user" => options.filter.username = Some(value.into()),
                    "--service" => options.filter.service = Some(value.into()),
                    "--since" => options.query.since = Some(value.into()),
                    _ => {
                        options.filter.limit = value
                            .parse::<usize>()
                            .ok()
                            .filter(|limit| (1..=1000).contains(limit))
                            .ok_or_else(|| {
                                tr.choose(
                                    "--limit: допустимо от 1 до 1000",
                                    "--limit: expected 1 to 1000",
                                )
                                .to_owned()
                            })?;
                        options.follow_limit = Some(options.filter.limit);
                    }
                }
            }
            _ => {
                return Err(format!(
                    "{}: {}",
                    tr.choose("неизвестный параметр events", "unknown events option"),
                    args[index]
                ))
            }
        }
        index += 1;
    }
    if options.follow && options.query.since.is_some() {
        return Err(tr
            .choose(
                "--follow начинает с текущего journal; --since несовместим",
                "--follow starts at the current journal; --since conflicts",
            )
            .into());
    }
    Ok(options)
}

pub fn run(options: &EventOptions, tr: Translator, width: usize) -> Result<(), String> {
    if options.follow {
        return follow(options, tr);
    }
    let mut result = JournalEventSource::default()
        .read(&options.query)
        .map_err(|error| source_error(error, tr))?;
    result.events = options.filter.apply(result.events);
    if options.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&result).map_err(|_| tr
                .choose("не удалось сформировать JSON", "could not serialize events")
                .to_owned())?
        );
    } else {
        for warning in &result.warnings {
            eprintln!(
                "{}: {}",
                tr.choose("Предупреждение", "Warning"),
                warning_message(warning, tr)
            );
        }
        let columns = [
            Column::required(tr.choose("ВРЕМЯ (UTC)", "TIME (UTC)")),
            Column::required(tr.choose("ПОЛЬЗОВАТЕЛЬ", "USER")),
            Column::required(tr.choose("СЕРВИС", "SERVICE")),
            Column::required(tr.choose("СОБЫТИЕ", "EVENT")),
            Column::required(tr.choose("РЕЗУЛЬТАТ", "RESULT")),
        ];
        let rows: Vec<_> = result
            .events
            .iter()
            .map(|event| {
                vec![
                    event
                        .timestamp
                        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
                        .unwrap_or_else(|| "-".into()),
                    event.username.clone().unwrap_or_else(|| "-".into()),
                    event.service.clone().unwrap_or_else(|| "-".into()),
                    event_name(event.event_type, tr).into(),
                    result_name(event.result, tr).into(),
                ]
            })
            .collect();
        println!("{}", table(&columns, &rows, width));
        if result.events.is_empty() {
            println!(
                "{}",
                tr.choose(
                    "В доступной части журнала нет подходящих событий.",
                    "No matching events in the accessible journal."
                )
            );
        }
    }
    Ok(())
}

fn follow(options: &EventOptions, tr: Translator) -> Result<(), String> {
    use pam_manager::events::live::CursorSource;
    use pam_manager::monitor::Stop;
    use std::io::Write;
    let work = (|| -> Result<(), pam_manager::state::Error> {
        let stop = Stop::install()?;
        let source = CursorSource::default();
        let mut cursor = source.anchor()?;
        let mut count = 0;
        eprintln!(
            "{}",
            tr.choose(
                "Ожидание новых событий (Ctrl+C завершает)",
                "Waiting for new events (Ctrl+C exits)"
            )
        );
        while !stop.stopped() {
            if let Some(c) = &cursor {
                if !source.contains(c)? {
                    eprintln!(
                        "{}",
                        tr.choose(
                            "Cursor удалён: чтение сохранённых записей; возможны повторы",
                            "Cursor was removed: reading retained records; duplicates are possible"
                        )
                    );
                    cursor = None;
                }
            }
            let records = source.read_after(cursor.as_deref(), None)?;
            let full = records.len() == pam_manager::events::live::BATCH_SIZE;
            for record in records {
                if stop.stopped() {
                    break;
                }
                if record.malformed {
                    eprintln!(
                        "{}",
                        tr.choose("Некорректное событие пропущено", "Malformed event skipped")
                    );
                }
                if let Some(event) = record.event {
                    if !options.filter.apply(vec![event.clone()]).is_empty() {
                        if options.json {
                            println!("{}", serde_json::to_string(&event)?);
                        } else {
                            println!(
                                "{} | {} | {} | {} | {}",
                                event
                                    .timestamp
                                    .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
                                    .unwrap_or_else(|| "?".into()),
                                event.username.as_deref().unwrap_or("?"),
                                event.service.as_deref().unwrap_or("?"),
                                event_name(event.event_type, tr),
                                result_name(event.result, tr)
                            );
                        }
                        std::io::stdout().flush()?;
                        count += 1;
                        if options.follow_limit.is_some_and(|limit| count >= limit) {
                            return Ok(());
                        }
                    }
                }
                cursor = Some(record.cursor);
            }
            if !full {
                stop.idle();
            }
        }
        Ok(())
    })();
    work.map_err(|e| {
        format!(
            "{}: {e}",
            tr.choose("Ошибка чтения новых событий", "Live event reading failed")
        )
    })
}

fn source_error(error: SourceError, tr: Translator) -> String {
    match error {
        SourceError::Unavailable => tr.choose("systemd journal недоступен; проверьте наличие journalctl и journald", "systemd journal unavailable; check journalctl and journald"),
        SourceError::PermissionDenied => tr.choose("доступ к system journal ограничен; используйте явно разрешённый администратором доступ", "system journal access is restricted; use access explicitly authorized by your administrator"),
        SourceError::InvalidQuery => tr.choose("неверное значение --since; используйте формат времени journalctl", "invalid --since; use a journalctl time expression"),
        SourceError::OutputTooLarge => tr.choose("превышен безопасный размер journal; сузьте период через --since", "journal output exceeded the safety limit; narrow the interval with --since"),
        SourceError::TimedOut => tr.choose("journalctl не завершился за 10 секунд", "journalctl did not complete within 10 seconds"),
        SourceError::InvalidEncoding | SourceError::ReadFailed => tr.choose("не удалось прочитать данные journalctl", "could not read journalctl data"),
        SourceError::ProcessFailed => tr.choose("journalctl завершился с ошибкой", "journalctl failed"),
    }.into()
}

fn warning_message(warning: &EventWarning, tr: Translator) -> String {
    match warning {
        EventWarning::PartialAccess => tr.choose("доступ к части system journal ограничен; показаны только доступные записи", "access to part of the system journal is restricted; only accessible entries are shown").into(),
        EventWarning::ReadWindowReached => tr.choose("проверены последние 5000 записей journal; старые события могут отсутствовать", "only the latest 5000 journal records were scanned; older events may be absent").into(),
        EventWarning::MalformedEntries(count) => format!("{}: {count}", tr.choose("пропущены повреждённые или слишком большие записи", "malformed or oversized records skipped")),
    }
}

fn event_name(event: EventType, tr: Translator) -> &'static str {
    match event {
        EventType::AuthenticationAttempt => {
            tr.choose("Попытка аутентификации", "Authentication attempt")
        }
        EventType::AuthenticationFailure => {
            tr.choose("Ошибка аутентификации", "Authentication failure")
        }
        EventType::AuthenticationSuccess => {
            tr.choose("Успешная аутентификация", "Authentication success")
        }
        EventType::SessionOpened => tr.choose("Сессия открыта", "Session opened"),
        EventType::SessionClosed => tr.choose("Сессия закрыта", "Session closed"),
        EventType::UsbAuthenticationSuccess => {
            tr.choose("Успешная USB-аутентификация", "USB authentication success")
        }
        EventType::UsbAuthenticationFailure => {
            tr.choose("Ошибка USB-аутентификации", "USB authentication failure")
        }
        EventType::PolicyPlanCreated => tr.choose("План policy создан", "Policy plan created"),
        EventType::PolicyApplied => tr.choose("Policy применена", "Policy applied"),
        EventType::PolicyApplyFailed => {
            tr.choose("Ошибка применения policy", "Policy apply failed")
        }
        EventType::PolicyRolledBack => tr.choose("Policy восстановлена", "Policy rolled back"),
        _ => tr.choose("Неизвестно", "Unknown"),
    }
}

fn result_name(result: EventResult, tr: Translator) -> &'static str {
    match result {
        EventResult::Success => tr.choose("Успех", "Success"),
        EventResult::Failure => tr.choose("Ошибка", "Failure"),
        EventResult::Unknown => tr.choose("Неизвестно", "Unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn follow_defaults_and_since_conflict() {
        let tr = Translator::new(pam_manager::locale::Language::English);
        let opts = parse(&["--follow".into(), "--json".into()], tr).unwrap();
        assert!(opts.follow);
        assert_eq!(opts.follow_limit, None);
        let opts = parse(&["--follow".into(), "--limit".into(), "3".into()], tr).unwrap();
        assert_eq!(opts.follow_limit, Some(3));
        assert!(parse(&["--follow".into(), "--since".into(), "now".into()], tr).is_err());
    }
    use pam_manager::locale::Language;
    #[test]
    fn parses_event_filters_and_json() {
        let args: Vec<_> = [
            "--user",
            "pamtest",
            "--service=sshd",
            "--limit",
            "2",
            "--since",
            "-1h",
            "--failed",
            "--json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let options = parse(&args, Translator::new(Language::English)).unwrap();
        assert_eq!(options.filter.username.as_deref(), Some("pamtest"));
        assert_eq!(options.filter.service.as_deref(), Some("sshd"));
        assert_eq!(options.filter.limit, 2);
        assert_eq!(options.filter.result, Some(EventResult::Failure));
        assert!(options.json);
    }
    #[test]
    fn invalid_limits_conflicts_and_missing_values_are_errors() {
        for args in [
            vec!["--limit", "0"],
            vec!["--limit", "1001"],
            vec!["--limit", "invalid"],
            vec!["--user"],
            vec!["--failed", "--success"],
            vec!["--json=x"],
        ] {
            assert!(parse(
                &args.into_iter().map(String::from).collect::<Vec<_>>(),
                Translator::new(Language::Russian)
            )
            .is_err());
        }
    }
    #[test]
    fn permission_messages_and_event_names_are_bilingual() {
        for language in [Language::Russian, Language::English] {
            let tr = Translator::new(language);
            assert!(!source_error(SourceError::PermissionDenied, tr).is_empty());
            assert!(!warning_message(&EventWarning::PartialAccess, tr).is_empty());
            assert!(!event_name(EventType::Unknown, tr).is_empty());
        }
    }
}
