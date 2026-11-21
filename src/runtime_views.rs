use pam_manager::locale::Translator;
use pam_manager::{monitor, notification, rules::RuleEngine, state::State};
use std::path::PathBuf;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeCommand {
    Validate(PathBuf),
    Monitor(Option<PathBuf>),
    Receive,
}
pub fn parse(args: &[String], tr: Translator) -> Result<RuntimeCommand, String> {
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["rules", "validate", path] => Ok(RuntimeCommand::Validate((*path).into())),
        ["monitor"] => Ok(RuntimeCommand::Monitor(None)),
        ["monitor", "--rules", path] if !path.is_empty() => {
            Ok(RuntimeCommand::Monitor(Some((*path).into())))
        }
        ["notify", "receive"] => Ok(RuntimeCommand::Receive),
        _ => Err(tr
            .choose(
                "Синтаксис: rules validate PATH | monitor [--rules PATH] | notify receive",
                "Syntax: rules validate PATH | monitor [--rules PATH] | notify receive",
            )
            .into()),
    }
}
pub fn run(command: &RuntimeCommand, tr: Translator) -> Result<(), String> {
    let result = (|| -> Result<(), pam_manager::state::Error> {
        match command {
            RuntimeCommand::Validate(path) => {
                let engine = RuleEngine::load(path)?;
                println!(
                    "{}: {}",
                    tr.choose("Правила проверены", "Rules validated"),
                    engine.rules.len()
                );
            }
            RuntimeCommand::Monitor(path) => {
                let path = match path {
                    Some(p) => p.clone(),
                    None => RuleEngine::default_path()?,
                };
                let engine = RuleEngine::load(&path)?;
                monitor_rules(&engine, tr)?;
            }
            RuntimeCommand::Receive => {
                let state = State::from_environment()?;
                notification::receive(std::io::stdin().lock(), &state)?;
                // Machine protocol acknowledgement only after a durable write.
                println!("received");
            }
        }
        Ok(())
    })();
    result.map_err(|e| {
        format!(
            "{}: {}",
            tr.choose(
                "Обработка правил/уведомления не завершена",
                "Rules/notification operation failed"
            ),
            localized_detail(&e.to_string(), tr)
        )
    })
}

pub(crate) fn monitor_rules(
    engine: &RuleEngine,
    tr: Translator,
) -> Result<(), pam_manager::state::Error> {
    monitor::run(engine, |diagnostic| {
        let message = match diagnostic {
                        monitor::Diagnostic::Ready => tr.choose("монитор готов", "monitor ready"),
                        monitor::Diagnostic::InvalidCursor => tr.choose("cursor повреждён; чтение с самой старой сохранённой записи; возможны повторы и пробелы после удаления journal", "invalid cursor state; resuming from oldest retained entry; duplicates and retention gaps are possible"),
                        monitor::Diagnostic::StaleCursor => tr.choose("cursor удалён из journal; чтение с самой старой сохранённой записи; возможны повторы и пробелы", "journal cursor is stale after rotation/vacuum; resuming from oldest retained entry; duplicates and a retention gap are possible"),
                        monitor::Diagnostic::MalformedRecord => tr.choose("повреждённое событие пропущено", "journal record malformed; skipped normalized event"),
                    };
        eprintln!("{}: {message}", tr.choose("Монитор", "Monitor"))
    })
}

fn localized_detail(message: &str, tr: Translator) -> String {
    // Config field/type names remain stable machine identifiers in both locales.
    let phrases = [
        ("action failed; cursor not acknowledged", "действие не выполнено; cursor не подтверждён"),
        ("SSH action failed; receiver delivery is unconfirmed (check target/key/host key/receiver)", "ошибка SSH; доставка не подтверждена (проверьте target/key/host key/receiver)"),
        ("SSH receiver acknowledgement is missing; delivery is unconfirmed", "подтверждение receiver отсутствует; доставка не подтверждена"),
        ("another process holds the state lock", "файл состояния заблокирован другим процессом"),
        ("duplicate id", "повторяющийся id"),
        ("missing target", "target отсутствует"),
        ("process timed out", "время ожидания процесса истекло"),
        ("journal access is partial; monitor/follow requires full journal read permission", "доступ к journal ограничен; monitor/follow требует полного права чтения"),
        ("state directory must belong to current user with mode 0700", "каталог состояния должен принадлежать текущему пользователю и иметь mode 0700"),
        ("state file must be private, regular, owned, and have one link", "файл состояния должен быть приватным, обычным, принадлежать пользователю и иметь одну ссылку"),
        ("path traversal is forbidden", "переход .. в пути запрещён"),
        ("notification log has an incomplete tail; repair it before receiving more records", "в журнале уведомлений незавершённая запись; исправьте её до получения новых уведомлений"),
    ];
    let mut result = message.to_owned();
    for (en, ru) in phrases {
        result = result.replace(en, tr.choose(ru, en));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use pam_manager::locale::Language;
    #[test]
    fn runtime_commands_are_distinct_and_reject_extra_arguments() {
        let tr = Translator::new(Language::English);
        assert_eq!(
            parse(&["monitor".into()], tr).unwrap(),
            RuntimeCommand::Monitor(None)
        );
        assert_eq!(
            parse(&["notify".into(), "receive".into()], tr).unwrap(),
            RuntimeCommand::Receive
        );
        assert!(parse(
            &[
                "notify".into(),
                "receive".into(),
                "arbitrary-command".into()
            ],
            tr
        )
        .is_err());
    }
    #[test]
    fn action_delivery_diagnostics_are_bilingual() {
        let message = "action failed; cursor not acknowledged: process timed out";
        assert!(
            localized_detail(message, Translator::new(Language::Russian))
                .contains("cursor не подтверждён")
        );
        assert_eq!(
            localized_detail(message, Translator::new(Language::English)),
            message
        );
    }
}
