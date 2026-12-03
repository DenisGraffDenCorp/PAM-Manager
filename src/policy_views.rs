use pam_manager::locale::Translator;
use pam_manager::policy::{
    engine::{Engine, Failpoint},
    ChangePlan,
};
use std::path::PathBuf;
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PamCommand {
    Plan(PathBuf, bool),
    Apply(PathBuf, String, String, Failpoint),
    Transactions,
    Recovery,
    Rollback(String),
    Confirm(String),
    Expire(String),
    RecoverExpired,
    RecoverBoot,
    PackageGuard,
}
pub fn parse(args: &[String], tr: Translator) -> Result<PamCommand, String> {
    let err = || {
        tr.choose("Ожидается pam plan|apply --policy PATH [--json] [--expect-hash HASH --expect-plan HASH]; transactions; recovery; rollback ID","Expected pam plan|apply --policy PATH [--json] [--expect-hash HASH --expect-plan HASH]; transactions; recovery; rollback ID").to_string()
    };
    match args.first().map(String::as_str) {
        Some("confirm") if args.len() == 2 => Ok(PamCommand::Confirm(args[1].clone())),
        Some("expire") if args.len() == 2 => Ok(PamCommand::Expire(args[1].clone())),
        Some("recover-boot") if args.len() == 1 => Ok(PamCommand::RecoverBoot),
        Some("package-guard") if args.len() == 1 => Ok(PamCommand::PackageGuard),
        Some("recover-expired") if args.len() == 1 => Ok(PamCommand::RecoverExpired),
        Some("transactions") if args.len() == 1 => Ok(PamCommand::Transactions),
        Some("recovery") if args.len() == 1 => Ok(PamCommand::Recovery),
        Some("rollback") if args.len() == 2 => Ok(PamCommand::Rollback(args[1].clone())),
        Some("plan" | "apply") => {
            let mut path = None;
            let mut json = false;
            let mut expected = None;
            let mut expected_plan = None;
            let mut fp = Failpoint::None;
            let mut dry = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--policy" if path.is_none() => {
                        i += 1;
                        path = Some(PathBuf::from(args.get(i).ok_or_else(err)?));
                    }
                    "--expect-hash" if expected.is_none() => {
                        i += 1;
                        expected = Some(args.get(i).ok_or_else(err)?.clone());
                    }
                    "--expect-plan" if expected_plan.is_none() => {
                        i += 1;
                        expected_plan = Some(args.get(i).ok_or_else(err)?.clone());
                    }
                    "--json" if !json => json = true,
                    "--dry-run" if !dry => dry = true,
                    "--test-failpoint" if fp == Failpoint::None => {
                        if !cfg!(feature = "policy-test-hooks") {
                            return Err(tr
                                .choose("Test hooks отключены", "Test hooks are disabled")
                                .into());
                        }
                        i += 1;
                        fp = match args.get(i).map(String::as_str) {
                            Some("short-confirmation") => Failpoint::ShortConfirmation,
                            Some("post-check") => Failpoint::PostCheck,
                            Some("after-backup") => Failpoint::AfterBackup,
                            Some("after-rename") => Failpoint::AfterRename,
                            _ => return Err(err()),
                        };
                    }
                    _ => return Err(err()),
                }
                i += 1;
            }
            let p = path.ok_or_else(err)?;
            if args[0] == "plan" || dry {
                if fp != Failpoint::None {
                    return Err(err());
                }
                Ok(PamCommand::Plan(p, json))
            } else {
                if json {
                    return Err(err());
                }
                Ok(PamCommand::Apply(
                    p,
                    expected.ok_or_else(|| {
                        tr.choose(
                            "Для apply нужен --expect-hash из preview (или absent)",
                            "Apply requires --expect-hash from preview (or absent)",
                        )
                        .to_string()
                    })?,
                    expected_plan.ok_or_else(err)?,
                    fp,
                ))
            }
        }
        _ => Err(err()),
    }
}
pub(crate) fn preview(
    plan: &ChangePlan,
    json: bool,
    tr: Translator,
) -> Result<(), pam_manager::state::Error> {
    if json {
        let mut view = serde_json::to_value(plan)?;
        view["plan_hash"] = plan.fingerprint()?.into();
        println!("{}", serde_json::to_string_pretty(&view)?);
    } else {
        println!(
            "{}: {}\n{}: {}\nCurrent SHA256: {}\nPlanned SHA256: {}\nPlan SHA256: {}",
            tr.choose("Сервис", "Service"),
            plan.service().name(),
            tr.choose("Файл", "File"),
            plan.path(),
            plan.expected_hash(),
            plan.after_hash(),
            plan.fingerprint()?
        );
        println!(
            "{}:\n{}\n{}:\n{}",
            tr.choose("Текущее", "Current"),
            display_config(plan.current().unwrap_or("<absent>")),
            tr.choose("Желаемое", "Desired"),
            display_config(plan.desired())
        );
        for (lines, prefix) in [
            (plan.removed(), "-"),
            (plan.added(), "+"),
            (plan.preserved(), "="),
        ] {
            for line in lines {
                println!("{prefix} {}", display_config(line));
            }
        }
        if !plan.changes() {
            println!("NO CHANGES");
        }
    }
    Ok(())
}
fn display_config(text: &str) -> String {
    text.split('\n')
        .map(|line| {
            crate::operations_menu::terminal_text(
                &line.trim_end_matches('\r').replace('\t', "    "),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}
pub fn run(c: &PamCommand, tr: Translator) -> Result<(), String> {
    let action = || -> Result<(), pam_manager::state::Error> {
        let engine = Engine::default();
        match c {
            PamCommand::Plan(p, json) => {
                let (policy, b) = engine.policy(p)?;
                preview(&engine.plan(&policy, &b)?, *json, tr)?;
            }
            PamCommand::Apply(p, expected, expected_plan, fp) => {
                if rustix::process::geteuid().as_raw() != 0 {
                    return Err("already-root process required / требуется запуск от root".into());
                }
                let (policy, b) = engine.policy(p)?;
                let plan = engine.plan(&policy, &b)?;
                if plan.expected_hash() != expected || &plan.fingerprint()? != expected_plan {
                    return Err("preview hash mismatch / hash preview не совпадает".into());
                }
                if !plan.changes() {
                    println!("NO CHANGES");
                    return Ok(());
                }
                let transaction = if *fp == Failpoint::None {
                    engine.apply(&plan)?
                } else {
                    #[cfg(feature = "policy-test-hooks")]
                    {
                        engine.apply_test(&plan, *fp)?
                    }
                    #[cfg(not(feature = "policy-test-hooks"))]
                    {
                        return Err("test hooks disabled".into());
                    }
                };
                println!("{}", serde_json::to_string_pretty(&transaction)?);
            }
            PamCommand::Confirm(id) => {
                println!("{}", serde_json::to_string_pretty(&engine.confirm(id)?)?)
            }
            PamCommand::Expire(id) => {
                println!("{}", serde_json::to_string_pretty(&engine.expire(id)?)?)
            }
            PamCommand::RecoverBoot => engine.recover_boot()?,
            PamCommand::PackageGuard => engine.package_guard()?,
            PamCommand::RecoverExpired => println!(
                "{}",
                serde_json::to_string_pretty(&engine.recover_expired()?)?
            ),
            PamCommand::Transactions => {
                println!("{}", serde_json::to_string_pretty(&engine.transactions()?)?)
            }
            PamCommand::Recovery => println!(
                "{}",
                serde_json::to_string_pretty(&engine.recovery_status()?)?
            ),
            PamCommand::Rollback(id) => {
                println!("{}", serde_json::to_string_pretty(&engine.rollback(id)?)?)
            }
        }
        Ok(())
    };
    action().map_err(|e| {
        format!(
            "{}: {e}",
            tr.choose("Операция policy не выполнена", "Policy operation failed")
        )
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use pam_manager::locale::Language;
    fn parse_command(s: &str) -> Result<PamCommand, String> {
        parse(
            &s.split_whitespace().map(str::to_string).collect::<Vec<_>>(),
            Translator::new(Language::English),
        )
    }
    #[test]
    fn exact_cli_shapes() {
        assert!(matches!(
            parse_command("plan --policy /etc/pam-manager/test-policy.toml --json").unwrap(),
            PamCommand::Plan(_, true)
        ));
        assert!(matches!(
            parse_command("apply --policy /x --expect-hash absent --expect-plan hash").unwrap(),
            PamCommand::Apply(_, _, _, _)
        ));
        assert!(matches!(
            parse_command("apply --policy /x --dry-run").unwrap(),
            PamCommand::Plan(_, false)
        ));
    }
    #[test]
    fn unsafe_or_incomplete_cli_rejected() {
        for s in [
            "apply --file /etc/shadow",
            "apply --policy /x",
            "apply --policy /x --expect-hash hash",
            "rollback x --force",
            "transactions extra",
            "plan --policy /x --policy /y",
        ] {
            assert!(parse_command(s).is_err(), "{s}");
        }
    }
}
