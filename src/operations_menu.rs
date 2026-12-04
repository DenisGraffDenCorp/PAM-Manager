use crate::{
    cli::{normalized_prompt, prompt, terminal_width, CliError},
    event_views, policy_views,
    render::{table, Color, Column},
    runtime_views,
    usb_views::{self, UsbCommand},
};
use pam_manager::{
    events::EventResult,
    locale::Translator,
    notification,
    policy::{
        engine::{Engine, TransactionState},
        AccountGate, Auth, Control, DesiredPolicy, GatePrimitive, LocalAccountMode, Primitive,
        Service,
    },
    rules::{Action, RuleEngine},
    state::{self, State},
};
use std::path::PathBuf;

pub(crate) struct Menu {
    pub tr: Translator,
    pub color: Color,
}

impl Menu {
    fn t(&self, ru: &'static str, en: &'static str) -> &'static str {
        self.tr.choose(ru, en)
    }

    fn choose(&self, title: &str, entries: &[&str]) -> Result<String, CliError> {
        println!("\n{title}\n{}", "─".repeat(terminal_width().min(40)));
        for (index, entry) in entries.iter().enumerate() {
            println!("  {}  {entry}", index + 1);
        }
        println!("  0  {}", self.t("Назад", "Back"));
        normalized_prompt(self.t("Выберите пункт: ", "Select: "), self.tr.language())
    }

    fn input(&self, label: &str) -> Result<Option<String>, CliError> {
        prompt(label, self.tr.language()).map(|value| (!value.is_empty()).then_some(value))
    }

    fn wait(&self) -> Result<(), CliError> {
        let _ = self.input(self.t("0 — назад: ", "0 — back: "))?;
        Ok(())
    }

    fn finish(&self, result: Result<(), String>) -> Result<(), CliError> {
        match result {
            Ok(()) => println!("{}", self.color.green(self.t("Готово.", "Done."))),
            Err(message) => println!(
                "{} {}",
                self.color.red(self.t("Ошибка:", "Error:")),
                terminal_text(&message)
            ),
        }
        self.wait()
    }

    fn confirm(&self, explanation: &str, word: &str) -> Result<bool, CliError> {
        println!("{}", self.color.yellow(explanation));
        let label = format!(
            "{} {word}: ",
            self.t("Для подтверждения введите", "To confirm, type")
        );
        let confirmed = self.input(&label)?.as_deref() == Some(word);
        if !confirmed {
            println!("{}", self.t("Действие отменено.", "Action canceled."));
        }
        Ok(confirmed)
    }

    fn root(&self) -> bool {
        if rustix::process::geteuid().is_root() {
            true
        } else {
            println!(
                "{}",
                self.color.yellow(self.t(
                    "Для операции нужны права root. Запустите sudo pam-manager.",
                    "This action requires root. Start sudo pam-manager.",
                ))
            );
            false
        }
    }

    pub fn activity(&self) -> Result<bool, CliError> {
        loop {
            let option = self.choose(
                self.t(
                    "Журнал, правила и уведомления",
                    "Events, rules and notifications",
                ),
                &[
                    self.t("Последние события", "Recent events"),
                    self.t("Неудачные попытки", "Failure events"),
                    self.t(
                        "Живой журнал (Ctrl+C — остановить)",
                        "Live events (Ctrl+C to stop)",
                    ),
                    self.t("Проверить и показать правила", "Validate and view rules"),
                    self.t("Запустить монитор правил", "Start rule monitor"),
                    self.t("SSH-уведомления", "SSH notifications"),
                    self.t("События с фильтрами", "Filter events"),
                ],
            )?;
            match option.as_str() {
                "1" | "2" | "3" => self.events(&option)?,
                "4" => {
                    let path = self.rules_path()?;
                    let result = path
                        .and_then(|path| RuleEngine::load(&path).map_err(|e| e.to_string()))
                        .map(|engine| self.show_rules(&engine));
                    self.finish(result)?;
                }
                "5" => self.start_monitor()?,
                "6" => self.notifications()?,
                "7" => self.events("7")?,
                "" | "b" => return Ok(false),
                "0" | "q" | "quit" => return Ok(true),
                _ => {}
            }
        }
    }

    fn events(&self, option: &str) -> Result<(), CliError> {
        let mut args = vec!["--limit=10".to_owned()];
        for (flag, label) in [
            (
                "--user",
                self.t("Пользователь (Enter — все): ", "User (Enter for all): "),
            ),
            (
                "--service",
                self.t("Сервис (Enter — все): ", "Service (Enter for all): "),
            ),
        ] {
            if option == "7" {
                if let Some(value) = self.input(label)? {
                    args.push(format!("{flag}={value}"));
                }
            }
        }
        let result = event_views::parse(&args, self.tr).and_then(|mut event_options| {
            if option == "2" {
                event_options.filter.result = Some(EventResult::Failure);
            }
            event_options.follow = option == "3";
            event_options.follow_limit = None;
            event_views::run(&event_options, self.tr, terminal_width())
        });
        self.finish(result)
    }

    fn rules_path(&self) -> Result<Result<PathBuf, String>, CliError> {
        Ok(
            match self.input(self.t(
                "Файл правил (Enter — по умолчанию): ",
                "Rules file (Enter for default): ",
            ))? {
                Some(path) => Ok(path.into()),
                None => RuleEngine::default_path().map_err(|error| error.to_string()),
            },
        )
    }

    fn show_rules(&self, engine: &RuleEngine) {
        if engine.rules.is_empty() {
            println!(
                "{}",
                self.t("Нет настроенных правил.", "No rules configured.")
            );
            return;
        }
        let rows = engine.rules.iter().map(|rule| {
            let filter = serde_json::json!({
                "user": rule.criteria.user, "service": rule.criteria.service,
                "event_type": rule.criteria.event_type, "result": rule.criteria.result, "remote_host": rule.criteria.remote_host
            });
            let criteria = filter.as_object().into_iter().flatten().filter(|(_,val)|!val.is_null()).map(|(key,val)|format!("{key}={val}")).collect::<Vec<_>>().join("\n");
            let actions = rule.actions.iter().map(|action| match action {
                Action::Console => self.t("Консоль", "Console").into(),
                Action::Ssh{target} => format!("SSH → {target}"),
            }).collect::<Vec<_>>().join("\n");
            vec![rule.id.clone(), if rule.enabled { self.t("Да","Yes") } else { self.t("Нет","No") }.into(), criteria,actions]
        }).collect::<Vec<_>>();
        let columns = [
            Column::required("ID"),
            Column::required(self.t("Вкл.", "Enabled")),
            Column::required(self.t("Фильтр", "Filter")),
            Column::required(self.t("Действия", "Actions")),
        ];
        println!("{}", table(&columns, &rows, terminal_width()));
    }

    fn start_monitor(&self) -> Result<(), CliError> {
        let path = match self.rules_path()? {
            Ok(path) => path,
            Err(error) => return self.finish(Err(error)),
        };
        let engine = match RuleEngine::load(&path) {
            Ok(engine) => engine,
            Err(error) => return self.finish(Err(error.to_string())),
        };
        self.show_rules(&engine);
        if self.confirm(self.t(
            "Монитор будет выполнять действия из этого файла, включая SSH-отправку. Ctrl+C остановит монитор.",
            "The monitor will execute actions from this file, including SSH deliveries. Ctrl+C stops it.",
        ),"START")? {
            self.finish(runtime_views::monitor_rules(&engine, self.tr).map_err(|e| e.to_string()))?;
        }
        Ok(())
    }

    fn notifications(&self) -> Result<(), CliError> {
        loop {
            match self
                .choose(
                    self.t("SSH-уведомления", "SSH notifications"),
                    &[
                        self.t(
                            "Показать настроенные получатели",
                            "Show configured destinations",
                        ),
                        self.t(
                            "Показать полученные уведомления",
                            "Show received notifications",
                        ),
                        self.t("Команда приёмника", "Receiver command"),
                    ],
                )?
                .as_str()
            {
                "1" => {
                    let path = self.rules_path()?;
                    self.finish(
                        path.and_then(|path| RuleEngine::load(&path).map_err(|e| e.to_string()))
                            .map(|engine| {
                                if engine.targets.is_empty() {
                                    println!(
                                        "{}",
                                        self.t("Нет SSH-получателей.", "No SSH destinations.")
                                    );
                                } else {
                                    let rows = engine
                                        .targets
                                        .iter()
                                        .map(|(id, target)| {
                                            vec![
                                                id.clone(),
                                                format!(
                                                    "{}@{}:{}",
                                                    target.user, target.host, target.port
                                                ),
                                                target.receiver_binary.clone(),
                                            ]
                                        })
                                        .collect::<Vec<_>>();
                                    let columns = [
                                        Column::required("ID"),
                                        Column::required(self.t("Получатель", "Destination")),
                                        Column::required(self.t("Команда", "Command")),
                                    ];
                                    println!("{}", table(&columns, &rows, terminal_width()));
                                }
                            }),
                    )?;
                }
                "2" => self.finish(self.show_inbox().map_err(|e| e.to_string()))?,
                "3" => {
                    println!("{}",self.t("Удалённое действие запускает эту команду от имени получателя и передаёт JSON через stdin.","The SSH action runs this command as the recipient and passes JSON on stdin."));
                    println!("  pam-manager notify receive");
                    self.wait()?;
                }
                "" | "0" | "b" | "q" | "quit" => return Ok(()),
                _ => {}
            }
        }
    }

    fn show_inbox(&self) -> Result<(), state::Error> {
        let path = state::user_path("XDG_STATE_HOME", ".local/state")?;
        let state = match State::open_existing(&path) {
            Ok(state) => Some(state),
            Err(error)
                if error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT) =>
            {
                None
            }
            Err(error) => return Err(error),
        };
        let rows = state
            .map(|s| notification::recent(&s))
            .transpose()?
            .unwrap_or_default()
            .into_iter()
            .map(|n| {
                vec![
                    n.event_timestamp
                        .map(|s| s.to_rfc3339())
                        .unwrap_or_default(),
                    n.rule_id,
                    n.username.unwrap_or_default(),
                    n.service.unwrap_or_default(),
                    format!("{:?}", n.result),
                ]
            })
            .collect::<Vec<_>>();
        if rows.is_empty() {
            println!(
                "{}",
                self.t("Нет полученных уведомлений.", "No received notifications.")
            );
        } else {
            let columns = [
                Column::optional(self.t("Время UTC", "UTC time")),
                Column::required(self.t("Правило", "Rule")),
                Column::required(self.t("Пользователь", "User")),
                Column::required(self.t("Сервис", "Service")),
                Column::required(self.t("Результат", "Result")),
            ];
            println!("{}", table(&columns, &rows, terminal_width()));
        }
        Ok(())
    }

    pub fn tokens(&self) -> Result<bool, CliError> {
        loop {
            let choice = self.choose(
                self.t("USB-токены [root]", "USB tokens [root]"),
                &[
                    self.t("Список токенов", "List tokens"),
                    self.t("Проверить токен", "Verify token"),
                    self.t("Зарегистрировать токен", "Enroll token"),
                    self.t("Отозвать токен", "Revoke token"),
                ],
            )?;
            if matches!(choice.as_str(), "2" | "3" | "4") && !self.root() {
                self.wait()?;
                continue;
            }
            match choice.as_str() {
                "1" => self.finish(usb_views::run(&UsbCommand::List, self.tr))?,
                "2" | "3" => {
                    let Some(path) = self.input(self.t(
                        "1/2 Точка монтирования USB (Enter — отмена): ",
                        "1/2 USB mount point (Enter to cancel): ",
                    ))?
                    else {
                        continue;
                    };
                    let Some(user) = self.input(self.t(
                        "2/2 Имя локального пользователя (Enter — отмена): ",
                        "2/2 Local username (Enter to cancel): ",
                    ))?
                    else {
                        continue;
                    };
                    if choice == "3" {
                        println!(
                            "{}  {} → {}",
                            self.t("Регистрация", "Enrollment"),
                            terminal_text(&path),
                            terminal_text(&user)
                        );
                    }
                    let action = if choice == "2" { "verify" } else { "enroll" };
                    let command = match usb_views::parse(
                        &[action.into(), "--path".into(), path, "--user".into(), user],
                        self.tr,
                    ) {
                        Ok(command) => command,
                        Err(error) => {
                            self.finish(Err(error))?;
                            continue;
                        }
                    };
                    if choice == "2"
                        || self.confirm(
                            self.t(
                                "Регистрация запишет данные токена на выбранный носитель.",
                                "Enrollment writes token data to the selected medium.",
                            ),
                            "ENROLL",
                        )?
                    {
                        self.finish(usb_views::run(&command, self.tr))?;
                    }
                }
                "4" => {
                    let Some(id) = self.input(self.t("ID токена: ", "Token ID: "))? else {
                        continue;
                    };
                    let command = usb_views::parse(&["revoke".into(), id], self.tr);
                    match command {
                        Err(error) => self.finish(Err(error))?,
                        Ok(command)
                            if self.confirm(
                                self.t(
                                    "Этот токен перестанет давать доступ.",
                                    "This token will no longer grant access.",
                                ),
                                "REVOKE",
                            )? =>
                        {
                            self.finish(usb_views::run(&command, self.tr))?
                        }
                        Ok(_) => {}
                    }
                }
                "" | "b" => return Ok(false),
                "0" | "q" | "quit" => return Ok(true),
                _ => {}
            }
        }
    }

    pub fn policy(&self) -> Result<bool, CliError> {
        loop {
            let choice = self.choose(
                self.t("Управление PAM Policy", "Manage PAM policy"),
                &[
                    self.t("Предпросмотр (только чтение)", "Preview (read-only)"),
                    self.t(
                        "Транзакции и состояние восстановления [root]",
                        "Transactions and recovery status [root]",
                    ),
                    self.t(
                        "Предпросмотр и применение [root]",
                        "Preview and apply [root]",
                    ),
                    self.t("Откат транзакции [root]", "Roll back transaction [root]"),
                    self.t(
                        "Подтвердить тестовую SSH-транзакцию [root]",
                        "Confirm SSH test transaction [root]",
                    ),
                ],
            )?;
            if matches!(choice.as_str(), "2" | "3" | "4" | "5") && !self.root() {
                self.wait()?;
                continue;
            }
            match choice.as_str() {
                "1" | "3" => self.preview_and_apply(choice == "3")?,
                "2" => self.finish(self.show_transactions().map_err(|e| e.to_string()))?,
                "4" | "5" => self.transaction_action(choice == "5")?,
                "" | "b" => return Ok(false),
                "0" | "q" | "quit" => return Ok(true),
                _ => {}
            }
        }
    }

    pub fn test_policy(&self) -> Result<(), CliError> {
        loop {
            match self
                .choose(
                    "pam-manager-test",
                    &[
                        self.t(
                            "Добавить или изменить USB-правило [предпросмотр]",
                            "Add or change the USB rule [preview]",
                        ),
                        self.t(
                            "Восстановить предыдущую версию [root]",
                            "Restore the previous version [root]",
                        ),
                    ],
                )?
                .as_str()
            {
                "1" => self.preview_test_rule()?,
                "2" if self.root() => self.restore_managed_stack(Service::Test)?,
                "2" => self.wait()?,
                "" | "0" | "b" | "q" | "quit" => return Ok(()),
                _ => {}
            }
        }
    }

    fn preview_test_rule(&self) -> Result<(), CliError> {
        let control = match self
            .choose(
                self.t("Управляющее правило", "Control rule"),
                &["required", "requisite"],
            )?
            .as_str()
        {
            "1" => Control::Required,
            "2" => Control::Requisite,
            _ => return Ok(()),
        };
        let quiet = match self
            .choose(
                self.t("Сообщение pam_exec об отказе", "pam_exec failure message"),
                &[
                    self.t("Показывать", "Show"),
                    self.t("Скрыть через quiet", "Hide with quiet"),
                ],
            )?
            .as_str()
        {
            "1" => false,
            "2" => true,
            _ => return Ok(()),
        };
        let Some(user) = self.input(self.t(
            "Пользователь с зарегистрированным виртуальным тестовым токеном (Enter — отмена): ",
            "User with an enrolled virtual test token (Enter to cancel): ",
        ))?
        else {
            return Ok(());
        };
        self.preview_managed_policy(DesiredPolicy {
            service: Service::Test,
            self_test_user: user,
            auth: vec![Auth {
                kind: Primitive::UsbAuth,
                control,
                quiet,
            }],
            account: Vec::new(),
            local_account: None,
        })
    }

    pub fn local_account_policy(&self) -> Result<(), CliError> {
        loop {
            match self
                .choose(
                    Service::LocalAccount.name(),
                    &[
                        self.t(
                            "Разрешить проверки локальных учётных записей",
                            "Enable local account checks",
                        ),
                        self.t(
                            "Приостановить проверки (отклонять все запросы)",
                            "Pause checks (deny all requests)",
                        ),
                        self.t(
                            "Откат или восстановление после сбоя [root]",
                            "Roll back or recover an interrupted change [root]",
                        ),
                    ],
                )?
                .as_str()
            {
                "1" => self.preview_managed_policy(DesiredPolicy::local_account(
                    LocalAccountMode::Enabled,
                ))?,
                "2" => self.preview_managed_policy(DesiredPolicy::local_account(
                    LocalAccountMode::Paused,
                ))?,
                "3" if self.root() => self.restore_managed_stack(Service::LocalAccount)?,
                "3" => self.wait()?,
                "" | "0" | "b" | "q" | "quit" => return Ok(()),
                _ => {}
            }
        }
    }

    pub fn ssh_policy(&self) -> Result<(), CliError> {
        loop {
            match self
                .choose(
                    self.t("Правила входа sshd", "sshd sign-in rules"),
                    &[
                        self.t("Настроить USB-защиту SSH", "Set up SSH USB protection"),
                        self.t(
                            "Подтвердить после проверки нового SSH-входа [root]",
                            "Confirm after testing a fresh SSH login [root]",
                        ),
                        self.t(
                            "Отключить правило и восстановить исходную конфигурацию [root]",
                            "Disable the rule and restore the original configuration [root]",
                        ),
                        self.t(
                            "Посмотреть текущую конфигурацию SSH",
                            "View current SSH configuration",
                        ),
                    ],
                )?
                .as_str()
            {
                "1" => self.configure_ssh_policy()?,
                "2" if self.root() => self.confirm_ssh_policy()?,
                "3" if self.root() => self.restore_managed_stack(Service::Sshd)?,
                "4" => {
                    let result = std::fs::read_to_string(Service::Sshd.path())
                        .map(|config| println!("{}", terminal_text(&config)))
                        .map_err(|error| error.to_string());
                    self.finish(result)?;
                }
                "2" | "3" => self.wait()?,
                "" | "0" | "b" | "q" | "quit" => return Ok(()),
                _ => {}
            }
        }
    }

    fn configure_ssh_policy(&self) -> Result<(), CliError> {
        let targets =
            if cfg!(feature = "system-package") {
                if !self.root() {
                    return self.wait();
                }
                match pam_manager::policy::ssh_package_targets() {
                Ok(targets) if !targets.is_empty() => targets,
                Ok(_) => return self.finish(Err(self.t(
                    "Нет подходящих локальных пользователей с зарегистрированным USB-токеном.",
                    "No eligible local users have an enrolled USB token.",
                ).into())),
                Err(error) => return self.finish(Err(error.to_string())),
            }
            } else {
                vec![("usbssh".into(), String::new())]
            };
        let labels: Vec<_> = targets
            .iter()
            .map(|(user, id)| {
                if id.is_empty() {
                    user.clone()
                } else {
                    format!("{user} (USB {})", &id[..8])
                }
            })
            .collect();
        let labels: Vec<_> = labels.iter().map(String::as_str).collect();
        let selected = self.choose(
            self.t(
                "Локальная учётная запись и USB-токен",
                "Local account and USB token",
            ),
            &labels,
        )?;
        let Some((user, id)) = selected
            .parse::<usize>()
            .ok()
            .and_then(|number| number.checked_sub(1))
            .and_then(|i| targets.get(i))
        else {
            return Ok(());
        };
        self.preview_managed_policy(DesiredPolicy {
            service: Service::Sshd,
            self_test_user: user.clone(),
            account: vec![AccountGate {
                kind: GatePrimitive::UsbGate,
                user: user.clone(),
                token_id: (!id.is_empty()).then(|| id.clone()),
            }],
            auth: Vec::new(),
            local_account: None,
        })
    }

    fn confirm_ssh_policy(&self) -> Result<(), CliError> {
        let engine = Engine::default();
        let transactions = match engine.transactions() {
            Ok(transactions) => transactions,
            Err(error) => return self.finish(Err(error.to_string())),
        };
        let Some(tx) = transactions.iter().rev().find(|tx| {
            tx.service == Service::Sshd && tx.state == TransactionState::PendingConfirmation
        }) else {
            return self.finish(Err(self
                .t(
                    "Правило не ожидает подтверждения.",
                    "No SSH rule is awaiting confirmation.",
                )
                .into()));
        };
        if self.confirm(self.t(
            "Подтвердите после проверки нового входа выбранного пользователя и независимого доступа через локальную консоль. Таймер будет снят.",
            "Confirm after checking a fresh login for the selected user and independent access from the local console. This cancels the rollback timer.",
        ), "CONFIRM")? {
            self.finish(engine.confirm(&tx.id).map(|_| ()).map_err(|error| error.to_string()))?;
        }
        Ok(())
    }

    fn preview_managed_policy(&self, policy: DesiredPolicy) -> Result<(), CliError> {
        let engine = Engine::default();
        let prepared = (|| -> Result<_, state::Error> {
            // Policy генерируется в памяти. Движок проверяет тот же план и
            // тот же снимок файла, которые показаны перед подтверждением.
            let source = toml::to_string(&policy)?;
            let plan = engine.plan(&policy, source.as_bytes())?;
            policy_views::preview(&plan, false, self.tr)?;
            Ok(plan)
        })();
        let plan = match prepared {
            Ok(plan) => plan,
            Err(error) => return self.finish(Err(error.to_string())),
        };
        if !plan.changes() || !self.root() {
            return self.wait();
        }
        let message = match policy.service {
            Service::Test => self.t("Изменится только pam-manager-test. Для применения нужен работающий виртуальный тестовый токен.",
                   "This changes pam-manager-test only. Applying requires a working virtual test token."),
            Service::LocalAccount => self.t("Изменится только pam-manager-local-account. Приложения, использующие этот сервис, сразу получат новый результат account.",
                   "This changes only pam-manager-local-account. Applications using it will immediately see the new account result."),
            Service::Sshd => self.t(
                "Правило для выбранного пользователя останется временным до подтверждения. Сохраните доступ к локальной консоли и проверьте новое SSH-подключение.",
                "The rule for the selected user is temporary until confirmed. Keep the local console available and check a fresh SSH connection.",
            ),
        };
        if self.confirm(message, "APPLY")? {
            self.finish(
                engine
                    .apply(&plan)
                    .map(|tx| {
                        if tx.state == TransactionState::PendingConfirmation {
                            println!("{}", self.t(
                                "Правило действует. Без подтверждения исходная конфигурация вернётся автоматически в течение двух минут.",
                                "The rule is active. Without confirmation the original configuration is restored automatically within two minutes.",
                            ));
                        } else {
                            println!("{} {}", self.t("Транзакция", "Transaction"), tx.id);
                        }
                    })
                    .map_err(|error| error.to_string()),
            )?;
        }
        Ok(())
    }

    fn restore_managed_stack(&self, service: Service) -> Result<(), CliError> {
        let engine = Engine::default();
        let current = match pam_manager::services::read_service_file(
            &pam_manager::paths::SystemRoot::real_system(),
            service.name(),
        ) {
            Ok(file) => Some(pam_manager::policy::hash(file.text.as_bytes())),
            Err(error) if error.io_error().kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return self.finish(Err(error.to_string())),
        };
        let transactions = match engine.transactions() {
            Ok(transactions) => transactions,
            Err(error) => return self.finish(Err(error.to_string())),
        };
        let attempts = || transactions.iter().rev().filter(|tx| tx.service == service);
        let interrupted = attempts().find(|tx| {
            matches!(
                tx.state,
                TransactionState::Planned
                    | TransactionState::BackedUp
                    | TransactionState::Applied
                    | TransactionState::Validated
                    | TransactionState::PendingConfirmation
                    | TransactionState::Failed
            )
        });
        let Some(tx) = interrupted.or_else(|| {
            attempts().find(|tx| {
                tx.state == TransactionState::Committed
                    && current.as_deref() == Some(tx.after_hash.as_str())
            })
        }) else {
            return self.finish(Err(self
                .t(
                    "Нет транзакции, которую можно восстановить из этого меню.",
                    "No transaction is available to restore from this menu.",
                )
                .into()));
        };
        println!("{}  {}", tx.path, tx.id);
        if service == Service::LocalAccount && tx.before.is_none() {
            println!("{}", self.t(
                "Если приложение уже использует сервис, отключите его там до удаления файла. При отсутствии файла PAM может выбрать стек other.",
                "Disable this service in the application before removing its file. PAM may select the other stack when the file is absent.",
            ));
        }
        if self.confirm(self.t(
            "Откат проверит текущий файл и резервную копию. Если файла до транзакции не было, он будет удалён.",
            "Rollback checks the current file and backup. If the file was absent before the transaction, it is removed.",
        ), "ROLLBACK")? {
            self.finish(engine.rollback(&tx.id).map(|_| ()).map_err(|error| error.to_string()))?;
        }
        Ok(())
    }

    fn preview_and_apply(&self, apply: bool) -> Result<(), CliError> {
        let Some(path) = self.input(self.t("Путь к TOML policy: ", "TOML policy path: "))?
        else {
            return Ok(());
        };
        let path = PathBuf::from(path);
        let engine = Engine::default();
        let prepared = (|| -> Result<_, state::Error> {
            let (policy, bytes) = engine.policy(&path)?;
            let plan = engine.plan(&policy, &bytes)?;
            policy_views::preview(&plan, false, self.tr)?;
            let expected = plan.expected_hash().to_owned();
            let fingerprint = plan.fingerprint()?;
            Ok((plan.changes(), expected, fingerprint))
        })();
        let (has_changes, expected, fingerprint) = match prepared {
            Ok(plan) => plan,
            Err(error) => return self.finish(Err(error.to_string())),
        };
        if apply && has_changes {
            if self.confirm(self.t(
                "Это действие изменит показанный файл PAM. Проверьте план и возможность восстановления доступа.",
                "This changes the PAM file shown above. Review the plan and verify recovery access.",
            ),"APPLY")? {
                self.finish(policy_views::run(&policy_views::PamCommand::Apply(path,expected,fingerprint,Default::default()),self.tr))?;
            }
        } else {
            self.wait()?;
        }
        Ok(())
    }

    fn show_transactions(&self) -> Result<(), state::Error> {
        let engine = Engine::default();
        let transactions = engine.transactions()?;
        if transactions.is_empty() {
            println!("{}", self.t("Транзакций пока нет.", "No transactions yet."));
            return Ok(());
        }
        let columns = [
            Column::required("ID"),
            Column::required(self.t("Сервис", "Service")),
            Column::required(self.t("Состояние", "State")),
        ];
        let rows = transactions
            .iter()
            .map(|tx| {
                vec![
                    tx.id.clone(),
                    tx.service.name().into(),
                    format!("{:?}", tx.state),
                ]
            })
            .collect::<Vec<_>>();
        println!("{}", table(&columns, &rows, terminal_width()));
        let recovery = engine.recovery_status()?;
        for (transaction, action) in recovery {
            println!("{}  {}", transaction.id, terminal_text(&action));
        }
        Ok(())
    }

    fn transaction_action(&self, confirm: bool) -> Result<(), CliError> {
        let Some(id) = self.input(self.t("ID транзакции: ", "Transaction ID: "))? else {
            return Ok(());
        };
        let tx = match Engine::default().transactions() {
            Ok(transactions) => transactions.into_iter().find(|tx| tx.id == id),
            Err(error) => return self.finish(Err(error.to_string())),
        };
        let Some(tx) = tx else {
            return self.finish(Err(self
                .t("Транзакция не найдена.", "Transaction not found.")
                .into()));
        };
        println!("{}  {}  {:?}", tx.id, tx.service.name(), tx.state);
        let (explanation, word, command) = if confirm {
            (self.t("Подтверждайте только после проверки входа и отдельного доступа для восстановления.","Confirm only after testing the login and separate recovery access."),"CONFIRM",policy_views::PamCommand::Confirm(id))
        } else {
            (self.t("Будет восстановлена резервная копия, если текущее состояние совпадает с транзакцией.","The backup will be restored if the current state matches this transaction."),"ROLLBACK",policy_views::PamCommand::Rollback(id))
        };
        if self.confirm(explanation, word)? {
            self.finish(policy_views::run(&command, self.tr))?;
        }
        Ok(())
    }
}

pub(crate) fn terminal_text(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '�' } else { c })
        .collect()
}
