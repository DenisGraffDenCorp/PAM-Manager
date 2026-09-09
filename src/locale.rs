use crate::metadata::MetadataText;
use crate::model::{
    AdditionalFileKind, FindingSeverity, ModuleFinding, ModuleOrigin, ModuleState, UserCategory,
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Language {
    #[default]
    Russian,
    English,
}

impl Language {
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "ru" | "russian" => Some(Self::Russian),
            "en" | "english" => Some(Self::English),
            _ => None,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Russian => "ru",
            Self::English => "en",
        }
    }
}

#[derive(Clone, Copy)]
pub struct Translator {
    language: Language,
}

#[derive(Clone, Copy)]
pub enum Message {
    Error,
    Reason,
    InvalidLanguage,
    UnexpectedArgument,
    MissingValue,
    Choose,
    InvalidChoice,
    PressEnter,
    BackPrompt,
    UserPrompt,
    ModulePrompt,
    ServicePrompt,
    PreferenceNotSaved,
    StatusTitle,
    Users,
    LocalAccounts,
    Pam,
    ModulesFound,
    ServiceConfigurations,
    ProjectModules,
    Findings,
    NoFindings,
    User,
    Category,
    PrimaryGroup,
    Shell,
    Home,
    Groups,
    UidRanges,
    ListedInShells,
    Yes,
    No,
    Unknown,
    Module,
    Origin,
    State,
    ReferencedIn,
    Path,
    PackageOwner,
    NoPackageOwner,
    Meaning,
    DirectReferences,
    Purpose,
    DescriptionSource,
    ConfigurationReferences,
    ModuleFindings,
    Service,
    Source,
    Important,
    DirectIncludes,
    DirectIncludesCaveat,
    NoDirectIncludes,
    Control,
    Options,
    Type,
    NoEntries,
    ServiceFindings,
    ParseIssues,
    AdditionalFiles,
    File,
    Classification,
    AdditionalCaveat,
    None,
    NotFound,
    NotApplicable,
    Unavailable,
    InstalledSummary,
}

impl Translator {
    pub fn new(language: Language) -> Self {
        Self { language }
    }

    pub fn language(self) -> Language {
        self.language
    }

    pub fn choose(self, ru: &'static str, en: &'static str) -> &'static str {
        match self.language {
            Language::Russian => ru,
            Language::English => en,
        }
    }

    pub fn text(self, message: Message) -> &'static str {
        use Message::*;
        match message {
            Error => self.choose("Ошибка", "Error"),
            Reason => self.choose("Причина", "Reason"),
            InvalidLanguage => self.choose("неизвестный язык", "unknown language"),
            UnexpectedArgument => self.choose("неожиданный аргумент", "unexpected argument"),
            MissingValue => self.choose("требуется значение", "requires a value"),
            Choose => self.choose("Выберите пункт: ", "Select: "),
            InvalidChoice => self.choose("Выберите доступный пункт.", "Choose an available item."),
            PressEnter => self.choose("Enter — назад: ", "Press Enter to go back: "),
            BackPrompt => self.choose("b — назад, 0 — выход: ", "b back, 0 exit: "),
            UserPrompt => self.choose(
                "Номер пользователя, b — назад, 0 — выход: ",
                "User number, b back, 0 exit: ",
            ),
            ModulePrompt => self.choose(
                "Номер модуля, b — назад, 0 — выход: ",
                "Module number, b back, 0 exit: ",
            ),
            ServicePrompt => self.choose(
                "Номер сервиса, b — назад, 0 — выход: ",
                "Service number, b back, 0 exit: ",
            ),
            PreferenceNotSaved => self.choose(
                "Язык изменён для текущего запуска, но настройку сохранить не удалось.",
                "Language changed for this run, but the preference could not be saved.",
            ),
            StatusTitle => self.choose("Статус PAM Manager", "PAM Manager status"),
            Users => self.choose("Пользователи", "Users"),
            LocalAccounts => self.choose("Локальные учётные записи", "Local accounts"),
            Pam => "PAM",
            ModulesFound => self.choose("Найденные модули", "Modules found"),
            ServiceConfigurations => {
                self.choose("Конфигурации PAM-сервисов", "PAM service configurations")
            }
            ProjectModules => self.choose("Модули проекта", "Project modules"),
            Findings => self.choose("Замечания", "Findings"),
            NoFindings => self.choose("Нет", "None"),
            User => self.choose("ПОЛЬЗОВАТЕЛЬ", "USER"),
            Category => self.choose("КАТЕГОРИЯ", "CATEGORY"),
            PrimaryGroup => self.choose("ОСНОВНАЯ ГРУППА", "PRIMARY GROUP"),
            Shell => "SHELL",
            Home => "HOME",
            Groups => self.choose("ГРУППЫ", "GROUPS"),
            UidRanges => self.choose("Диапазоны UID", "UID ranges"),
            ListedInShells => self.choose("В /etc/shells", "Listed in /etc/shells"),
            Yes => self.choose("да", "yes"),
            No => self.choose("нет", "no"),
            Unknown => self.choose("неизвестно", "unknown"),
            Module => self.choose("МОДУЛЬ", "MODULE"),
            Origin => self.choose("ПРОИСХОЖДЕНИЕ", "ORIGIN"),
            State => self.choose("СОСТОЯНИЕ", "STATE"),
            ReferencedIn => self.choose("УКАЗАН В", "REFERENCED IN"),
            Path => self.choose("Путь", "Path"),
            PackageOwner => self.choose("Пакет-владелец", "Package owner"),
            NoPackageOwner => self.choose("нет", "none"),
            Meaning => self.choose("Что означает", "What this means"),
            DirectReferences => {
                self.choose("Прямые ссылки в конфигурации", "Direct configuration references")
            }
            Purpose => self.choose("Назначение", "Purpose"),
            DescriptionSource => self.choose("Источник описания", "Description source"),
            ConfigurationReferences => {
                self.choose("Связанные файлы конфигурации", "Related configuration files")
            }
            ModuleFindings => self.choose("Замечания по модулям", "Module findings"),
            Service => self.choose("СЕРВИС", "SERVICE"),
            Source => self.choose("ИСТОЧНИК", "SOURCE"),
            Important => self.choose("ВАЖНОЕ", "IMPORTANT"),
            DirectIncludes => self.choose("Прямо включает", "Directly includes"),
            DirectIncludesCaveat => self.choose(
                "Показаны только прямые include/substack; анализатор не моделирует порядок выполнения PAM.",
                "Only direct include/substack relationships are shown; the analyzer does not model PAM execution order.",
            ),
            NoDirectIncludes => self.choose("Прямых include нет.", "No direct includes."),
            Control => "CONTROL",
            Options => self.choose("ПАРАМЕТРЫ", "OPTIONS"),
            Type => self.choose("ТИП", "TYPE"),
            NoEntries => self.choose("(нет строк)", "(no entries)"),
            ServiceFindings => self.choose("Замечания по сервису", "Service findings"),
            ParseIssues => self.choose("Ошибки разбора", "Parse issues"),
            AdditionalFiles => self.choose("Дополнительные файлы", "Additional files"),
            File => self.choose("ФАЙЛ", "FILE"),
            Classification => self.choose("ТИП", "TYPE"),
            AdditionalCaveat => self.choose(
                "Классификация основана только на имени файла; это не доказывает, что приложение никогда не выберет такое имя сервиса.",
                "Classification is based only on the filename; it does not prove that an application can never select that service name.",
            ),
            None => "—",
            NotFound => self.choose("не найден", "not found"),
            NotApplicable => self.choose("не применимо", "not applicable"),
            Unavailable => self.choose("недоступно", "unavailable"),
            InstalledSummary => self.choose("найдено", "found"),
        }
    }

    pub fn metadata(self, text: MetadataText) -> &'static str {
        self.choose(text.ru, text.en)
    }

    pub fn help(self) -> &'static str {
        self.choose(HELP_RU, HELP_EN)
    }

    pub fn menu(self) -> &'static str {
        self.choose(
            "PAM Manager v0.2\nАнализ Linux PAM и устройств — только чтение\n\n  1  Статус\n  2  Пользователи\n  3  PAM-модули\n  4  PAM-сервисы\n  5  Устройства\n  6  Язык\n  0  Выход\n",
            "PAM Manager v0.2\nRead-only Linux PAM and device analyzer\n\n  1  Status\n  2  Users\n  3  PAM modules\n  4  PAM services\n  5  Devices\n  6  Language\n  0  Exit\n",
        )
    }

    pub fn language_menu(self) -> &'static str {
        self.choose(
            "Язык\n\n  1  Русский\n  2  English\n  b  Назад",
            "Language\n\n  1  Русский\n  2  English\n  b  Back",
        )
    }

    pub fn users_preamble(self) -> &'static str {
        self.choose(
            "Пользователи\nЛокальные учётные записи из /etc/passwd.\nКатегория UID определяется диапазонами из /etc/login.defs и не показывает активность пользователя.",
            "Users\nLocal account entries from /etc/passwd.\nThe UID category comes from /etc/login.defs ranges and does not indicate user activity.",
        )
    }

    pub fn modules_preamble(self) -> &'static str {
        self.choose(
            "PAM-модули\nТаблица сопоставляет найденные динамические библиотеки с прямыми ссылками из PAM-конфигураций.\n\nСостояние: В конфигурации · Нет прямых ссылок · Недоступен\nПроисхождение: PAM Core · Пакетный · Custom / unmanaged · Неизвестно",
            "PAM modules\nThe table matches discovered shared libraries with direct references from PAM configurations.\n\nState: Referenced · Not referenced · Unavailable\nOrigin: PAM Core · Packaged · Custom / unmanaged · Unknown",
        )
    }

    pub fn services_preamble(self) -> &'static str {
        self.choose(
            "PAM-сервисы\nКаждый файл задаёт политику PAM для имени сервиса, которое выбирает приложение.\nСтроки include связывают конфигурации; список ниже не означает активность во время работы.",
            "PAM services\nEach file defines PAM policy for a service name selected by an application.\nInclude lines connect configurations; this list does not indicate runtime activity.",
        )
    }

    pub fn state(self, state: &ModuleState) -> &'static str {
        match (self.language, state) {
            (Language::Russian, ModuleState::Referenced) => "В конфигурации",
            (Language::Russian, ModuleState::NotReferenced) => "Нет прямых ссылок",
            (Language::Russian, ModuleState::Unavailable) => "Недоступен",
            (Language::Russian, ModuleState::Unknown) => "Неизвестно",
            (Language::English, ModuleState::Referenced) => "Referenced",
            (Language::English, ModuleState::NotReferenced) => "Not referenced",
            (Language::English, ModuleState::Unavailable) => "Unavailable",
            (Language::English, ModuleState::Unknown) => "Unknown",
        }
    }

    pub fn origin(self, origin: &ModuleOrigin) -> &'static str {
        match (self.language, origin) {
            (_, ModuleOrigin::PamCore) => "PAM Core",
            (Language::Russian, ModuleOrigin::Packaged) => "Пакетный",
            (Language::English, ModuleOrigin::Packaged) => "Packaged",
            (_, ModuleOrigin::CustomUnmanaged) => "Custom / unmanaged",
            (Language::Russian, ModuleOrigin::Unavailable) => "Недоступно",
            (Language::English, ModuleOrigin::Unavailable) => "Unavailable",
            (Language::Russian, ModuleOrigin::Unknown) => "Неизвестно",
            (Language::English, ModuleOrigin::Unknown) => "Unknown",
        }
    }

    pub fn category(self, category: UserCategory) -> &'static str {
        match (self.language, category) {
            (Language::Russian, UserCategory::Root) => "Root",
            (Language::English, UserCategory::Root) => "Root",
            (Language::Russian, UserCategory::RegularUidRange) => "Обычный UID-диапазон",
            (Language::English, UserCategory::RegularUidRange) => "Regular UID range",
            (Language::Russian, UserCategory::SystemUidRange) => "Системный UID-диапазон",
            (Language::English, UserCategory::SystemUidRange) => "System UID range",
            (Language::Russian, UserCategory::OutsideConfiguredRanges) => "Вне диапазонов",
            (Language::English, UserCategory::OutsideConfiguredRanges) => {
                "Outside configured ranges"
            }
        }
    }

    pub fn additional_kind(self, kind: AdditionalFileKind) -> &'static str {
        match (self.language, kind) {
            (Language::Russian, AdditionalFileKind::BackupLike) => "Похож на backup",
            (Language::English, AdditionalFileKind::BackupLike) => "Backup-like",
            (Language::Russian, AdditionalFileKind::PackageManagerArtifact) => {
                "Артефакт пакетного менеджера"
            }
            (Language::English, AdditionalFileKind::PackageManagerArtifact) => {
                "Package-manager artifact"
            }
            (Language::Russian, AdditionalFileKind::EditorArtifact) => "Артефакт редактора",
            (Language::English, AdditionalFileKind::EditorArtifact) => "Editor artifact",
        }
    }

    pub fn severity(self, severity: FindingSeverity) -> &'static str {
        match (self.language, severity) {
            (Language::Russian, FindingSeverity::Information) => "Информация",
            (Language::English, FindingSeverity::Information) => "Information",
            (Language::Russian, FindingSeverity::Review) => "Требует проверки",
            (Language::English, FindingSeverity::Review) => "Needs review",
            (Language::Russian, FindingSeverity::Error) => "Ошибка",
            (Language::English, FindingSeverity::Error) => "Error",
        }
    }

    pub fn finding(self, finding: &ModuleFinding) -> String {
        let base = match (self.language, finding.severity) {
            (Language::Russian, FindingSeverity::Information) => format!(
                "Необязательный модуль недоступен: {} указан в строке {} сервиса {}.",
                finding.module,
                finding.management_group_label(),
                finding.service
            ),
            (Language::English, FindingSeverity::Information) => format!(
                "Optional module unavailable: {} is referenced in an optional {} line in {}.",
                finding.module,
                finding.management_group_label(),
                finding.service
            ),
            (Language::Russian, FindingSeverity::Error) => format!(
                "{} недоступен: control {} в {} делает это серьёзной проблемой.",
                finding.module, finding.control, finding.service
            ),
            (Language::English, FindingSeverity::Error) => format!(
                "{} is unavailable: control {} in {} makes this a serious problem.",
                finding.module, finding.control, finding.service
            ),
            (Language::Russian, FindingSeverity::Review) => format!(
                "{} недоступен в {}; влияние зависит от control {}.",
                finding.module, finding.service, finding.control
            ),
            (Language::English, FindingSeverity::Review) => format!(
                "{} is unavailable in {}; impact depends on control {}.",
                finding.module, finding.service, finding.control
            ),
        };
        if finding.suppress_missing_log {
            format!(
                "{} {}",
                base,
                self.choose(
                    "Префикс «-» сообщает Linux-PAM не журналировать ошибку загрузки отсутствующего модуля.",
                    "The '-' prefix tells Linux-PAM not to log a load error for a missing module.",
                )
            )
        } else {
            base
        }
    }
}

trait FindingGroupLabel {
    fn management_group_label(&self) -> &'static str;
}

impl FindingGroupLabel for ModuleFinding {
    fn management_group_label(&self) -> &'static str {
        match self.management_group {
            crate::model::PamStackKind::Auth => "auth",
            crate::model::PamStackKind::Account => "account",
            crate::model::PamStackKind::Password => "password",
            crate::model::PamStackKind::Session => "session",
            crate::model::PamStackKind::Include => "include",
        }
    }
}

const HELP_RU: &str = "PAM Manager v0.2 — анализатор Linux PAM и устройств только для чтения

Использование: pam-manager [ПАРАМЕТРЫ] [КОМАНДА]

Команды:
  status                         Краткий статус
  users                          Все локальные записи из /etc/passwd
  modules [ФИЛЬТРЫ]              Все найденные и указанные PAM-модули
  module <ИМЯ>                   Подробности о модуле
  services [--filter ТЕКСТ]      Конфигурации PAM-сервисов
  service <ИМЯ>                  Подробности о конфигурации
  backups                        Дополнительные backup/package/editor файлы
  devices [--all]                Обнаруженные физические устройства
  device <ID> [--raw|--security] Подробности и оценка идентификаторов

Фильтры модулей:
  --custom  --referenced  --not-referenced
  --origin <pam-core|packaged|custom|unavailable|unknown>
  --filter ТЕКСТ

Общие параметры:
  --root ПУТЬ                    Альтернативное дерево файловой системы
  --lang <ru|en>                 Язык текущего запуска
  --no-color                     Отключить ANSI-цвета
  -h, --help                     Справка
  -V, --version                  Версия

Без команды открывается интерактивный интерфейс.";

const HELP_EN: &str = "PAM Manager v0.2 — read-only Linux PAM and device analyzer

Usage: pam-manager [OPTIONS] [COMMAND]

Commands:
  status                         Show concise status
  users                          List all local /etc/passwd entries
  modules [FILTERS]              List every found or referenced PAM module
  module <NAME>                  Show module details
  services [--filter TEXT]       List PAM service configurations
  service <NAME>                 Show configuration details
  backups                        List additional backup/package/editor files
  devices [--all]                List detected physical devices
  device <ID> [--raw|--security] Show details and identifier assessment

Module filters:
  --custom  --referenced  --not-referenced
  --origin <pam-core|packaged|custom|unavailable|unknown>
  --filter TEXT

Global options:
  --root PATH                    Read an alternative filesystem tree
  --lang <ru|en>                 Language for this invocation
  --no-color                     Disable ANSI colors
  -h, --help                     Show help
  -V, --version                  Show version

With no command, pam-manager opens the interactive interface.";

#[cfg(test)]
mod tests {
    use super::{Language, Translator};
    use crate::model::{FindingSeverity, ModuleFinding, ModuleState, PamStackKind};

    #[test]
    fn russian_is_default_and_states_are_translated() {
        assert_eq!(Language::default(), Language::Russian);
        assert_eq!(
            Translator::new(Language::Russian).state(&ModuleState::Referenced),
            "В конфигурации"
        );
        assert_eq!(
            Translator::new(Language::English).state(&ModuleState::Referenced),
            "Referenced"
        );
    }

    #[test]
    fn menu_headings_exist_in_both_languages() {
        let ru = Translator::new(Language::Russian).menu();
        let en = Translator::new(Language::English).menu();
        for heading in [
            "Статус",
            "Пользователи",
            "PAM-модули",
            "PAM-сервисы",
            "Устройства",
            "Язык",
            "Выход",
        ] {
            assert!(ru.contains(heading));
        }
        for heading in [
            "Status",
            "Users",
            "PAM modules",
            "PAM services",
            "Devices",
            "Language",
            "Exit",
        ] {
            assert!(en.contains(heading));
        }
    }

    #[test]
    fn optional_unavailable_finding_is_translated_without_runtime_claims() {
        let finding = ModuleFinding {
            severity: FindingSeverity::Information,
            module: "pam_example.so".into(),
            service: "login".into(),
            management_group: PamStackKind::Auth,
            control: "optional".into(),
            suppress_missing_log: true,
            line_number: 1,
        };
        assert!(Translator::new(Language::Russian)
            .finding(&finding)
            .contains("Необязательный модуль недоступен"));
        assert!(Translator::new(Language::English)
            .finding(&finding)
            .contains("Optional module unavailable"));
    }
}
