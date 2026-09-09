use crate::model::Distribution;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceId {
    LinuxPamConfiguration,
    LinuxPamModules,
    SystemdPamSystemd,
    SystemdPamSystemdHome,
    UtilLinuxLogin,
    UtilLinuxSu,
    UtilLinuxLastlog2,
    Sddm,
    OpenSsh,
    Sudo,
    ShadowLoginDefs,
    ArchPambase,
    LinuxUsbSysfs,
    LinuxBlockSysfs,
    SystemdUdevadm,
    SystemdPersistentStorage,
    UtilLinuxBlkid,
    UtilLinuxMount,
    UsbIfClassCodes,
    UsbSpecification,
    FidoAuthenticator,
    NistPuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SourceRef {
    pub id: SourceId,
    pub title: &'static str,
    pub project: &'static str,
    pub url: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataScope {
    Generic,
    ArchSpecific,
    Unverified,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MetadataText {
    pub ru: &'static str,
    pub en: &'static str,
    pub source: Option<SourceId>,
    pub scope: MetadataScope,
}

impl MetadataText {
    const fn verified(
        ru: &'static str,
        en: &'static str,
        source: SourceId,
        scope: MetadataScope,
    ) -> Self {
        Self {
            ru,
            en,
            source: Some(source),
            scope,
        }
    }

    const fn unverified() -> Self {
        Self {
            ru: "Назначение не подтверждено доступным источником.",
            en: "Purpose was not verified from an authoritative source.",
            source: None,
            scope: MetadataScope::Unverified,
        }
    }
}

pub const SOURCES: &[SourceRef] = &[
    SourceRef {
        id: SourceId::LinuxPamConfiguration,
        title: "pam.conf(5) configuration syntax",
        project: "Linux-PAM",
        url: "https://github.com/linux-pam/linux-pam/blob/master/doc/man/pam.conf-syntax.xml",
    },
    SourceRef {
        id: SourceId::LinuxPamModules,
        title: "Linux-PAM module manuals",
        project: "Linux-PAM",
        url: "https://github.com/linux-pam/linux-pam/tree/master/modules",
    },
    SourceRef {
        id: SourceId::SystemdPamSystemd,
        title: "pam_systemd(8)",
        project: "systemd",
        url: "https://www.freedesktop.org/software/systemd/man/latest/pam_systemd.html",
    },
    SourceRef {
        id: SourceId::SystemdPamSystemdHome,
        title: "pam_systemd_home(8)",
        project: "systemd",
        url: "https://www.freedesktop.org/software/systemd/man/latest/pam_systemd_home.html",
    },
    SourceRef {
        id: SourceId::UtilLinuxLogin,
        title: "login PAM service selection",
        project: "util-linux",
        url: "https://github.com/util-linux/util-linux/blob/master/login-utils/login.c",
    },
    SourceRef {
        id: SourceId::UtilLinuxSu,
        title: "su and runuser PAM service selection",
        project: "util-linux",
        url: "https://github.com/util-linux/util-linux/blob/master/login-utils/su-common.c",
    },
    SourceRef {
        id: SourceId::UtilLinuxLastlog2,
        title: "pam_lastlog2",
        project: "util-linux",
        url: "https://github.com/util-linux/util-linux/tree/master/pam_lastlog2",
    },
    SourceRef {
        id: SourceId::Sddm,
        title: "SDDM PAM helper and service templates",
        project: "SDDM",
        url: "https://github.com/sddm/sddm/tree/develop/services",
    },
    SourceRef {
        id: SourceId::OpenSsh,
        title: "Portable OpenSSH PAM integration source",
        project: "OpenSSH",
        url: "https://github.com/openssh/openssh-portable/blob/master/auth-pam.c",
    },
    SourceRef {
        id: SourceId::Sudo,
        title: "sudo PAM defaults and installation documentation",
        project: "sudo",
        url: "https://github.com/sudo-project/sudo/blob/main/plugins/sudoers/defaults.c",
    },
    SourceRef {
        id: SourceId::ShadowLoginDefs,
        title: "login.defs(5)",
        project: "shadow",
        url: "https://man7.org/linux/man-pages/man5/login.defs.5.html",
    },
    SourceRef {
        id: SourceId::ArchPambase,
        title: "Arch Linux pambase package file list",
        project: "Arch Linux",
        url: "https://archlinux.org/packages/core/any/pambase/files/",
    },
    SourceRef {
        id: SourceId::LinuxUsbSysfs,
        title: "USB sysfs ABI",
        project: "Linux kernel",
        url: "https://www.kernel.org/doc/html/latest/admin-guide/abi-stable.html",
    },
    SourceRef {
        id: SourceId::LinuxBlockSysfs,
        title: "Block device sysfs ABI",
        project: "Linux kernel",
        url: "https://www.kernel.org/doc/html/latest/block/index.html",
    },
    SourceRef {
        id: SourceId::SystemdUdevadm,
        title: "udevadm(8)",
        project: "systemd",
        url: "https://www.freedesktop.org/software/systemd/man/latest/udevadm.html",
    },
    SourceRef {
        id: SourceId::SystemdPersistentStorage,
        title: "Persistent storage naming rules",
        project: "systemd",
        url: "https://github.com/systemd/systemd/blob/main/rules.d/60-persistent-storage.rules.in",
    },
    SourceRef {
        id: SourceId::UtilLinuxBlkid,
        title: "blkid(8)",
        project: "util-linux",
        url: "https://man7.org/linux/man-pages/man8/blkid.8.html",
    },
    SourceRef {
        id: SourceId::UtilLinuxMount,
        title: "mount(8) device identifiers",
        project: "util-linux",
        url: "https://man7.org/linux/man-pages/man8/mount.8.html",
    },
    SourceRef {
        id: SourceId::UsbIfClassCodes,
        title: "Defined USB class codes",
        project: "USB-IF",
        url: "https://usb.org/defined-class-codes",
    },
    SourceRef {
        id: SourceId::UsbSpecification,
        title: "USB specifications",
        project: "USB-IF",
        url: "https://www.usb.org/documents",
    },
    SourceRef {
        id: SourceId::FidoAuthenticator,
        title: "FIDO authenticator security requirements",
        project: "FIDO Alliance",
        url: "https://fidoalliance.org/specifications/",
    },
    SourceRef {
        id: SourceId::NistPuf,
        title: "Framework for evaluation of physical unclonable functions",
        project: "NIST",
        url: "https://csrc.nist.gov/csrc/media/events/workshop-on-cryptography-for-emerging-technologies/documents/abstracts/maiti_ceta_workshop_abstract_abhranil_maiti.pdf",
    },
];

pub fn usb_class_name(class: u8) -> Option<MetadataText> {
    use MetadataScope::Generic;
    let (ru, en) = match class {
        0x01 => ("Аудио", "Audio"),
        0x02 => ("Связь и управление CDC", "Communications and CDC control"),
        0x03 => ("Устройство ввода HID", "HID input device"),
        0x06 => ("Изображения", "Image"),
        0x07 => ("Принтер", "Printer"),
        0x08 => ("Накопитель", "Mass Storage"),
        0x09 => ("USB-концентратор", "USB hub"),
        0x0a => ("Данные CDC", "CDC data"),
        0x0b => ("Смарт-карта", "Smart Card"),
        0x0e => ("Видео", "Video"),
        0xe0 => ("Беспроводной контроллер", "Wireless controller"),
        0xef => ("Составное устройство", "Miscellaneous device"),
        0xfe => ("Прикладной класс", "Application-specific"),
        0xff => ("Класс производителя", "Vendor-specific"),
        _ => return None,
    };
    Some(MetadataText::verified(
        ru,
        en,
        SourceId::UsbIfClassCodes,
        Generic,
    ))
}

pub fn source(id: SourceId) -> &'static SourceRef {
    SOURCES
        .iter()
        .find(|source| source.id == id)
        .expect("every metadata SourceId must exist in SOURCES")
}

pub fn module_description(name: &str) -> MetadataText {
    use MetadataScope::Generic;
    use SourceId::{LinuxPamModules as Pam, SystemdPamSystemd, SystemdPamSystemdHome};
    match name {
        "pam_unix.so" => MetadataText::verified(
            "Проверяет локальные учётные записи через системную базу паролей.",
            "Checks local accounts through the system password database.",
            Pam,
            Generic,
        ),
        "pam_faillock.so" => MetadataText::verified(
            "Учитывает неудачные попытки аутентификации и может временно блокировать учётную запись.",
            "Tracks failed authentication attempts and can temporarily lock an account.",
            Pam,
            Generic,
        ),
        "pam_env.so" => MetadataText::verified(
            "Устанавливает переменные окружения для PAM-сеанса.",
            "Sets environment variables for a PAM session.",
            Pam,
            Generic,
        ),
        "pam_access.so" => MetadataText::verified(
            "Применяет правила управления доступом из access.conf.",
            "Applies access-control rules from access.conf.",
            Pam,
            Generic,
        ),
        "pam_limits.so" => MetadataText::verified(
            "Применяет ограничения ресурсов при открытии сеанса.",
            "Applies resource limits when a session is opened.",
            Pam,
            Generic,
        ),
        "pam_systemd.so" => MetadataText::verified(
            "Регистрирует пользовательские сеансы в systemd-logind.",
            "Registers user sessions with systemd-logind.",
            SystemdPamSystemd,
            Generic,
        ),
        "pam_systemd_home.so" => MetadataText::verified(
            "Обслуживает аутентификацию и сеансы учётных записей systemd-homed.",
            "Handles authentication and sessions for systemd-homed accounts.",
            SystemdPamSystemdHome,
            Generic,
        ),
        "pam_nologin.so" => MetadataText::verified(
            "Ограничивает вход, когда система находится в режиме nologin.",
            "Restricts login while the system is in nologin mode.",
            Pam,
            Generic,
        ),
        "pam_rootok.so" => MetadataText::verified(
            "Возвращает успех, если реальный UID вызывающего процесса равен 0.",
            "Returns success when the calling process has real UID 0.",
            Pam,
            Generic,
        ),
        "pam_permit.so" => MetadataText::verified(
            "Безусловно возвращает успех.",
            "Unconditionally returns success.",
            Pam,
            Generic,
        ),
        "pam_deny.so" => MetadataText::verified(
            "Безусловно возвращает отказ.",
            "Unconditionally returns failure.",
            Pam,
            Generic,
        ),
        "pam_succeed_if.so" => MetadataText::verified(
            "Проверяет условия, основанные на свойствах учётной записи.",
            "Tests conditions based on account properties.",
            Pam,
            Generic,
        ),
        "pam_shells.so" => MetadataText::verified(
            "Проверяет наличие shell пользователя в /etc/shells.",
            "Checks whether the user's shell is listed in /etc/shells.",
            Pam,
            Generic,
        ),
        "pam_wheel.so" => MetadataText::verified(
            "Проверяет членство пользователя в заданной группе, по умолчанию wheel.",
            "Checks membership in a configured group, wheel by default.",
            Pam,
            Generic,
        ),
        "pam_time.so" => MetadataText::verified(
            "Применяет правила доступа по времени.",
            "Applies time-based access rules.",
            Pam,
            Generic,
        ),
        "pam_mkhomedir.so" => MetadataText::verified(
            "Создаёт отсутствующий домашний каталог при открытии сеанса.",
            "Creates a missing home directory when a session is opened.",
            Pam,
            Generic,
        ),
        "pam_namespace.so" => MetadataText::verified(
            "Настраивает отдельные mount namespaces для PAM-сеанса.",
            "Sets up separate mount namespaces for a PAM session.",
            Pam,
            Generic,
        ),
        "pam_keyinit.so" => MetadataText::verified(
            "Инициализирует kernel keyring для сеанса.",
            "Initializes a kernel keyring for the session.",
            Pam,
            Generic,
        ),
        "pam_loginuid.so" => MetadataText::verified(
            "Устанавливает audit login UID процесса.",
            "Sets the process audit login UID.",
            Pam,
            Generic,
        ),
        "pam_lastlog2.so" => MetadataText::verified(
            "Записывает и показывает сведения о предыдущем входе через lastlog2.",
            "Records and displays previous-login information through lastlog2.",
            SourceId::UtilLinuxLastlog2,
            Generic,
        ),
        "pam_phone.so" | "pam_device.so" => MetadataText::unverified(),
        _ => MetadataText::unverified(),
    }
}

pub fn module_configuration_references(name: &str) -> &'static [&'static str] {
    match name {
        "pam_access.so" => &["/etc/security/access.conf"],
        "pam_env.so" => &["/etc/security/pam_env.conf"],
        "pam_limits.so" => &["/etc/security/limits.conf"],
        "pam_time.so" => &["/etc/security/time.conf"],
        "pam_namespace.so" => &["/etc/security/namespace.conf"],
        "pam_faillock.so" => &["/etc/security/faillock.conf"],
        _ => &[],
    }
}

pub fn service_description(name: &str, distribution: Distribution) -> MetadataText {
    use MetadataScope::{ArchSpecific, Generic};
    use SourceId::*;
    match name {
        "login" => MetadataText::verified(
            "Конфигурация, которую util-linux login выбирает в локальном режиме.",
            "Configuration selected by util-linux login in local mode.",
            UtilLinuxLogin,
            Generic,
        ),
        "remote" => MetadataText::verified(
            "PAM-конфигурация, которую util-linux login выбирает в режиме удалённого хоста (-h).",
            "PAM configuration selected by util-linux login in remote-host mode (-h).",
            UtilLinuxLogin,
            Generic,
        ),
        "su" => MetadataText::verified(
            "PAM-конфигурация util-linux su.",
            "PAM configuration selected by util-linux su.",
            UtilLinuxSu,
            Generic,
        ),
        "su-l" => MetadataText::verified(
            "PAM-конфигурация util-linux su при имитации login-shell.",
            "PAM configuration selected by util-linux su when simulating a login shell.",
            UtilLinuxSu,
            Generic,
        ),
        "runuser" => MetadataText::verified(
            "PAM-конфигурация util-linux runuser.",
            "PAM configuration selected by util-linux runuser.",
            UtilLinuxSu,
            Generic,
        ),
        "runuser-l" => MetadataText::verified(
            "PAM-конфигурация util-linux runuser при имитации login-shell.",
            "PAM configuration selected by util-linux runuser when simulating a login shell.",
            UtilLinuxSu,
            Generic,
        ),
        "sddm" => MetadataText::verified(
            "PAM-конфигурация обычного входа через SDDM.",
            "PAM configuration for a regular SDDM login.",
            Sddm,
            Generic,
        ),
        "sddm-autologin" => MetadataText::verified(
            "PAM-конфигурация автоматического входа SDDM.",
            "PAM configuration for SDDM automatic login.",
            Sddm,
            Generic,
        ),
        "sddm-greeter" => MetadataText::verified(
            "PAM-конфигурация сеанса SDDM greeter.",
            "PAM configuration for the SDDM greeter session.",
            Sddm,
            Generic,
        ),
        "sshd" => MetadataText::verified(
            "PAM-конфигурация OpenSSH server при включённой поддержке PAM.",
            "PAM configuration for the OpenSSH server when PAM support is enabled.",
            OpenSsh,
            Generic,
        ),
        "sudo" => MetadataText::verified(
            "PAM-конфигурация, которую sudo использует по умолчанию.",
            "PAM configuration selected by sudo by default.",
            Sudo,
            Generic,
        ),
        "other" => MetadataText::verified(
            "Резервные правила Linux-PAM для имени сервиса без собственной конфигурации.",
            "Linux-PAM fallback rules for a service name without its own configuration.",
            LinuxPamConfiguration,
            Generic,
        ),
        "system-auth"
        | "system-login"
        | "system-local-login"
        | "system-remote-login"
        | "system-services"
            if distribution == Distribution::Arch =>
        {
            MetadataText::verified(
                "Файл PAM-конфигурации, поставляемый пакетом Arch Linux pambase.",
                "PAM configuration file supplied by the Arch Linux pambase package.",
                ArchPambase,
                ArchSpecific,
            )
        }
        _ => MetadataText::unverified(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        module_description, service_description, source, usb_class_name, MetadataScope, SourceId,
        SOURCES,
    };
    use crate::model::Distribution;

    #[test]
    fn every_verified_description_has_a_resolvable_source_and_two_languages() {
        let modules = [
            "pam_unix.so",
            "pam_faillock.so",
            "pam_env.so",
            "pam_access.so",
            "pam_limits.so",
            "pam_systemd.so",
            "pam_systemd_home.so",
            "pam_nologin.so",
            "pam_rootok.so",
            "pam_permit.so",
            "pam_deny.so",
            "pam_succeed_if.so",
            "pam_shells.so",
            "pam_wheel.so",
            "pam_time.so",
            "pam_mkhomedir.so",
            "pam_namespace.so",
            "pam_keyinit.so",
            "pam_loginuid.so",
            "pam_lastlog2.so",
            "pam_phone.so",
            "unknown.so",
        ];
        let services = [
            "login",
            "remote",
            "su",
            "su-l",
            "runuser",
            "runuser-l",
            "sddm",
            "sddm-autologin",
            "sddm-greeter",
            "sshd",
            "sudo",
            "other",
            "system-auth",
            "unknown",
        ];
        for metadata in modules.into_iter().map(module_description).chain(
            services
                .into_iter()
                .map(|name| service_description(name, Distribution::Arch)),
        ) {
            assert!(!metadata.ru.is_empty());
            assert!(!metadata.en.is_empty());
            match metadata.source {
                Some(id) => assert_eq!(source(id).id, id),
                None => assert_eq!(metadata.scope, MetadataScope::Unverified),
            }
        }
        assert!(!SOURCES.is_empty());
    }

    #[test]
    fn unknown_and_project_metadata_is_explicitly_unverified() {
        for name in ["unknown.so", "pam_phone.so", "pam_device.so"] {
            let metadata = module_description(name);
            assert_eq!(metadata.scope, MetadataScope::Unverified);
            assert!(metadata.source.is_none());
        }
        let metadata = service_description("made-up-service", Distribution::Unknown);
        assert_eq!(metadata.scope, MetadataScope::Unverified);
        assert!(metadata.source.is_none());
    }

    #[test]
    fn arch_stack_metadata_is_platform_aware() {
        assert_eq!(
            service_description("system-auth", Distribution::Arch).scope,
            MetadataScope::ArchSpecific
        );
        assert_eq!(
            service_description("system-auth", Distribution::Debian).scope,
            MetadataScope::Unverified
        );
    }

    #[test]
    fn device_metadata_sources_resolve_and_usb_class_text_is_bilingual() {
        for id in [
            SourceId::LinuxUsbSysfs,
            SourceId::LinuxBlockSysfs,
            SourceId::SystemdUdevadm,
            SourceId::SystemdPersistentStorage,
            SourceId::UtilLinuxBlkid,
            SourceId::UtilLinuxMount,
            SourceId::UsbIfClassCodes,
            SourceId::UsbSpecification,
            SourceId::FidoAuthenticator,
            SourceId::NistPuf,
        ] {
            assert_eq!(source(id).id, id);
        }
        for class in [0x01, 0x03, 0x08, 0x0b, 0xff] {
            let metadata = usb_class_name(class).unwrap();
            assert!(!metadata.ru.is_empty());
            assert!(!metadata.en.is_empty());
            assert_eq!(metadata.source, Some(SourceId::UsbIfClassCodes));
        }
        assert!(usb_class_name(0x42).is_none());
    }
}
