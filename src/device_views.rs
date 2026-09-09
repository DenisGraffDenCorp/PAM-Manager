use crate::render::{table, Color, Column};
use pam_manager::device_model::*;
use pam_manager::device_security::assess_identity;
use pam_manager::locale::{Message, Translator};
use pam_manager::metadata::{source, usb_class_name as usb_class_metadata};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceViewMode {
    Normal,
    Security,
    Raw,
}

pub fn devices_view(
    inventory: &DeviceInventory,
    include_all: bool,
    numbered: bool,
    translator: Translator,
    width: usize,
) -> String {
    let mut devices = inventory.devices.iter().collect::<Vec<_>>();
    if include_all {
        devices.extend(inventory.hidden_supported_objects.iter());
    }
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required(translator.choose("ТИП", "TYPE")),
        Column::required_with_max(translator.choose("НАЗВАНИЕ", "NAME"), 42),
        Column::required(translator.choose("ШИНА", "BUS")),
        Column::required_with_max(translator.choose("ОС", "OS"), 34),
        Column::optional_with_max("ID", 24),
    ]);
    let rows = devices
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.extend([
                device_class(device.class, translator).into(),
                device.name.clone(),
                device_bus(device.bus, translator).into(),
                display_objects(device, translator),
                device.scan_id.clone(),
            ]);
            row
        })
        .collect::<Vec<_>>();
    let preamble = translator.choose(
        "Обнаруженные устройства\nПоказаны физические устройства, сопоставленные через поддерживаемые Linux interfaces.\nВиртуальные и служебные kernel objects скрыты; --all показывает поддерживаемые дополнительные объекты.",
        "Detected devices\nPhysical devices matched through supported Linux interfaces are shown.\nVirtual and service kernel objects are hidden; --all shows supported additional objects.",
    );
    format!(
        "{preamble}\n{}\n\n{}: sysfs; udevadm {}; blkid {}; lsusb {} ({}); bluetoothctl {} ({})",
        table(&columns, &rows, width),
        translator.choose("Источники", "Sources"),
        availability(inventory.capabilities.udevadm, translator),
        availability(inventory.capabilities.blkid, translator),
        availability(inventory.capabilities.lsusb, translator),
        translator.choose("диагностика", "diagnostic"),
        availability(inventory.capabilities.bluetoothctl, translator),
        translator.choose("не используется collector-ом", "not used by the collector"),
    )
}

pub fn device_detail(
    device: &DeviceInfo,
    mode: DeviceViewMode,
    translator: Translator,
    color: Color,
    width: usize,
) -> String {
    if mode == DeviceViewMode::Security {
        return security_view(device, translator, color, width, true);
    }
    let mut output = format!(
        "{}\n\n{}",
        device.name,
        translator.choose("Общее", "General")
    );
    detail_line(
        &mut output,
        translator.choose("Тип", "Type"),
        device_class(device.class, translator),
    );
    detail_line(&mut output, "ID", &device.scan_id);
    detail_line(
        &mut output,
        translator.choose("Шина", "Bus"),
        device_bus(device.bus, translator),
    );
    detail_line(
        &mut output,
        translator.choose("Путь sysfs", "Sysfs path"),
        &device.sysfs_path.display().to_string(),
    );
    detail_line(
        &mut output,
        translator.choose("Объекты ОС", "OS objects"),
        &display_objects(device, translator),
    );
    if let Some(usb) = &device.usb {
        output.push_str(&usb_view(usb, translator, width));
    }
    for block in &device.block_devices {
        output.push_str(&block_view(block, translator, width));
    }
    output.push_str(&format!(
        "\n\n{}",
        security_view(device, translator, color, width, false)
    ));
    output.push_str(&findings_view(device, translator, color));
    if mode == DeviceViewMode::Raw {
        output.push_str(&raw_view(device, translator));
    } else {
        output.push_str(translator.choose(
            "\n\nДополнительно\n  Используйте `device <ID> --raw` для whitelist sysfs и полных udev properties.",
            "\n\nAdvanced\n  Use `device <ID> --raw` for whitelisted sysfs and complete udev properties.",
        ));
    }
    output
}

fn usb_view(usb: &UsbDeviceInfo, translator: Translator, width: usize) -> String {
    let class = usb
        .device_class
        .map(|value| usb_class(value, translator))
        .unwrap_or_else(|| "—".into());
    let mut output = "\n\nUSB".to_owned();
    detail_line(
        &mut output,
        translator.choose("Топология", "Topology"),
        &usb.topology_path,
    );
    detail_line(
        &mut output,
        translator.choose("Родитель", "Parent"),
        &optional(&usb.parent_hub),
    );
    detail_line(
        &mut output,
        translator.choose("Шина / устройство", "Bus / device"),
        &format_optional_pair(usb.bus_number, usb.device_number),
    );
    detail_line(
        &mut output,
        "VID:PID",
        &format!("{}:{}", hex16(usb.vendor_id), hex16(usb.product_id)),
    );
    detail_line(
        &mut output,
        translator.choose("Производитель", "Manufacturer"),
        &optional(&usb.manufacturer),
    );
    detail_line(
        &mut output,
        translator.choose("Продукт", "Product"),
        &optional(&usb.product),
    );
    detail_line(&mut output, "USB serial", &optional(&usb.serial));
    detail_line(
        &mut output,
        translator.choose("Версия USB", "USB version"),
        &optional(&usb.usb_version),
    );
    detail_line(
        &mut output,
        translator.choose("Ревизия", "Revision"),
        &optional(&usb.device_revision),
    );
    detail_line(
        &mut output,
        translator.choose("Скорость", "Speed"),
        &usb.speed_mbps
            .as_ref()
            .map(|value| format!("{value} Mbit/s"))
            .unwrap_or_else(|| "—".into()),
    );
    detail_line(
        &mut output,
        translator.choose("Класс device", "Device class"),
        &class,
    );
    detail_line(
        &mut output,
        translator.choose("Subclass / protocol", "Subclass / protocol"),
        &format_optional_hex_pair(usb.device_subclass, usb.device_protocol),
    );
    detail_line(
        &mut output,
        "bMaxPacketSize0",
        &optional_display(usb.max_packet_size),
    );
    detail_line(
        &mut output,
        translator.choose("Интерфейсы", "Interfaces"),
        &usb.interfaces.len().to_string(),
    );
    detail_line(
        &mut output,
        translator.choose("Конфигурации", "Configurations"),
        &optional_display(usb.configuration_count),
    );
    detail_line(
        &mut output,
        translator.choose("Активная", "Active"),
        &optional(&usb.active_configuration),
    );
    detail_line(
        &mut output,
        translator.choose("Разрешено", "Authorized"),
        bool_value(usb.authorized, translator),
    );
    detail_line(
        &mut output,
        translator.choose("Питание", "Power"),
        &optional(&usb.max_power),
    );
    detail_line(&mut output, "Power control", &optional(&usb.power_control));
    detail_line(&mut output, "Driver", &optional(&usb.driver));
    output.push_str(&format!(
        "\n\n{}\n",
        translator.choose("USB-интерфейсы", "USB interfaces")
    ));
    let rows = usb
        .interfaces
        .iter()
        .map(|interface| {
            vec![
                interface
                    .number
                    .map(|value| format!("{value:02x}h"))
                    .unwrap_or_else(|| "—".into()),
                interface
                    .class
                    .map(|value| format!("{value:02x}h {}", usb_class_name(value, translator)))
                    .unwrap_or_else(|| "—".into()),
                interface
                    .subclass
                    .map(|value| format!("{value:02x}h"))
                    .unwrap_or_else(|| "—".into()),
                interface
                    .protocol
                    .map(|value| format!("{value:02x}h"))
                    .unwrap_or_else(|| "—".into()),
                interface
                    .alternate_setting
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
                optional(&interface.driver),
                interface
                    .endpoint_count
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
            ]
        })
        .collect::<Vec<_>>();
    output.push_str(&table(
        &[
            Column::required("#"),
            Column::required(translator.choose("КЛАСС", "CLASS")),
            Column::required(translator.choose("ПОДКЛАСС", "SUBCLASS")),
            Column::required("PROTOCOL"),
            Column::optional("ALT"),
            Column::required("DRIVER"),
            Column::optional("ENDPOINTS"),
        ],
        &rows,
        width,
    ));
    output
}

fn block_view(block: &BlockDeviceInfo, translator: Translator, width: usize) -> String {
    let mut output = format!(
        "\n\n{} — {}",
        translator.choose("Хранилище", "Storage"),
        block.kernel_name
    );
    detail_line(
        &mut output,
        translator.choose("Узел", "Node"),
        &device_node(
            block.device_node.as_path(),
            block.device_node_present,
            translator,
        ),
    );
    detail_line(&mut output, "major:minor", &optional(&block.major_minor));
    detail_line(
        &mut output,
        translator.choose("Размер", "Size"),
        &block
            .size_bytes
            .map(human_size)
            .unwrap_or_else(|| "—".into()),
    );
    detail_line(
        &mut output,
        translator.choose("Съёмный", "Removable"),
        bool_value(block.removable, translator),
    );
    detail_line(
        &mut output,
        "Hotplug",
        bool_value(block.hotplug, translator),
    );
    detail_line(
        &mut output,
        translator.choose("Только чтение", "Read-only"),
        bool_value(block.read_only, translator),
    );
    detail_line(
        &mut output,
        translator.choose("Транспорт", "Transport"),
        &optional(&block.transport),
    );
    detail_line(
        &mut output,
        translator.choose("Производитель", "Vendor"),
        &optional(&block.vendor),
    );
    detail_line(
        &mut output,
        translator.choose("Модель", "Model"),
        &optional(&block.model),
    );
    detail_line(
        &mut output,
        translator.choose("Ревизия", "Revision"),
        &optional(&block.revision),
    );
    detail_line(&mut output, "Serial", &optional(&block.serial));
    detail_line(&mut output, "WWN", &optional(&block.wwn));
    detail_line(
        &mut output,
        translator.choose("Логический сектор", "Logical sector"),
        &optional_display(block.logical_sector_size),
    );
    detail_line(
        &mut output,
        translator.choose("Физический сектор", "Physical sector"),
        &optional_display(block.physical_sector_size),
    );
    detail_line(
        &mut output,
        translator.choose("Вращающийся", "Rotational"),
        bool_value(block.rotational, translator),
    );
    detail_line(
        &mut output,
        translator.choose("Таблица", "Table"),
        &partition_table(block.partition_table_type.as_deref()),
    );
    detail_line(
        &mut output,
        translator.choose("Идентификатор диска", "Disk identifier"),
        &optional(&block.disk_identifier),
    );
    if let Some(filesystem) = &block.filesystem {
        output.push_str(&filesystem_view(filesystem, translator));
    }
    output.push_str(&partitions_view(&block.partitions, translator, width));
    output.push_str(&persistent_names_view(
        &block.persistent_names,
        translator,
        width,
    ));
    output
}

fn detail_line(output: &mut String, label: &str, value: &str) {
    let _ = write!(output, "\n  {label:<22} {value}");
}

fn partitions_view(partitions: &[PartitionInfo], translator: Translator, width: usize) -> String {
    let mut output = format!("\n\n{}\n", translator.choose("Разделы", "Partitions"));
    if partitions.is_empty() {
        output.push_str("  —");
        return output;
    }
    let rows = partitions
        .iter()
        .map(|partition| {
            vec![
                device_node(
                    partition.device_node.as_path(),
                    partition.device_node_present,
                    translator,
                ),
                optional_display(partition.number),
                partition
                    .size_bytes
                    .map(human_size)
                    .unwrap_or_else(|| "—".into()),
                optional(&partition.partition_type),
                optional(&partition.part_uuid),
                optional(&partition.part_label),
                partition
                    .filesystem
                    .as_ref()
                    .and_then(|fs| fs.filesystem_type.clone())
                    .unwrap_or_else(|| "—".into()),
                partition
                    .filesystem
                    .as_ref()
                    .and_then(|fs| fs.uuid.clone())
                    .unwrap_or_else(|| "—".into()),
                partition
                    .mountpoints
                    .iter()
                    .map(|mount| {
                        format!(
                            "{} ({})",
                            mount.mountpoint,
                            if mount.read_only { "ro" } else { "rw" }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
            ]
        })
        .collect::<Vec<_>>();
    output.push_str(&table(
        &[
            Column::required(translator.choose("УЗЕЛ", "NODE")),
            Column::required("#"),
            Column::required(translator.choose("РАЗМЕР", "SIZE")),
            Column::optional("TYPE"),
            Column::required("PARTUUID"),
            Column::optional("PARTLABEL"),
            Column::required("FS"),
            Column::required("UUID"),
            Column::optional(translator.choose("МОНТИРОВАН", "MOUNTED")),
        ],
        &rows,
        width,
    ));
    for partition in partitions {
        output.push_str(&persistent_names_view(
            &partition.persistent_names,
            translator,
            width,
        ));
    }
    output
}

fn filesystem_view(filesystem: &FilesystemInfo, translator: Translator) -> String {
    format!(
        "\n\n{}\n  TYPE     {}\n  VERSION  {}\n  USAGE    {}\n  LABEL    {}\n  UUID     {}\n  SIZE     {}",
        translator.choose("Файловая система whole-disk", "Whole-disk filesystem"),
        optional(&filesystem.filesystem_type),
        optional(&filesystem.version),
        optional(&filesystem.usage),
        optional(&filesystem.label),
        optional(&filesystem.uuid),
        filesystem
            .size_bytes
            .map(human_size)
            .unwrap_or_else(|| "—".into())
    )
}

fn persistent_names_view(names: &[PersistentName], translator: Translator, width: usize) -> String {
    if names.is_empty() {
        return String::new();
    }
    let rows = names
        .iter()
        .map(|name| {
            vec![
                persistent_kind(name.kind).into(),
                name.path.display().to_string(),
                name.target.display().to_string(),
            ]
        })
        .collect::<Vec<_>>();
    format!(
        "\n\n{}\n{}",
        translator.choose("Постоянные имена Linux", "Linux persistent names"),
        table(
            &[
                Column::required("KIND"),
                Column::required("PATH"),
                Column::optional("TARGET")
            ],
            &rows,
            width
        )
    )
}

fn security_view(
    device: &DeviceInfo,
    translator: Translator,
    color: Color,
    width: usize,
    detailed: bool,
) -> String {
    let assessment = assess_identity(device);
    let rows = assessment
        .identifiers
        .iter()
        .map(|identifier| {
            vec![
                identifier_name(identifier.kind, translator).into(),
                identifier.value.clone(),
                security_class(identifier.security_class, translator).into(),
                suitability(identifier.suitability, translator).into(),
                if identifier.secret {
                    translator.text(Message::Yes)
                } else {
                    translator.text(Message::No)
                }
                .into(),
                if detailed {
                    data_source(&identifier.source)
                } else {
                    String::new()
                },
            ]
        })
        .collect::<Vec<_>>();
    let mut columns = vec![
        Column::required(translator.choose("ИДЕНТИФИКАТОР", "IDENTIFIER")),
        Column::required_with_max(translator.choose("ЗНАЧЕНИЕ", "VALUE"), 38),
        Column::required_with_max(translator.choose("КЛАСС", "CLASS"), 32),
        Column::required_with_max(translator.choose("ПРИГОДНОСТЬ", "SUITABILITY"), 32),
        Column::optional(translator.choose("СЕКРЕТ", "SECRET")),
    ];
    if detailed {
        columns.push(Column::optional_with_max(
            translator.choose("ИСТОЧНИК", "SOURCE"),
            48,
        ));
    }
    let mut output = format!(
        "{}\n{}",
        translator.choose("Идентификаторы и безопасность", "Identifiers and security"),
        table(&columns, &rows, width)
    );
    if detailed {
        output.push_str(&format!(
            "\n\n{}",
            translator.choose("Пояснения и происхождение", "Meaning and provenance")
        ));
        for identifier in &assessment.identifiers {
            let documentation = source(identifier.documentation);
            output.push_str(&format!(
                "\n\n{}\n  {}: {}\n  {}: {}\n  {}: {}\n  {}: {}\n  {}: {}\n  {}: {} — {}",
                identifier_name(identifier.kind, translator),
                translator.choose("Источник данных", "Data source"),
                data_source(&identifier.source),
                translator.choose("Устойчивость", "Persistence"),
                persistence(identifier.persistence, translator),
                translator.choose("Клонирование/подмена", "Clone/spoof considerations"),
                clone_consideration(identifier.clone_consideration, translator),
                translator.choose("Независимость", "Independence"),
                independence(identifier.independence, translator),
                translator.choose("Объяснение", "Explanation"),
                identifier_explanation(identifier.kind, translator),
                translator.choose("Документация", "Documentation"),
                documentation.project,
                documentation.title,
            ));
        }
    }
    output.push_str(&format!(
        "\n\n{}\n",
        translator.choose(
            "Что лучше всего использовать на этом устройстве",
            "Best available identifiers on this device"
        )
    ));
    if assessment.best_available.is_empty() {
        output.push_str(&format!(
            "  {}",
            translator.choose(
                "Устойчивые device-level identifiers не обнаружены.",
                "No persistent device-level identifiers were detected."
            )
        ));
    }
    for (index, kind) in assessment.best_available.iter().enumerate() {
        output.push_str(&format!(
            "  {}. {}\n",
            index + 1,
            identifier_name(*kind, translator)
        ));
    }
    output.push_str(&format!("\n{}\n  {}       {}\n\n{}\n  {}", translator.choose("Пригодность для аутентификации", "Authentication suitability"), translator.choose("Криптографическое доказательство", "Cryptographic proof"), color.yellow(translator.choose("не обнаружено", "not detected")), translator.choose("Вывод", "Conclusion"), translator.choose("Обнаруженные свойства полезны для распознавания, но не доказывают владение неэкспортируемым аппаратным секретом.", "Detected properties help recognition but do not prove possession of a non-exportable hardware secret.")));
    output
}

fn raw_view(device: &DeviceInfo, translator: Translator) -> String {
    let mut output = format!(
        "\n\n{}",
        translator.choose("Читаемые свойства sysfs", "Readable sysfs properties")
    );
    for value in &device.raw_sysfs {
        output.push_str(&format!(
            "\n  {}={}\n    {}",
            value.name,
            value.value,
            data_source(&value.source)
        ));
    }
    if let Some(usb) = &device.usb {
        for interface in &usb.interfaces {
            for value in &interface.raw_sysfs {
                output.push_str(&format!(
                    "\n  {}.{}={}\n    {}",
                    interface.sysfs_name,
                    value.name,
                    value.value,
                    data_source(&value.source)
                ));
            }
        }
    }
    for block in &device.block_devices {
        for value in &block.raw_sysfs {
            output.push_str(&format!(
                "\n  {}.{}={}\n    {}",
                block.kernel_name,
                value.name,
                value.value,
                data_source(&value.source)
            ));
        }
    }
    output.push_str(&format!(
        "\n\n{}",
        translator.choose("Сырые свойства udev", "Raw udev properties")
    ));
    append_properties(&mut output, &device.udev_properties, "usb");
    for block in &device.block_devices {
        append_properties(&mut output, &block.udev_properties, &block.kernel_name);
        for partition in &block.partitions {
            append_properties(
                &mut output,
                &partition.udev_properties,
                &partition.kernel_name,
            );
        }
    }
    output
}

fn findings_view(device: &DeviceInfo, translator: Translator, color: Color) -> String {
    if device.findings.is_empty() {
        return String::new();
    }
    let mut output = format!(
        "\n\n{}",
        translator.choose("Замечания по устройству", "Device findings")
    );
    for finding in &device.findings {
        let meaning = match finding.kind {
            DeviceFindingKind::PermissionDenied => translator.choose(
                "Недоступно без дополнительных прав",
                "Unavailable without additional permissions",
            ),
            DeviceFindingKind::AttributeMalformed => translator.choose(
                "Некорректное значение атрибута",
                "Malformed attribute value",
            ),
            DeviceFindingKind::OptionalToolUnavailable => {
                translator.choose("Optional tool недоступен", "Optional tool unavailable")
            }
            DeviceFindingKind::Disconnected => translator.choose(
                "Устройство больше не обнаружено. Обновите список.",
                "The device is no longer detected. Refresh the list.",
            ),
        };
        output.push_str(&format!(
            "\n  {}: {} ({})",
            color.yellow(translator.choose("Информация", "Information")),
            meaning,
            finding.context
        ));
    }
    output
}

fn append_properties(
    output: &mut String,
    properties: &std::collections::BTreeMap<String, String>,
    prefix: &str,
) {
    for (key, value) in properties {
        output.push_str(&format!("\n  {prefix}.{key}={value}"));
    }
}

pub fn device_class(class: DeviceClass, translator: Translator) -> &'static str {
    match class {
        DeviceClass::Storage => translator.choose("Накопитель", "Storage"),
        DeviceClass::Audio => translator.choose("Аудио", "Audio"),
        DeviceClass::Input => translator.choose("Устройство ввода", "Input"),
        DeviceClass::Network => translator.choose("Сеть", "Network"),
        DeviceClass::Hub => translator.choose("USB hub", "USB hub"),
        DeviceClass::SmartCard => translator.choose("Смарт-карта", "Smart card"),
        DeviceClass::Multifunction => translator.choose("Многофункциональное", "Multifunction"),
        DeviceClass::Other => translator.choose("Другое", "Other"),
        DeviceClass::Unknown => translator.text(Message::Unknown),
    }
}
fn device_bus(bus: DeviceBus, translator: Translator) -> &'static str {
    match bus {
        DeviceBus::Usb => "USB",
        DeviceBus::Pci => "PCI",
        DeviceBus::Platform => "Platform",
        DeviceBus::Virtual => translator.choose("Виртуальная", "Virtual"),
        DeviceBus::Unknown => translator.text(Message::Unknown),
    }
}
fn usb_class(value: u8, translator: Translator) -> String {
    format!("{value:02x}h {}", usb_class_name(value, translator))
}
fn usb_class_name(value: u8, translator: Translator) -> &'static str {
    if value == 0x00 {
        translator.choose("по интерфейсам", "per interface")
    } else {
        usb_class_metadata(value)
            .map(|metadata| translator.metadata(metadata))
            .unwrap_or_else(|| translator.text(Message::Unknown))
    }
}
fn identifier_name(kind: IdentifierKind, translator: Translator) -> &'static str {
    match kind {
        IdentifierKind::VendorId => "VID",
        IdentifierKind::ProductId => "PID",
        IdentifierKind::DeviceRevision => "bcdDevice",
        IdentifierKind::Manufacturer => translator.choose("Производитель", "Manufacturer"),
        IdentifierKind::Product => translator.choose("Продукт", "Product"),
        IdentifierKind::UsbSerial => "USB serial",
        IdentifierKind::BusNumber => translator.choose("Номер USB-шины", "USB bus number"),
        IdentifierKind::DeviceNumber => {
            translator.choose("Номер USB-устройства", "USB device number")
        }
        IdentifierKind::TopologyPath => translator.choose("Путь USB topology", "USB topology path"),
        IdentifierKind::UdevSerial => "udev ID_SERIAL",
        IdentifierKind::StorageSerial => "Storage serial",
        IdentifierKind::Wwn => "WWN",
        IdentifierKind::DiskIdentifier => {
            translator.choose("Идентификатор диска", "Disk identifier")
        }
        IdentifierKind::PartUuid => "PARTUUID",
        IdentifierKind::FilesystemUuid => "Filesystem UUID",
        IdentifierKind::Label => "LABEL",
        IdentifierKind::PartLabel => "PARTLABEL",
        IdentifierKind::DeviceNode => translator.choose("Узел устройства", "Device node"),
        IdentifierKind::ByIdName => "by-id",
        IdentifierKind::ByPathName => "by-path",
    }
}
fn security_class(class: SecurityClass, translator: Translator) -> &'static str {
    match class {
        SecurityClass::NotIdentity => translator.choose("Не идентичность", "Not identity"),
        SecurityClass::Descriptive => translator.choose("Описательный", "Descriptive"),
        SecurityClass::MediaMetadata => translator.choose("Метаданные носителя", "Media metadata"),
        SecurityClass::PartitionTableMetadata => {
            translator.choose("Метаданные partition table", "Partition-table metadata")
        }
        SecurityClass::DeviceReportedPersistent => {
            translator.choose("Сообщаемый устройством", "Device-reported persistent")
        }
        SecurityClass::DerivedIdentifier => {
            translator.choose("Производный идентификатор", "Derived identifier")
        }
        SecurityClass::HostDependent => {
            translator.choose("Зависит от host/порта", "Host-dependent")
        }
        SecurityClass::EphemeralHost => {
            translator.choose("Временный host identifier", "Ephemeral host identifier")
        }
        SecurityClass::CryptographicHardwareProof => translator.choose(
            "Аппаратное криптодоказательство",
            "Cryptographic hardware proof",
        ),
    }
}
fn suitability(value: AuthenticationSuitability, translator: Translator) -> &'static str {
    match value {
        AuthenticationSuitability::NotSuitable => translator.choose("Не подходит", "Not suitable"),
        AuthenticationSuitability::AuxiliaryOnly => {
            translator.choose("Только дополнительный сигнал", "Auxiliary only")
        }
        AuthenticationSuitability::BestAvailableNonCryptographic => {
            translator.choose("Лучший некриптографический", "Best non-cryptographic")
        }
        AuthenticationSuitability::CryptographicProof => {
            translator.choose("Криптографическое доказательство", "Cryptographic proof")
        }
    }
}
fn persistence(value: Persistence, translator: Translator) -> &'static str {
    match value {
        Persistence::Ephemeral => translator.choose("временный", "ephemeral"),
        Persistence::HostAndPortDependent => {
            translator.choose("зависит от host и порта", "host and port dependent")
        }
        Persistence::UsuallyPersistent => {
            translator.choose("обычно сохраняется", "usually persistent")
        }
        Persistence::PersistentUntilMediaMetadataChanges => translator.choose(
            "до изменения метаданных носителя",
            "until media metadata changes",
        ),
        Persistence::Unknown => translator.text(Message::Unknown),
    }
}
fn clone_consideration(value: CloneConsideration, translator: Translator) -> &'static str {
    match value {
        CloneConsideration::SharedDescription => translator.choose(
            "может совпадать у многих устройств",
            "may be shared by many devices",
        ),
        CloneConsideration::HostAssigned => translator.choose(
            "назначается или зависит от текущего host",
            "assigned by or dependent on the current host",
        ),
        CloneConsideration::MediaMetadataCanBeCopied => translator.choose(
            "метаданные можно скопировать или изменить",
            "metadata can be copied or changed",
        ),
        CloneConsideration::DeviceReportedCanBeEmulated => translator.choose(
            "сообщаемое значение не является криптографическим доказательством и может быть эмулировано",
            "a reported value is not cryptographic proof and can be emulated",
        ),
        CloneConsideration::DerivedFromOtherValues => translator.choose(
            "воспроизводится вместе с исходными значениями",
            "reproduced together with its source values",
        ),
        CloneConsideration::CryptographicResistance => translator.choose(
            "стойкость зависит от конкретной hardware security boundary",
            "resistance depends on the specific hardware security boundary",
        ),
        CloneConsideration::Unknown => translator.text(Message::Unknown),
    }
}
fn independence(value: Independence, translator: Translator) -> &'static str {
    match value {
        Independence::IndependentNotEstablished => translator.choose(
            "независимость не подтверждена",
            "independence not established",
        ),
        Independence::RepeatsAnotherValue => translator.choose(
            "повторяет другое найденное значение",
            "repeats another detected value",
        ),
        Independence::DerivedComposite => {
            translator.choose("производное/составное значение", "derived/composed value")
        }
        Independence::NotApplicable => translator.text(Message::NotApplicable),
    }
}
fn identifier_explanation(kind: IdentifierKind, translator: Translator) -> &'static str {
    match kind {
        IdentifierKind::VendorId => translator.choose(
            "VID обозначает namespace производителя, а не экземпляр устройства.",
            "VID identifies a vendor namespace, not an individual device.",
        ),
        IdentifierKind::ProductId => translator.choose(
            "PID назначается производителем модели или семейству продукта.",
            "PID is assigned by the vendor to a product or product family.",
        ),
        IdentifierKind::UsbSerial | IdentifierKind::StorageSerial | IdentifierKind::Wwn => {
            translator.choose(
                "Устройство сообщает это устойчивое значение host-системе; оно не является секретом.",
                "The device reports this persistent value to the host; it is not a secret.",
            )
        }
        IdentifierKind::FilesystemUuid | IdentifierKind::Label => translator.choose(
            "Значение хранится в метаданных файловой системы, а не доказывает аппаратную идентичность.",
            "The value is filesystem metadata and does not prove hardware identity.",
        ),
        IdentifierKind::DiskIdentifier | IdentifierKind::PartUuid | IdentifierKind::PartLabel => {
            translator.choose(
                "Значение относится к таблице разделов и может измениться вместе с её метаданными.",
                "The value belongs to the partition table and can change with its metadata.",
            )
        }
        IdentifierKind::DeviceNode | IdentifierKind::BusNumber | IdentifierKind::DeviceNumber => {
            translator.choose(
                "Linux назначает это значение при обнаружении; после переподключения оно может измениться.",
                "Linux assigns this value during discovery; it may change after reconnect.",
            )
        }
        IdentifierKind::TopologyPath | IdentifierKind::ByPathName => translator.choose(
            "Значение описывает место подключения на текущем host, а не физический экземпляр.",
            "The value describes a connection location on this host, not the physical instance.",
        ),
        IdentifierKind::UdevSerial | IdentifierKind::ByIdName => translator.choose(
            "udev формирует это значение из других доступных свойств; это не независимый фактор.",
            "udev builds this value from other available properties; it is not an independent factor.",
        ),
        IdentifierKind::DeviceRevision | IdentifierKind::Manufacturer | IdentifierKind::Product => {
            translator.choose(
                "Описательное свойство может совпадать у множества устройств.",
                "This descriptive property may be shared by many devices.",
            )
        }
    }
}
fn data_source(source_value: &DeviceDataSource) -> String {
    match source_value {
        DeviceDataSource::Sysfs(path) => format!("sysfs {}", path.display()),
        DeviceDataSource::UdevProperty(key) => format!("udev {key}"),
        DeviceDataSource::Blkid => "blkid/libblkid".into(),
        DeviceDataSource::ProcMountInfo => "/proc/self/mountinfo".into(),
        DeviceDataSource::DevSymlink(kind) => format!("/dev/disk/{}", persistent_kind(*kind)),
    }
}
fn persistent_kind(kind: PersistentNameKind) -> &'static str {
    match kind {
        PersistentNameKind::ById => "by-id",
        PersistentNameKind::ByPath => "by-path",
        PersistentNameKind::ByUuid => "by-uuid",
        PersistentNameKind::ByLabel => "by-label",
        PersistentNameKind::ByPartUuid => "by-partuuid",
        PersistentNameKind::ByPartLabel => "by-partlabel",
    }
}
fn display_objects(device: &DeviceInfo, translator: Translator) -> String {
    let mut objects = device.os_objects.clone();
    objects.extend(device.block_devices.iter().map(|block| {
        device_node(
            block.device_node.as_path(),
            block.device_node_present,
            translator,
        )
    }));
    if objects.is_empty() {
        "—".into()
    } else {
        objects.join("\n")
    }
}
fn device_node(path: &std::path::Path, present: bool, translator: Translator) -> String {
    if present {
        path.display().to_string()
    } else {
        format!(
            "{} ({})",
            path.display(),
            translator.choose("узел отсутствует", "node absent")
        )
    }
}
fn optional(value: &Option<String>) -> String {
    value.clone().unwrap_or_else(|| "—".into())
}
fn optional_display(value: Option<impl std::fmt::Display>) -> String {
    value
        .map(|value| value.to_string())
        .unwrap_or_else(|| "—".into())
}
fn bool_value(value: Option<bool>, translator: Translator) -> &'static str {
    match value {
        Some(true) => translator.text(Message::Yes),
        Some(false) => translator.text(Message::No),
        None => translator.text(Message::Unknown),
    }
}
fn availability(value: bool, translator: Translator) -> &'static str {
    if value {
        translator.choose("доступен", "available")
    } else {
        translator.choose("недоступен", "unavailable")
    }
}
fn hex16(value: Option<u16>) -> String {
    value
        .map(|value| format!("{value:04x}"))
        .unwrap_or_else(|| "—".into())
}
fn format_optional_pair(left: Option<u16>, right: Option<u16>) -> String {
    format!("{} / {}", optional_display(left), optional_display(right))
}
fn format_optional_hex_pair(left: Option<u8>, right: Option<u8>) -> String {
    format!(
        "{} / {}",
        left.map(|value| format!("{value:02x}h"))
            .unwrap_or_else(|| "—".into()),
        right
            .map(|value| format!("{value:02x}h"))
            .unwrap_or_else(|| "—".into())
    )
}
fn partition_table(value: Option<&str>) -> String {
    match value {
        Some("gpt") => "GPT".into(),
        Some("dos") => "MBR (dos)".into(),
        Some(value) => value.into(),
        None => "—".into(),
    }
}
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {} ({bytes} B)", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::devices_view;
    use pam_manager::device_model::*;
    use pam_manager::locale::{Language, Translator};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn inventory() -> DeviceInventory {
        DeviceInventory {
            devices: vec![DeviceInfo {
                scan_id: "usb:1-123.45".into(),
                name: "Fixture".into(),
                bus: DeviceBus::Usb,
                class: DeviceClass::Other,
                sysfs_path: PathBuf::from("/sys/bus/usb/devices/1-123.45"),
                os_objects: vec![
                    "input:event-one".into(),
                    "sound:card-with-a-long-name".into(),
                    "/dev/sdz".into(),
                ],
                usb: None,
                block_devices: Vec::new(),
                udev_properties: BTreeMap::new(),
                raw_sysfs: Vec::new(),
                findings: Vec::new(),
            }],
            hidden_supported_objects: Vec::new(),
            capabilities: InspectorCapabilities::default(),
        }
    }

    #[test]
    fn device_list_is_bilingual_and_narrow_output_loses_no_multiline_objects() {
        let inventory = inventory();
        let ru = devices_view(
            &inventory,
            false,
            true,
            Translator::new(Language::Russian),
            48,
        );
        let en = devices_view(
            &inventory,
            false,
            true,
            Translator::new(Language::English),
            48,
        );
        assert!(ru.contains("Обнаруженные устройства"));
        assert!(en.contains("Detected devices"));
        let compact = ru.split_whitespace().collect::<String>();
        for value in ["input:event-one", "sound:card-with-a-long-name", "/dev/sdz"] {
            assert!(compact.contains(value), "missing {value}");
        }
        assert!(!ru.contains('…'));
        assert!(!ru.contains('\t'));
    }
}
