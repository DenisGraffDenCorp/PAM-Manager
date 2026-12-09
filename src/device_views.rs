use crate::render::{table, Column};
use pam_manager::device_model::{DeviceInventory, UsbStorageDevice};
use pam_manager::locale::Translator;

pub fn devices_view(
    inventory: &DeviceInventory,
    numbered: bool,
    translator: Translator,
    width: usize,
) -> String {
    let mut columns = Vec::new();
    if numbered {
        columns.push(Column::required("#"));
    }
    columns.extend([
        Column::required_with_max(translator.choose("УСТРОЙСТВО", "DEVICE"), 30),
        Column::required(translator.choose("РАЗМЕР", "SIZE")),
        Column::required_with_max("SERIAL", 30),
    ]);
    let rows = inventory
        .devices
        .iter()
        .enumerate()
        .map(|(index, device)| {
            let mut row = Vec::new();
            if numbered {
                row.push((index + 1).to_string());
            }
            row.push(device.name.clone());
            row.push(
                device
                    .block_devices
                    .first()
                    .and_then(|block| block.size_bytes)
                    .map(human_size)
                    .unwrap_or_else(|| "—".into()),
            );
            row.push(device.usb.serial.clone().unwrap_or_else(|| "—".into()));
            row
        })
        .collect::<Vec<_>>();
    format!(
        "{}\n{}\n\n{}",
        translator.choose("USB-устройства", "USB devices"),
        "─".repeat(width.min(40)),
        if rows.is_empty() {
            format!(
                "  {}",
                translator.choose(
                    "USB-накопители не обнаружены.",
                    "No USB storage devices detected."
                )
            )
        } else {
            table(&columns, &rows, width)
        }
    )
}

pub fn device_detail(device: &UsbStorageDevice, translator: Translator, width: usize) -> String {
    let block = device.block_devices.first();
    let sysfs = device.scan_id.strip_prefix("usb:").map_or_else(
        || device.scan_id.clone(),
        |id| format!("/sys/bus/usb/devices/{id}"),
    );
    let vid_pid = match (device.usb.vendor_id, device.usb.product_id) {
        (Some(vid), Some(pid)) => format!("{vid:04x}:{pid:04x}"),
        _ => "—".into(),
    };
    let speed = device
        .usb
        .speed_mbps
        .as_deref()
        .map(format_speed)
        .unwrap_or_else(|| "—".into());
    let mut output = format!(
        "{}\n{}\n\n{:<18} {}\n{:<18} {}\n",
        translator.choose("USB-накопитель", "USB storage device"),
        "─".repeat(width.min(40)),
        translator.choose("Устройство", "Device"),
        block
            .map(|value| value.device_node.display().to_string())
            .unwrap_or_else(|| "—".into()),
        translator.choose("Размер", "Size"),
        block
            .and_then(|value| value.size_bytes)
            .map(human_size)
            .unwrap_or_else(|| "—".into()),
    );
    output.push_str(&format!(
        "\n{:<18} {}",
        translator.choose("Путь sysfs:", "sysfs path:"),
        sysfs
    ));
    output.push_str(&format!(
        "\nUSB\n  {:<16} {}\n  {:<16} {}\n  {:<16} {}\n  {:<16} {}\n\n{:<18} {}\n{:<18} {}",
        "VID:PID",
        vid_pid,
        "Serial",
        device.usb.serial.as_deref().unwrap_or("—"),
        translator.choose("Версия", "Version"),
        device.usb.usb_version.as_deref().unwrap_or("—"),
        translator.choose("Скорость", "Speed"),
        speed,
        translator.choose("Производитель", "Manufacturer"),
        device
            .usb
            .manufacturer
            .as_deref()
            .or_else(|| block.and_then(|value| value.vendor.as_deref()))
            .unwrap_or("—"),
        translator.choose("Модель", "Model"),
        device
            .usb
            .product
            .as_deref()
            .or_else(|| block.and_then(|value| value.model.as_deref()))
            .unwrap_or("—"),
    ));
    let partitions = device
        .block_devices
        .iter()
        .flat_map(|disk| &disk.partitions)
        .collect::<Vec<_>>();
    output.push_str(&format!(
        "\n\n{}\n",
        translator.choose("Идентификаторы", "Identifiers")
    ));
    append_values(
        &mut output,
        "PARTUUID",
        partitions
            .iter()
            .filter_map(|partition| partition.part_uuid.as_deref()),
    );
    append_values(
        &mut output,
        "UUID",
        device
            .block_devices
            .iter()
            .filter_map(|block| block.filesystem.as_ref()?.uuid.as_deref())
            .chain(
                partitions
                    .iter()
                    .filter_map(|partition| partition.filesystem.as_ref()?.uuid.as_deref()),
            ),
    );
    output.push_str(&format!(
        "\n{}\n",
        translator.choose("Разделы", "Partitions")
    ));
    if partitions.is_empty() {
        if let Some(filesystem) = block.and_then(|value| value.filesystem.as_ref()) {
            output.push_str(&format!(
                "  —   {:<10} {}",
                filesystem.filesystem_type.as_deref().unwrap_or("—"),
                block
                    .and_then(|value| value.size_bytes)
                    .map(human_size)
                    .unwrap_or_else(|| "—".into())
            ));
        } else {
            output.push_str("  —");
        }
    }
    for partition in partitions {
        let kind = partition
            .filesystem
            .as_ref()
            .and_then(|filesystem| filesystem.filesystem_type.as_deref())
            .unwrap_or("—");
        let size = partition
            .size_bytes
            .map(human_size)
            .unwrap_or_else(|| "—".into());
        output.push_str(&format!(
            "  #{}  {:<10} {}\n",
            partition
                .number
                .map(|value| value.to_string())
                .unwrap_or_else(|| "—".into()),
            kind,
            size
        ));
    }
    output.trim_end().into()
}

fn append_values<'a>(output: &mut String, label: &str, values: impl Iterator<Item = &'a str>) {
    let mut seen = std::collections::BTreeSet::new();
    let values = values
        .filter(|value| seen.insert(*value))
        .collect::<Vec<_>>();
    if values.is_empty() {
        output.push_str(&format!("  {label:<16} —\n"));
        return;
    }
    for (index, value) in values.iter().enumerate() {
        output.push_str(&format!(
            "  {:<16} {}\n",
            if index == 0 { label } else { "" },
            value
        ));
    }
}

fn format_speed(value: &str) -> String {
    value
        .parse::<f64>()
        .ok()
        .map(|mbps| {
            if mbps >= 1000.0 {
                format!("{} Gbit/s", mbps / 1000.0)
            } else {
                format!("{mbps} Mbit/s")
            }
        })
        .unwrap_or_else(|| value.to_owned())
}

fn human_size(bytes: u64) -> String {
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes as f64 >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB)
    } else if bytes as f64 >= MIB {
        format!("{:.0} MiB", bytes as f64 / MIB)
    } else {
        format!("{bytes} B")
    }
}

#[cfg(test)]
mod tests {
    use super::{device_detail, devices_view};
    use pam_manager::device_model::*;
    use pam_manager::locale::{Language, Translator};

    fn inventory() -> DeviceInventory {
        DeviceInventory {
            devices: vec![UsbStorageDevice {
                scan_id: "usb:1-1".into(),
                name: "USB f00d:cafe".into(),
                usb: UsbDeviceInfo {
                    vendor_id: Some(0xf00d),
                    product_id: Some(0xcafe),
                    usb_version: Some("3.20".into()),
                    speed_mbps: Some("5000".into()),
                    manufacturer: None,
                    product: None,
                    serial: Some("SYNTHETIC-USB-001".into()),
                },
                block_devices: vec![BlockDeviceInfo {
                    device_node: "/dev/sdz".into(),
                    size_bytes: Some(31_680_000_000),
                    vendor: None,
                    model: None,
                    filesystem: Some(FilesystemInfo {
                        filesystem_type: Some("iso9660".into()),
                        uuid: Some("FIXTURE-ISO-UUID".into()),
                    }),
                    partitions: vec![
                        PartitionInfo {
                            device_node: "/dev/sdz1".into(),
                            number: Some(1),
                            size_bytes: Some(1_258_291_200),
                            part_uuid: Some("FIXTURE-PART-01".into()),
                            filesystem: Some(FilesystemInfo {
                                filesystem_type: Some("iso9660".into()),
                                uuid: Some("FIXTURE-ISO-UUID".into()),
                            }),
                        },
                        PartitionInfo {
                            device_node: "/dev/sdz2".into(),
                            number: Some(2),
                            size_bytes: Some(265_289_728),
                            part_uuid: Some("FIXTURE-PART-02".into()),
                            filesystem: Some(FilesystemInfo {
                                filesystem_type: Some("vfat".into()),
                                uuid: Some("FIXTURE-FAT-UUID".into()),
                            }),
                        },
                    ],
                }],
            }],
        }
    }

    #[test]
    fn compact_views_keep_required_identifiers_and_exclude_report_fields() {
        let inventory = inventory();
        let tr = Translator::new(Language::Russian);
        let list = devices_view(&inventory, true, tr, 60);
        let detail = device_detail(&inventory.devices[0], tr, 60);
        for value in [
            "SYNTHETIC-USB-001",
            "f00d:cafe",
            "FIXTURE-PART-01",
            "FIXTURE-ISO-UUID",
            "/dev/sdz",
            "iso9660",
        ] {
            assert!(format!("{list}\n{detail}").contains(value));
        }
        for forbidden in [
            "Неразмечено",
            "topology",
            "major:minor",
            "by-id",
            "raw udev",
            "Криптографическое",
            "Пригодность",
            "Источники",
        ] {
            assert!(!detail.contains(forbidden));
        }
        assert_eq!(detail.matches("FIXTURE-ISO-UUID").count(), 1);
        assert_eq!(detail.matches("FIXTURE-FAT-UUID").count(), 1);
        assert!(
            detail.find("FIXTURE-ISO-UUID").unwrap() < detail.find("FIXTURE-FAT-UUID").unwrap()
        );
    }

    #[test]
    fn english_and_narrow_lists_preserve_the_storage_row() {
        let rendered = devices_view(&inventory(), true, Translator::new(Language::English), 40);
        assert!(rendered.contains("USB devices"));
        assert!(rendered.contains("f00d:cafe"));
        assert!(!rendered.contains('\t'));
    }
}
