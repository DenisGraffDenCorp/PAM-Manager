use crate::device_model::*;
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub trait DevicePropertyProvider {
    fn udev_properties(&self, sysfs_path: &Path) -> BTreeMap<String, String>;
    fn blkid_properties(&self, device_node: &Path) -> BTreeMap<String, String>;
    fn resolved_device_path(&self, sysfs_path: &Path) -> Option<PathBuf>;
}

pub struct SystemDevicePropertyProvider {
    root: SystemRoot,
    udevadm: Option<PathBuf>,
    blkid: Option<PathBuf>,
}

impl SystemDevicePropertyProvider {
    pub fn detect(root: &SystemRoot) -> Self {
        let enabled = root.is_real_system();
        Self {
            root: root.clone(),
            udevadm: enabled.then(|| find_executable("udevadm")).flatten(),
            blkid: enabled.then(|| find_executable("blkid")).flatten(),
        }
    }
}

impl DevicePropertyProvider for SystemDevicePropertyProvider {
    fn udev_properties(&self, sysfs_path: &Path) -> BTreeMap<String, String> {
        let Some(command) = &self.udevadm else {
            return BTreeMap::new();
        };
        read_query(
            Command::new(command)
                .env("LC_ALL", "C")
                .args(["info", "--query=property", "--path"])
                .arg(sysfs_path),
        )
    }

    fn blkid_properties(&self, device_node: &Path) -> BTreeMap<String, String> {
        let Some(command) = &self.blkid else {
            return BTreeMap::new();
        };
        read_query(
            Command::new(command)
                .env("LC_ALL", "C")
                .args(["--output", "export"])
                .arg(device_node),
        )
    }

    fn resolved_device_path(&self, sysfs_path: &Path) -> Option<PathBuf> {
        fs::canonicalize(sysfs_path).ok().or_else(|| {
            self.udev_properties(sysfs_path).get("DEVPATH").map(|path| {
                self.root
                    .resolve(Path::new("/sys").join(path.trim_start_matches('/')))
            })
        })
    }
}

pub fn collect_devices(root: &SystemRoot) -> Result<DeviceInventory> {
    let provider = SystemDevicePropertyProvider::detect(root);
    collect_devices_with(root, &provider)
}

pub fn collect_devices_with(
    root: &SystemRoot,
    provider: &dyn DevicePropertyProvider,
) -> Result<DeviceInventory> {
    let directory = root.sys_usb_devices();
    let entries = fs::read_dir(&directory).map_err(|error| ReadError::new(&directory, error))?;
    let mut devices = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| ReadError::new(&directory, error))?;
        let path = entry.path();
        let topology = entry.file_name().to_string_lossy().into_owned();
        if topology.starts_with("usb") || topology.contains(':') || !path.join("idVendor").is_file()
        {
            continue;
        }
        let resolved = provider
            .resolved_device_path(&path)
            .unwrap_or_else(|| path.clone());
        let blocks = read_usb_blocks(root, &resolved, provider);
        if blocks.is_empty() {
            continue;
        }
        let usb = UsbDeviceInfo {
            vendor_id: read_hex(&path.join("idVendor")),
            product_id: read_hex(&path.join("idProduct")),
            usb_version: read_trimmed(&path.join("version")),
            speed_mbps: read_trimmed(&path.join("speed")),
            manufacturer: read_trimmed(&path.join("manufacturer")),
            product: read_trimmed(&path.join("product")),
            serial: read_trimmed(&path.join("serial")),
        };
        let name = usb
            .product
            .clone()
            .or_else(|| {
                blocks
                    .first()
                    .and_then(|block| match (&block.vendor, &block.model) {
                        (Some(vendor), Some(model)) => Some(format!("{vendor} {model}")),
                        (None, Some(model)) => Some(model.clone()),
                        (Some(vendor), None) => Some(vendor.clone()),
                        _ => None,
                    })
            })
            .or_else(|| match (usb.vendor_id, usb.product_id) {
                (Some(vid), Some(pid)) => Some(format!("USB {vid:04x}:{pid:04x}")),
                _ => None,
            })
            .unwrap_or_else(|| "USB storage".into());
        devices.push(UsbStorageDevice {
            scan_id: format!("usb:{topology}"),
            name,
            usb,
            block_devices: blocks,
        });
    }
    devices.sort_by(|left, right| left.scan_id.cmp(&right.scan_id));
    Ok(DeviceInventory { devices })
}

pub fn refresh_device(root: &SystemRoot, scan_id: &str) -> Result<Option<UsbStorageDevice>> {
    Ok(collect_devices(root)?
        .devices
        .into_iter()
        .find(|device| device.scan_id == scan_id))
}

fn read_usb_blocks(
    root: &SystemRoot,
    usb_path: &Path,
    provider: &dyn DevicePropertyProvider,
) -> Vec<BlockDeviceInfo> {
    let Ok(entries) = fs::read_dir(root.sys_class_block()) else {
        return Vec::new();
    };
    let mut blocks = entries
        .flatten()
        .filter_map(|entry| {
            let sysfs = entry.path();
            if sysfs.join("partition").exists()
                || !is_direct_usb_descendant(&sysfs, usb_path, provider)
            {
                return None;
            }
            Some(read_block(root, &sysfs, provider))
        })
        .collect::<Vec<_>>();
    blocks.sort_by(|left, right| left.device_node.cmp(&right.device_node));
    blocks
}

fn read_block(
    root: &SystemRoot,
    sysfs: &Path,
    provider: &dyn DevicePropertyProvider,
) -> BlockDeviceInfo {
    let name = sysfs.file_name().unwrap_or_default().to_string_lossy();
    let node = root.dev_node(&name);
    let udev = provider.udev_properties(sysfs);
    let blkid = provider.blkid_properties(&node);
    let properties = merge(&udev, &blkid);
    let size_sectors: Option<u64> = read_number(&sysfs.join("size"));
    let size_bytes = size_sectors.and_then(|value| value.checked_mul(512));
    let partitions = read_partitions(root, sysfs, provider);
    let trailing_unallocated_bytes =
        trailing_unallocated(size_sectors, &partitions, root, provider);
    BlockDeviceInfo {
        device_node: root.display_path(&node),
        size_bytes,
        vendor: first(&properties, &["ID_VENDOR_FROM_DATABASE", "ID_VENDOR"])
            .or_else(|| read_trimmed(&sysfs.join("device/vendor"))),
        model: first(&properties, &["ID_MODEL_FROM_DATABASE", "ID_MODEL"])
            .or_else(|| read_trimmed(&sysfs.join("device/model"))),
        filesystem: filesystem_from(&properties),
        partitions,
        trailing_unallocated_bytes,
    }
}

fn read_partitions(
    root: &SystemRoot,
    disk_sysfs: &Path,
    provider: &dyn DevicePropertyProvider,
) -> Vec<PartitionInfo> {
    let Some(disk_name) = disk_sysfs.file_name() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(root.sys_class_block()) else {
        return Vec::new();
    };
    let disk_resolved = provider
        .resolved_device_path(disk_sysfs)
        .unwrap_or_else(|| disk_sysfs.to_path_buf());
    let mut partitions = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.join("partition").is_file() {
                return None;
            }
            let resolved = provider.resolved_device_path(&path)?;
            if !resolved.starts_with(&disk_resolved) {
                return None;
            }
            let name = entry.file_name();
            if name == disk_name {
                return None;
            }
            let node = root.dev_node(&name.to_string_lossy());
            let udev = provider.udev_properties(&path);
            let blkid = provider.blkid_properties(&node);
            let properties = merge(&udev, &blkid);
            Some(PartitionInfo {
                device_node: root.display_path(&node),
                number: read_number(&path.join("partition")),
                size_bytes: read_number(&path.join("size"))
                    .and_then(|value: u64| value.checked_mul(512)),
                part_uuid: first(&properties, &["PARTUUID", "ID_PART_ENTRY_UUID"]),
                filesystem: filesystem_from(&properties),
            })
        })
        .collect::<Vec<_>>();
    partitions.sort_by_key(|partition| partition.number);
    partitions
}

fn trailing_unallocated(
    disk_sectors: Option<u64>,
    partitions: &[PartitionInfo],
    root: &SystemRoot,
    provider: &dyn DevicePropertyProvider,
) -> Option<u64> {
    let disk_sectors = disk_sectors?;
    if partitions.is_empty() {
        return None;
    }
    let mut last_end = 0_u64;
    for partition in partitions {
        let name = partition.device_node.file_name()?;
        let sysfs = root.sys_class_block().join(name);
        let resolved = provider.resolved_device_path(&sysfs).unwrap_or(sysfs);
        let start = read_number::<u64>(&resolved.join("start"))
            .or_else(|| read_number(&root.sys_class_block().join(name).join("start")))?;
        let sectors = partition.size_bytes?.checked_div(512)?;
        last_end = last_end.max(start.checked_add(sectors)?);
    }
    disk_sectors.checked_sub(last_end)?.checked_mul(512)
}

fn is_direct_usb_descendant(
    path: &Path,
    usb: &Path,
    provider: &dyn DevicePropertyProvider,
) -> bool {
    let Some(resolved) = provider
        .resolved_device_path(path)
        .or_else(|| fs::canonicalize(path).ok())
    else {
        return false;
    };
    let resolved_usb = provider
        .resolved_device_path(usb)
        .or_else(|| fs::canonicalize(usb).ok())
        .unwrap_or_else(|| usb.to_path_buf());
    resolved
        .ancestors()
        .find(|candidate| candidate.join("idVendor").is_file())
        .is_some_and(|candidate| candidate == resolved_usb)
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

fn read_hex(path: &Path) -> Option<u16> {
    u16::from_str_radix(read_trimmed(path)?.trim_start_matches("0x"), 16).ok()
}

fn read_number<T: std::str::FromStr>(path: &Path) -> Option<T> {
    read_trimmed(path)?.parse().ok()
}

fn first(values: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| values.get(*key).filter(|value| !value.is_empty()).cloned())
}

fn filesystem_from(properties: &BTreeMap<String, String>) -> Option<FilesystemInfo> {
    let filesystem_type = first(properties, &["TYPE", "ID_FS_TYPE"]);
    let uuid = first(properties, &["UUID", "ID_FS_UUID"]);
    (filesystem_type.is_some() || uuid.is_some()).then_some(FilesystemInfo {
        filesystem_type,
        uuid,
    })
}

fn merge(
    left: &BTreeMap<String, String>,
    right: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut result = left.clone();
    result.extend(right.clone());
    result
}

fn read_query(command: &mut Command) -> BTreeMap<String, String> {
    command
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .filter_map(|line| line.split_once('='))
                .map(|(key, value)| (key.into(), value.into()))
                .collect()
        })
        .unwrap_or_default()
}

fn find_executable(name: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|directory| directory.join(name))
            .find(|path| path.is_file())
    })
}
