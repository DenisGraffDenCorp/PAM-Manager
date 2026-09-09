use crate::device_model::*;
use crate::paths::SystemRoot;
use crate::{ReadError, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub trait DevicePropertyProvider {
    fn capabilities(&self) -> InspectorCapabilities;
    fn udev_properties(&self, sysfs_path: &Path) -> BTreeMap<String, String>;
    fn blkid_properties(&self, device_node: &Path) -> BTreeMap<String, String>;
    fn resolved_device_path(&self, sysfs_path: &Path) -> Option<PathBuf>;
    fn persistent_names(&self, device_node: &Path) -> Vec<PersistentName>;
}

pub struct SystemDevicePropertyProvider {
    root: SystemRoot,
    udevadm: Option<PathBuf>,
    blkid: Option<PathBuf>,
    capabilities: InspectorCapabilities,
}

impl SystemDevicePropertyProvider {
    pub fn detect(root: &SystemRoot) -> Self {
        let enabled = root.is_real_system();
        let udevadm = enabled.then(|| find_executable("udevadm")).flatten();
        let blkid = enabled.then(|| find_executable("blkid")).flatten();
        Self {
            root: root.clone(),
            capabilities: InspectorCapabilities {
                udevadm: udevadm.is_some(),
                blkid: blkid.is_some(),
                lsusb: enabled && find_executable("lsusb").is_some(),
                bluetoothctl: enabled && find_executable("bluetoothctl").is_some(),
            },
            udevadm,
            blkid,
        }
    }
}

impl DevicePropertyProvider for SystemDevicePropertyProvider {
    fn capabilities(&self) -> InspectorCapabilities {
        self.capabilities.clone()
    }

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
        // Explicit-device export mode only prints metadata known to libblkid.
        // For an unprivileged user this may come from the existing cache.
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

    fn persistent_names(&self, device_node: &Path) -> Vec<PersistentName> {
        persistent_names_from_dev(&self.root, device_node)
    }
}

pub fn collect_devices(root: &SystemRoot, include_all: bool) -> Result<DeviceInventory> {
    let provider = SystemDevicePropertyProvider::detect(root);
    collect_devices_with(root, include_all, &provider)
}

pub fn collect_devices_with(
    root: &SystemRoot,
    include_all: bool,
    provider: &dyn DevicePropertyProvider,
) -> Result<DeviceInventory> {
    let usb_directory = root.sys_usb_devices();
    let entries =
        fs::read_dir(&usb_directory).map_err(|error| ReadError::new(&usb_directory, error))?;
    let mountpoints = read_mountinfo(root);
    let mut devices = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|error| ReadError::new(&usb_directory, error))?;
        let path = entry.path();
        let topology = entry.file_name().to_string_lossy().into_owned();
        if topology.starts_with("usb") || topology.contains(':') || !path.join("idVendor").exists()
        {
            continue;
        }
        devices.push(read_usb_device(
            root,
            &path,
            &topology,
            provider,
            &mountpoints,
        ));
    }

    let mut hidden_supported_objects = Vec::new();
    read_network_devices(
        root,
        include_all,
        &mut devices,
        &mut hidden_supported_objects,
    );
    devices.sort_by(|left, right| left.scan_id.cmp(&right.scan_id));
    hidden_supported_objects.sort_by(|left, right| left.scan_id.cmp(&right.scan_id));
    Ok(DeviceInventory {
        devices,
        hidden_supported_objects,
        capabilities: provider.capabilities(),
    })
}

pub fn refresh_device(
    root: &SystemRoot,
    scan_id: &str,
    include_all: bool,
) -> Result<Option<DeviceInfo>> {
    let inventory = collect_devices(root, include_all)?;
    Ok(inventory
        .devices
        .into_iter()
        .chain(inventory.hidden_supported_objects)
        .find(|device| device.scan_id == scan_id))
}

fn read_usb_device(
    root: &SystemRoot,
    path: &Path,
    topology: &str,
    provider: &dyn DevicePropertyProvider,
    mountpoints: &BTreeMap<String, Vec<MountInfo>>,
) -> DeviceInfo {
    let mut raw_sysfs = Vec::new();
    let mut findings = Vec::new();
    let text = |name: &str, raw: &mut Vec<SourcedValue>, findings: &mut Vec<DeviceFinding>| {
        read_attribute(path, name, raw, findings)
    };
    let interfaces = read_usb_interfaces(path, topology, root, &mut findings);
    let udev_properties = provider.udev_properties(path);
    let resolved_path = provider
        .resolved_device_path(path)
        .unwrap_or_else(|| path.to_path_buf());
    let mut os_objects = collect_usb_os_objects(root, &resolved_path, provider);
    let block_devices = read_usb_blocks(root, &resolved_path, provider, mountpoints, &mut findings);
    os_objects.sort();
    os_objects.dedup();

    let usb = UsbDeviceInfo {
        topology_path: topology.to_owned(),
        parent_hub: parent_hub(topology),
        bus_number: parse_decimal_checked(
            text("busnum", &mut raw_sysfs, &mut findings),
            "busnum",
            &mut findings,
        ),
        device_number: parse_decimal_checked(
            text("devnum", &mut raw_sysfs, &mut findings),
            "devnum",
            &mut findings,
        ),
        vendor_id: parse_hex_u16_checked(
            text("idVendor", &mut raw_sysfs, &mut findings),
            "idVendor",
            &mut findings,
        ),
        product_id: parse_hex_u16_checked(
            text("idProduct", &mut raw_sysfs, &mut findings),
            "idProduct",
            &mut findings,
        ),
        usb_version: text("version", &mut raw_sysfs, &mut findings),
        device_revision: text("bcdDevice", &mut raw_sysfs, &mut findings),
        manufacturer: text("manufacturer", &mut raw_sysfs, &mut findings),
        product: text("product", &mut raw_sysfs, &mut findings),
        serial: text("serial", &mut raw_sysfs, &mut findings),
        device_class: parse_hex_u8(text("bDeviceClass", &mut raw_sysfs, &mut findings)),
        device_subclass: parse_hex_u8(text("bDeviceSubClass", &mut raw_sysfs, &mut findings)),
        device_protocol: parse_hex_u8(text("bDeviceProtocol", &mut raw_sysfs, &mut findings)),
        max_packet_size: parse_decimal(text("bMaxPacketSize0", &mut raw_sysfs, &mut findings)),
        configuration_count: parse_decimal(text(
            "bNumConfigurations",
            &mut raw_sysfs,
            &mut findings,
        )),
        active_configuration: text("bConfigurationValue", &mut raw_sysfs, &mut findings),
        speed_mbps: text("speed", &mut raw_sysfs, &mut findings),
        authorized: parse_bool(text("authorized", &mut raw_sysfs, &mut findings)),
        max_power: text("bMaxPower", &mut raw_sysfs, &mut findings),
        power_control: read_attribute(
            &path.join("power"),
            "control",
            &mut raw_sysfs,
            &mut findings,
        ),
        driver: symlink_basename(&path.join("driver")),
        interfaces,
    };
    let class = physical_class(&usb.interfaces, !block_devices.is_empty());
    let name = usb
        .product
        .clone()
        .or_else(|| udev_properties.get("ID_MODEL").cloned())
        .or_else(|| {
            block_devices
                .first()
                .and_then(|block| match (&block.vendor, &block.model) {
                    (Some(vendor), Some(model)) => Some(format!("{vendor} {model}")),
                    (None, Some(model)) => Some(model.clone()),
                    (Some(vendor), None) => Some(vendor.clone()),
                    (None, None) => None,
                })
        })
        .or_else(|| usb.manufacturer.clone())
        .or_else(|| match (usb.vendor_id, usb.product_id) {
            (Some(vendor), Some(product)) => Some(format!("USB {vendor:04x}:{product:04x}")),
            _ => None,
        })
        .unwrap_or_else(|| format!("USB {topology}"));
    DeviceInfo {
        scan_id: format!("usb:{topology}"),
        name,
        bus: DeviceBus::Usb,
        class,
        sysfs_path: root.display_path(path),
        os_objects,
        usb: Some(usb),
        block_devices,
        udev_properties,
        raw_sysfs,
        findings,
    }
}

fn read_usb_interfaces(
    device_path: &Path,
    topology: &str,
    root: &SystemRoot,
    findings: &mut Vec<DeviceFinding>,
) -> Vec<UsbInterfaceInfo> {
    let Some(directory) = device_path.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(directory) else {
        return Vec::new();
    };
    let prefix = format!("{topology}:");
    let mut interfaces = entries
        .flatten()
        .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
        .map(|entry| {
            let path = entry.path();
            let mut raw = Vec::new();
            let mut read = |name: &str, raw: &mut Vec<SourcedValue>| {
                read_attribute(&path, name, raw, findings)
            };
            let interface = UsbInterfaceInfo {
                sysfs_name: entry.file_name().to_string_lossy().into_owned(),
                number: parse_hex_u8(read("bInterfaceNumber", &mut raw)),
                class: parse_hex_u8(read("bInterfaceClass", &mut raw)),
                subclass: parse_hex_u8(read("bInterfaceSubClass", &mut raw)),
                protocol: parse_hex_u8(read("bInterfaceProtocol", &mut raw)),
                alternate_setting: parse_decimal(read("bAlternateSetting", &mut raw)),
                endpoint_count: parse_decimal(read("bNumEndpoints", &mut raw)),
                driver: symlink_basename(&path.join("driver")),
                raw_sysfs: raw,
            };
            let _ = root;
            interface
        })
        .collect::<Vec<_>>();
    interfaces.sort_by(|left, right| left.sysfs_name.cmp(&right.sysfs_name));
    interfaces
}

fn read_usb_blocks(
    root: &SystemRoot,
    usb_path: &Path,
    provider: &dyn DevicePropertyProvider,
    mountpoints: &BTreeMap<String, Vec<MountInfo>>,
    findings: &mut Vec<DeviceFinding>,
) -> Vec<BlockDeviceInfo> {
    let Ok(entries) = fs::read_dir(root.sys_class_block()) else {
        return Vec::new();
    };
    let mut disks = Vec::new();
    for entry in entries.flatten() {
        let sysfs = entry.path();
        if sysfs.join("partition").exists() || !is_direct_usb_descendant(&sysfs, usb_path, provider)
        {
            continue;
        }
        disks.push(read_block_device(
            root,
            &sysfs,
            provider,
            mountpoints,
            findings,
        ));
    }
    disks.sort_by(|left, right| left.kernel_name.cmp(&right.kernel_name));
    disks
}

fn read_block_device(
    root: &SystemRoot,
    sysfs: &Path,
    provider: &dyn DevicePropertyProvider,
    mountpoints: &BTreeMap<String, Vec<MountInfo>>,
    findings: &mut Vec<DeviceFinding>,
) -> BlockDeviceInfo {
    let kernel_name = sysfs
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let device_node = root.display_path(&root.dev_node(&kernel_name));
    let query_node = root.dev_node(&kernel_name);
    let udev = provider.udev_properties(sysfs);
    let blkid = provider.blkid_properties(&query_node);
    let properties = merged_properties(&udev, &blkid);
    let mut raw_sysfs = Vec::new();
    let mut read = |directory: &Path, name: &str, raw: &mut Vec<SourcedValue>| {
        read_attribute(directory, name, raw, findings)
    };
    let disk_resolved = provider
        .resolved_device_path(sysfs)
        .unwrap_or_else(|| sysfs.to_path_buf());
    let partitions = read_partitions(root, &kernel_name, &disk_resolved, provider, mountpoints);
    BlockDeviceInfo {
        kernel_name,
        device_node: device_node.clone(),
        device_node_present: query_node.exists(),
        major_minor: read(sysfs, "dev", &mut raw_sysfs),
        size_bytes: parse_decimal::<u64>(read(sysfs, "size", &mut raw_sysfs))
            .map(|value| value.saturating_mul(512)),
        removable: parse_bool(read(sysfs, "removable", &mut raw_sysfs)),
        hotplug: properties
            .get("HOTPLUG")
            .and_then(|value| parse_bool(Some(value.clone()))),
        read_only: parse_bool(read(sysfs, "ro", &mut raw_sysfs)),
        logical_sector_size: parse_decimal(read(
            &sysfs.join("queue"),
            "logical_block_size",
            &mut raw_sysfs,
        )),
        physical_sector_size: parse_decimal(read(
            &sysfs.join("queue"),
            "physical_block_size",
            &mut raw_sysfs,
        )),
        rotational: parse_bool(read(&sysfs.join("queue"), "rotational", &mut raw_sysfs)),
        transport: properties.get("ID_BUS").cloned(),
        vendor: first_value(&properties, &["ID_VENDOR", "ID_VENDOR_FROM_DATABASE"])
            .or_else(|| read(&sysfs.join("device"), "vendor", &mut raw_sysfs)),
        model: properties
            .get("ID_MODEL")
            .cloned()
            .or_else(|| read(&sysfs.join("device"), "model", &mut raw_sysfs)),
        revision: properties
            .get("ID_REVISION")
            .cloned()
            .or_else(|| read(&sysfs.join("device"), "rev", &mut raw_sysfs)),
        serial: first_value(&properties, &["ID_SCSI_SERIAL", "ID_SERIAL_SHORT"])
            .or_else(|| read(&sysfs.join("device"), "serial", &mut raw_sysfs)),
        wwn: first_value(&properties, &["ID_WWN_WITH_EXTENSION", "ID_WWN"]),
        partition_table_type: first_value(&properties, &["PTTYPE", "ID_PART_TABLE_TYPE"]),
        disk_identifier: first_value(&properties, &["PTUUID", "ID_PART_TABLE_UUID"]),
        filesystem: filesystem_from_properties(&udev, &blkid),
        partitions,
        persistent_names: provider.persistent_names(&query_node),
        udev_properties: udev,
        raw_sysfs,
    }
}

fn read_partitions(
    root: &SystemRoot,
    disk_name: &str,
    disk_path: &Path,
    provider: &dyn DevicePropertyProvider,
    mountpoints: &BTreeMap<String, Vec<MountInfo>>,
) -> Vec<PartitionInfo> {
    let Ok(entries) = fs::read_dir(root.sys_class_block()) else {
        return Vec::new();
    };
    let mut partitions = Vec::new();
    for entry in entries.flatten() {
        let sysfs = entry.path();
        if !sysfs.join("partition").exists() || !is_descendant(&sysfs, disk_path, provider) {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(disk_name) {
            continue;
        }
        let node = root.dev_node(&name);
        let udev = provider.udev_properties(&sysfs);
        let blkid = provider.blkid_properties(&node);
        let properties = merged_properties(&udev, &blkid);
        let major_minor = read_trimmed(&sysfs.join("dev"));
        partitions.push(PartitionInfo {
            kernel_name: name,
            device_node: root.display_path(&node),
            device_node_present: node.exists(),
            number: parse_decimal(read_trimmed(&sysfs.join("partition"))),
            start_sector: parse_decimal(read_trimmed(&sysfs.join("start"))),
            size_bytes: parse_decimal::<u64>(read_trimmed(&sysfs.join("size")))
                .map(|value| value.saturating_mul(512)),
            partition_type: first_value(&properties, &["PART_ENTRY_TYPE", "ID_PART_ENTRY_TYPE"]),
            part_uuid: first_value(
                &properties,
                &["PARTUUID", "PART_ENTRY_UUID", "ID_PART_ENTRY_UUID"],
            ),
            part_label: first_value(
                &properties,
                &["PARTLABEL", "PART_ENTRY_NAME", "ID_PART_ENTRY_NAME"],
            ),
            gpt_attributes: first_value(&properties, &["PART_ENTRY_FLAGS", "ID_PART_ENTRY_FLAGS"]),
            filesystem: filesystem_from_properties(&udev, &blkid),
            mountpoints: major_minor
                .as_ref()
                .and_then(|key| mountpoints.get(key))
                .cloned()
                .unwrap_or_default(),
            persistent_names: provider.persistent_names(&node),
            udev_properties: udev,
        });
    }
    partitions.sort_by_key(|partition| partition.number);
    partitions
}

fn filesystem_from_properties(
    udev: &BTreeMap<String, String>,
    blkid: &BTreeMap<String, String>,
) -> Option<FilesystemInfo> {
    let merged = merged_properties(udev, blkid);
    let filesystem_type = first_value(&merged, &["TYPE", "ID_FS_TYPE"]);
    let version = first_value(&merged, &["VERSION", "ID_FS_VERSION"]);
    let usage = first_value(&merged, &["USAGE", "ID_FS_USAGE"]);
    let label = first_value(&merged, &["LABEL", "ID_FS_LABEL"]);
    let uuid = first_value(&merged, &["UUID", "ID_FS_UUID"]);
    if filesystem_type.is_none() && label.is_none() && uuid.is_none() {
        return None;
    }
    Some(FilesystemInfo {
        filesystem_type,
        version,
        usage,
        label,
        uuid,
        size_bytes: first_value(&merged, &["SIZE", "ID_FS_SIZE"])
            .and_then(|value| value.parse().ok()),
        source: if blkid.is_empty() {
            DeviceDataSource::UdevProperty("ID_FS_*".into())
        } else {
            DeviceDataSource::Blkid
        },
    })
}

fn collect_usb_os_objects(
    root: &SystemRoot,
    usb_path: &Path,
    provider: &dyn DevicePropertyProvider,
) -> Vec<String> {
    let mut objects = Vec::new();
    for (directory, prefix, include) in [
        (root.sys_class_net(), "net", ObjectFilter::All),
        (root.sys_class_input(), "input", ObjectFilter::Event),
        (root.sys_class_sound(), "sound", ObjectFilter::Card),
    ] {
        let Ok(entries) = fs::read_dir(directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !include.matches(&name)
                || !is_direct_usb_descendant(&entry.path(), usb_path, provider)
            {
                continue;
            }
            objects.push(format!("{prefix}:{name}"));
        }
    }
    objects
}

enum ObjectFilter {
    All,
    Event,
    Card,
}
impl ObjectFilter {
    fn matches(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Event => name.starts_with("event"),
            Self::Card => name.starts_with("card"),
        }
    }
}

fn read_network_devices(
    root: &SystemRoot,
    include_all: bool,
    devices: &mut Vec<DeviceInfo>,
    hidden: &mut Vec<DeviceInfo>,
) {
    let Ok(entries) = fs::read_dir(root.sys_class_net()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let resolved = fs::canonicalize(entry.path()).unwrap_or_else(|_| entry.path());
        if devices
            .iter()
            .any(|device| device.os_objects.contains(&format!("net:{name}")))
        {
            continue;
        }
        let virtual_object = name == "lo" || resolved.to_string_lossy().contains("/virtual/");
        let bus = if virtual_object {
            DeviceBus::Virtual
        } else if resolved.to_string_lossy().contains("/pci") {
            DeviceBus::Pci
        } else {
            DeviceBus::Platform
        };
        let info = DeviceInfo {
            scan_id: format!("net:{name}"),
            name: name.clone(),
            bus,
            class: DeviceClass::Network,
            sysfs_path: root.display_path(&entry.path()),
            os_objects: vec![name],
            usb: None,
            block_devices: Vec::new(),
            udev_properties: BTreeMap::new(),
            raw_sysfs: Vec::new(),
            findings: Vec::new(),
        };
        if virtual_object && !include_all {
            hidden.push(info)
        } else {
            devices.push(info)
        }
    }
}

fn read_attribute(
    directory: &Path,
    name: &str,
    raw: &mut Vec<SourcedValue>,
    findings: &mut Vec<DeviceFinding>,
) -> Option<String> {
    let path = directory.join(name);
    match fs::read_to_string(&path) {
        Ok(value) => {
            let value = value.trim().to_owned();
            raw.push(SourcedValue {
                name: name.into(),
                value: value.clone(),
                source: DeviceDataSource::Sysfs(path),
            });
            (!value.is_empty()).then_some(value)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            findings.push(DeviceFinding {
                kind: DeviceFindingKind::PermissionDenied,
                context: path.display().to_string(),
            });
            None
        }
        Err(_) => None,
    }
}

fn read_mountinfo(root: &SystemRoot) -> BTreeMap<String, Vec<MountInfo>> {
    let Ok(contents) = fs::read_to_string(root.proc_self_mountinfo()) else {
        return BTreeMap::new();
    };
    let mut mounts = BTreeMap::<String, Vec<MountInfo>>::new();
    for line in contents.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.len() < 6 {
            continue;
        }
        mounts.entry(fields[2].into()).or_default().push(MountInfo {
            mountpoint: unescape_mountinfo(fields[4]),
            read_only: fields[5].split(',').any(|option| option == "ro"),
        });
    }
    mounts
}

fn persistent_names_from_dev(root: &SystemRoot, node: &Path) -> Vec<PersistentName> {
    let Some(node_name) = node.file_name() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for (directory, kind) in [
        ("by-id", PersistentNameKind::ById),
        ("by-path", PersistentNameKind::ByPath),
        ("by-uuid", PersistentNameKind::ByUuid),
        ("by-label", PersistentNameKind::ByLabel),
        ("by-partuuid", PersistentNameKind::ByPartUuid),
        ("by-partlabel", PersistentNameKind::ByPartLabel),
    ] {
        let path = root.dev_disk().join(directory);
        let Ok(entries) = fs::read_dir(path) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(target) = fs::canonicalize(entry.path()) else {
                continue;
            };
            if target.file_name() == Some(node_name) {
                names.push(PersistentName {
                    kind,
                    path: root.display_path(&entry.path()),
                    target: root.display_path(&target),
                });
            }
        }
    }
    names.sort_by(|left, right| left.path.cmp(&right.path));
    names
}

fn physical_class(interfaces: &[UsbInterfaceInfo], has_block: bool) -> DeviceClass {
    let classes = interfaces
        .iter()
        .filter_map(|interface| interface.class)
        .collect::<BTreeSet<_>>();
    if classes.len() > 1 {
        return DeviceClass::Multifunction;
    }
    match classes.iter().next().copied() {
        Some(0x08) if has_block => DeviceClass::Storage,
        Some(0x08) => DeviceClass::Storage,
        Some(0x01) => DeviceClass::Audio,
        Some(0x03) => DeviceClass::Input,
        Some(0x09) => DeviceClass::Hub,
        Some(0x0b) => DeviceClass::SmartCard,
        Some(_) => DeviceClass::Other,
        None if has_block => DeviceClass::Storage,
        None => DeviceClass::Unknown,
    }
}

fn is_descendant(path: &Path, ancestor: &Path, provider: &dyn DevicePropertyProvider) -> bool {
    provider
        .resolved_device_path(path)
        .is_some_and(|path| path.starts_with(ancestor))
        || fs::canonicalize(path)
            .ok()
            .is_some_and(|path| path.starts_with(ancestor))
}

// A hub is an ancestor of every device attached below it.  Plain prefix matching
// would therefore assign a child's block/input nodes to both the child and the
// hub.  The nearest ancestor exposing USB device descriptor attributes is the
// physical USB entity that owns the operating-system object.
fn is_direct_usb_descendant(
    path: &Path,
    usb_device: &Path,
    provider: &dyn DevicePropertyProvider,
) -> bool {
    let Some(resolved_path) = provider
        .resolved_device_path(path)
        .or_else(|| fs::canonicalize(path).ok())
    else {
        return false;
    };
    let Some(resolved_usb) = provider
        .resolved_device_path(usb_device)
        .or_else(|| fs::canonicalize(usb_device).ok())
    else {
        return false;
    };

    resolved_path
        .ancestors()
        .find(|candidate| candidate.join("idVendor").is_file())
        .is_some_and(|candidate| candidate == resolved_usb)
}

fn parent_hub(topology: &str) -> Option<String> {
    topology
        .rsplit_once('.')
        .map(|(parent, _)| parent.to_owned())
        .or_else(|| topology.split_once('-').map(|(bus, _)| format!("usb{bus}")))
}

fn parse_hex_u8(value: Option<String>) -> Option<u8> {
    u8::from_str_radix(value?.trim_start_matches("0x"), 16).ok()
}
fn parse_hex_u16(value: Option<String>) -> Option<u16> {
    u16::from_str_radix(value?.trim_start_matches("0x"), 16).ok()
}
fn parse_hex_u16_checked(
    value: Option<String>,
    name: &str,
    findings: &mut Vec<DeviceFinding>,
) -> Option<u16> {
    let parsed = parse_hex_u16(value.clone());
    if value.is_some() && parsed.is_none() {
        findings.push(DeviceFinding {
            kind: DeviceFindingKind::AttributeMalformed,
            context: name.into(),
        });
    }
    parsed
}
fn parse_decimal_checked<T: std::str::FromStr>(
    value: Option<String>,
    name: &str,
    findings: &mut Vec<DeviceFinding>,
) -> Option<T> {
    let parsed = value.as_ref().and_then(|value| value.parse().ok());
    if value.is_some() && parsed.is_none() {
        findings.push(DeviceFinding {
            kind: DeviceFindingKind::AttributeMalformed,
            context: name.into(),
        });
    }
    parsed
}
fn parse_decimal<T: std::str::FromStr>(value: Option<String>) -> Option<T> {
    value?.parse().ok()
}
fn parse_bool(value: Option<String>) -> Option<bool> {
    match value?.as_str() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}
fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}
fn symlink_basename(path: &Path) -> Option<String> {
    fs::read_link(path)
        .ok()?
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
}
fn first_value(properties: &BTreeMap<String, String>, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|key| {
        properties
            .get(*key)
            .filter(|value| !value.is_empty())
            .cloned()
    })
}
fn merged_properties(
    first: &BTreeMap<String, String>,
    second: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut result = first.clone();
    result.extend(second.clone());
    result
}
fn read_query(command: &mut Command) -> BTreeMap<String, String> {
    command
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| parse_properties(&String::from_utf8_lossy(&output.stdout)))
        .unwrap_or_default()
}
fn parse_properties(contents: &str) -> BTreeMap<String, String> {
    contents
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.into(), value.into()))
        .collect()
}
fn find_executable(name: &str) -> Option<PathBuf> {
    env::var_os("PATH").and_then(|paths| {
        env::split_paths(&paths)
            .map(|directory| directory.join(name))
            .find(|path| path.is_file())
    })
}
fn unescape_mountinfo(value: &str) -> String {
    value
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::{parent_hub, parse_properties, physical_class};
    use crate::device_model::{DeviceClass, UsbInterfaceInfo};

    #[test]
    fn topology_parent_and_usb_class_are_typed() {
        assert_eq!(parent_hub("2-9.1"), Some("2-9".into()));
        assert_eq!(parent_hub("1-2"), Some("usb1".into()));
        let interface = |class| UsbInterfaceInfo {
            sysfs_name: "x".into(),
            number: None,
            class: Some(class),
            subclass: None,
            protocol: None,
            alternate_setting: None,
            endpoint_count: None,
            driver: None,
            raw_sysfs: Vec::new(),
        };
        assert_eq!(
            physical_class(&[interface(0x08)], true),
            DeviceClass::Storage
        );
        assert_eq!(
            physical_class(&[interface(0x01), interface(0x03)], false),
            DeviceClass::Multifunction
        );
    }

    #[test]
    fn parses_machine_key_value_output() {
        let values = parse_properties("ID_SERIAL=a_b_123\nID_FS_UUID=abcd\n");
        assert_eq!(values["ID_SERIAL"], "a_b_123");
    }
}
