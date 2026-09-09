use pam_manager::device_model::*;
use pam_manager::device_security::assess_identity;
use pam_manager::devices::{collect_devices_with, DevicePropertyProvider};
use pam_manager::paths::SystemRoot;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    path: PathBuf,
    root: SystemRoot,
}

impl Fixture {
    fn new() -> Self {
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pam-manager-device-fixture-{}-{sequence}",
            std::process::id()
        ));
        for directory in [
            "sys/bus/usb/devices",
            "sys/class/block",
            "sys/class/net",
            "sys/class/input",
            "sys/class/sound",
            "proc/self",
            "dev",
        ] {
            fs::create_dir_all(path.join(directory)).unwrap();
        }
        fs::write(path.join("proc/self/mountinfo"), "").unwrap();
        Self {
            root: SystemRoot::new(&path),
            path,
        }
    }

    fn attr(&self, relative: &str, value: &str) {
        let path = self.path.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("{value}\n")).unwrap();
    }

    fn usb(&self, topology: &str, vid: &str, pid: &str, serial: Option<&str>) {
        let base = format!("sys/bus/usb/devices/{topology}");
        self.attr(&format!("{base}/idVendor"), vid);
        self.attr(&format!("{base}/idProduct"), pid);
        self.attr(&format!("{base}/busnum"), "1");
        self.attr(&format!("{base}/devnum"), "4");
        self.attr(&format!("{base}/bDeviceClass"), "00");
        if let Some(serial) = serial {
            self.attr(&format!("{base}/serial"), serial);
        }
    }

    fn interface(&self, topology: &str, suffix: &str, class: &str) {
        let base = format!("sys/bus/usb/devices/{topology}:{suffix}");
        self.attr(&format!("{base}/bInterfaceNumber"), &suffix[2..3]);
        self.attr(&format!("{base}/bInterfaceClass"), class);
        self.attr(&format!("{base}/bInterfaceSubClass"), "06");
        self.attr(&format!("{base}/bInterfaceProtocol"), "50");
        self.attr(&format!("{base}/bNumEndpoints"), "2");
    }

    fn block(&self, name: &str, partition: bool) {
        let base = format!("sys/class/block/{name}");
        self.attr(
            &format!("{base}/dev"),
            if partition { "8:241" } else { "8:240" },
        );
        self.attr(
            &format!("{base}/size"),
            if partition { "1024" } else { "4096" },
        );
        if partition {
            self.attr(&format!("{base}/partition"), "1");
            self.attr(&format!("{base}/start"), "2048");
        } else {
            self.attr(&format!("{base}/removable"), "1");
            self.attr(&format!("{base}/ro"), "0");
            self.attr(&format!("{base}/queue/logical_block_size"), "512");
            self.attr(&format!("{base}/queue/physical_block_size"), "4096");
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct FakeProvider {
    root: PathBuf,
}

impl DevicePropertyProvider for FakeProvider {
    fn capabilities(&self) -> InspectorCapabilities {
        InspectorCapabilities::default()
    }

    fn udev_properties(&self, path: &Path) -> BTreeMap<String, String> {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        match name.as_ref() {
            "sdz" => map(&[
                ("ID_BUS", "usb"),
                ("ID_MODEL", "Flash_A"),
                ("ID_SERIAL_SHORT", "SERIAL-A"),
                ("ID_WWN", "0x112233"),
            ]),
            "sdz1" => map(&[
                ("ID_PART_ENTRY_UUID", "PART-A"),
                ("ID_FS_TYPE", "vfat"),
                ("ID_FS_UUID", "FS-A"),
            ]),
            _ if name == "1-1" => map(&[("ID_SERIAL", "Vendor_Flash_A_SERIAL-A")]),
            _ => BTreeMap::new(),
        }
    }

    fn blkid_properties(&self, node: &Path) -> BTreeMap<String, String> {
        match node
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_ref()
        {
            "sdz" => map(&[("PTTYPE", "gpt"), ("PTUUID", "DISK-A")]),
            "sdz1" => map(&[("TYPE", "vfat"), ("UUID", "FS-A"), ("PARTUUID", "PART-A")]),
            _ => BTreeMap::new(),
        }
    }

    fn resolved_device_path(&self, path: &Path) -> Option<PathBuf> {
        let name = path.file_name()?.to_string_lossy();
        let usb = self.root.join("sys/bus/usb/devices");
        let storage_parent = if usb.join("1-1.2/idVendor").is_file() {
            "1-1.2"
        } else {
            "1-1"
        };
        match name.as_ref() {
            "sdz" => Some(usb.join(storage_parent).join("storage/block/sdz")),
            "sdz1" => Some(usb.join(storage_parent).join("storage/block/sdz/sdz1")),
            "sdy" => Some(usb.join("1-2/storage/block/sdy")),
            "event42" => Some(usb.join("1-3/1-3:1.0/input/input42/event42")),
            "card9" => Some(usb.join("1-3/1-3:1.1/sound/card9")),
            _ => Some(path.to_path_buf()),
        }
    }

    fn persistent_names(&self, node: &Path) -> Vec<PersistentName> {
        let name = node.file_name().unwrap_or_default().to_string_lossy();
        if name == "sdz" {
            vec![
                persistent(PersistentNameKind::ById, "usb-Flash_A_SERIAL-A", "/dev/sdz"),
                persistent(PersistentNameKind::ByPath, "pci-port-usb", "/dev/sdz"),
            ]
        } else if name == "sdz1" {
            vec![persistent(PersistentNameKind::ByUuid, "FS-A", "/dev/sdz1")]
        } else {
            Vec::new()
        }
    }
}

fn map(values: &[(&str, &str)]) -> BTreeMap<String, String> {
    values
        .iter()
        .map(|(k, v)| ((*k).into(), (*v).into()))
        .collect()
}

fn persistent(kind: PersistentNameKind, name: &str, target: &str) -> PersistentName {
    PersistentName {
        kind,
        path: PathBuf::from("/dev/disk")
            .join(match kind {
                PersistentNameKind::ById => "by-id",
                PersistentNameKind::ByPath => "by-path",
                PersistentNameKind::ByUuid => "by-uuid",
                PersistentNameKind::ByLabel => "by-label",
                PersistentNameKind::ByPartUuid => "by-partuuid",
                PersistentNameKind::ByPartLabel => "by-partlabel",
            })
            .join(name),
        target: PathBuf::from(target),
    }
}

#[test]
fn groups_usb_storage_and_collects_partition_metadata() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "1234", "5678", Some("SERIAL-A"));
    fixture.interface("1-1", "1.0", "08");
    fixture.block("sdz", false);
    fixture.block("sdz1", true);
    let provider = FakeProvider {
        root: fixture.path.clone(),
    };

    let inventory = collect_devices_with(&fixture.root, false, &provider).unwrap();
    let flash = inventory
        .devices
        .iter()
        .find(|d| d.scan_id == "usb:1-1")
        .unwrap();
    assert_eq!(flash.class, DeviceClass::Storage);
    assert_eq!(flash.usb.as_ref().unwrap().vendor_id, Some(0x1234));
    assert_eq!(
        flash.usb.as_ref().unwrap().serial.as_deref(),
        Some("SERIAL-A")
    );
    assert_eq!(flash.block_devices.len(), 1);
    let block = &flash.block_devices[0];
    assert_eq!(block.logical_sector_size, Some(512));
    assert_eq!(block.physical_sector_size, Some(4096));
    assert_eq!(block.disk_identifier.as_deref(), Some("DISK-A"));
    assert_eq!(block.partitions[0].part_uuid.as_deref(), Some("PART-A"));
    assert_eq!(
        block.partitions[0]
            .filesystem
            .as_ref()
            .unwrap()
            .uuid
            .as_deref(),
        Some("FS-A")
    );
    assert!(block
        .persistent_names
        .iter()
        .any(|n| n.kind == PersistentNameKind::ById));
    assert!(block
        .persistent_names
        .iter()
        .any(|n| n.kind == PersistentNameKind::ByPath));

    let identity = assess_identity(flash);
    let by_path = identity
        .identifiers
        .iter()
        .find(|i| i.kind == IdentifierKind::ByPathName)
        .unwrap();
    assert_eq!(by_path.security_class, SecurityClass::HostDependent);
    let uuid = identity
        .identifiers
        .iter()
        .find(|i| i.kind == IdentifierKind::FilesystemUuid)
        .unwrap();
    assert_eq!(uuid.security_class, SecurityClass::MediaMetadata);
    assert!(!identity.cryptographic_hardware_proof_detected);
}

#[test]
fn missing_and_malformed_usb_attributes_are_best_effort() {
    let fixture = Fixture::new();
    fixture.usb("1-2", "not-hex", "0001", None);
    fixture.interface("1-2", "1.0", "08");
    fixture.block("sdy", false);
    let provider = FakeProvider {
        root: fixture.path.clone(),
    };
    let inventory = collect_devices_with(&fixture.root, false, &provider).unwrap();
    let device = inventory
        .devices
        .iter()
        .find(|d| d.scan_id == "usb:1-2")
        .unwrap();
    assert_eq!(device.usb.as_ref().unwrap().vendor_id, None);
    assert_eq!(device.usb.as_ref().unwrap().serial, None);
    assert_eq!(device.block_devices[0].wwn, None);
    assert!(device
        .findings
        .iter()
        .any(|finding| finding.kind == DeviceFindingKind::AttributeMalformed));
}

#[test]
fn multifunction_device_is_one_physical_row_with_child_objects() {
    let fixture = Fixture::new();
    fixture.usb("1-3", "9999", "0001", Some("COMPOSITE"));
    fixture.interface("1-3", "1.0", "01");
    fixture.interface("1-3", "1.1", "03");
    fs::create_dir_all(fixture.path.join("sys/class/input/event42")).unwrap();
    fs::create_dir_all(fixture.path.join("sys/class/sound/card9")).unwrap();
    let provider = FakeProvider {
        root: fixture.path.clone(),
    };
    let inventory = collect_devices_with(&fixture.root, false, &provider).unwrap();
    assert_eq!(inventory.devices.len(), 1);
    assert_eq!(inventory.devices[0].class, DeviceClass::Multifunction);
    assert!(inventory.devices[0]
        .os_objects
        .contains(&"input:event42".into()));
    assert!(inventory.devices[0]
        .os_objects
        .contains(&"sound:card9".into()));
}

#[test]
fn nearest_usb_parent_prevents_hub_from_claiming_child_storage() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "1111", "0001", None);
    fixture.interface("1-1", "1.0", "09");
    fixture.usb("1-1.2", "2222", "0002", Some("CHILD"));
    fixture.interface("1-1.2", "1.0", "08");
    fixture.block("sdz", false);
    let provider = FakeProvider {
        root: fixture.path.clone(),
    };
    let inventory = collect_devices_with(&fixture.root, false, &provider).unwrap();
    let hub = inventory
        .devices
        .iter()
        .find(|d| d.scan_id == "usb:1-1")
        .unwrap();
    let child = inventory
        .devices
        .iter()
        .find(|d| d.scan_id == "usb:1-1.2")
        .unwrap();
    assert!(hub.block_devices.is_empty());
    assert_eq!(child.block_devices.len(), 1);
}

#[test]
fn a_disconnected_scan_id_is_absent_after_refresh_scan() {
    let fixture = Fixture::new();
    fixture.usb("1-2", "1234", "0002", None);
    let provider = FakeProvider {
        root: fixture.path.clone(),
    };
    let first = collect_devices_with(&fixture.root, false, &provider).unwrap();
    assert!(first.devices.iter().any(|d| d.scan_id == "usb:1-2"));
    fs::remove_dir_all(fixture.path.join("sys/bus/usb/devices/1-2")).unwrap();
    let second = collect_devices_with(&fixture.root, false, &provider).unwrap();
    assert!(!second.devices.iter().any(|d| d.scan_id == "usb:1-2"));
}
