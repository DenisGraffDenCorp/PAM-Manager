use pam_manager::devices::{collect_devices_with, DevicePropertyProvider};
use pam_manager::paths::SystemRoot;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    path: PathBuf,
    root: SystemRoot,
}
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "pam-manager-usb-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        for directory in ["sys/bus/usb/devices", "sys/class/block", "dev"] {
            fs::create_dir_all(path.join(directory)).unwrap();
        }
        Self {
            root: SystemRoot::new(&path),
            path,
        }
    }
    fn attr(&self, path: &str, value: &str) {
        let path = self.path.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, format!("{value}\n")).unwrap();
    }
    fn usb(&self, topology: &str, vid: &str, pid: &str, serial: Option<&str>) {
        let base = format!("sys/bus/usb/devices/{topology}");
        self.attr(&format!("{base}/idVendor"), vid);
        self.attr(&format!("{base}/idProduct"), pid);
        if let Some(serial) = serial {
            self.attr(&format!("{base}/serial"), serial);
        }
    }
    fn disk(&self, name: &str, sectors: u64) {
        self.attr(
            &format!("sys/class/block/{name}/size"),
            &sectors.to_string(),
        );
    }
    fn partition(&self, name: &str, number: u32, start: u64, sectors: u64) {
        self.attr(
            &format!("sys/class/block/{name}/partition"),
            &number.to_string(),
        );
        self.attr(&format!("sys/class/block/{name}/start"), &start.to_string());
        self.attr(
            &format!("sys/class/block/{name}/size"),
            &sectors.to_string(),
        );
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Provider {
    root: PathBuf,
}
impl DevicePropertyProvider for Provider {
    fn udev_properties(&self, path: &Path) -> BTreeMap<String, String> {
        match path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .as_ref()
        {
            "sdz" => map(&[("ID_VENDOR", "Vendor"), ("ID_MODEL", "Flash")]),
            "sdz1" => map(&[
                ("ID_PART_ENTRY_UUID", "PART-A"),
                ("ID_FS_TYPE", "vfat"),
                ("ID_FS_UUID", "FS-A"),
            ]),
            "sdz2" => map(&[
                ("ID_PART_ENTRY_UUID", "PART-B"),
                ("ID_FS_TYPE", "iso9660"),
                ("ID_FS_UUID", "FS-B"),
            ]),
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
            "sdz1" => map(&[("PARTUUID", "PART-A"), ("TYPE", "vfat"), ("UUID", "FS-A")]),
            "sdz2" => map(&[
                ("PARTUUID", "PART-B"),
                ("TYPE", "iso9660"),
                ("UUID", "FS-B"),
            ]),
            _ => BTreeMap::new(),
        }
    }
    fn resolved_device_path(&self, path: &Path) -> Option<PathBuf> {
        let name = path.file_name()?.to_string_lossy();
        let usb = self.root.join("sys/bus/usb/devices");
        match name.as_ref() {
            "sdz" => Some(usb.join("1-1/storage/block/sdz")),
            "sdz1" => Some(usb.join("1-1/storage/block/sdz/sdz1")),
            "sdz2" => Some(usb.join("1-1/storage/block/sdz/sdz2")),
            _ => Some(path.to_path_buf()),
        }
    }
}

fn map(values: &[(&str, &str)]) -> BTreeMap<String, String> {
    values
        .iter()
        .map(|(key, value)| ((*key).into(), (*value).into()))
        .collect()
}

#[test]
fn normal_inventory_contains_only_usb_storage_and_keeps_enrollment_identifiers() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "24a9", "205a", Some("27446706"));
    fixture.attr("sys/bus/usb/devices/1-1/version", "3.20");
    fixture.attr("sys/bus/usb/devices/1-1/speed", "5000");
    fixture.usb("1-2", "3142", "5060", Some("MIC"));
    fixture.usb("1-3", "1111", "2222", Some("KEYBOARD"));
    fixture.usb("1-4", "1d6b", "0002", None);
    fixture.disk("sdz", 100_000);
    fixture.partition("sdz1", 1, 2_048, 10_000);
    fixture.partition("sdz2", 2, 12_048, 20_000);
    let inventory = collect_devices_with(
        &fixture.root,
        &Provider {
            root: fixture.path.clone(),
        },
    )
    .unwrap();
    assert_eq!(inventory.devices.len(), 1);
    let flash = &inventory.devices[0];
    assert_eq!(flash.usb.vendor_id, Some(0x24a9));
    assert_eq!(flash.usb.product_id, Some(0x205a));
    assert_eq!(flash.usb.serial.as_deref(), Some("27446706"));
    let disk = &flash.block_devices[0];
    assert_eq!(disk.partitions.len(), 2);
    assert_eq!(disk.partitions[0].part_uuid.as_deref(), Some("PART-A"));
    assert_eq!(
        disk.partitions[0]
            .filesystem
            .as_ref()
            .unwrap()
            .uuid
            .as_deref(),
        Some("FS-A")
    );
    assert_eq!(
        disk.trailing_unallocated_bytes,
        Some((100_000 - 32_048) * 512)
    );
    assert!(!format!("{flash:?}").contains("MIC"));
    assert!(!format!("{flash:?}").contains("KEYBOARD"));
}

#[test]
fn incomplete_partition_geometry_does_not_guess_unallocated_space() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "1234", "5678", None);
    fixture.disk("sdz", 100_000);
    fixture.attr("sys/class/block/sdz1/partition", "1");
    fixture.attr("sys/class/block/sdz1/size", "1000");
    let inventory = collect_devices_with(
        &fixture.root,
        &Provider {
            root: fixture.path.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        inventory.devices[0].block_devices[0].trailing_unallocated_bytes,
        None
    );
}

#[test]
fn overlapping_hybrid_partitions_use_the_last_partition_end_not_a_size_sum() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "1234", "5678", None);
    fixture.disk("sdz", 100_000);
    fixture.partition("sdz1", 1, 0, 50_000);
    fixture.partition("sdz2", 2, 1_000, 2_000);
    let inventory = collect_devices_with(
        &fixture.root,
        &Provider {
            root: fixture.path.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        inventory.devices[0].block_devices[0].trailing_unallocated_bytes,
        Some(50_000 * 512)
    );
}

#[test]
fn malformed_optional_attributes_are_unknown_and_disconnect_removes_device() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "invalid", "5678", None);
    fixture.disk("sdz", 1000);
    let provider = Provider {
        root: fixture.path.clone(),
    };
    let inventory = collect_devices_with(&fixture.root, &provider).unwrap();
    assert_eq!(inventory.devices[0].usb.vendor_id, None);
    fs::remove_dir_all(fixture.path.join("sys/bus/usb/devices/1-1")).unwrap();
    let refreshed = collect_devices_with(&fixture.root, &provider).unwrap();
    assert!(refreshed.devices.is_empty());
}

#[test]
fn nearest_usb_parent_prevents_hub_from_claiming_child_storage() {
    let fixture = Fixture::new();
    fixture.usb("1-1", "1111", "0001", None);
    fixture.usb("1-1.2", "2222", "0002", Some("CHILD"));
    fixture.disk("sdz", 1000);
    struct ChildProvider {
        root: PathBuf,
    }
    impl DevicePropertyProvider for ChildProvider {
        fn udev_properties(&self, _: &Path) -> BTreeMap<String, String> {
            BTreeMap::new()
        }
        fn blkid_properties(&self, _: &Path) -> BTreeMap<String, String> {
            BTreeMap::new()
        }
        fn resolved_device_path(&self, path: &Path) -> Option<PathBuf> {
            if path.file_name()?.to_string_lossy() == "sdz" {
                Some(
                    self.root
                        .join("sys/bus/usb/devices/1-1.2/storage/block/sdz"),
                )
            } else {
                Some(path.into())
            }
        }
    }
    let inventory = collect_devices_with(
        &fixture.root,
        &ChildProvider {
            root: fixture.path.clone(),
        },
    )
    .unwrap();
    assert_eq!(inventory.devices.len(), 1);
    assert_eq!(inventory.devices[0].usb.serial.as_deref(), Some("CHILD"));
}
