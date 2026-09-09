use crate::metadata::SourceId;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeviceBus {
    Usb,
    Pci,
    Platform,
    Virtual,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DeviceClass {
    Storage,
    Audio,
    Input,
    Network,
    Hub,
    SmartCard,
    Multifunction,
    Other,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInventory {
    pub devices: Vec<DeviceInfo>,
    pub hidden_supported_objects: Vec<DeviceInfo>,
    pub capabilities: InspectorCapabilities,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct InspectorCapabilities {
    pub udevadm: bool,
    pub blkid: bool,
    pub lsusb: bool,
    pub bluetoothctl: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfo {
    pub scan_id: String,
    pub name: String,
    pub bus: DeviceBus,
    pub class: DeviceClass,
    pub sysfs_path: PathBuf,
    pub os_objects: Vec<String>,
    pub usb: Option<UsbDeviceInfo>,
    pub block_devices: Vec<BlockDeviceInfo>,
    pub udev_properties: BTreeMap<String, String>,
    pub raw_sysfs: Vec<SourcedValue>,
    pub findings: Vec<DeviceFinding>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsbDeviceInfo {
    pub topology_path: String,
    pub parent_hub: Option<String>,
    pub bus_number: Option<u16>,
    pub device_number: Option<u16>,
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub usb_version: Option<String>,
    pub device_revision: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
    pub device_class: Option<u8>,
    pub device_subclass: Option<u8>,
    pub device_protocol: Option<u8>,
    pub max_packet_size: Option<u16>,
    pub configuration_count: Option<u8>,
    pub active_configuration: Option<String>,
    pub speed_mbps: Option<String>,
    pub authorized: Option<bool>,
    pub max_power: Option<String>,
    pub power_control: Option<String>,
    pub driver: Option<String>,
    pub interfaces: Vec<UsbInterfaceInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsbInterfaceInfo {
    pub sysfs_name: String,
    pub number: Option<u8>,
    pub class: Option<u8>,
    pub subclass: Option<u8>,
    pub protocol: Option<u8>,
    pub alternate_setting: Option<u8>,
    pub endpoint_count: Option<u8>,
    pub driver: Option<String>,
    pub raw_sysfs: Vec<SourcedValue>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockDeviceInfo {
    pub kernel_name: String,
    pub device_node: PathBuf,
    pub device_node_present: bool,
    pub major_minor: Option<String>,
    pub size_bytes: Option<u64>,
    pub removable: Option<bool>,
    pub hotplug: Option<bool>,
    pub read_only: Option<bool>,
    pub logical_sector_size: Option<u64>,
    pub physical_sector_size: Option<u64>,
    pub rotational: Option<bool>,
    pub transport: Option<String>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub revision: Option<String>,
    pub serial: Option<String>,
    pub wwn: Option<String>,
    pub partition_table_type: Option<String>,
    pub disk_identifier: Option<String>,
    pub filesystem: Option<FilesystemInfo>,
    pub partitions: Vec<PartitionInfo>,
    pub persistent_names: Vec<PersistentName>,
    pub udev_properties: BTreeMap<String, String>,
    pub raw_sysfs: Vec<SourcedValue>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartitionInfo {
    pub kernel_name: String,
    pub device_node: PathBuf,
    pub device_node_present: bool,
    pub number: Option<u32>,
    pub start_sector: Option<u64>,
    pub size_bytes: Option<u64>,
    pub partition_type: Option<String>,
    pub part_uuid: Option<String>,
    pub part_label: Option<String>,
    pub gpt_attributes: Option<String>,
    pub filesystem: Option<FilesystemInfo>,
    pub mountpoints: Vec<MountInfo>,
    pub persistent_names: Vec<PersistentName>,
    pub udev_properties: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FilesystemInfo {
    pub filesystem_type: Option<String>,
    pub version: Option<String>,
    pub usage: Option<String>,
    pub label: Option<String>,
    pub uuid: Option<String>,
    pub size_bytes: Option<u64>,
    pub source: DeviceDataSource,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MountInfo {
    pub mountpoint: String,
    pub read_only: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PersistentNameKind {
    ById,
    ByPath,
    ByUuid,
    ByLabel,
    ByPartUuid,
    ByPartLabel,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistentName {
    pub kind: PersistentNameKind,
    pub path: PathBuf,
    pub target: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourcedValue {
    pub name: String,
    pub value: String,
    pub source: DeviceDataSource,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeviceDataSource {
    Sysfs(PathBuf),
    UdevProperty(String),
    Blkid,
    ProcMountInfo,
    DevSymlink(PersistentNameKind),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceFindingKind {
    PermissionDenied,
    AttributeMalformed,
    OptionalToolUnavailable,
    Disconnected,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceFinding {
    pub kind: DeviceFindingKind,
    pub context: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentifierKind {
    VendorId,
    ProductId,
    DeviceRevision,
    Manufacturer,
    Product,
    UsbSerial,
    BusNumber,
    DeviceNumber,
    TopologyPath,
    UdevSerial,
    StorageSerial,
    Wwn,
    DiskIdentifier,
    PartUuid,
    FilesystemUuid,
    Label,
    PartLabel,
    DeviceNode,
    ByIdName,
    ByPathName,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum SecurityClass {
    NotIdentity,
    Descriptive,
    MediaMetadata,
    PartitionTableMetadata,
    DeviceReportedPersistent,
    DerivedIdentifier,
    HostDependent,
    EphemeralHost,
    CryptographicHardwareProof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Persistence {
    Ephemeral,
    HostAndPortDependent,
    UsuallyPersistent,
    PersistentUntilMediaMetadataChanges,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthenticationSuitability {
    NotSuitable,
    AuxiliaryOnly,
    BestAvailableNonCryptographic,
    CryptographicProof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Independence {
    IndependentNotEstablished,
    RepeatsAnotherValue,
    DerivedComposite,
    NotApplicable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloneConsideration {
    SharedDescription,
    HostAssigned,
    MediaMetadataCanBeCopied,
    DeviceReportedCanBeEmulated,
    DerivedFromOtherValues,
    CryptographicResistance,
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentifierAssessment {
    pub kind: IdentifierKind,
    pub value: String,
    pub source: DeviceDataSource,
    pub security_class: SecurityClass,
    pub persistence: Persistence,
    pub secret: bool,
    pub suitability: AuthenticationSuitability,
    pub independence: Independence,
    pub clone_consideration: CloneConsideration,
    pub documentation: SourceId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdentityAssessment {
    pub identifiers: Vec<IdentifierAssessment>,
    pub best_available: Vec<IdentifierKind>,
    pub cryptographic_hardware_proof_detected: bool,
}
