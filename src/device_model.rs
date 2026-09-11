use std::path::PathBuf;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceInventory {
    pub devices: Vec<UsbStorageDevice>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UsbStorageDevice {
    pub scan_id: String,
    pub name: String,
    pub usb: UsbDeviceInfo,
    pub block_devices: Vec<BlockDeviceInfo>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UsbDeviceInfo {
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub usb_version: Option<String>,
    pub speed_mbps: Option<String>,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    pub serial: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlockDeviceInfo {
    pub device_node: PathBuf,
    pub size_bytes: Option<u64>,
    pub vendor: Option<String>,
    pub model: Option<String>,
    pub filesystem: Option<FilesystemInfo>,
    pub partitions: Vec<PartitionInfo>,
    pub trailing_unallocated_bytes: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PartitionInfo {
    pub device_node: PathBuf,
    pub number: Option<u32>,
    pub size_bytes: Option<u64>,
    pub part_uuid: Option<String>,
    pub filesystem: Option<FilesystemInfo>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FilesystemInfo {
    pub filesystem_type: Option<String>,
    pub uuid: Option<String>,
}
