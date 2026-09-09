use crate::device_model::*;
use crate::metadata::SourceId;

pub fn assess_identity(device: &DeviceInfo) -> IdentityAssessment {
    let mut identifiers = Vec::new();
    if let Some(usb) = &device.usb {
        push_optional(
            &mut identifiers,
            IdentifierKind::VendorId,
            usb.vendor_id.map(|value| format!("{value:04x}")),
            DeviceDataSource::Sysfs(device.sysfs_path.join("idVendor")),
            SecurityClass::Descriptive,
            Persistence::UsuallyPersistent,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::UsbSpecification,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::ProductId,
            usb.product_id.map(|value| format!("{value:04x}")),
            DeviceDataSource::Sysfs(device.sysfs_path.join("idProduct")),
            SecurityClass::Descriptive,
            Persistence::UsuallyPersistent,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::UsbSpecification,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::DeviceRevision,
            usb.device_revision.clone(),
            DeviceDataSource::Sysfs(device.sysfs_path.join("bcdDevice")),
            SecurityClass::Descriptive,
            Persistence::UsuallyPersistent,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::UsbSpecification,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::Manufacturer,
            usb.manufacturer.clone(),
            DeviceDataSource::Sysfs(device.sysfs_path.join("manufacturer")),
            SecurityClass::Descriptive,
            Persistence::Unknown,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::UsbSpecification,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::Product,
            usb.product.clone(),
            DeviceDataSource::Sysfs(device.sysfs_path.join("product")),
            SecurityClass::Descriptive,
            Persistence::Unknown,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::UsbSpecification,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::UsbSerial,
            usb.serial.clone(),
            DeviceDataSource::Sysfs(device.sysfs_path.join("serial")),
            SecurityClass::DeviceReportedPersistent,
            Persistence::UsuallyPersistent,
            AuthenticationSuitability::BestAvailableNonCryptographic,
            Independence::IndependentNotEstablished,
            SourceId::UsbSpecification,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::BusNumber,
            usb.bus_number.map(|value| value.to_string()),
            DeviceDataSource::Sysfs(device.sysfs_path.join("busnum")),
            SecurityClass::EphemeralHost,
            Persistence::Ephemeral,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::LinuxUsbSysfs,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::DeviceNumber,
            usb.device_number.map(|value| value.to_string()),
            DeviceDataSource::Sysfs(device.sysfs_path.join("devnum")),
            SecurityClass::EphemeralHost,
            Persistence::Ephemeral,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::LinuxUsbSysfs,
        );
        identifiers.push(identifier(
            IdentifierKind::TopologyPath,
            usb.topology_path.clone(),
            DeviceDataSource::Sysfs(device.sysfs_path.clone()),
            SecurityClass::HostDependent,
            Persistence::HostAndPortDependent,
            AuthenticationSuitability::NotSuitable,
            Independence::NotApplicable,
            SourceId::LinuxUsbSysfs,
        ));
    }
    if let Some(value) = device.udev_properties.get("ID_SERIAL") {
        identifiers.push(identifier(
            IdentifierKind::UdevSerial,
            value.clone(),
            DeviceDataSource::UdevProperty("ID_SERIAL".into()),
            SecurityClass::DerivedIdentifier,
            Persistence::UsuallyPersistent,
            AuthenticationSuitability::AuxiliaryOnly,
            Independence::DerivedComposite,
            SourceId::SystemdPersistentStorage,
        ));
    }

    let usb_serial = device.usb.as_ref().and_then(|usb| usb.serial.as_deref());
    for block in &device.block_devices {
        if block.device_node_present {
            identifiers.push(identifier(
                IdentifierKind::DeviceNode,
                block.device_node.display().to_string(),
                DeviceDataSource::Sysfs(device.sysfs_path.clone()),
                SecurityClass::EphemeralHost,
                Persistence::Ephemeral,
                AuthenticationSuitability::NotSuitable,
                Independence::NotApplicable,
                SourceId::LinuxBlockSysfs,
            ));
        }
        if let Some(serial) = &block.serial {
            let repeated = usb_serial == Some(serial.as_str());
            identifiers.push(identifier(
                IdentifierKind::StorageSerial,
                serial.clone(),
                DeviceDataSource::UdevProperty("ID_SCSI_SERIAL/ID_SERIAL_SHORT".into()),
                SecurityClass::DeviceReportedPersistent,
                Persistence::UsuallyPersistent,
                if repeated {
                    AuthenticationSuitability::AuxiliaryOnly
                } else {
                    AuthenticationSuitability::BestAvailableNonCryptographic
                },
                if repeated {
                    Independence::RepeatsAnotherValue
                } else {
                    Independence::IndependentNotEstablished
                },
                SourceId::SystemdPersistentStorage,
            ));
        }
        push_optional(
            &mut identifiers,
            IdentifierKind::Wwn,
            block.wwn.clone(),
            DeviceDataSource::UdevProperty("ID_WWN".into()),
            SecurityClass::DeviceReportedPersistent,
            Persistence::UsuallyPersistent,
            AuthenticationSuitability::BestAvailableNonCryptographic,
            Independence::IndependentNotEstablished,
            SourceId::SystemdPersistentStorage,
        );
        push_optional(
            &mut identifiers,
            IdentifierKind::DiskIdentifier,
            block.disk_identifier.clone(),
            DeviceDataSource::UdevProperty("ID_PART_TABLE_UUID".into()),
            SecurityClass::PartitionTableMetadata,
            Persistence::PersistentUntilMediaMetadataChanges,
            AuthenticationSuitability::AuxiliaryOnly,
            Independence::IndependentNotEstablished,
            SourceId::UtilLinuxMount,
        );
        append_filesystem(&mut identifiers, block.filesystem.as_ref());
        append_persistent_names(&mut identifiers, &block.persistent_names);
        for partition in &block.partitions {
            push_optional(
                &mut identifiers,
                IdentifierKind::PartUuid,
                partition.part_uuid.clone(),
                DeviceDataSource::UdevProperty("ID_PART_ENTRY_UUID".into()),
                SecurityClass::PartitionTableMetadata,
                Persistence::PersistentUntilMediaMetadataChanges,
                AuthenticationSuitability::AuxiliaryOnly,
                Independence::IndependentNotEstablished,
                SourceId::UtilLinuxMount,
            );
            push_optional(
                &mut identifiers,
                IdentifierKind::PartLabel,
                partition.part_label.clone(),
                DeviceDataSource::UdevProperty("ID_PART_ENTRY_NAME".into()),
                SecurityClass::PartitionTableMetadata,
                Persistence::PersistentUntilMediaMetadataChanges,
                AuthenticationSuitability::NotSuitable,
                Independence::NotApplicable,
                SourceId::UtilLinuxMount,
            );
            append_filesystem(&mut identifiers, partition.filesystem.as_ref());
            append_persistent_names(&mut identifiers, &partition.persistent_names);
        }
    }
    deduplicate_assessments(&mut identifiers);
    let mut best_available = Vec::new();
    for kind in [
        IdentifierKind::UsbSerial,
        IdentifierKind::StorageSerial,
        IdentifierKind::Wwn,
        IdentifierKind::PartUuid,
        IdentifierKind::FilesystemUuid,
    ] {
        if identifiers.iter().any(|identifier| {
            identifier.kind == kind && identifier.independence != Independence::RepeatsAnotherValue
        }) {
            best_available.push(kind);
        }
    }
    IdentityAssessment {
        identifiers,
        best_available,
        // USB class codes and readable identifiers are not evidence of a
        // non-exportable private-key operation.
        cryptographic_hardware_proof_detected: false,
    }
}

fn append_filesystem(
    identifiers: &mut Vec<IdentifierAssessment>,
    filesystem: Option<&FilesystemInfo>,
) {
    let Some(filesystem) = filesystem else { return };
    push_optional(
        identifiers,
        IdentifierKind::FilesystemUuid,
        filesystem.uuid.clone(),
        filesystem.source.clone(),
        SecurityClass::MediaMetadata,
        Persistence::PersistentUntilMediaMetadataChanges,
        AuthenticationSuitability::AuxiliaryOnly,
        Independence::IndependentNotEstablished,
        SourceId::UtilLinuxMount,
    );
    push_optional(
        identifiers,
        IdentifierKind::Label,
        filesystem.label.clone(),
        filesystem.source.clone(),
        SecurityClass::MediaMetadata,
        Persistence::PersistentUntilMediaMetadataChanges,
        AuthenticationSuitability::NotSuitable,
        Independence::NotApplicable,
        SourceId::UtilLinuxMount,
    );
}

fn append_persistent_names(identifiers: &mut Vec<IdentifierAssessment>, names: &[PersistentName]) {
    for name in names {
        let (kind, class, persistence) = match name.kind {
            PersistentNameKind::ById => (
                IdentifierKind::ByIdName,
                SecurityClass::DerivedIdentifier,
                Persistence::UsuallyPersistent,
            ),
            PersistentNameKind::ByPath => (
                IdentifierKind::ByPathName,
                SecurityClass::HostDependent,
                Persistence::HostAndPortDependent,
            ),
            _ => continue,
        };
        identifiers.push(identifier(
            kind,
            name.path.display().to_string(),
            DeviceDataSource::DevSymlink(name.kind),
            class,
            persistence,
            AuthenticationSuitability::AuxiliaryOnly,
            Independence::DerivedComposite,
            SourceId::SystemdPersistentStorage,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn push_optional(
    identifiers: &mut Vec<IdentifierAssessment>,
    kind: IdentifierKind,
    value: Option<String>,
    source: DeviceDataSource,
    security_class: SecurityClass,
    persistence: Persistence,
    suitability: AuthenticationSuitability,
    independence: Independence,
    documentation: SourceId,
) {
    if let Some(value) = value {
        identifiers.push(identifier(
            kind,
            value,
            source,
            security_class,
            persistence,
            suitability,
            independence,
            documentation,
        ));
    }
}

#[allow(clippy::too_many_arguments)]
fn identifier(
    kind: IdentifierKind,
    value: String,
    source: DeviceDataSource,
    security_class: SecurityClass,
    persistence: Persistence,
    suitability: AuthenticationSuitability,
    independence: Independence,
    documentation: SourceId,
) -> IdentifierAssessment {
    let clone_consideration = match security_class {
        SecurityClass::NotIdentity | SecurityClass::Descriptive => {
            CloneConsideration::SharedDescription
        }
        SecurityClass::MediaMetadata | SecurityClass::PartitionTableMetadata => {
            CloneConsideration::MediaMetadataCanBeCopied
        }
        SecurityClass::DeviceReportedPersistent => CloneConsideration::DeviceReportedCanBeEmulated,
        SecurityClass::DerivedIdentifier => CloneConsideration::DerivedFromOtherValues,
        SecurityClass::HostDependent | SecurityClass::EphemeralHost => {
            CloneConsideration::HostAssigned
        }
        SecurityClass::CryptographicHardwareProof => CloneConsideration::CryptographicResistance,
    };
    IdentifierAssessment {
        kind,
        value,
        source,
        security_class,
        persistence,
        secret: false,
        suitability,
        independence,
        clone_consideration,
        documentation,
    }
}

fn deduplicate_assessments(identifiers: &mut Vec<IdentifierAssessment>) {
    let mut seen = std::collections::BTreeSet::new();
    identifiers.retain(|identifier| seen.insert((identifier.kind as u8, identifier.value.clone())));
}

#[cfg(test)]
mod tests {
    use super::assess_identity;
    use crate::device_model::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn flash() -> DeviceInfo {
        DeviceInfo {
            scan_id: "usb:1-1".into(),
            name: "Flash".into(),
            bus: DeviceBus::Usb,
            class: DeviceClass::Storage,
            sysfs_path: PathBuf::from("/sys/devices/1-1"),
            os_objects: vec!["/dev/sdz".into()],
            usb: Some(UsbDeviceInfo {
                topology_path: "1-1".into(),
                parent_hub: Some("usb1".into()),
                bus_number: Some(1),
                device_number: Some(7),
                vendor_id: Some(0x1234),
                product_id: Some(0xabcd),
                usb_version: None,
                device_revision: None,
                manufacturer: None,
                product: None,
                serial: Some("SERIAL".into()),
                device_class: None,
                device_subclass: None,
                device_protocol: None,
                max_packet_size: None,
                configuration_count: None,
                active_configuration: None,
                speed_mbps: None,
                authorized: None,
                max_power: None,
                power_control: None,
                driver: None,
                interfaces: Vec::new(),
            }),
            block_devices: vec![BlockDeviceInfo {
                kernel_name: "sdz".into(),
                device_node: PathBuf::from("/dev/sdz"),
                device_node_present: true,
                major_minor: None,
                size_bytes: None,
                removable: None,
                hotplug: None,
                read_only: None,
                logical_sector_size: None,
                physical_sector_size: None,
                rotational: None,
                transport: Some("usb".into()),
                vendor: None,
                model: None,
                revision: None,
                serial: Some("SERIAL".into()),
                wwn: None,
                partition_table_type: None,
                disk_identifier: None,
                filesystem: None,
                partitions: vec![PartitionInfo {
                    kernel_name: "sdz1".into(),
                    device_node: PathBuf::from("/dev/sdz1"),
                    device_node_present: true,
                    number: Some(1),
                    start_sector: None,
                    size_bytes: None,
                    partition_type: None,
                    part_uuid: Some("part-id".into()),
                    part_label: None,
                    gpt_attributes: None,
                    filesystem: Some(FilesystemInfo {
                        filesystem_type: Some("vfat".into()),
                        version: None,
                        usage: Some("filesystem".into()),
                        label: Some("DATA".into()),
                        uuid: Some("FS-ID".into()),
                        size_bytes: Some(1024),
                        source: DeviceDataSource::Blkid,
                    }),
                    mountpoints: Vec::new(),
                    persistent_names: Vec::new(),
                    udev_properties: BTreeMap::new(),
                }],
                persistent_names: Vec::new(),
                udev_properties: BTreeMap::new(),
                raw_sysfs: Vec::new(),
            }],
            udev_properties: BTreeMap::from([("ID_SERIAL".into(), "Vendor_Flash_SERIAL".into())]),
            raw_sysfs: Vec::new(),
            findings: Vec::new(),
        }
    }

    #[test]
    fn classifications_do_not_claim_cryptographic_proof_or_independence() {
        let assessment = assess_identity(&flash());
        assert!(!assessment.cryptographic_hardware_proof_detected);
        let get = |kind| {
            assessment
                .identifiers
                .iter()
                .find(|item| item.kind == kind)
                .unwrap()
        };
        assert_eq!(
            get(IdentifierKind::DeviceNode).security_class,
            SecurityClass::EphemeralHost
        );
        assert_eq!(
            get(IdentifierKind::TopologyPath).security_class,
            SecurityClass::HostDependent
        );
        assert_eq!(
            get(IdentifierKind::FilesystemUuid).security_class,
            SecurityClass::MediaMetadata
        );
        assert_eq!(
            get(IdentifierKind::UsbSerial).suitability,
            AuthenticationSuitability::BestAvailableNonCryptographic
        );
        assert!(!get(IdentifierKind::UsbSerial).secret);
        assert_eq!(
            get(IdentifierKind::StorageSerial).independence,
            Independence::RepeatsAnotherValue
        );
        assert_eq!(
            get(IdentifierKind::StorageSerial).suitability,
            AuthenticationSuitability::AuxiliaryOnly
        );
        assert_eq!(
            get(IdentifierKind::UdevSerial).security_class,
            SecurityClass::DerivedIdentifier
        );
    }
}
