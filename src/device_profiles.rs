use crate::device_model::UsbStorageDevice;
use crate::state::{Error, State};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbIdentity {
    pub vendor_id: Option<u16>,
    pub product_id: Option<u16>,
    pub serial: Option<String>,
    pub volume_ids: Vec<String>,
}

impl UsbIdentity {
    pub fn from_device(device: &UsbStorageDevice) -> Result<Self, Error> {
        let serial = device.usb.serial.clone().filter(|value| valid_text(value));
        let mut volume_ids = Vec::new();
        for block in &device.block_devices {
            let filesystems = block.filesystem.iter().chain(
                block
                    .partitions
                    .iter()
                    .filter_map(|partition| partition.filesystem.as_ref()),
            );
            volume_ids.extend(
                filesystems
                    .filter_map(|fs| fs.uuid.clone())
                    .filter(|id| valid_text(id)),
            );
        }
        volume_ids.sort_unstable();
        volume_ids.dedup();
        let identity = Self {
            vendor_id: device.usb.vendor_id,
            product_id: device.usb.product_id,
            serial,
            volume_ids,
        };
        if !identity.valid() {
            return Err(
                "a complete USB descriptor or filesystem UUID is required to identify the profile"
                    .into(),
            );
        }
        Ok(identity)
    }

    fn valid(&self) -> bool {
        self.serial.as_deref().is_none_or(valid_text)
            && self.volume_ids.len() <= 32
            && self.volume_ids.iter().all(|id| valid_text(id))
            && (!self.volume_ids.is_empty()
                || (self.vendor_id.is_some() && self.product_id.is_some() && self.serial.is_some()))
    }

    pub fn matches(&self, other: &Self) -> bool {
        match (&self.serial, &other.serial, self.vendor_id, self.product_id) {
            (Some(serial), Some(other_serial), Some(vid), Some(pid)) => {
                serial == other_serial
                    && Some(vid) == other.vendor_id
                    && Some(pid) == other.product_id
            }
            _ => {
                self.vendor_id == other.vendor_id
                    && self.product_id == other.product_id
                    && !self.volume_ids.is_empty()
                    && self.volume_ids == other.volume_ids
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsbProfile {
    pub label: String,
    pub identity: UsbIdentity,
}

fn valid_text(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

const FILE: &str = "device-profiles.json";
const LIMIT: usize = 128 * 1024;

fn open(create: bool) -> Result<Option<State>, Error> {
    if !rustix::process::geteuid().is_root() {
        return Err("USB profiles require an already-root process".into());
    }
    let path = Path::new(crate::usb_auth::POLICY_DIR);
    match if create {
        State::open(path)
    } else {
        State::open_existing(path)
    } {
        Ok(store) => Ok(Some(store)),
        Err(error) if missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn missing(error: &Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NOENT)
        || error
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn load(store: &State) -> Result<Vec<UsbProfile>, Error> {
    match store.read_private(FILE, LIMIT) {
        Ok(bytes) => {
            let profiles: Vec<UsbProfile> = serde_json::from_slice(&bytes)?;
            if profiles.len() > 128
                || profiles
                    .iter()
                    .any(|profile| !valid_text(&profile.label) || !profile.identity.valid())
            {
                return Err("invalid device profiles".into());
            }
            Ok(profiles)
        }
        Err(error) if missing(&error) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

pub fn profiles() -> Result<Vec<UsbProfile>, Error> {
    open(false)?
        .as_ref()
        .map(load)
        .transpose()
        .map(Option::unwrap_or_default)
}

// The expected value binds an edit or deletion to what was displayed.
pub fn save_profile(
    identity: UsbIdentity,
    expected: Option<&UsbProfile>,
    label: Option<String>,
) -> Result<(), Error> {
    let store = open(true)?.ok_or("USB profile store unavailable")?;
    let _lock = store.lock("profiles.lock")?;
    let mut profiles = load(&store)?;
    let index = profiles
        .iter()
        .position(|profile| profile.identity.matches(&identity));
    if index.map(|i| &profiles[i]) != expected {
        return Err("device profile changed; reopen the menu".into());
    }
    if let Some(label) = label {
        if !valid_text(&label) || !identity.valid() {
            return Err("invalid device profile name or identity".into());
        }
        let profile = UsbProfile { label, identity };
        if let Some(index) = index {
            profiles[index] = profile;
        } else {
            if profiles.len() >= 128 {
                return Err("device profile limit reached".into());
            }
            profiles.push(profile);
        }
    } else if let Some(index) = index {
        profiles.remove(index);
    }
    let bytes = serde_json::to_vec_pretty(&profiles)?;
    if bytes.len() > LIMIT {
        return Err("device profiles exceed storage limit".into());
    }
    store.write_atomic(FILE, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usb_vendor_and_product_alone_do_not_create_an_identity() {
        let mut identity = UsbIdentity {
            vendor_id: Some(0x1234),
            product_id: Some(0x5678),
            serial: None,
            volume_ids: Vec::new(),
        };
        assert!(!identity.valid());
        assert!(!identity.matches(&identity));
        identity.volume_ids.push("volume-one".into());
        assert!(identity.valid());
        let mut other = identity.clone();
        other.volume_ids[0] = "volume-two".into();
        assert!(!identity.matches(&other));
        assert!(identity.matches(&identity));
    }
}
