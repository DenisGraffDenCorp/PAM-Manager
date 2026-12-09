#![forbid(unsafe_code)]

#[cfg(not(target_os = "linux"))]
compile_error!("pam-manager supports Linux only");

pub mod access;
pub mod actions;
pub mod analysis;
pub mod components;
pub mod device_model;
pub mod device_profiles;
pub mod devices;
pub mod events;
pub mod locale;
pub mod metadata;
pub mod model;
pub mod modules;
pub mod monitor;
pub mod notification;
pub mod packages;
pub mod paths;
pub mod rules;
pub mod services;
pub mod state;
pub mod update;
pub mod usb_auth;
pub mod users;

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct ReadError {
    path: PathBuf,
    source: io::Error,
}

impl ReadError {
    pub fn new(path: impl AsRef<Path>, source: io::Error) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            source,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn io_error(&self) -> &io::Error {
        &self.source
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unable to read {}\nReason: {}",
            self.path.display(),
            self.source
        )
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

pub type Result<T> = std::result::Result<T, ReadError>;

pub mod package_update;
pub mod policy;
