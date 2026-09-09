use crate::modules::{read_modules, LEGACY_MODULE, MANAGED_MODULE};
use crate::paths::SystemRoot;
use crate::services::{module_is_used, read_services};
use crate::users::read_regular_users;
use crate::Result;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Status {
    pub regular_users: usize,
    pub pam_modules: usize,
    pub pam_services: usize,
    pub legacy_module_found: bool,
    pub managed_module_found: bool,
    pub legacy_module_used: bool,
    pub managed_module_used: bool,
}

pub fn read_status(root: &SystemRoot) -> Result<Status> {
    let users = read_regular_users(root)?;
    let modules = read_modules(root)?;
    let services = read_services(root)?;

    Ok(Status {
        regular_users: users.len(),
        pam_modules: modules.len(),
        pam_services: services.len(),
        legacy_module_found: modules.iter().any(|module| module.name == LEGACY_MODULE),
        managed_module_found: modules.iter().any(|module| module.name == MANAGED_MODULE),
        legacy_module_used: module_is_used(&services, LEGACY_MODULE),
        managed_module_used: module_is_used(&services, MANAGED_MODULE),
    })
}
