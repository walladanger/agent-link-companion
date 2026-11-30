//! Secret values named by a manifest's `launch.env`.
//!
//! The Windows implementation reads generic credentials whose target name is
//! `AgentLink:<name>` (Credential Manager, the current user). Tests use
//! [`MemorySecretStore`]. The `keyring` crate is intentionally not a
//! dependency so Linux CI does not need a secret service.

use std::collections::BTreeMap;
use std::sync::Mutex;

pub const CREDENTIAL_PREFIX: &str = "AgentLink:";

pub trait SecretStore: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<String>, String>;
}

#[derive(Debug, Default)]
pub struct MemorySecretStore {
    values: Mutex<BTreeMap<String, String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, name: impl Into<String>, value: impl Into<String>) {
        self.values
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .insert(name.into(), value.into());
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, name: &str) -> Result<Option<String>, String> {
        Ok(self
            .values
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(name)
            .cloned())
    }
}

#[cfg(windows)]
pub struct WindowsCredentialStore;

#[cfg(windows)]
impl SecretStore for WindowsCredentialStore {
    fn get(&self, name: &str) -> Result<Option<String>, String> {
        read_credential(&format!("{CREDENTIAL_PREFIX}{name}"))
    }
}

#[cfg(windows)]
fn read_credential(target: &str) -> Result<Option<String>, String> {
    use std::ffi::c_void;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_NOT_FOUND;
    use windows::Win32::Security::Credentials::{CredFree, CredReadW, CRED_TYPE_GENERIC};

    let mut wide: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
    let mut cred = std::ptr::null_mut();
    let result = unsafe { CredReadW(PCWSTR(wide.as_mut_ptr()), CRED_TYPE_GENERIC, 0, &mut cred) };
    if let Err(err) = result {
        if err.code() == ERROR_NOT_FOUND.to_hresult() {
            return Ok(None);
        }
        return Err(err.to_string());
    }
    if cred.is_null() {
        return Ok(None);
    }
    let value = unsafe {
        let credential = &*cred;
        let slice = std::slice::from_raw_parts(
            credential.CredentialBlob as *const u8,
            credential.CredentialBlobSize as usize,
        );
        let text = String::from_utf8(slice.to_vec()).map_err(|err| err.to_string());
        CredFree(cred as *const c_void);
        text
    }?;
    Ok(Some(value))
}
