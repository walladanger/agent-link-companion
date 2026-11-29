//! Secret storage.
//!
//! Windows uses Credential Manager through the `keyring` crate. Credential
//! Manager protects the blob with DPAPI for the current user. A direct
//! `CryptProtectData` helper lives in [`crate::dpapi`] for callers that must
//! seal a byte string themselves.
//!
//! Linux tests use [`MemorySecretStore`]. Nothing in this module talks to the
//! host keyring unless the Windows type is constructed.

use crate::secret_string::SecretString;
use std::collections::HashMap;
use std::sync::Mutex;

pub const CREDENTIAL_SERVICE: &str = "AgentLink";
pub const PEPPER_ACCOUNT: &str = "device-token-pepper";
pub const CF_ACCESS_CLIENT_ID: &str = "cloudflare-access/client-id";
pub const CF_ACCESS_CLIENT_SECRET: &str = "cloudflare-access/client-secret";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("secret store is unavailable")]
    Unavailable,
    #[error("secret store rejected the account name")]
    InvalidAccount,
    #[error("secret store lock was poisoned")]
    LockPoisoned,
    #[error("stored pepper has the wrong length; refusing to overwrite it")]
    CorruptPepper,
    #[error("secret store returned an error")]
    Backend,
}

pub trait SecretStore: Send + Sync {
    fn get(&self, service: &str, account: &str) -> Result<Option<SecretString>, SecretError>;
    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), SecretError>;
    fn delete(&self, service: &str, account: &str) -> Result<(), SecretError>;
}

/// Process-local store. Used on non-Windows hosts and in unit tests.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    inner: Mutex<HashMap<(String, String), String>>,
}

impl MemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test helper: true when any stored value contains `needle`.
    pub fn contains_value_substring(&self, needle: &str) -> Result<bool, SecretError> {
        let guard = self.inner.lock().map_err(|_| SecretError::LockPoisoned)?;
        Ok(guard.values().any(|value| value.contains(needle)))
    }
}

impl SecretStore for MemorySecretStore {
    fn get(&self, service: &str, account: &str) -> Result<Option<SecretString>, SecretError> {
        let guard = self.inner.lock().map_err(|_| SecretError::LockPoisoned)?;
        Ok(guard
            .get(&(service.to_string(), account.to_string()))
            .map(|value| SecretString::new(value.clone())))
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), SecretError> {
        let mut guard = self.inner.lock().map_err(|_| SecretError::LockPoisoned)?;
        guard.insert(
            (service.to_string(), account.to_string()),
            secret.to_string(),
        );
        Ok(())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), SecretError> {
        let mut guard = self.inner.lock().map_err(|_| SecretError::LockPoisoned)?;
        guard.remove(&(service.to_string(), account.to_string()));
        Ok(())
    }
}

/// Credential Manager account for one agent environment variable.
pub fn agent_secret_account(agent_id: &str, env_name: &str) -> Result<String, SecretError> {
    if !is_account_component(agent_id) || !is_account_component(env_name) {
        return Err(SecretError::InvalidAccount);
    }
    Ok(format!("agent/{agent_id}/{env_name}"))
}

fn is_account_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Current-user Credential Manager. Compiled only for Windows.
///
/// Round-trip against a real user profile is `#[ignore]`d. GitHub-hosted
/// `windows-latest` can run it, but a failed store must not fail the unsigned
/// build, and CI should not leave credentials behind. Run the ignored test on
/// a developer machine.
#[cfg(windows)]
#[derive(Debug, Default)]
pub struct WindowsCredentialStore;

#[cfg(windows)]
impl SecretStore for WindowsCredentialStore {
    fn get(&self, service: &str, account: &str) -> Result<Option<SecretString>, SecretError> {
        let entry = keyring::Entry::new(service, account).map_err(|_| SecretError::Backend)?;
        match entry.get_password() {
            Ok(value) => Ok(Some(SecretString::new(value))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(SecretError::Backend),
        }
    }

    fn set(&self, service: &str, account: &str, secret: &str) -> Result<(), SecretError> {
        let entry = keyring::Entry::new(service, account).map_err(|_| SecretError::Backend)?;
        entry.set_password(secret).map_err(|_| SecretError::Backend)
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), SecretError> {
        let entry = keyring::Entry::new(service, account).map_err(|_| SecretError::Backend)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(SecretError::Backend),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_store_roundtrip_and_delete() {
        let store = MemorySecretStore::new();
        assert!(store.get(CREDENTIAL_SERVICE, "missing").unwrap().is_none());
        store
            .set(
                CREDENTIAL_SERVICE,
                "agent/gemini/GEMINI_API_KEY",
                "AIza-value",
            )
            .unwrap();
        let got = store
            .get(CREDENTIAL_SERVICE, "agent/gemini/GEMINI_API_KEY")
            .unwrap()
            .unwrap();
        assert_eq!(got.expose(), "AIza-value");
        assert_eq!(format!("{got:?}"), "[redacted]");
        store
            .delete(CREDENTIAL_SERVICE, "agent/gemini/GEMINI_API_KEY")
            .unwrap();
        assert!(store
            .get(CREDENTIAL_SERVICE, "agent/gemini/GEMINI_API_KEY")
            .unwrap()
            .is_none());
    }

    #[test]
    fn agent_account_names_are_constrained() {
        assert_eq!(
            agent_secret_account("gemini", "GEMINI_API_KEY").unwrap(),
            "agent/gemini/GEMINI_API_KEY"
        );
        assert!(agent_secret_account("../win", "KEY").is_err());
        assert!(agent_secret_account("gemini", "has space").is_err());
        assert!(agent_secret_account("", "KEY").is_err());
    }
}
