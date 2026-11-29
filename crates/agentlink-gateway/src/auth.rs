use std::collections::HashMap;

use async_trait::async_trait;

use crate::error::GatewayError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceIdentity {
    pub device_id: String,
}

/// Device-token check. WP-05 owns issuance, hashing, and revocation policy.
/// The gateway only asks this trait whether a presented bearer token is live.
#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity, GatewayError>;
}

/// In-memory token map for tests and for a hub that has not wired WP-05 yet.
#[derive(Debug, Default, Clone)]
pub struct MapAuthenticator {
    tokens: HashMap<String, String>,
}

impl MapAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, token: impl Into<String>, device_id: impl Into<String>) {
        self.tokens.insert(token.into(), device_id.into());
    }

    pub fn single(token: impl Into<String>, device_id: impl Into<String>) -> Self {
        let mut auth = Self::new();
        auth.insert(token, device_id);
        auth
    }
}

#[async_trait]
impl Authenticator for MapAuthenticator {
    async fn authenticate(&self, token: &str) -> Result<DeviceIdentity, GatewayError> {
        match self.tokens.get(token) {
            Some(device_id) => Ok(DeviceIdentity {
                device_id: device_id.clone(),
            }),
            None => Err(GatewayError::Unauthorized),
        }
    }
}
