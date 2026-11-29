//! Stand-in for `agentlink-protocol`.
//!
//! These types follow the Hub protocol and Tray IPC sections of the design spec.
//! At integration, delete this module and use `agentlink-protocol` instead. The
//! hub should echo a `nonce` query parameter from `GET /v1/health` so a public
//! probe cannot be satisfied by an unrelated 200. That echo is not in the
//! current health body (`ok`, `hubVersion`, `protocol` only); it adds no PC details.

use serde::{Deserialize, Serialize};

pub const HUB_LOCAL_PORT: u16 = 18765;
pub const HUB_REMOTE_PORT: u16 = 18766;
pub const OPENCODE_DEFAULT_PORT: u16 = 28894;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachPath {
    TailscaleFunnel,
    TailscaleServe,
    CloudflareNamed,
    CloudflareQuick,
    Lan,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressRole {
    Hub,
    OpenCode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicAddress {
    pub path: ReachPath,
    pub role: AddressRole,
    pub url: String,
}

/// Address-only update for devices that are already paired. Never carries a pairing code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressPush {
    pub hub_id: Option<String>,
    pub urls: Vec<String>,
    pub includes_pairing_code: bool,
}

impl AddressPush {
    pub fn new(hub_id: Option<String>, urls: Vec<String>) -> Self {
        Self {
            hub_id,
            urls,
            includes_pairing_code: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthProbeRequest {
    pub url: String,
    pub nonce: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    pub hub_local: u16,
    pub hub_remote: u16,
    pub opencode: u16,
}

impl Default for Ports {
    fn default() -> Self {
        Self {
            hub_local: HUB_LOCAL_PORT,
            hub_remote: HUB_REMOTE_PORT,
            opencode: OPENCODE_DEFAULT_PORT,
        }
    }
}

impl Ports {
    pub fn hub_origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.hub_remote)
    }

    pub fn opencode_origin(&self) -> String {
        format!("http://127.0.0.1:{}", self.opencode)
    }
}
