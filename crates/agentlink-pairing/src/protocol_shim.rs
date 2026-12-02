//! Hub protocol and tray-IPC shapes owned by this crate until `agentlink-protocol` lands.
//!
//! Swap this module for the shared crate at integration. Field names follow the
//! Hub protocol section: `POST /v1/pair/redeem` takes `{ hcode, device }` and
//! returns a device id plus a device token.

use serde::{Deserialize, Serialize};

/// Phone description sent with a pairing code.
///
/// `installId` is this crate's assumption for "re-pairing replaces the old
/// device token". The spec names `hid` as the hub id the phone uses to match a
/// PC. The hub still needs a stable phone id to avoid a second device row.
/// `deviceId` is accepted when the phone already knows the row it is replacing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub name: String,
    #[serde(default)]
    pub install_id: Option<String>,
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub app_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedeemRequest {
    pub hcode: String,
    pub device: DeviceInfo,
}

/// Returned once. `Debug` hides the token; `Serialize` keeps it because the phone must receive it.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RedeemResponse {
    pub device_id: String,
    pub token: String,
    pub expires_at: String,
    pub hub_id: String,
}

impl std::fmt::Debug for RedeemResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedeemResponse")
            .field("device_id", &self.device_id)
            .field("token", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("hub_id", &self.hub_id)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRecord {
    pub id: String,
    pub name: String,
    pub platform: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub last_seen_at: Option<String>,
    pub revoked: bool,
    /// True when this row is the device that called `GET /v1/devices`.
    #[serde(rename = "self")]
    pub is_self: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DeviceListResponse {
    pub hub_id: String,
    pub devices: Vec<DeviceRecord>,
}

/// First WebSocket frame when the client cannot send an Authorization header.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WsAuthFrame {
    pub t: String,
    #[serde(default)]
    pub token: Option<String>,
}

pub mod routes {
    pub const REDEEM: &str = "/v1/pair/redeem";
    pub const DEVICES: &str = "/v1/devices";
    pub const EVENTS: &str = "/v1/events";
}
