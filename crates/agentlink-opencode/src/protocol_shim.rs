//! Add-device and OpenCode repair shapes until `agentlink-protocol` lands.
//!
//! `pair.start` follows the Tray IPC section: `{ includeOpenCode, linkMode, addresses }`
//! returns `{ pairingId, qrSvg, expiresAt }`. The link inside the QR is never a field
//! on the response, and [`std::fmt::Debug`] hides the SVG.

use serde::{Deserialize, Serialize};

/// `combined` (default when OpenCode is included), `hub` (v2 only), or `opencode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LinkMode {
    #[default]
    Combined,
    #[serde(alias = "hub-only", alias = "hub_only")]
    Hub,
    #[serde(alias = "opencode-only", alias = "opencode_only")]
    Opencode,
}

/// Tray IPC `pair.start` params.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairStartParams {
    #[serde(default)]
    pub include_open_code: bool,
    #[serde(default)]
    pub link_mode: Option<LinkMode>,
    /// Hub addresses in preference order. Loopback is refused.
    #[serde(default)]
    pub addresses: Vec<String>,
}

/// Tray IPC `pair.start` result. The SVG is the only copy of the link the tray needs.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairStartResult {
    pub pairing_id: String,
    pub qr_svg: String,
    pub expires_at: String,
}

impl std::fmt::Debug for PairStartResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairStartResult")
            .field("pairing_id", &self.pairing_id)
            .field("qr_svg", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairStage {
    Waiting,
    HubRedeemed,
    Done,
    Expired,
    Failed,
}

/// Tray IPC `pair.progress`. `deviceId` is included so Undo can call `pair.undo`
/// without a second lookup. The spec's event lists pairingId, stage, and deviceName.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PairProgress {
    pub pairing_id: String,
    pub stage: PairStage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `POST /v1/opencode/repair` body. The code travels only on this authenticated response.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OpenCodeRepairResponse {
    pub url: String,
    pub code: String,
    pub connect_path: String,
    /// OpenCode codes last 5 minutes.
    pub expires_in: u64,
}

impl std::fmt::Debug for OpenCodeRepairResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenCodeRepairResponse")
            .field("url", &self.url)
            .field("code", &"[redacted]")
            .field("connect_path", &"/auth/connect/[redacted]")
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

pub mod routes {
    pub const REPAIR: &str = "/v1/opencode/repair";
}

/// How `pair.start` chooses a link. Explicit `hub` or `opencode` wins.
/// `includeOpenCode: false` with combined (or an omitted mode) is the v2 hub-only link.
pub fn resolve_mode(include_open_code: bool, link_mode: Option<LinkMode>) -> LinkMode {
    match (link_mode, include_open_code) {
        (Some(LinkMode::Opencode), _) => LinkMode::Opencode,
        (Some(LinkMode::Hub), _) => LinkMode::Hub,
        (_, true) => LinkMode::Combined,
        (_, false) => LinkMode::Hub,
    }
}
