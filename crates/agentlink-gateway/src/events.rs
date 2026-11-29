use serde::Serialize;
use serde_json::Value;

use crate::protocol_shim::RuntimeState;

/// Who may answer `session/request_permission`. The settings screen offers
/// phone, tray, or both. The acceptance test requires the tray, so the default
/// is both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionAudience {
    Phone,
    Tray,
    Both,
}

impl PermissionAudience {
    pub fn allows_phone(self) -> bool {
        matches!(self, Self::Phone | Self::Both)
    }

    pub fn allows_tray(self) -> bool {
        matches!(self, Self::Tray | Self::Both)
    }
}

/// Hub events for the tray (toasts, badges) and for `WS /v1/events`.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum GatewayEvent {
    RuntimeState {
        runtime_id: String,
        state: RuntimeState,
        last_seq: u64,
        owner_device: String,
    },
    PermissionWaiting {
        runtime_id: String,
        request_id: String,
        owner_device: String,
        params: Value,
    },
    PermissionResolved {
        runtime_id: String,
        request_id: String,
        option_id: String,
        source: String,
        owner_device: String,
    },
    Refusal {
        runtime_id: String,
        method: String,
        path: String,
        owner_device: String,
    },
    RemoteAccess {
        paused: bool,
        paused_until: Option<String>,
    },
    Revoked {
        device_id: String,
    },
}

impl GatewayEvent {
    pub fn owner_device(&self) -> Option<&str> {
        match self {
            Self::RuntimeState { owner_device, .. }
            | Self::PermissionWaiting { owner_device, .. }
            | Self::PermissionResolved { owner_device, .. }
            | Self::Refusal { owner_device, .. } => Some(owner_device),
            Self::RemoteAccess { .. } => None,
            Self::Revoked { device_id } => Some(device_id),
        }
    }

    pub fn visible_to(&self, device_id: &str) -> bool {
        match self {
            Self::RemoteAccess { .. } => true,
            Self::Revoked { device_id: revoked } => revoked == device_id,
            other => other.owner_device() == Some(device_id),
        }
    }
}
