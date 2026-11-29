//! HTTP resources and the hub-level WebSocket events on `WS /v1/events`.

use serde::{Deserialize, Serialize};

/// Who may call a hub route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthRequirement {
    /// `GET /v1/health` only.
    None,
    /// `POST /v1/pair/redeem`.
    PairingCode,
    /// Bearer device token, or a first-frame `auth` on a WebSocket.
    DeviceToken,
}

/// One row of the hub route table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub method: &'static str,
    pub path: &'static str,
    pub auth: AuthRequirement,
}

/// Routes from the Hub protocol section. WebSocket routes use method `WS`.
pub const ROUTES: &[Route] = &[
    Route {
        method: "GET",
        path: "/v1/health",
        auth: AuthRequirement::None,
    },
    Route {
        method: "POST",
        path: "/v1/pair/redeem",
        auth: AuthRequirement::PairingCode,
    },
    Route {
        method: "GET",
        path: "/v1/hub",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "GET",
        path: "/v1/agents",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "GET",
        path: "/v1/projects",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "POST",
        path: "/v1/runtimes",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "GET",
        path: "/v1/runtimes",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "DELETE",
        path: "/v1/runtimes/{id}",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "WS",
        path: "/v1/runtimes/{id}/stream",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "WS",
        path: "/v1/events",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "WS",
        path: "/acp/{agentId}",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "GET",
        path: "/v1/devices",
        auth: AuthRequirement::DeviceToken,
    },
    Route {
        method: "DELETE",
        path: "/v1/devices/{id}",
        auth: AuthRequirement::DeviceToken,
    },
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HubInfo {
    pub id: String,
    pub pc_name: String,
    pub addresses: Vec<String>,
    pub capabilities: HubCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HubCapabilities {
    pub acp: bool,
    pub pty: bool,
    pub opencode_http: bool,
    pub replay: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentProtocol {
    Acp,
    #[serde(rename = "opencode-http")]
    OpenCodeHttp,
    Pty,
}

/// Operational status. Maturity is separate so an agent can be ready and experimental.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentStatus {
    Ready,
    NeedsLogin,
    NotInstalled,
    FailedProbe,
    Experimental,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentMaturity {
    Stable,
    Experimental,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentInfo {
    pub id: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub protocol: AgentProtocol,
    pub status: AgentStatus,
    pub maturity: AgentMaturity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentList {
    pub agents: Vec<AgentInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecentProject {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectList {
    pub roots: Vec<String>,
    pub recent: Vec<RecentProject>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeMode {
    Acp,
    Pty,
}

/// Runtime states from the hub-side state table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Starting,
    Ready,
    Busy,
    AwaitingPermission,
    Detached,
    Idle,
    Exited,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRuntimeRequest {
    pub agent_id: String,
    pub cwd: String,
    pub mode: RuntimeMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    pub id: String,
    pub agent_id: String,
    pub mode: RuntimeMode,
    pub state: RuntimeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_device: Option<String>,
    pub last_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeList {
    pub runtimes: Vec<RuntimeInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopRuntimeResult {
    pub id: String,
    pub stopped: bool,
}

/// Phone description sent with `POST /v1/pair/redeem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairRedeemRequest {
    pub hcode: String,
    pub device: DeviceInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairRedeemResponse {
    pub device_id: String,
    pub token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairedDevice {
    pub id: String,
    pub name: String,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    pub devices: Vec<PairedDevice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevokeResult {
    pub device_id: String,
    pub revoked: bool,
}

/// `connection.remote`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteState {
    On,
    Paused,
    Off,
}

/// `connection.hub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubRunState {
    Running,
    Restarting,
}

/// `connection.tunnel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelState {
    Up,
    Down,
    Restarting,
    None,
}

/// Coarse state of one reachability row inside a section detail.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegState {
    Ok,
    Off,
    Down,
    Paused,
    Running,
    Unknown,
}

/// Events on `WS /v1/events`: runtime state, permission waiting, revocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HubEvent {
    RuntimeState {
        #[serde(rename = "runtimeId")]
        runtime_id: String,
        state: RuntimeState,
        #[serde(rename = "lastSeq")]
        last_seq: u64,
    },
    PermissionWaiting {
        #[serde(rename = "runtimeId")]
        runtime_id: String,
        #[serde(rename = "requestId")]
        request_id: String,
        summary: String,
        options: Vec<crate::ipc::ApprovalOption>,
    },
    Revocation {
        #[serde(rename = "deviceId")]
        device_id: String,
    },
}
