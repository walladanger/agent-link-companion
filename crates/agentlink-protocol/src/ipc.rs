//! Tray IPC: JSON-RPC 2.0, one message per line, over the named pipe.
//!
//! The hub does not know which popup layout is on screen. Summaries, section
//! details, badges, attention, and actions are the same for layouts A–D.

use serde::Deserialize;
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::error::{JsonRpcError, JsonRpcId};
use crate::model::{HubRunState, LegState, RemoteState, RuntimeState, TunnelState};
use crate::settings::ReachabilityPath;
use crate::JSONRPC_VERSION;

/// Method names. Handlers register under these strings.
pub mod methods {
    pub const UI_SUMMARY_GET: &str = "ui.summary.get";
    pub const UI_SECTION_GET: &str = "ui.section.get";
    pub const UI_SUBSCRIBE: &str = "ui.subscribe";
    pub const UI_SUMMARY_CHANGED: &str = "ui.summary.changed";
    pub const UI_BADGE_CHANGED: &str = "ui.badge.changed";
    pub const UI_ATTENTION: &str = "ui.attention";
    pub const PAIR_START: &str = "pair.start";
    pub const PAIR_CANCEL: &str = "pair.cancel";
    pub const PAIR_UNDO: &str = "pair.undo";
    pub const PAIR_PROGRESS: &str = "pair.progress";
    pub const CONNECTION_GET: &str = "connection.get";
    pub const CONNECTION_ACTION: &str = "connection.action";
    pub const CONNECTION_PROGRESS: &str = "connection.progress";
    pub const DEVICES_RENAME: &str = "devices.rename";
    pub const DEVICES_REVOKE: &str = "devices.revoke";
    pub const AGENTS_INSTALL: &str = "agents.install";
    pub const AGENTS_LOGIN: &str = "agents.login";
    pub const AGENTS_RESCAN: &str = "agents.rescan";
    pub const SESSIONS_APPROVE: &str = "sessions.approve";
    pub const SESSIONS_STOP: &str = "sessions.stop";
    pub const REACHABILITY_CHECK_NOW: &str = "reachability.check_now";
    pub const REACHABILITY_REPAIR: &str = "reachability.repair";
    pub const LOGS_TAIL: &str = "logs.tail";
    pub const LOGS_OPEN_FOLDER: &str = "logs.open_folder";
    pub const DIAGNOSTICS_EXPORT: &str = "diagnostics.export";
    pub const SETTINGS_GET: &str = "settings.get";
    pub const SETTINGS_SET: &str = "settings.set";
    pub const SETTINGS_CHANGED: &str = "settings.changed";

    pub const REQUESTS: &[&str] = &[
        UI_SUMMARY_GET,
        UI_SECTION_GET,
        UI_SUBSCRIBE,
        PAIR_START,
        PAIR_CANCEL,
        PAIR_UNDO,
        CONNECTION_GET,
        CONNECTION_ACTION,
        DEVICES_RENAME,
        DEVICES_REVOKE,
        AGENTS_INSTALL,
        AGENTS_LOGIN,
        AGENTS_RESCAN,
        SESSIONS_APPROVE,
        SESSIONS_STOP,
        REACHABILITY_CHECK_NOW,
        REACHABILITY_REPAIR,
        LOGS_TAIL,
        LOGS_OPEN_FOLDER,
        DIAGNOSTICS_EXPORT,
        SETTINGS_GET,
        SETTINGS_SET,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SectionId {
    Reachability,
    Devices,
    Agents,
    Sessions,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallState {
    Error,
    Attention,
    Paused,
    Ok,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tone {
    Info,
    Warn,
    Err,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Badge {
    pub count: u32,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionSummary {
    pub summary: String,
    pub badge: Option<Badge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionSummaries {
    pub reachability: SectionSummary,
    pub devices: SectionSummary,
    pub agents: SectionSummary,
    pub sessions: SectionSummary,
    pub logs: SectionSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryHeader {
    pub pc: String,
    pub overall: OverallState,
    pub line: String,
}

/// Result of `ui.summary.get` and the params of `ui.summary.changed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSummary {
    pub header: SummaryHeader,
    pub sections: SectionSummaries,
    pub connection: ConnectionSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSummary {
    pub remote: RemoteState,
    pub path: Option<ReachabilityPath>,
    pub hub: HubRunState,
    pub tunnel: TunnelState,
}

/// Result of `connection.get`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub remote: RemoteState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paused_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<ReachabilityPath>,
    pub hub: HubRunState,
    pub tunnel: TunnelState,
    pub session_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectionGetParams {
    pub section: SectionId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceLeg {
    pub state: LegState,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReachabilityDetail {
    pub status_line: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked_at: Option<String>,
    pub cloudflare: ServiceLeg,
    pub tailscale: ServiceLeg,
    pub lan: ServiceLeg,
    pub opencode: ServiceLeg,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceDetail {
    pub id: String,
    pub name: String,
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    pub session_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicesDetail {
    pub devices: Vec<DeviceDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentDetail {
    pub id: String,
    pub display_name: String,
    pub status: crate::model::AgentStatus,
    pub maturity: crate::model::AgentMaturity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<Badge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentsDetail {
    pub agents: Vec<AgentDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalOption {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApproval {
    pub request_id: String,
    pub summary: String,
    pub options: Vec<ApprovalOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetail {
    pub runtime_id: String,
    pub agent_name: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    pub state: RuntimeState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_approval: Option<PendingApproval>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionsDetail {
    pub sessions: Vec<SessionDetail>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogLine {
    pub time: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsDetail {
    pub lines: Vec<LogLine>,
}

/// Result of `ui.section.get`. The `section` tag selects the payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "section", rename_all = "snake_case")]
pub enum SectionDetail {
    Reachability(Box<ReachabilityDetail>),
    Devices(DevicesDetail),
    Agents(AgentsDetail),
    Sessions(SessionsDetail),
    Logs(LogsDetail),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMode {
    Combined,
    Hub,
    Opencode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PairAddressKind {
    Tunnel,
    Tailscale,
    Lan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairStartParams {
    pub include_open_code: bool,
    pub link_mode: LinkMode,
    /// Empty means the hub picks the addresses. Otherwise the subset to publish.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<PairAddressKind>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairStartResult {
    pub pairing_id: String,
    pub qr_svg: String,
    pub expires_at: String,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PairProgress {
    pub pairing_id: String,
    pub stage: PairStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionAction {
    PauseRemote,
    ResumeRemote,
    RestartTunnel,
    RestartHub,
    StopAllSessions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionActionParams {
    pub action: ConnectionAction,
    /// Set for `pause_remote`. Omit it to pause until the user resumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionImpact {
    pub sessions: u32,
    pub pending_approvals: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionActionResult {
    pub needs_confirm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<ConnectionImpact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProgressStage {
    Started,
    Done,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionProgress {
    pub action: ConnectionAction,
    pub stage: ProgressStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceIdParams {
    pub device_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceRenameParams {
    pub device_id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentIdParams {
    pub agent_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionsApproveParams {
    pub runtime_id: String,
    pub request_id: String,
    pub option_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionsStopParams {
    pub runtime_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsTailParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsGetParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsSetParams {
    pub key: String,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribeResult {
    pub subscribed: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsGetAll {
    pub settings: std::collections::BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsGetOne {
    pub key: String,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSetResult {
    pub key: String,
    pub value: Value,
    pub restart_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenPathResult {
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BadgeChanged {
    pub section: SectionId,
    pub count: u32,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attention {
    pub id: String,
    pub section: SectionId,
    pub severity: Tone,
    pub kind: String,
    #[serde(rename = "ref", default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingsChanged {
    pub key: String,
    pub value: Value,
}

/// One tray request, after the method and params have been checked.
#[derive(Debug, Clone, PartialEq)]
pub enum TrayCall {
    UiSummaryGet,
    UiSectionGet(SectionGetParams),
    UiSubscribe,
    PairStart(PairStartParams),
    PairCancel,
    PairUndo(DeviceIdParams),
    ConnectionGet,
    ConnectionAction(ConnectionActionParams),
    DevicesRename(DeviceRenameParams),
    DevicesRevoke(DeviceIdParams),
    AgentsInstall(AgentIdParams),
    AgentsLogin(AgentIdParams),
    AgentsRescan,
    SessionsApprove(SessionsApproveParams),
    SessionsStop(SessionsStopParams),
    ReachabilityCheckNow,
    ReachabilityRepair,
    LogsTail(LogsTailParams),
    LogsOpenFolder,
    DiagnosticsExport,
    SettingsGet(SettingsGetParams),
    SettingsSet(SettingsSetParams),
}

impl TrayCall {
    pub fn method(&self) -> &'static str {
        use methods::*;
        match self {
            Self::UiSummaryGet => UI_SUMMARY_GET,
            Self::UiSectionGet(_) => UI_SECTION_GET,
            Self::UiSubscribe => UI_SUBSCRIBE,
            Self::PairStart(_) => PAIR_START,
            Self::PairCancel => PAIR_CANCEL,
            Self::PairUndo(_) => PAIR_UNDO,
            Self::ConnectionGet => CONNECTION_GET,
            Self::ConnectionAction(_) => CONNECTION_ACTION,
            Self::DevicesRename(_) => DEVICES_RENAME,
            Self::DevicesRevoke(_) => DEVICES_REVOKE,
            Self::AgentsInstall(_) => AGENTS_INSTALL,
            Self::AgentsLogin(_) => AGENTS_LOGIN,
            Self::AgentsRescan => AGENTS_RESCAN,
            Self::SessionsApprove(_) => SESSIONS_APPROVE,
            Self::SessionsStop(_) => SESSIONS_STOP,
            Self::ReachabilityCheckNow => REACHABILITY_CHECK_NOW,
            Self::ReachabilityRepair => REACHABILITY_REPAIR,
            Self::LogsTail(_) => LOGS_TAIL,
            Self::LogsOpenFolder => LOGS_OPEN_FOLDER,
            Self::DiagnosticsExport => DIAGNOSTICS_EXPORT,
            Self::SettingsGet(_) => SETTINGS_GET,
            Self::SettingsSet(_) => SETTINGS_SET,
        }
    }

    pub fn to_value(&self, id: &JsonRpcId) -> Value {
        let mut obj = Map::new();
        obj.insert("jsonrpc".into(), json!(JSONRPC_VERSION));
        obj.insert(
            "id".into(),
            serde_json::to_value(id).expect("id serializes"),
        );
        obj.insert("method".into(), json!(self.method()));
        if let Some(params) = self.params_json() {
            obj.insert("params".into(), params);
        }
        Value::Object(obj)
    }

    pub fn to_line(&self, id: &JsonRpcId) -> String {
        format!("{}\n", self.to_value(id))
    }

    fn params_json(&self) -> Option<Value> {
        match self {
            Self::UiSummaryGet
            | Self::UiSubscribe
            | Self::PairCancel
            | Self::ConnectionGet
            | Self::AgentsRescan
            | Self::ReachabilityCheckNow
            | Self::ReachabilityRepair
            | Self::LogsOpenFolder
            | Self::DiagnosticsExport => None,
            Self::UiSectionGet(params) => Some(to_json(params)),
            Self::PairStart(params) => Some(to_json(params)),
            Self::PairUndo(params) => Some(to_json(params)),
            Self::ConnectionAction(params) => Some(to_json(params)),
            Self::DevicesRename(params) => Some(to_json(params)),
            Self::DevicesRevoke(params) => Some(to_json(params)),
            Self::AgentsInstall(params) => Some(to_json(params)),
            Self::AgentsLogin(params) => Some(to_json(params)),
            Self::SessionsApprove(params) => Some(to_json(params)),
            Self::SessionsStop(params) => Some(to_json(params)),
            Self::LogsTail(params) => Some(to_json(params)),
            Self::SettingsGet(params) => Some(to_json(params)),
            Self::SettingsSet(params) => Some(to_json(params)),
        }
    }
}

fn to_json<T: Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("ipc params serialize")
}

/// Server to tray. These are JSON-RPC notifications (no `id`).
#[derive(Debug, Clone, PartialEq)]
pub enum TrayEvent {
    SummaryChanged(UiSummary),
    BadgeChanged(BadgeChanged),
    Attention(Attention),
    PairProgress(PairProgress),
    ConnectionProgress(ConnectionProgress),
    SettingsChanged(SettingsChanged),
}

impl TrayEvent {
    pub fn method(&self) -> &'static str {
        use methods::*;
        match self {
            Self::SummaryChanged(_) => UI_SUMMARY_CHANGED,
            Self::BadgeChanged(_) => UI_BADGE_CHANGED,
            Self::Attention(_) => UI_ATTENTION,
            Self::PairProgress(_) => PAIR_PROGRESS,
            Self::ConnectionProgress(_) => CONNECTION_PROGRESS,
            Self::SettingsChanged(_) => SETTINGS_CHANGED,
        }
    }

    pub fn to_value(&self) -> Value {
        let params = match self {
            Self::SummaryChanged(summary) => to_json(summary),
            Self::BadgeChanged(params) => to_json(params),
            Self::Attention(params) => to_json(params),
            Self::PairProgress(params) => to_json(params),
            Self::ConnectionProgress(params) => to_json(params),
            Self::SettingsChanged(params) => to_json(params),
        };
        json!({
            "jsonrpc": JSONRPC_VERSION,
            "method": self.method(),
            "params": params,
        })
    }

    pub fn to_line(&self) -> String {
        format!("{}\n", self.to_value())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum IpcRequest {
    Call { id: JsonRpcId, call: TrayCall },
    UnknownMethod { id: JsonRpcId, method: String },
    InvalidParams { id: JsonRpcId, message: String },
}

impl IpcRequest {
    pub fn id(&self) -> &JsonRpcId {
        match self {
            Self::Call { id, .. }
            | Self::UnknownMethod { id, .. }
            | Self::InvalidParams { id, .. } => id,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum DecodedLine {
    Request(IpcRequest),
    /// A notification (no `id`). The hub does not accept client notifications.
    IgnoredNotification,
}

#[derive(Debug, Clone, PartialEq)]
pub struct IpcDecodeError {
    pub id: Option<JsonRpcId>,
    pub message: String,
}

pub fn decode_request(line: &str) -> Result<DecodedLine, IpcDecodeError> {
    let value: Value = serde_json::from_str(line).map_err(|_| IpcDecodeError {
        id: None,
        message: "parse error".into(),
    })?;
    let obj = value.as_object().ok_or_else(|| IpcDecodeError {
        id: None,
        message: "request must be a JSON object".into(),
    })?;
    let id = match obj.get("id") {
        Some(Value::Null) | None => None,
        Some(raw) => Some(parse_id(raw).map_err(|message| IpcDecodeError { id: None, message })?),
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Err(IpcDecodeError {
            id,
            message: "jsonrpc must be \"2.0\"".into(),
        });
    }
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Err(IpcDecodeError {
            id,
            message: "method is required".into(),
        });
    };
    let Some(id) = id else {
        return Ok(DecodedLine::IgnoredNotification);
    };
    let params = obj.get("params");
    match decode_call(method, params) {
        Ok(call) => Ok(DecodedLine::Request(IpcRequest::Call { id, call })),
        Err(CallError::UnknownMethod) => Ok(DecodedLine::Request(IpcRequest::UnknownMethod {
            id,
            method: method.to_string(),
        })),
        Err(CallError::InvalidParams(message)) => {
            Ok(DecodedLine::Request(IpcRequest::InvalidParams {
                id,
                message,
            }))
        }
    }
}

pub fn decode_event(line: &str) -> Result<TrayEvent, IpcDecodeError> {
    let value: Value = serde_json::from_str(line).map_err(|_| IpcDecodeError {
        id: None,
        message: "parse error".into(),
    })?;
    let obj = value.as_object().ok_or_else(|| IpcDecodeError {
        id: None,
        message: "event must be a JSON object".into(),
    })?;
    if obj.get("jsonrpc").and_then(Value::as_str) != Some(JSONRPC_VERSION) {
        return Err(IpcDecodeError {
            id: None,
            message: "jsonrpc must be \"2.0\"".into(),
        });
    }
    let method = obj
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| IpcDecodeError {
            id: None,
            message: "method is required".into(),
        })?;
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    decode_event_params(method, &params).map_err(|message| IpcDecodeError { id: None, message })
}

enum CallError {
    UnknownMethod,
    InvalidParams(String),
}

fn decode_call(method: &str, params: Option<&Value>) -> Result<TrayCall, CallError> {
    use methods::*;
    match method {
        UI_SUMMARY_GET => {
            expect_empty(params)?;
            Ok(TrayCall::UiSummaryGet)
        }
        UI_SECTION_GET => Ok(TrayCall::UiSectionGet(parse_params(params)?)),
        UI_SUBSCRIBE => {
            expect_empty(params)?;
            Ok(TrayCall::UiSubscribe)
        }
        PAIR_START => Ok(TrayCall::PairStart(parse_params(params)?)),
        PAIR_CANCEL => {
            expect_empty(params)?;
            Ok(TrayCall::PairCancel)
        }
        PAIR_UNDO => Ok(TrayCall::PairUndo(parse_params(params)?)),
        CONNECTION_GET => {
            expect_empty(params)?;
            Ok(TrayCall::ConnectionGet)
        }
        CONNECTION_ACTION => Ok(TrayCall::ConnectionAction(parse_params(params)?)),
        DEVICES_RENAME => Ok(TrayCall::DevicesRename(parse_params(params)?)),
        DEVICES_REVOKE => Ok(TrayCall::DevicesRevoke(parse_params(params)?)),
        AGENTS_INSTALL => Ok(TrayCall::AgentsInstall(parse_params(params)?)),
        AGENTS_LOGIN => Ok(TrayCall::AgentsLogin(parse_params(params)?)),
        AGENTS_RESCAN => {
            expect_empty(params)?;
            Ok(TrayCall::AgentsRescan)
        }
        SESSIONS_APPROVE => Ok(TrayCall::SessionsApprove(parse_params(params)?)),
        SESSIONS_STOP => Ok(TrayCall::SessionsStop(parse_params(params)?)),
        REACHABILITY_CHECK_NOW => {
            expect_empty(params)?;
            Ok(TrayCall::ReachabilityCheckNow)
        }
        REACHABILITY_REPAIR => {
            expect_empty(params)?;
            Ok(TrayCall::ReachabilityRepair)
        }
        LOGS_TAIL => Ok(TrayCall::LogsTail(parse_params(params)?)),
        LOGS_OPEN_FOLDER => {
            expect_empty(params)?;
            Ok(TrayCall::LogsOpenFolder)
        }
        DIAGNOSTICS_EXPORT => {
            expect_empty(params)?;
            Ok(TrayCall::DiagnosticsExport)
        }
        SETTINGS_GET => Ok(TrayCall::SettingsGet(parse_params(params)?)),
        SETTINGS_SET => Ok(TrayCall::SettingsSet(parse_params(params)?)),
        _ => Err(CallError::UnknownMethod),
    }
}

fn decode_event_params(method: &str, params: &Value) -> Result<TrayEvent, String> {
    use methods::*;
    match method {
        UI_SUMMARY_CHANGED => Ok(TrayEvent::SummaryChanged(from_params(params)?)),
        UI_BADGE_CHANGED => Ok(TrayEvent::BadgeChanged(from_params(params)?)),
        UI_ATTENTION => Ok(TrayEvent::Attention(from_params(params)?)),
        PAIR_PROGRESS => Ok(TrayEvent::PairProgress(from_params(params)?)),
        CONNECTION_PROGRESS => Ok(TrayEvent::ConnectionProgress(from_params(params)?)),
        SETTINGS_CHANGED => Ok(TrayEvent::SettingsChanged(from_params(params)?)),
        _ => Err(format!("unknown event {method}")),
    }
}

fn parse_params<T: for<'de> Deserialize<'de>>(params: Option<&Value>) -> Result<T, CallError> {
    let value = match params {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(other) => other.clone(),
    };
    serde_json::from_value(value).map_err(|err| CallError::InvalidParams(err.to_string()))
}

fn from_params<T: for<'de> Deserialize<'de>>(params: &Value) -> Result<T, String> {
    serde_json::from_value(params.clone()).map_err(|err| err.to_string())
}

fn expect_empty(params: Option<&Value>) -> Result<(), CallError> {
    match params {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Object(map)) if map.is_empty() => Ok(()),
        Some(_) => Err(CallError::InvalidParams(
            "this method takes no parameters".into(),
        )),
    }
}

fn parse_id(value: &Value) -> Result<JsonRpcId, String> {
    match value {
        Value::Number(number) => number
            .as_i64()
            .map(JsonRpcId::Number)
            .ok_or_else(|| "id must be an integer or string".into()),
        Value::String(text) if !text.is_empty() => Ok(JsonRpcId::String(text.clone())),
        _ => Err("id must be an integer or string".into()),
    }
}

pub fn response_line(id: &JsonRpcId, result: &Value) -> String {
    let body = json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result,
    });
    format!("{body}\n")
}

pub fn error_line(id: Option<&JsonRpcId>, error: &JsonRpcError) -> String {
    let id_value = match id {
        Some(id) => serde_json::to_value(id).expect("id serializes"),
        None => Value::Null,
    };
    let body = json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id_value,
        "error": error,
    });
    format!("{body}\n")
}
