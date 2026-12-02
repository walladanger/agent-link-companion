//! Shared types for the Agent Link hub protocol and the tray named-pipe IPC.
//!
//! JSON on the wire uses the field names from the design spec. HTTP bodies and
//! tray params are camelCase. Short frame fields (`t`, `seq`, `msg`) keep the
//! spec's names. This crate has no I/O.

mod error;
mod health;
pub mod ipc;
mod model;
pub mod settings;
mod stream;

pub use error::{ErrorBody, ErrorCode, JsonRpcError, JsonRpcId};
pub use health::HealthResponse;
pub use ipc::{
    decode_event, decode_request, error_line, response_line, AgentIdParams, ApprovalOption,
    Attention, Badge, BadgeChanged, ConnectionAction, ConnectionActionParams,
    ConnectionActionResult, ConnectionImpact, ConnectionProgress, ConnectionSnapshot,
    ConnectionSummary, DecodedLine, DeviceIdParams, DeviceRenameParams, IpcDecodeError, IpcRequest,
    LinkMode, LogLine, LogsDetail, LogsTailParams, OpenPathResult, OverallState, PairAddressKind,
    PairProgress, PairStage, PairStartParams, PairStartResult, PendingApproval, ProgressStage,
    ReachabilityDetail, SectionDetail, SectionGetParams, SectionId, SectionSummaries,
    SectionSummary, ServiceLeg, SessionDetail, SessionsApproveParams, SessionsDetail,
    SessionsStopParams, SettingsChanged, SettingsGetAll, SettingsGetOne, SettingsGetParams,
    SettingsSetParams, SettingsSetResult, SubscribeResult, SummaryHeader, Tone, TrayCall,
    TrayEvent, UiSummary,
};
pub use model::{
    AgentInfo, AgentList, AgentMaturity, AgentProtocol, AgentStatus, AuthRequirement,
    CreateRuntimeRequest, DeviceInfo, DeviceList, HubCapabilities, HubEvent, HubInfo, HubRunState,
    LegState, PairRedeemRequest, PairRedeemResponse, PairedDevice, ProjectList, RecentProject,
    RemoteState, RevokeResult, Route, RuntimeInfo, RuntimeList, RuntimeMode, RuntimeState,
    StopRuntimeResult, TunnelState, ROUTES,
};
pub use settings::{
    setting_restart_required, validate_setting, AnswerPrompts, BindMode, LogLevel,
    PermissionDefault, PopupLayout, ReachabilityPath, Theme, UpdateChannel, UpdateCheck, SETTINGS,
};
pub use stream::{ClientFrame, ServerFrame};

/// Protocol name returned by `GET /v1/health`.
pub const PROTOCOL: &str = "1";

/// JSON-RPC version on the admin pipe and inside ACP envelopes.
pub const JSONRPC_VERSION: &str = "2.0";

/// Local hub listener. Remote ingress is a different port.
pub const DEFAULT_LOCAL_PORT: u16 = 18765;

/// Loopback port that tunnel, Funnel, and Serve target. Pause closes this listener.
pub const DEFAULT_REMOTE_PORT: u16 = 18766;

/// Process status when a second hub finds the single-instance lock held.
pub const EXIT_ALREADY_RUNNING: i32 = 3;

/// Largest admin-pipe line. Pairing QR SVG fits; larger lines are rejected.
pub const MAX_IPC_LINE_BYTES: usize = 2 * 1024 * 1024;

/// WebSocket clients that cannot send headers must send `t: "auth"` within this window.
pub const WS_AUTH_TIMEOUT_SECS: u64 = 5;

pub const PAIRING_TTL_SECS: u64 = 300;
pub const CONFIRM_TOKEN_TTL_SECS: u64 = 30;
pub const SUMMARY_DEBOUNCE_MS: u64 = 250;
pub const KEEPALIVE_SECS: u64 = 25;
pub const DEVICE_TOKEN_LIFETIME_DAYS: u64 = 90;
pub const LOG_RETENTION_DAYS: u64 = 14;
pub const LOG_CAP_MB: u64 = 500;
pub const AUDIT_RETENTION_DAYS: u64 = 90;
pub const BACKUP_KEEP: u32 = 20;
pub const IDLE_DETACHED_TTL_MINS: u64 = 60;

/// Query name on `WS /v1/runtimes/{id}/stream`.
pub const AFTER_SEQ_QUERY: &str = "afterSeq";
