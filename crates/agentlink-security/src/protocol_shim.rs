//! Local copy of the hub protocol shapes this crate enforces.
//!
//! `crates/agentlink-protocol` is owned by the Foundation work and was not on
//! this branch. Swap these types for that crate at integration. The field names
//! and routes follow the spec's Hub protocol and Tray IPC sections.
//!
//! Tray IPC itself is a named pipe, not HTTP. This module only covers the
//! phone-facing hub routes and WebSocket frames that the security gate sees.

use crate::secret_string::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// How long the hub waits for a first-frame `auth` message when the WebSocket
/// client cannot send an Authorization header.
pub const AUTH_FRAME_DEADLINE_SECS: u64 = 5;

/// Local hub bind. Remote paths use a second loopback listener so Pause can
/// close the tunnel door without touching local or LAN traffic.
pub const LOCAL_BIND_HOST: &str = "127.0.0.1";
pub const LOCAL_PORT: u16 = 18765;
pub const REMOTE_INGRESS_PORT: u16 = 18766;

pub const ROUTE_HEALTH: &str = "/v1/health";
pub const ROUTE_PAIR_REDEEM: &str = "/v1/pair/redeem";
pub const ROUTE_HUB: &str = "/v1/hub";
pub const ROUTE_AGENTS: &str = "/v1/agents";
pub const ROUTE_PROJECTS: &str = "/v1/projects";
pub const ROUTE_RUNTIMES: &str = "/v1/runtimes";
pub const ROUTE_EVENTS: &str = "/v1/events";
pub const ROUTE_DEVICES: &str = "/v1/devices";

/// One JSON text frame. Binary frames are ignored by the parser, matching the
/// ACP WebSocket proposal.
#[derive(Clone, PartialEq)]
pub enum HubFrame {
    Acp { seq: Option<u64>, msg: Value },
    State { seq: u64, state: String },
    Pty { seq: u64, data: String },
    Exit { seq: u64, code: i32 },
    Ack { seq: u64 },
    Auth { token: SecretString },
    Ping,
}

impl std::fmt::Debug for HubFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acp { seq, msg } => f
                .debug_struct("Acp")
                .field("seq", seq)
                .field("msg", msg)
                .finish(),
            Self::State { seq, state } => f
                .debug_struct("State")
                .field("seq", seq)
                .field("state", state)
                .finish(),
            Self::Pty { seq, data } => f
                .debug_struct("Pty")
                .field("seq", seq)
                .field("data_len", &data.len())
                .finish(),
            Self::Exit { seq, code } => f
                .debug_struct("Exit")
                .field("seq", seq)
                .field("code", code)
                .finish(),
            Self::Ack { seq } => f.debug_struct("Ack").field("seq", seq).finish(),
            Self::Auth { token } => f.debug_struct("Auth").field("token", token).finish(),
            Self::Ping => f.write_str("Ping"),
        }
    }
}

/// Phone -> hub redeem body. `hcode` is the 160-bit pairing code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedeemBody {
    pub hcode: String,
    pub device: DeviceInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub name: String,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default, rename = "appVersion")]
    pub app_version: Option<String>,
}

/// What the hub must prove before a route runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAuth {
    /// `GET /v1/health` only. The body stays `{ ok, hubVersion, protocol }`.
    Public,
    /// `POST /v1/pair/redeem`. The code is in the body, not a device token.
    PairingCode,
    /// Every other route, including ones this crate does not recognise.
    DeviceToken,
}

/// Strip `?query` and `#fragment`, and a trailing slash, before matching.
pub fn normalize_path(path: &str) -> &str {
    let without_query = path.split(['?', '#']).next().unwrap_or(path);
    let trimmed = without_query.trim();
    if trimmed.len() > 1 && trimmed.ends_with('/') {
        trimmed.trim_end_matches('/')
    } else {
        trimmed
    }
}

pub fn classify_route(method: &str, path: &str) -> RouteAuth {
    let method = method.trim();
    let path = normalize_path(path);
    if method.eq_ignore_ascii_case("GET") && path == ROUTE_HEALTH {
        return RouteAuth::Public;
    }
    if method.eq_ignore_ascii_case("POST") && path == ROUTE_PAIR_REDEEM {
        return RouteAuth::PairingCode;
    }
    let _ = path;
    RouteAuth::DeviceToken
}

/// HTTP status for a request that presented no credentials.
///
/// The spec's WP-13 acceptance rule: every route except `GET /v1/health`
/// returns 401 when unauthenticated. Unknown paths also return 401 so the hub
/// does not advertise a public surface.
pub fn unauthenticated_status(method: &str, path: &str) -> u16 {
    match classify_route(method, path) {
        RouteAuth::Public => 200,
        RouteAuth::PairingCode | RouteAuth::DeviceToken => 401,
    }
}

/// Runtime id / device id / agent id charset used when a path is a known route.
pub fn is_safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_get_health_is_public() {
        let cases = [
            ("GET", "/v1/health", 200),
            ("GET", "/v1/health/", 200),
            ("GET", "/v1/health?nonce=abc", 200),
            ("POST", "/v1/health", 401),
            ("GET", "/v1/health/extra", 401),
            ("POST", "/v1/pair/redeem", 401),
            ("GET", "/v1/pair/redeem", 401),
            ("GET", "/v1/hub", 401),
            ("GET", "/v1/agents", 401),
            ("GET", "/v1/projects", 401),
            ("POST", "/v1/runtimes", 401),
            ("GET", "/v1/runtimes", 401),
            ("DELETE", "/v1/runtimes/rt_8f2c", 401),
            ("GET", "/v1/runtimes/rt_8f2c/stream?afterSeq=1041", 401),
            ("GET", "/v1/events", 401),
            ("GET", "/acp/gemini", 401),
            ("GET", "/v1/devices", 401),
            ("DELETE", "/v1/devices/dev_1", 401),
            ("GET", "/v1/admin", 401),
            ("POST", "/", 401),
            ("GET", "/v1/healthz", 401),
        ];
        for (method, path, status) in cases {
            assert_eq!(
                unauthenticated_status(method, path),
                status,
                "{method} {path}"
            );
        }
    }

    #[test]
    fn auth_frame_deadline_is_five_seconds() {
        assert_eq!(AUTH_FRAME_DEADLINE_SECS, 5);
    }
}
