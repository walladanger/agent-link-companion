//! Protocol and JSON-RPC errors.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Body for a failed HTTP call. `error` is a stable code, `message` is for people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: ErrorCode,
    pub message: String,
}

impl ErrorBody {
    pub fn new(error: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            error,
            message: message.into(),
        }
    }
}

/// Stable error codes from the hub protocol.
///
/// `expired` is the pairing-code failure (HTTP 401). `already_running` is a
/// process status, not an HTTP status. `port_excluded` is reported on stderr
/// at startup when the configured port sits in a Windows excluded range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    Expired,
    Forbidden,
    NotFound,
    RateLimited,
    Paused,
    InvalidRequest,
    Conflict,
    PortExcluded,
    Internal,
    AlreadyRunning,
}

impl ErrorCode {
    /// HTTP status for this code, when the failure is an HTTP response.
    pub fn http_status(self) -> Option<u16> {
        match self {
            Self::Unauthorized | Self::Expired => Some(401),
            Self::Forbidden => Some(403),
            Self::NotFound => Some(404),
            Self::InvalidRequest => Some(400),
            Self::Conflict => Some(409),
            Self::RateLimited => Some(429),
            Self::Paused => Some(503),
            Self::Internal => Some(500),
            Self::PortExcluded | Self::AlreadyRunning => None,
        }
    }
}

/// JSON-RPC 2.0 `id`. Notifications and parse failures have no id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum JsonRpcId {
    Number(i64),
    String(String),
}

impl fmt::Display for JsonRpcId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::String(s) => write!(f, "{s}"),
        }
    }
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl JsonRpcError {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL: i64 = -32603;
    /// The method is in the protocol, and no package has registered a handler.
    pub const NOT_WIRED: i64 = -32001;
    /// `connection.action` confirm token is missing, reused, or expired.
    pub const CONFIRM_REJECTED: i64 = -32002;

    pub fn parse_error(message: impl Into<String>) -> Self {
        Self {
            code: Self::PARSE_ERROR,
            message: message.into(),
            data: None,
        }
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self {
            code: Self::INVALID_REQUEST,
            message: message.into(),
            data: None,
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self {
            code: Self::METHOD_NOT_FOUND,
            message: format!("method not found: {method}"),
            data: None,
        }
    }

    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self {
            code: Self::INVALID_PARAMS,
            message: message.into(),
            data: None,
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            code: Self::INTERNAL,
            message: message.into(),
            data: None,
        }
    }

    pub fn not_wired(package: &str, method: &str) -> Self {
        Self {
            code: Self::NOT_WIRED,
            message: format!("not wired: {method} ({package})"),
            data: Some(serde_json::json!({
                "package": package,
                "method": method,
            })),
        }
    }

    pub fn confirm_rejected(message: impl Into<String>) -> Self {
        Self {
            code: Self::CONFIRM_REJECTED,
            message: message.into(),
            data: None,
        }
    }
}

impl fmt::Display for JsonRpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for JsonRpcError {}
