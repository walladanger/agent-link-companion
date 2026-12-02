use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum OpenCodeError {
    #[error("OpenCode is not installed")]
    NotInstalled,
    #[error("external pairing URL is not set")]
    MissingExternalUrl,
    #[error("opencode pair output had no /auth/connect code")]
    NoCode,
    #[error("{0}")]
    Command(String),
    #[error("{0}")]
    Backup(String),
    #[error("{0}")]
    Address(String),
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, thiserror::Error)]
pub enum AddDeviceError {
    #[error("no public hub address")]
    NoHubAddress,
    #[error("loopback addresses are refused")]
    Loopback,
    #[error("{0}")]
    Address(String),
    #[error(transparent)]
    OpenCode(#[from] OpenCodeError),
    #[error("pairing: {0}")]
    Pairing(String),
}

impl From<agentlink_pairing::PairingError> for AddDeviceError {
    fn from(err: agentlink_pairing::PairingError) -> Self {
        Self::Pairing(err.to_string())
    }
}

#[derive(Serialize)]
struct Body {
    error: String,
}

impl IntoResponse for OpenCodeError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::MissingExternalUrl | Self::Address(_) => StatusCode::CONFLICT,
            Self::NotInstalled | Self::NoCode | Self::Command(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Backup(_) | Self::Message(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(Body {
                error: self.to_string(),
            }),
        )
            .into_response()
    }
}

impl IntoResponse for AddDeviceError {
    fn into_response(self) -> Response {
        let status = match &self {
            Self::NoHubAddress | Self::Loopback | Self::Address(_) => StatusCode::BAD_REQUEST,
            Self::OpenCode(err) => return err.clone_response(),
            Self::Pairing(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (
            status,
            Json(Body {
                error: self.to_string(),
            }),
        )
            .into_response()
    }
}

impl OpenCodeError {
    fn clone_response(&self) -> Response {
        let owned = match self {
            Self::NotInstalled => Self::NotInstalled,
            Self::MissingExternalUrl => Self::MissingExternalUrl,
            Self::NoCode => Self::NoCode,
            Self::Command(msg) => Self::Command(msg.clone()),
            Self::Backup(msg) => Self::Backup(msg.clone()),
            Self::Address(msg) => Self::Address(msg.clone()),
            Self::Message(msg) => Self::Message(msg.clone()),
        };
        owned.into_response()
    }
}
