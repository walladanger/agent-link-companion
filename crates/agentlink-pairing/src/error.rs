use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;

/// Failures that are not a rejected pairing attempt.
#[derive(Debug, thiserror::Error)]
pub enum PairingError {
    #[error("pairing code {0} was not found")]
    NotFound(String),
    #[error("device name is empty")]
    EmptyName,
    #[error("{0}")]
    Store(String),
    #[error("{0}")]
    Pepper(String),
    #[error("{0}")]
    Audit(String),
}

/// A rejected `POST /v1/pair/redeem`.
#[derive(Debug, thiserror::Error)]
pub enum RedeemError {
    /// Unknown code. The body says `invalid` so a reused code can say `expired`.
    #[error("invalid")]
    Invalid,
    /// Already used, cancelled, or past its 5 minute TTL.
    #[error("expired")]
    Expired,
    /// This client address is in the 10 minute lockout.
    #[error("locked")]
    Locked { retry_after_secs: u64 },
    #[error("{0}")]
    Store(String),
}

/// A rejected device token.
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("missing")]
    Missing,
    #[error("invalid")]
    Invalid,
    #[error("expired")]
    Expired,
    #[error("revoked")]
    Revoked,
    #[error("{0}")]
    Store(String),
}

#[derive(Debug, Serialize)]
pub struct ApiErrorBody {
    pub error: String,
}

impl RedeemError {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::Locked { .. } => StatusCode::TOO_MANY_REQUESTS,
            Self::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Invalid | Self::Expired => StatusCode::UNAUTHORIZED,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Expired => "expired",
            Self::Locked { .. } => "locked",
            Self::Store(_) => "store",
        }
    }
}

impl IntoResponse for RedeemError {
    fn into_response(self) -> Response {
        let mut response = (
            self.status(),
            Json(ApiErrorBody {
                error: self.code().to_owned(),
            }),
        )
            .into_response();
        if let Self::Locked { retry_after_secs } = &self {
            if let Ok(value) = axum::http::HeaderValue::from_str(&retry_after_secs.to_string()) {
                response
                    .headers_mut()
                    .insert(axum::http::header::RETRY_AFTER, value);
            }
        }
        response
    }
}

impl AuthError {
    /// HTTP status and a body that does not reveal whether a token was revoked or unknown.
    pub fn public_status(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Store(_) => (StatusCode::INTERNAL_SERVER_ERROR, "store"),
            Self::Missing | Self::Invalid | Self::Expired | Self::Revoked => {
                (StatusCode::UNAUTHORIZED, "unauthorized")
            }
        }
    }
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        let (status, error) = self.public_status();
        (
            status,
            Json(ApiErrorBody {
                error: error.to_owned(),
            }),
        )
            .into_response()
    }
}

impl IntoResponse for PairingError {
    fn into_response(self) -> Response {
        let (status, error) = match &self {
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::EmptyName => (StatusCode::BAD_REQUEST, "invalid"),
            Self::Store(_) | Self::Pepper(_) | Self::Audit(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "store")
            }
        };
        (
            status,
            Json(ApiErrorBody {
                error: error.to_owned(),
            }),
        )
            .into_response()
    }
}
