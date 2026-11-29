use thiserror::Error;

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("not found")]
    NotFound,
    #[error("unknown agent")]
    UnknownAgent,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("pty runtimes are not available in this crate")]
    PtyUnavailable,
    #[error("agent error: {0}")]
    Agent(String),
    #[error("permission request not found")]
    PermissionNotFound,
    #[error("paused")]
    Paused,
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("internal: {0}")]
    Internal(String),
}
