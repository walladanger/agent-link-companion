use thiserror::Error;

#[derive(Debug, Error)]
pub enum SupervisorError {
    #[error("cwd is outside the allowed project roots: {0}")]
    Forbidden(String),
    #[error("agent '{0}' is not installed")]
    NotInstalled(String),
    #[error("runtime '{0}' was not found")]
    RuntimeNotFound(String),
    #[error("runtime '{0}' is already running")]
    AlreadyRunning(String),
    #[error("secret '{0}' was not found in Credential Manager")]
    SecretMissing(String),
    #[error("failed to read secret '{name}': {message}")]
    SecretBackend { name: String, message: String },
    #[error("failed to spawn the agent: {0}")]
    Spawn(String),
    #[error("invalid runtime request: {0}")]
    Invalid(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl SupervisorError {
    /// HTTP status the hub should return. Cwd confinement is 403.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Forbidden(_) => 403,
            Self::NotInstalled(_) | Self::RuntimeNotFound(_) => 404,
            Self::AlreadyRunning(_) | Self::SecretMissing(_) => 409,
            Self::Invalid(_) => 400,
            Self::SecretBackend { .. } | Self::Spawn(_) | Self::Io(_) => 500,
        }
    }
}
