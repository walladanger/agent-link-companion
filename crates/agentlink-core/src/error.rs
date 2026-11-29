/// Errors from config, paths, logging, the lock, and the admin pipe.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("already running")]
    AlreadyRunning,
    #[error("{0}")]
    PortExcluded(String),
    #[error("{0}")]
    Setting(String),
    #[error("{0}")]
    Message(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl Error {
    pub fn is_already_running(&self) -> bool {
        matches!(self, Self::AlreadyRunning)
    }

    pub fn message(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }
}
