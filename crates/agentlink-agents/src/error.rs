use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentsError {
    #[error("{0}")]
    Message(String),
    #[error("agent '{0}' is not in the registry")]
    UnknownAgent(String),
    #[error("invalid manifest {path}: {message}")]
    InvalidManifest { path: String, message: String },
    #[error("install hint is documentation, not a command to run: {0}")]
    NoInstallCommand(String),
    #[error("yellow install consoles are opened on Windows only")]
    WindowsOnly,
    #[error("io error while touching {path}: {source}")]
    IoPath {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

impl AgentsError {
    pub(crate) fn io_path(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::IoPath {
            path: path.into(),
            source,
        }
    }
}
