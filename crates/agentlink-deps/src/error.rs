use std::path::Path;

/// Recoverable dependency-installer failure.
#[derive(Debug, Clone, thiserror::Error)]
pub enum DepsError {
    #[error("{program} failed ({status}): {message}")]
    Command {
        program: String,
        status: i32,
        message: String,
    },
    #[error("command timed out: {program}")]
    Timeout { program: String },
    #[error("{path}: {message}")]
    Io { path: String, message: String },
    #[error("hash mismatch for {name}: expected {expected}, got {actual}")]
    HashMismatch {
        name: String,
        expected: String,
        actual: String,
    },
    /// The plan changes the machine. Show `preview` and call again with confirmation.
    #[error("confirmation required before install:\n{preview}")]
    NeedsConfirmation { preview: String },
    #[error("{0}")]
    Message(String),
}

impl DepsError {
    pub fn io(path: &Path, err: impl std::fmt::Display) -> Self {
        Self::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        }
    }

    pub fn message(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }
}
