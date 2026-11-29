//! Admin endpoint: a current-user named pipe on Windows, a user-only Unix socket elsewhere.

use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

use crate::error::Error;
use crate::paths::PathRoots;

#[derive(Debug, Clone)]
pub struct AdminEndpoint {
    display: String,
    kind: EndpointKind,
}

#[derive(Debug, Clone)]
enum EndpointKind {
    #[cfg(unix)]
    Unix(PathBuf),
    #[cfg(windows)]
    Pipe(String),
}

impl AdminEndpoint {
    pub fn display_name(&self) -> &str {
        &self.display
    }

    #[cfg(unix)]
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        Self {
            display: path.display().to_string(),
            kind: EndpointKind::Unix(path),
        }
    }

    #[cfg(windows)]
    pub fn pipe(name: impl Into<String>) -> Self {
        let name = name.into();
        Self {
            display: name.clone(),
            kind: EndpointKind::Pipe(name),
        }
    }

    /// Endpoint used by unit tests. On Unix this is the socket path.
    pub fn for_test(path: &Path) -> Self {
        #[cfg(unix)]
        {
            Self::unix(path)
        }
        #[cfg(windows)]
        {
            let _ = path;
            let name = format!(r"\\.\pipe\agentlink-test-{}", uuid::Uuid::new_v4().simple());
            Self::pipe(name)
        }
    }

    pub(crate) fn from_roots(roots: &PathRoots) -> Result<Self, Error> {
        #[cfg(unix)]
        {
            let path = roots
                .local_app_data
                .join("AgentLink")
                .join("agentlink-hub.sock");
            Ok(Self::unix(path))
        }
        #[cfg(windows)]
        {
            let _ = roots;
            let sid = crate::win_identity::current_user_sid()?;
            Ok(Self::pipe(format!(r"\\.\pipe\agentlink-hub-{sid}")))
        }
    }

    #[cfg(unix)]
    pub(crate) fn unix_path(&self) -> &Path {
        match &self.kind {
            EndpointKind::Unix(path) => path,
        }
    }

    #[cfg(windows)]
    pub(crate) fn pipe_name(&self) -> &str {
        match &self.kind {
            EndpointKind::Pipe(name) => name,
        }
    }
}
