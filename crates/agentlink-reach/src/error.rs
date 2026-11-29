use agentlink_deps::DepsError;

#[derive(Debug, thiserror::Error)]
pub enum ReachError {
    #[error(transparent)]
    Deps(#[from] DepsError),
    #[error("refusing to change the OpenCode route for {hostname}")]
    ProtectedRoute { hostname: String },
    #[error("ingress validation failed; the previous config was restored")]
    ValidationRestored,
    #[error("public health check did not echo the nonce for {url}")]
    NonceNotEchoed { url: String },
    #[error("a domain is required before a named hostname can be created")]
    DomainRequired,
    #[error("quick tunnel directory must not be the user's .cloudflared folder")]
    QuickTunnelDirCollides,
    #[error("{0}")]
    Message(String),
}

impl ReachError {
    pub fn message(text: impl Into<String>) -> Self {
        Self::Message(text.into())
    }
}
