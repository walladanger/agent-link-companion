//! Scoped authorization for the remote v1 API (WP-04 extension).
//!
//! The runtime gateway authenticates *devices*; the remote API also needs to
//! know what a device may do. A bearer token that is missing, unknown or
//! revoked is `401`; a live token without the route's scope is `403`.

use std::collections::BTreeSet;
use std::collections::HashSet;

use async_trait::async_trait;

use crate::error::GatewayError;

/// Scopes are intentionally coarse and additive. No scope grants shell access
/// or unconfined filesystem access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scope {
    LocalAiRead,
    LocalAiManage,
    AgentsRead,
    AgentsRun,
    McpInvoke,
}

impl Scope {
    pub const ALL: [Scope; 5] = [
        Scope::LocalAiRead,
        Scope::LocalAiManage,
        Scope::AgentsRead,
        Scope::AgentsRun,
        Scope::McpInvoke,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Scope::LocalAiRead => "local_ai:read",
            Scope::LocalAiManage => "local_ai:manage",
            Scope::AgentsRead => "agents:read",
            Scope::AgentsRun => "agents:run",
            Scope::McpInvoke => "mcp:invoke",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Scope::ALL.into_iter().find(|scope| scope.as_str() == value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPrincipal {
    pub device_id: String,
    pub token_id: String,
    pub scopes: BTreeSet<Scope>,
}

impl ScopedPrincipal {
    pub fn new(
        device_id: impl Into<String>,
        token_id: impl Into<String>,
        scopes: impl IntoIterator<Item = Scope>,
    ) -> Self {
        Self {
            device_id: device_id.into(),
            token_id: token_id.into(),
            scopes: scopes.into_iter().collect(),
        }
    }

    pub fn has(&self, scope: Scope) -> bool {
        self.scopes.contains(&scope)
    }

    /// `403` when the token is live but lacks the route's scope.
    pub fn require(&self, scope: Scope) -> Result<(), GatewayError> {
        if self.has(scope) {
            Ok(())
        } else {
            Err(GatewayError::Forbidden(format!(
                "missing required scope {}",
                scope.as_str()
            )))
        }
    }
}

#[async_trait]
pub trait ScopedAuthenticator: Send + Sync {
    async fn authenticate_scoped(&self, token: &str) -> Result<ScopedPrincipal, GatewayError>;
}

/// In-memory token table for tests and for a hub that has not wired WP-05.
///
/// Lookups and comparisons run in constant time with respect to the token, so
/// a wrong token cannot be discovered byte by byte.
#[derive(Debug, Default, Clone)]
pub struct MapScopedAuthenticator {
    entries: Vec<(Vec<u8>, ScopedPrincipal)>,
    revoked: HashSet<String>,
}

impl MapScopedAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, token: impl Into<String>, principal: ScopedPrincipal) -> &mut Self {
        self.entries.push((token.into().into_bytes(), principal));
        self
    }

    pub fn revoke(&mut self, token: &str) {
        self.revoked.insert(token.to_string());
    }

    pub fn is_revoked(&self, token: &str) -> bool {
        self.revoked.contains(token)
    }
}

#[async_trait]
impl ScopedAuthenticator for MapScopedAuthenticator {
    async fn authenticate_scoped(&self, token: &str) -> Result<ScopedPrincipal, GatewayError> {
        if token.is_empty() || token.len() > 512 || self.is_revoked(token) {
            return Err(GatewayError::Unauthorized);
        }
        let presented = token.as_bytes();
        let mut found: Option<&ScopedPrincipal> = None;
        for (candidate, principal) in &self.entries {
            if constant_time_eq(candidate, presented) {
                found = Some(principal);
            }
        }
        found.cloned().ok_or(GatewayError::Unauthorized)
    }
}

/// Compare two byte strings without an early exit on the first difference.
pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    let len = left.len().max(right.len());
    for index in 0..len {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_round_trips_wire_names() {
        for scope in Scope::ALL {
            assert_eq!(Scope::parse(scope.as_str()), Some(scope));
        }
        assert_eq!(Scope::parse("local_ai:write"), None);
    }

    #[test]
    fn constant_time_compare_matches_equality() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
        assert!(constant_time_eq(b"", b""));
    }

    #[tokio::test]
    async fn missing_scope_is_forbidden_and_revoked_token_is_unauthorized() {
        let mut auth = MapScopedAuthenticator::new();
        auth.insert(
            "alk_read_only_token_value",
            ScopedPrincipal::new("phone-a", "tok-1", [Scope::LocalAiRead]),
        );
        let principal = auth
            .authenticate_scoped("alk_read_only_token_value")
            .await
            .unwrap();
        assert!(principal.require(Scope::LocalAiRead).is_ok());
        assert!(matches!(
            principal.require(Scope::LocalAiManage),
            Err(GatewayError::Forbidden(_))
        ));

        auth.revoke("alk_read_only_token_value");
        assert!(matches!(
            auth.authenticate_scoped("alk_read_only_token_value").await,
            Err(GatewayError::Unauthorized)
        ));
        assert!(matches!(
            auth.authenticate_scoped("alk_unknown").await,
            Err(GatewayError::Unauthorized)
        ));
    }
}
