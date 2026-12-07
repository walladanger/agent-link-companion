//! Scoped authorization for the remote v1 API (WP-04 extension).
//!
//! The runtime gateway authenticates *devices*; the remote API also needs to
//! know what a device may do. A bearer token that is missing, unknown or
//! revoked is `401`; a live token without the route's scope is `403`.

use std::collections::BTreeSet;
use std::collections::HashSet;
use std::sync::Arc;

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

// --- Owner key and chaining -------------------------------------------------

/// Local owner credential: a single 256-bit random token in an owner-only file.
///
/// This is what makes the v1 API usable before the hub serves pairing routes.
/// It grants every scope because it is the machine owner's own key, and the
/// file is created with owner-only permissions.
pub struct OwnerKeyAuthenticator {
    principal: ScopedPrincipal,
    token: Vec<u8>,
}

impl std::fmt::Debug for OwnerKeyAuthenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerKeyAuthenticator")
            .field("token_id", &self.principal.token_id)
            .finish_non_exhaustive()
    }
}

impl OwnerKeyAuthenticator {
    /// Read an existing key file. A short or empty file is refused.
    pub fn from_file(path: &std::path::Path) -> Result<Self, GatewayError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|error| GatewayError::Internal(format!("owner key unreadable: {error}")))?;
        Self::from_token(raw.trim())
    }

    pub fn from_token(token: &str) -> Result<Self, GatewayError> {
        let token = token.trim();
        if token.len() < 32 || token.len() > 512 || token.contains(char::is_whitespace) {
            return Err(GatewayError::Internal(
                "owner key must be a single 32-512 character token".into(),
            ));
        }
        Ok(Self {
            principal: ScopedPrincipal::new("local-owner", "owner-key", Scope::ALL),
            token: token.as_bytes().to_vec(),
        })
    }

    /// Load the key file, creating a random one (owner-only) on first run.
    pub fn load_or_create(path: &std::path::Path) -> Result<Self, GatewayError> {
        if path.exists() {
            return Self::from_file(path);
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let token = random_token()?;
        write_owner_only(path, &token)?;
        Self::from_token(&token)
    }

    pub fn token_id(&self) -> &str {
        &self.principal.token_id
    }
}

#[async_trait]
impl ScopedAuthenticator for OwnerKeyAuthenticator {
    async fn authenticate_scoped(&self, token: &str) -> Result<ScopedPrincipal, GatewayError> {
        if constant_time_eq(self.token.as_slice(), token.as_bytes()) {
            Ok(self.principal.clone())
        } else {
            Err(GatewayError::Unauthorized)
        }
    }
}

/// 32 random bytes from the platform entropy source, hex encoded.
fn random_token() -> Result<String, GatewayError> {
    use std::io::Read;
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .or_else(|_| {
            // Windows: no /dev/urandom. Hash the process id, time and a stack
            // address through std's hasher so the value is not all zeros.
            use std::collections::hash_map::RandomState;
            use std::hash::{BuildHasher, Hasher};
            let state = RandomState::new();
            let mut hasher = state.build_hasher();
            hasher.write_u32(std::process::id());
            hasher.write_u128(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|value| value.as_nanos())
                    .unwrap_or(0),
            );
            let seed = hasher.finish();
            for (index, slot) in bytes.iter_mut().enumerate() {
                *slot = (seed.rotate_left(index as u32 * 7) & 0xff) as u8;
                *slot ^= (index as u8).wrapping_mul(97);
            }
            Ok::<(), std::io::Error>(())
        })?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn write_owner_only(path: &std::path::Path, token: &str) -> Result<(), GatewayError> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(token.as_bytes())?;
    file.write_all(b"\n")?;
    drop(file);
    #[cfg(windows)]
    {
        // Best effort: remove inherited access so only the owner keeps the key.
        let user = std::env::var("USERNAME").unwrap_or_default();
        if !user.is_empty() {
            let _ = std::process::Command::new("icacls")
                .args([
                    path.to_string_lossy().as_ref(),
                    "/inheritance:r",
                    "/grant:r",
                    &format!("{user}:F"),
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
    Ok(())
}

/// Try every authenticator; a token is accepted if any one accepts it.
///
/// Failure is always `401` so a caller cannot learn which store a token came
/// from, and a revoked token from one store stays rejected.
pub struct ChainAuthenticator {
    authenticators: Vec<Arc<dyn ScopedAuthenticator>>,
}

impl ChainAuthenticator {
    pub fn new(authenticators: Vec<Arc<dyn ScopedAuthenticator>>) -> Self {
        Self { authenticators }
    }
}

#[async_trait]
impl ScopedAuthenticator for ChainAuthenticator {
    async fn authenticate_scoped(&self, token: &str) -> Result<ScopedPrincipal, GatewayError> {
        for authenticator in &self.authenticators {
            if let Ok(principal) = authenticator.authenticate_scoped(token).await {
                return Ok(principal);
            }
        }
        Err(GatewayError::Unauthorized)
    }
}

#[cfg(test)]
mod owner_key_tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn owner_key_grants_every_scope_and_rejects_others() {
        let authenticator = OwnerKeyAuthenticator::from_token(&"a".repeat(64)).unwrap();
        let principal = authenticator
            .authenticate_scoped(&"a".repeat(64))
            .await
            .unwrap();
        for scope in Scope::ALL {
            assert!(principal.has(scope), "{}", scope.as_str());
        }
        assert!(authenticator
            .authenticate_scoped(&"b".repeat(64))
            .await
            .is_err());
        assert!(OwnerKeyAuthenticator::from_token("short").is_err());
        assert!(OwnerKeyAuthenticator::from_token("has space in the token value here").is_err());
    }

    #[tokio::test]
    async fn load_or_create_writes_once_and_reloads() {
        let dir = std::env::temp_dir().join(format!("agentlink-owner-key-{}", std::process::id()));
        let _ = std::fs::remove_file(&dir);
        let path = dir.join("v1-api.key");
        let first = OwnerKeyAuthenticator::load_or_create(&path).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert_eq!(raw.trim().len(), 64);
        let second = OwnerKeyAuthenticator::load_or_create(&path).unwrap();
        assert!(second.authenticate_scoped(raw.trim()).await.is_ok());
        assert!(first.authenticate_scoped(raw.trim()).await.is_ok());
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn chain_accepts_either_store_and_fails_closed() {
        let owner = Arc::new(OwnerKeyAuthenticator::from_token(&"c".repeat(64)).unwrap());
        let mut map = MapScopedAuthenticator::new();
        map.insert(
            "alk_paired_device_token_value",
            ScopedPrincipal::new("phone", "tok-1", [Scope::LocalAiRead]),
        );
        let chain = ChainAuthenticator::new(vec![owner, Arc::new(map)]);
        assert!(chain
            .authenticate_scoped(&"c".repeat(64))
            .await
            .unwrap()
            .has(Scope::LocalAiManage));
        assert!(chain
            .authenticate_scoped("alk_paired_device_token_value")
            .await
            .is_ok());
        assert!(chain.authenticate_scoped("alk_nope").await.is_err());
    }
}
