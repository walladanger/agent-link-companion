//! Origin, host, and Cloudflare Access checks.
//!
//! The hub binds loopback. Tunnel and Funnel traffic also arrives from
//! 127.0.0.1, on the remote ingress port, so the peer address cannot tell a
//! browser rebinding attack from the phone. The Host header has to be a name
//! this hub actually serves, and a present Origin header has to match that
//! same allowlist.
//!
//! A missing Origin is allowed. The phone app is not a browser and often sends
//! no Origin. `Origin: null` is rejected.

use crate::protocol_shim::{classify_route, RouteAuth, LOCAL_PORT, REMOTE_INGRESS_PORT};
use crate::secret_string::SecretString;
use crate::token::CloudflareAccessSecrets;
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerKind {
    /// `127.0.0.1:18765`. Tray traffic uses the named pipe, not this port.
    Local,
    /// `127.0.0.1:18766`. Tunnel, Funnel, and Serve forward here.
    Remote,
    /// Opt-in LAN bind. Plain HTTP is a second opt-in.
    Lan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportScheme {
    Http,
    Https,
    Ws,
    Wss,
}

impl TransportScheme {
    pub fn is_plain(self) -> bool {
        matches!(self, Self::Http | Self::Ws)
    }
}

/// How Cloudflare Access service tokens are applied on the remote listener.
///
/// JWT cookies (`CF-Access-Jwt-Assertion`) are not verified. That needs the
/// team's JWKS and is unverified against Cloudflare's free-tier details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessMode {
    Off,
    /// If service-token secrets are stored, the remote listener requires them.
    Optional,
    Required,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginPolicy {
    pub extra_hosts: Vec<String>,
    pub lan_enabled: bool,
    pub lan_plain_http: bool,
    pub lan_hosts: Vec<String>,
    pub local_port: u16,
    pub remote_port: u16,
    pub access_mode: AccessMode,
}

impl Default for OriginPolicy {
    fn default() -> Self {
        Self {
            extra_hosts: Vec::new(),
            lan_enabled: false,
            lan_plain_http: false,
            lan_hosts: Vec::new(),
            local_port: LOCAL_PORT,
            remote_port: REMOTE_INGRESS_PORT,
            access_mode: AccessMode::Optional,
        }
    }
}

impl OriginPolicy {
    pub fn loopback_only() -> Self {
        Self::default()
    }
}

pub struct InboundRequest {
    pub listener: ListenerKind,
    pub peer: IpAddr,
    pub host: Option<String>,
    pub origin: Option<String>,
    pub scheme: TransportScheme,
    pub cf_connecting_ip: Option<String>,
    pub cf_access_client_id: Option<SecretString>,
    pub cf_access_client_secret: Option<SecretString>,
    pub authorization: Option<SecretString>,
    pub method: String,
    pub path: String,
}

impl std::fmt::Debug for InboundRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundRequest")
            .field("listener", &self.listener)
            .field("peer", &self.peer)
            .field("host", &self.host)
            .field("origin", &self.origin)
            .field("scheme", &self.scheme)
            .field("cf_connecting_ip", &self.cf_connecting_ip)
            .field("cf_access_client_id", &self.cf_access_client_id)
            .field("cf_access_client_secret", &self.cf_access_client_secret)
            .field("authorization", &self.authorization)
            .field("method", &self.method)
            .field("path", &self.path)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenyReason {
    HeaderInjection,
    PeerNotAllowed,
    LanDisabled,
    LanPlainHttp,
    MissingHost,
    HostNotAllowed,
    OriginNotAllowed,
    AccessRequired,
    AccessMismatch,
    AccessMisconfigured,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateStatus {
    Allow,
    Unauthorized,
    Forbidden,
}

impl GateStatus {
    pub fn http_status(self) -> u16 {
        match self {
            Self::Allow => 200,
            Self::Unauthorized => 401,
            Self::Forbidden => 403,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDecision {
    pub status: GateStatus,
    pub route: RouteAuth,
    pub deny: Option<DenyReason>,
}

pub fn decide_access(
    policy: &OriginPolicy,
    access: Option<&CloudflareAccessSecrets>,
    request: &InboundRequest,
) -> AccessDecision {
    let route = classify_route(&request.method, &request.path);
    if let Err(reason) = check_origin(policy, access, request) {
        return AccessDecision {
            status: GateStatus::Forbidden,
            route,
            deny: Some(reason),
        };
    }
    match route {
        RouteAuth::Public => AccessDecision {
            status: GateStatus::Allow,
            route,
            deny: None,
        },
        RouteAuth::PairingCode => AccessDecision {
            // The pairing code is not a header. Until `PairingGuard::redeem`
            // accepts the body, the request is unauthenticated.
            status: GateStatus::Unauthorized,
            route,
            deny: None,
        },
        RouteAuth::DeviceToken => {
            if bearer_present(request.authorization.as_ref()) {
                AccessDecision {
                    status: GateStatus::Allow,
                    route,
                    deny: None,
                }
            } else {
                AccessDecision {
                    status: GateStatus::Unauthorized,
                    route,
                    deny: None,
                }
            }
        }
    }
}

pub fn check_origin(
    policy: &OriginPolicy,
    access: Option<&CloudflareAccessSecrets>,
    request: &InboundRequest,
) -> Result<(), DenyReason> {
    reject_injection(request)?;
    check_peer(policy, request)?;
    let (host, port) = split_host(request.host.as_deref().ok_or(DenyReason::MissingHost)?)?;
    check_host(policy, request.listener, &host, port)?;
    if let Some(origin) = request.origin.as_deref() {
        check_origin_header(policy, request.listener, origin)?;
    }
    if request.listener == ListenerKind::Lan && request.scheme.is_plain() && !policy.lan_plain_http
    {
        return Err(DenyReason::LanPlainHttp);
    }
    if request.listener == ListenerKind::Remote {
        check_access(policy.access_mode, access, request)?;
    }
    Ok(())
}

fn reject_injection(request: &InboundRequest) -> Result<(), DenyReason> {
    let fields = [
        request.host.as_deref(),
        request.origin.as_deref(),
        request.cf_connecting_ip.as_deref(),
        request.authorization.as_ref().map(|s| s.expose()),
        request.cf_access_client_id.as_ref().map(|s| s.expose()),
        request.cf_access_client_secret.as_ref().map(|s| s.expose()),
        Some(request.method.as_str()),
        Some(request.path.as_str()),
    ];
    for field in fields.into_iter().flatten() {
        if field.bytes().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
            return Err(DenyReason::HeaderInjection);
        }
    }
    Ok(())
}

fn check_peer(policy: &OriginPolicy, request: &InboundRequest) -> Result<(), DenyReason> {
    match request.listener {
        ListenerKind::Local | ListenerKind::Remote => {
            if request.peer.is_loopback() {
                Ok(())
            } else {
                Err(DenyReason::PeerNotAllowed)
            }
        }
        ListenerKind::Lan => {
            if !policy.lan_enabled {
                return Err(DenyReason::LanDisabled);
            }
            if request.peer.is_loopback() || is_lan_ip(request.peer) {
                Ok(())
            } else {
                Err(DenyReason::PeerNotAllowed)
            }
        }
    }
}

fn is_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 169 && o[1] == 254)
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            let unique_local = (o[0] & 0xfe) == 0xfc;
            let link_local = o[0] == 0xfe && (o[1] & 0xc0) == 0x80;
            unique_local || link_local
        }
    }
}

fn check_host(
    policy: &OriginPolicy,
    listener: ListenerKind,
    host: &str,
    port: Option<u16>,
) -> Result<(), DenyReason> {
    let host_l = host.to_ascii_lowercase();
    match listener {
        ListenerKind::Local => {
            if !is_loopback_host(&host_l) {
                return Err(DenyReason::HostNotAllowed);
            }
            if let Some(port) = port {
                if port != policy.local_port {
                    return Err(DenyReason::HostNotAllowed);
                }
            }
        }
        ListenerKind::Remote => {
            let named = policy
                .extra_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&host_l));
            if !named && !is_loopback_host(&host_l) {
                return Err(DenyReason::HostNotAllowed);
            }
            if let Some(port) = port {
                if port != policy.remote_port && port != 443 && port != 80 {
                    return Err(DenyReason::HostNotAllowed);
                }
            }
        }
        ListenerKind::Lan => {
            let named = policy
                .lan_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&host_l))
                || is_loopback_host(&host_l);
            if !named {
                return Err(DenyReason::HostNotAllowed);
            }
        }
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn check_origin_header(
    policy: &OriginPolicy,
    listener: ListenerKind,
    origin: &str,
) -> Result<(), DenyReason> {
    if origin.eq_ignore_ascii_case("null") {
        return Err(DenyReason::OriginNotAllowed);
    }
    let rest = origin
        .split_once("://")
        .map(|(_, rest)| rest)
        .ok_or(DenyReason::OriginNotAllowed)?;
    if rest.contains('@') || rest.contains('\\') || rest.contains('/') && !rest.ends_with('/') {
        // A path other than empty or `/` is not an origin we serve.
        let path = rest.split_once('/').map(|(_, path)| path).unwrap_or("");
        if !path.is_empty() {
            return Err(DenyReason::OriginNotAllowed);
        }
    }
    if rest.contains('@') || rest.contains('\\') {
        return Err(DenyReason::OriginNotAllowed);
    }
    let host_port = rest.trim_end_matches('/');
    let (host, _) = split_host(host_port)?;
    check_host(policy, listener, &host, None).map_err(|_| DenyReason::OriginNotAllowed)
}

fn check_access(
    mode: AccessMode,
    configured: Option<&CloudflareAccessSecrets>,
    request: &InboundRequest,
) -> Result<(), DenyReason> {
    match mode {
        AccessMode::Off => Ok(()),
        AccessMode::Optional => {
            if configured.is_none() {
                return Ok(());
            }
            match_access(configured, request)
        }
        AccessMode::Required => {
            if configured.is_none() {
                return Err(DenyReason::AccessMisconfigured);
            }
            match_access(configured, request)
        }
    }
}

fn match_access(
    configured: Option<&CloudflareAccessSecrets>,
    request: &InboundRequest,
) -> Result<(), DenyReason> {
    let Some(configured) = configured else {
        return Err(DenyReason::AccessMisconfigured);
    };
    let (Some(id), Some(secret)) = (
        request.cf_access_client_id.as_ref(),
        request.cf_access_client_secret.as_ref(),
    ) else {
        return Err(DenyReason::AccessRequired);
    };
    if id == &configured.client_id && secret == &configured.client_secret {
        Ok(())
    } else {
        Err(DenyReason::AccessMismatch)
    }
}

fn bearer_present(header: Option<&SecretString>) -> bool {
    let Some(header) = header else {
        return false;
    };
    let value = header.expose().trim();
    let Some(token) = value
        .strip_prefix("Bearer ")
        .or_else(|| value.strip_prefix("bearer "))
    else {
        return false;
    };
    let token = token.trim();
    !token.is_empty() && token.len() <= 512 && !token.bytes().any(|b| b.is_ascii_whitespace())
}

fn split_host(host: &str) -> Result<(String, Option<u16>), DenyReason> {
    let host = host.trim();
    if host.is_empty() || host.len() > 255 {
        return Err(DenyReason::MissingHost);
    }
    if let Some(rest) = host.strip_prefix('[') {
        let Some((name, after)) = rest.split_once(']') else {
            return Err(DenyReason::HostNotAllowed);
        };
        if name.is_empty() {
            return Err(DenyReason::HostNotAllowed);
        }
        let port = if after.is_empty() {
            None
        } else if let Some(port) = after.strip_prefix(':') {
            Some(parse_port(port)?)
        } else {
            return Err(DenyReason::HostNotAllowed);
        };
        return Ok((name.to_string(), port));
    }
    if host.chars().filter(|c| *c == ':').count() > 1 {
        return Ok((host.to_string(), None));
    }
    if let Some((name, port)) = host.split_once(':') {
        if name.is_empty() {
            return Err(DenyReason::HostNotAllowed);
        }
        return Ok((name.to_string(), Some(parse_port(port)?)));
    }
    Ok((host.to_string(), None))
}

fn parse_port(port: &str) -> Result<u16, DenyReason> {
    port.parse::<u16>()
        .ok()
        .filter(|p| *p != 0)
        .ok_or(DenyReason::HostNotAllowed)
}

/// Rate-limit key for pairing failures.
///
/// `CF-Connecting-IP` is honoured only on the remote listener. On the local
/// and LAN listeners the client can set that header itself, so the peer
/// address is the key. Whether cloudflared forwards `CF-Connecting-IP` on a
/// named tunnel was not verified. Tailscale Funnel's client address, as seen
/// by a process bound to 127.0.0.1, was not verified either; without that
/// header every Funnel client shares `remote-peer:127.0.0.1`.
pub fn client_rate_key(request: &InboundRequest) -> String {
    if request.listener == ListenerKind::Remote {
        if let Some(ip) = request.cf_connecting_ip.as_deref() {
            if let Ok(parsed) = ip.trim().parse::<IpAddr>() {
                return format!("cf:{parsed}");
            }
        }
        return format!("remote-peer:{}", request.peer);
    }
    format!("peer:{}", request.peer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn req(method: &str, path: &str, host: &str) -> InboundRequest {
        InboundRequest {
            listener: ListenerKind::Local,
            peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
            host: Some(host.to_string()),
            origin: None,
            scheme: TransportScheme::Http,
            cf_connecting_ip: None,
            cf_access_client_id: None,
            cf_access_client_secret: None,
            authorization: None,
            method: method.to_string(),
            path: path.to_string(),
        }
    }

    #[test]
    fn health_on_loopback_is_allowed_and_other_routes_are_401() {
        let policy = OriginPolicy::loopback_only();
        let health = decide_access(&policy, None, &req("GET", "/v1/health", "127.0.0.1:18765"));
        assert_eq!(health.status, GateStatus::Allow);
        assert_eq!(health.status.http_status(), 200);
        let agents = decide_access(&policy, None, &req("GET", "/v1/agents", "127.0.0.1"));
        assert_eq!(agents.status, GateStatus::Unauthorized);
        assert_eq!(agents.status.http_status(), 401);
    }

    #[test]
    fn dns_rebinding_host_and_origin_are_forbidden() {
        let policy = OriginPolicy::loopback_only();
        let mut evil_host = req("GET", "/v1/health", "evil.example");
        let decision = decide_access(&policy, None, &evil_host);
        assert_eq!(decision.deny, Some(DenyReason::HostNotAllowed));
        assert_eq!(decision.status.http_status(), 403);

        evil_host.host = Some("127.0.0.1".to_string());
        evil_host.origin = Some("http://evil.example".to_string());
        let decision = decide_access(&policy, None, &evil_host);
        assert_eq!(decision.deny, Some(DenyReason::OriginNotAllowed));

        evil_host.origin = Some("null".to_string());
        assert_eq!(
            decide_access(&policy, None, &evil_host).deny,
            Some(DenyReason::OriginNotAllowed)
        );
    }

    #[test]
    fn matching_origin_and_bearer_allow_a_device_route() {
        let policy = OriginPolicy::loopback_only();
        let mut request = req("GET", "/v1/hub", "localhost");
        request.origin = Some("http://localhost".to_string());
        request.authorization = Some(SecretString::new("Bearer alk_test_SECRET123"));
        let decision = decide_access(&policy, None, &request);
        assert_eq!(decision.status, GateStatus::Allow);
        let rendered = format!("{request:?}");
        assert!(!rendered.contains("SECRET123"));
    }

    #[test]
    fn header_injection_is_forbidden() {
        let policy = OriginPolicy::loopback_only();
        let mut request = req("GET", "/v1/health", "127.0.0.1\r\nX-Injected: 1");
        assert_eq!(
            decide_access(&policy, None, &request).deny,
            Some(DenyReason::HeaderInjection)
        );
        request.host = Some("127.0.0.1".to_string());
        request.path = "/v1/health\n".to_string();
        assert_eq!(
            decide_access(&policy, None, &request).deny,
            Some(DenyReason::HeaderInjection)
        );
    }

    #[test]
    fn lan_plain_http_is_off_until_chosen() {
        let mut policy = OriginPolicy::loopback_only();
        policy.lan_enabled = true;
        policy.lan_hosts = vec!["192.168.1.20".to_string()];
        let mut request = req("GET", "/v1/health", "192.168.1.20:18765");
        request.listener = ListenerKind::Lan;
        request.peer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let denied = decide_access(&policy, None, &request);
        assert_eq!(denied.deny, Some(DenyReason::LanPlainHttp));

        policy.lan_plain_http = true;
        let allowed = decide_access(&policy, None, &request);
        assert_eq!(allowed.status, GateStatus::Allow);

        request.peer = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        assert_eq!(
            decide_access(&policy, None, &request).deny,
            Some(DenyReason::PeerNotAllowed)
        );
    }

    #[test]
    fn remote_listener_requires_the_public_host_and_access_tokens() {
        let mut policy = OriginPolicy::loopback_only();
        policy.extra_hosts = vec!["agentlink.example.com".to_string()];
        policy.access_mode = AccessMode::Required;
        let secrets = CloudflareAccessSecrets {
            client_id: SecretString::new("id-1"),
            client_secret: SecretString::new("secret-1"),
        };
        let mut request = req("GET", "/v1/health", "agentlink.example.com");
        request.listener = ListenerKind::Remote;
        request.scheme = TransportScheme::Http;
        assert_eq!(
            decide_access(&policy, Some(&secrets), &request).deny,
            Some(DenyReason::AccessRequired)
        );
        request.cf_access_client_id = Some(SecretString::new("id-1"));
        request.cf_access_client_secret = Some(SecretString::new("wrong"));
        assert_eq!(
            decide_access(&policy, Some(&secrets), &request).deny,
            Some(DenyReason::AccessMismatch)
        );
        request.cf_access_client_secret = Some(SecretString::new("secret-1"));
        assert_eq!(
            decide_access(&policy, Some(&secrets), &request).status,
            GateStatus::Allow
        );
        request.host = Some("evil.example".to_string());
        assert_eq!(
            decide_access(&policy, Some(&secrets), &request).deny,
            Some(DenyReason::HostNotAllowed)
        );
    }

    #[test]
    fn non_loopback_peer_cannot_use_the_local_listener() {
        let policy = OriginPolicy::loopback_only();
        let mut request = req("GET", "/v1/health", "127.0.0.1");
        request.peer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2));
        assert_eq!(
            decide_access(&policy, None, &request).deny,
            Some(DenyReason::PeerNotAllowed)
        );
        request.peer = IpAddr::V6(Ipv6Addr::LOCALHOST);
        assert_eq!(
            decide_access(&policy, None, &request).status,
            GateStatus::Allow
        );
    }

    #[test]
    fn rate_key_trusts_cf_connecting_ip_only_on_the_remote_listener() {
        let mut request = req("POST", "/v1/pair/redeem", "agentlink.example.com");
        request.listener = ListenerKind::Remote;
        request.cf_connecting_ip = Some("203.0.113.9".to_string());
        assert_eq!(client_rate_key(&request), "cf:203.0.113.9");
        request.listener = ListenerKind::Local;
        request.host = Some("127.0.0.1".to_string());
        assert_eq!(client_rate_key(&request), "peer:127.0.0.1");
    }
}
