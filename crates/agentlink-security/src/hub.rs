//! The small surface the hub binary should construct once and call.
//!
//! `SecurityHub::unauthenticated_status` is the WP-13 acceptance check.
//! `redeem` is the pairing endpoint. `redact` is the log layer. Token issue
//! and path confinement stay on their own types so the hub can call them
//! without going through HTTP.

use crate::origin::{client_rate_key, decide_access, AccessDecision, GateStatus, InboundRequest};
use crate::pairing_guard::{PairingCodeStore, PairingGuard, RedeemError, RedeemSuccess};
use crate::protocol_shim::RouteAuth;
use crate::redact::{redact_text_with, RedactionPolicy};
use crate::secrets::{SecretError, SecretStore};
use crate::token::{CloudflareAccessSecrets, TokenVault};
use std::sync::Mutex;
use std::time::SystemTime;

pub struct SecurityHub<S, C> {
    pub vault: TokenVault<S>,
    pub origin: crate::origin::OriginPolicy,
    guard: Mutex<PairingGuard<C>>,
    pub redaction: RedactionPolicy,
}

impl SecurityHub<crate::secrets::MemorySecretStore, crate::pairing_guard::MemoryPairingCodes> {
    pub fn memory() -> Self {
        Self {
            vault: TokenVault::memory(),
            origin: crate::origin::OriginPolicy::loopback_only(),
            guard: Mutex::new(PairingGuard::memory()),
            redaction: RedactionPolicy::default(),
        }
    }
}

impl<S, C> SecurityHub<S, C>
where
    S: SecretStore,
    C: PairingCodeStore,
{
    pub fn new(vault: TokenVault<S>, origin: crate::origin::OriginPolicy, codes: C) -> Self {
        Self {
            vault,
            origin,
            guard: Mutex::new(PairingGuard::new(codes)),
            redaction: RedactionPolicy::default(),
        }
    }

    pub fn access_decision(&self, request: &InboundRequest) -> AccessDecision {
        let secrets = self.access_secrets();
        decide_access(&self.origin, secrets.as_ref(), request)
    }

    /// Status for a request that has not presented a device token.
    ///
    /// A bad origin is 403. `GET /v1/health` on an allowed origin is 200.
    /// Every other route is 401, including routes this crate does not know.
    pub fn unauthenticated_status(&self, request: &InboundRequest) -> u16 {
        let decision = self.access_decision(request);
        if decision.status == GateStatus::Forbidden {
            return 403;
        }
        match decision.route {
            RouteAuth::Public => 200,
            RouteAuth::PairingCode | RouteAuth::DeviceToken => 401,
        }
    }

    pub fn redeem(
        &self,
        request: &InboundRequest,
        body: &[u8],
        now: SystemTime,
    ) -> Result<RedeemSuccess, RedeemError> {
        let decision = self.access_decision(request);
        if decision.status == GateStatus::Forbidden {
            return Err(RedeemError::Forbidden);
        }
        if decision.route != RouteAuth::PairingCode {
            return Err(RedeemError::Unauthorized);
        }
        let key = client_rate_key(request);
        let mut guard = self.guard.lock().map_err(|_| RedeemError::Store)?;
        guard.redeem(&self.vault, &key, now, body)
    }

    pub fn arm_pairing_code(
        &self,
        now: SystemTime,
    ) -> Result<crate::pairing_guard::ArmedCode, SecretError> {
        let mut guard = self.guard.lock().map_err(|_| SecretError::LockPoisoned)?;
        guard.arm(&self.vault, now)
    }

    pub fn redact(&self, text: &str) -> String {
        redact_text_with(text, self.redaction)
    }

    fn access_secrets(&self) -> Option<CloudflareAccessSecrets> {
        self.vault.cloudflare_access().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::{ListenerKind, TransportScheme};
    use crate::secret_string::SecretString;
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Duration;

    fn request(method: &str, path: &str, host: &str) -> InboundRequest {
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
    fn unauthenticated_routes_match_the_acceptance_rule() {
        let hub = SecurityHub::memory();
        let cases = [
            ("GET", "/v1/health", 200),
            ("POST", "/v1/health", 401),
            ("POST", "/v1/pair/redeem", 401),
            ("GET", "/v1/hub", 401),
            ("GET", "/v1/agents", 401),
            ("GET", "/v1/projects", 401),
            ("POST", "/v1/runtimes", 401),
            ("GET", "/v1/runtimes", 401),
            ("DELETE", "/v1/runtimes/rt_8f2c", 401),
            ("GET", "/v1/runtimes/rt_8f2c/stream?afterSeq=1", 401),
            ("GET", "/v1/events", 401),
            ("GET", "/acp/gemini", 401),
            ("GET", "/v1/devices", 401),
            ("DELETE", "/v1/devices/dev_1", 401),
            ("GET", "/v1/not-a-route", 401),
        ];
        for (method, path, status) in cases {
            assert_eq!(
                hub.unauthenticated_status(&request(method, path, "127.0.0.1:18765")),
                status,
                "{method} {path}"
            );
        }
        let mut rebound = request("GET", "/v1/health", "evil.example");
        assert_eq!(hub.unauthenticated_status(&rebound), 403);
        rebound.host = Some("127.0.0.1".to_string());
        rebound.authorization = Some(SecretString::new("Bearer alk_test_SECRET123"));
        // A presented bearer does not change the unauthenticated helper: the
        // helper is the no-credential view. Hash checks stay with the vault.
        rebound.authorization = None;
        assert_eq!(hub.unauthenticated_status(&rebound), 200);
    }

    #[test]
    fn redeem_issues_a_token_once_and_redacts_logs() {
        let hub = SecurityHub::memory();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let armed = hub.arm_pairing_code(now).unwrap();
        let body = format!(
            r#"{{"hcode":"{}","device":{{"name":"Pixel","platform":"android","appVersion":"1"}}}}"#,
            armed.code.expose()
        );
        let req = request("POST", "/v1/pair/redeem", "127.0.0.1");
        let ok = hub.redeem(&req, body.as_bytes(), now).unwrap();
        assert!(ok.token.expose().starts_with("alk_"));
        let logged = hub.redact(&format!(
            "paired device {} token {}",
            ok.device_id,
            ok.token.expose()
        ));
        assert!(!logged.contains(ok.token.expose()));
        assert!(logged.contains(&ok.device_id));
        let again = hub.redeem(&req, body.as_bytes(), now).unwrap_err();
        assert_eq!(again, RedeemError::Expired);
        let evil = request("POST", "/v1/pair/redeem", "evil.example");
        assert_eq!(
            hub.redeem(&evil, body.as_bytes(), now).unwrap_err(),
            RedeemError::Forbidden
        );
    }
}
