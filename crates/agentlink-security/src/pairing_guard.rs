//! Pairing-code store, redeem parsing, and the per-client failure lockout.
//!
//! Codes are single-use and last five minutes. The store keeps the hash, never
//! the code. Six bad redeems from one client inside a minute produce a ten
//! minute lockout: the fifth failure arms it, and the sixth request is refused
//! before the code is consumed. Reuse and expiry both answer 401 `expired`,
//! which matches the WP-05 acceptance text and does not tell them apart.

use crate::origin::InboundRequest;
use crate::protocol_shim::{DeviceInfo, RedeemBody};
use crate::secret_string::SecretString;
use crate::secrets::SecretError;
use crate::token::{
    constant_hex_eq, device_token_ttl, expiry_from, pairing_code_well_formed, IssuedPairingCode,
    TokenVault, DEVICE_TOKEN_TTL_DAYS,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::time::{Duration, SystemTime};

pub const FAILURES_BEFORE_LOCKOUT: usize = 5;
pub const FAILURE_WINDOW: Duration = Duration::from_secs(60);
pub const LOCKOUT_DURATION: Duration = Duration::from_secs(10 * 60);
const MAX_BODY_BYTES: usize = 8 * 1024;
const MAX_CLIENTS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RedeemError {
    #[error("expired")]
    Expired,
    #[error("locked")]
    Locked,
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("secret store failed")]
    Store,
}

impl RedeemError {
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Locked => 429,
            Self::Forbidden => 403,
            Self::Expired | Self::Unauthorized | Self::Store => 401,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedeemSuccess {
    pub device_id: String,
    pub token: SecretString,
    pub token_hash_hex: String,
    pub expires_at: SystemTime,
    pub token_ttl_days: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeTake {
    Accepted,
    /// Unknown, already used, or past its TTL. Callers surface this as `expired`.
    Rejected,
}

pub trait PairingCodeStore {
    fn insert(&mut self, hash_hex: &str, expires_at: SystemTime);
    fn take(&mut self, hash_hex: &str, now: SystemTime) -> CodeTake;
}

#[derive(Debug, Default)]
pub struct MemoryPairingCodes {
    entries: HashMap<String, SystemTime>,
}

impl PairingCodeStore for MemoryPairingCodes {
    fn insert(&mut self, hash_hex: &str, expires_at: SystemTime) {
        self.entries.insert(hash_hex.to_string(), expires_at);
    }

    fn take(&mut self, hash_hex: &str, now: SystemTime) -> CodeTake {
        match self.entries.remove(hash_hex) {
            Some(expires_at) if now < expires_at => CodeTake::Accepted,
            Some(_) | None => CodeTake::Rejected,
        }
    }
}

#[derive(Debug, Clone)]
struct FailureBucket {
    times: Vec<SystemTime>,
    locked_until: Option<SystemTime>,
}

#[derive(Debug, Default)]
pub struct RedeemRateLimiter {
    buckets: HashMap<String, FailureBucket>,
}

impl RedeemRateLimiter {
    pub fn check(&mut self, client_key: &str, now: SystemTime) -> Result<(), RedeemError> {
        let Some(bucket) = self.buckets.get_mut(client_key) else {
            return Ok(());
        };
        if let Some(until) = bucket.locked_until {
            if now < until {
                return Err(RedeemError::Locked);
            }
            bucket.locked_until = None;
            bucket.times.clear();
        }
        Ok(())
    }

    pub fn record_failure(&mut self, client_key: &str, now: SystemTime) {
        self.evict_if_needed();
        let bucket = self
            .buckets
            .entry(client_key.to_string())
            .or_insert(FailureBucket {
                times: Vec::new(),
                locked_until: None,
            });
        let cutoff = now.checked_sub(FAILURE_WINDOW);
        if let Some(cutoff) = cutoff {
            bucket.times.retain(|stamp| *stamp >= cutoff);
        }
        bucket.times.push(now);
        if bucket.times.len() >= FAILURES_BEFORE_LOCKOUT {
            bucket.locked_until = now.checked_add(LOCKOUT_DURATION);
        }
    }

    pub fn reset_failures(&mut self, client_key: &str) {
        if let Some(bucket) = self.buckets.get_mut(client_key) {
            if bucket.locked_until.is_none() {
                bucket.times.clear();
            }
        }
    }

    fn evict_if_needed(&mut self) {
        if self.buckets.len() < MAX_CLIENTS {
            return;
        }
        let victim = self
            .buckets
            .iter()
            .filter(|(_, bucket)| bucket.locked_until.is_none())
            .min_by_key(|(_, bucket)| bucket.times.first().copied())
            .map(|(key, _)| key.clone());
        if let Some(victim) = victim {
            self.buckets.remove(&victim);
        }
    }
}

#[derive(Debug)]
struct RawRedeem {
    hcode: String,
    device: DeviceInfo,
}

pub fn parse_redeem_body(bytes: &[u8]) -> Result<RedeemBody, RedeemError> {
    let raw = parse_raw(bytes)?;
    if !pairing_code_well_formed(&raw.hcode) {
        return Err(RedeemError::Unauthorized);
    }
    Ok(RedeemBody {
        hcode: raw.hcode,
        device: raw.device,
    })
}

fn parse_raw(bytes: &[u8]) -> Result<RawRedeem, RedeemError> {
    if bytes.is_empty() || bytes.len() > MAX_BODY_BYTES {
        return Err(RedeemError::Unauthorized);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| RedeemError::Unauthorized)?;
    #[derive(Deserialize)]
    struct Wire {
        hcode: String,
        device: WireDevice,
    }
    #[derive(Deserialize)]
    struct WireDevice {
        name: String,
        platform: Option<String>,
        #[serde(rename = "appVersion")]
        app_version: Option<String>,
    }
    let wire: Wire = serde_json::from_str(text).map_err(|_| RedeemError::Unauthorized)?;
    if wire.hcode.len() > 128 {
        return Err(RedeemError::Unauthorized);
    }
    let device = DeviceInfo {
        name: bounded(&wire.device.name, 64)?,
        platform: optional_bounded(wire.device.platform, 32)?,
        app_version: optional_bounded(wire.device.app_version, 32)?,
    };
    Ok(RawRedeem {
        hcode: wire.hcode,
        device,
    })
}

fn bounded(value: &str, max: usize) -> Result<String, RedeemError> {
    if value.is_empty() || value.len() > max || value.chars().any(|c| c.is_control()) {
        return Err(RedeemError::Unauthorized);
    }
    Ok(value.to_string())
}

fn optional_bounded(value: Option<String>, max: usize) -> Result<Option<String>, RedeemError> {
    match value {
        None => Ok(None),
        Some(text) if text.is_empty() => Ok(None),
        Some(text) => bounded(&text, max).map(Some),
    }
}

pub struct PairingGuard<C> {
    pub limiter: RedeemRateLimiter,
    pub codes: C,
}

impl<C> PairingGuard<C> {
    pub fn new(codes: C) -> Self {
        Self {
            limiter: RedeemRateLimiter::default(),
            codes,
        }
    }
}

impl Default for PairingGuard<MemoryPairingCodes> {
    fn default() -> Self {
        Self::new(MemoryPairingCodes::default())
    }
}

impl PairingGuard<MemoryPairingCodes> {
    pub fn memory() -> Self {
        Self::default()
    }
}

pub struct ArmedCode {
    pub code: SecretString,
    pub expires_at: SystemTime,
}

impl<C: PairingCodeStore> PairingGuard<C> {
    pub fn arm<S: crate::secrets::SecretStore>(
        &mut self,
        vault: &TokenVault<S>,
        now: SystemTime,
    ) -> Result<ArmedCode, SecretError> {
        let issued: IssuedPairingCode = vault.issue_pairing_code()?;
        let expires_at = expiry_from(now, issued.ttl);
        self.codes.insert(&issued.hash_hex, expires_at);
        Ok(ArmedCode {
            code: issued.code,
            expires_at,
        })
    }

    pub fn redeem<S: crate::secrets::SecretStore>(
        &mut self,
        vault: &TokenVault<S>,
        client_key: &str,
        now: SystemTime,
        body: &[u8],
    ) -> Result<RedeemSuccess, RedeemError> {
        if client_key.is_empty() || client_key.len() > 200 {
            return Err(RedeemError::Unauthorized);
        }
        self.limiter.check(client_key, now)?;
        let parsed = match parse_raw(body) {
            Ok(parsed) => parsed,
            Err(err) => {
                self.limiter.record_failure(client_key, now);
                return Err(err);
            }
        };
        if !pairing_code_well_formed(&parsed.hcode) {
            self.limiter.record_failure(client_key, now);
            return Err(RedeemError::Unauthorized);
        }
        let hash = vault
            .hash_pairing_code(&parsed.hcode)
            .map_err(|_| RedeemError::Store)?;
        // Drop the raw code before any further work so a later error cannot print it.
        let device_name_ok = !parsed.device.name.is_empty();
        let _ = device_name_ok;
        drop(parsed);
        match self.codes.take(&hash, now) {
            CodeTake::Accepted => {}
            CodeTake::Rejected => {
                self.limiter.record_failure(client_key, now);
                return Err(RedeemError::Expired);
            }
        }
        self.limiter.reset_failures(client_key);
        let issued = vault.issue_device_token().map_err(|_| RedeemError::Store)?;
        // Confirm the hash we are about to return matches the token. A mismatch
        // here would store a hash the phone can never present.
        if !vault
            .verify_device_token(issued.token.expose(), &issued.hash_hex)
            .map_err(|_| RedeemError::Store)?
        {
            return Err(RedeemError::Store);
        }
        Ok(RedeemSuccess {
            device_id: new_device_id().map_err(|_| RedeemError::Store)?,
            token: issued.token,
            token_hash_hex: issued.hash_hex,
            expires_at: expiry_from(now, device_token_ttl()),
            token_ttl_days: DEVICE_TOKEN_TTL_DAYS,
        })
    }
}

fn new_device_id() -> Result<String, SecretError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).map_err(|_| SecretError::Unavailable)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3],
        bytes[4], bytes[5],
        bytes[6], bytes[7],
        bytes[8], bytes[9],
        bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ))
}

/// Fuzz entry: parse a body and make sure the error text does not grow with it.
pub fn redeem_body_is_safe(bytes: &[u8]) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| parse_redeem_body(bytes))) {
        Err(_) => false,
        Ok(Ok(_)) => true,
        Ok(Err(err)) => {
            let rendered = err.to_string();
            matches!(
                rendered.as_str(),
                "expired" | "locked" | "unauthorized" | "forbidden"
            ) && !error_mentions(bytes, &err)
        }
    }
}

fn error_mentions(bytes: &[u8], err: &RedeemError) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let needle = &bytes[..bytes.len().min(24)];
    let rendered = format!("{err} {err:?}");
    rendered
        .as_bytes()
        .windows(needle.len())
        .any(|w| w == needle)
}

/// Used by tests that need to compare a stored hash without exposing helpers.
pub fn hashes_equal(left: &str, right: &str) -> bool {
    constant_hex_eq(left, right)
}

/// The guard keys off the inbound request the origin layer already accepted.
pub fn redeem_client_key(request: &InboundRequest) -> String {
    crate::origin::client_rate_key(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token::TokenVault;
    use std::time::Duration;

    fn body(code: &str) -> Vec<u8> {
        format!(
            r#"{{"hcode":"{code}","device":{{"name":"Pixel","platform":"android","appVersion":"1.0"}}}}"#
        )
        .into_bytes()
    }

    #[test]
    fn a_code_is_single_use_and_reuse_says_expired() {
        let vault = TokenVault::memory();
        let mut guard = PairingGuard::memory();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let armed = guard.arm(&vault, now).unwrap();
        let ok = guard
            .redeem(&vault, "peer:127.0.0.1", now, &body(armed.code.expose()))
            .unwrap();
        assert_eq!(ok.token_ttl_days, 90);
        assert!(!format!("{ok:?}").contains(ok.token.expose()));
        assert!(vault
            .verify_device_token(ok.token.expose(), &ok.token_hash_hex)
            .unwrap());
        let again = guard
            .redeem(&vault, "peer:127.0.0.1", now, &body(armed.code.expose()))
            .unwrap_err();
        assert_eq!(again, RedeemError::Expired);
        assert_eq!(again.http_status(), 401);
        assert_eq!(again.to_string(), "expired");
        assert!(!again.to_string().contains(armed.code.expose()));
    }

    #[test]
    fn expired_codes_are_rejected() {
        let vault = TokenVault::memory();
        let mut guard = PairingGuard::memory();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let armed = guard.arm(&vault, now).unwrap();
        let later = now + Duration::from_secs(5 * 60);
        let err = guard
            .redeem(&vault, "peer:10.0.0.2", later, &body(armed.code.expose()))
            .unwrap_err();
        assert_eq!(err, RedeemError::Expired);
    }

    #[test]
    fn six_bad_codes_in_a_minute_lock_for_ten_minutes() {
        let vault = TokenVault::memory();
        let mut guard = PairingGuard::memory();
        let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let garbage = URL_SAFE_27;
        for n in 0..5 {
            let now = start + Duration::from_secs(n);
            let err = guard
                .redeem(&vault, "cf:203.0.113.9", now, &body(garbage))
                .unwrap_err();
            assert_eq!(err.http_status(), 401, "attempt {}", n + 1);
        }
        let sixth = start + Duration::from_secs(5);
        let err = guard
            .redeem(&vault, "cf:203.0.113.9", sixth, &body(garbage))
            .unwrap_err();
        assert_eq!(err, RedeemError::Locked);
        assert_eq!(err.http_status(), 429);

        let armed = guard.arm(&vault, sixth).unwrap();
        let during = guard
            .redeem(
                &vault,
                "cf:203.0.113.9",
                sixth + Duration::from_secs(1),
                &body(armed.code.expose()),
            )
            .unwrap_err();
        assert_eq!(during, RedeemError::Locked);

        // The code is still stored: a locked request must not consume it.
        // The code's own 5 minute TTL is shorter than the 10 minute lockout,
        // so after the lockout the original code is expired and a new one works.
        let hash = vault.hash_pairing_code(armed.code.expose()).unwrap();
        assert!(guard.codes.entries.contains_key(&hash));
        let after = sixth + LOCKOUT_DURATION + Duration::from_secs(1);
        let expired = guard
            .redeem(&vault, "cf:203.0.113.9", after, &body(armed.code.expose()))
            .unwrap_err();
        assert_eq!(expired, RedeemError::Expired);
        let fresh = guard.arm(&vault, after).unwrap();
        let ok = guard
            .redeem(&vault, "cf:203.0.113.9", after, &body(fresh.code.expose()))
            .unwrap();
        assert!(!ok.device_id.is_empty());
    }

    #[test]
    fn failures_outside_the_window_do_not_lock() {
        let vault = TokenVault::memory();
        let mut guard = PairingGuard::memory();
        let mut now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        for _ in 0..5 {
            let err = guard
                .redeem(&vault, "peer:10.1.1.1", now, &body(URL_SAFE_27))
                .unwrap_err();
            assert_ne!(err, RedeemError::Locked);
            now += Duration::from_secs(61);
        }
    }

    #[test]
    fn clients_do_not_share_a_lockout() {
        let vault = TokenVault::memory();
        let mut guard = PairingGuard::memory();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        for n in 0..5 {
            guard
                .redeem(
                    &vault,
                    "cf:203.0.113.9",
                    now + Duration::from_secs(n),
                    &body(URL_SAFE_27),
                )
                .unwrap_err();
        }
        let other = guard
            .redeem(
                &vault,
                "cf:203.0.113.10",
                now + Duration::from_secs(5),
                &body(URL_SAFE_27),
            )
            .unwrap_err();
        assert_ne!(other, RedeemError::Locked);
    }

    #[test]
    fn a_success_clears_the_failure_window() {
        let vault = TokenVault::memory();
        let mut guard = PairingGuard::memory();
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        for n in 0..4 {
            guard
                .redeem(
                    &vault,
                    "peer:127.0.0.1",
                    now + Duration::from_secs(n),
                    &body(URL_SAFE_27),
                )
                .unwrap_err();
        }
        let armed = guard.arm(&vault, now).unwrap();
        guard
            .redeem(
                &vault,
                "peer:127.0.0.1",
                now + Duration::from_secs(4),
                &body(armed.code.expose()),
            )
            .unwrap();
        for n in 5..9 {
            let err = guard
                .redeem(
                    &vault,
                    "peer:127.0.0.1",
                    now + Duration::from_secs(n),
                    &body(URL_SAFE_27),
                )
                .unwrap_err();
            assert_ne!(err, RedeemError::Locked);
        }
    }

    #[test]
    fn redeem_errors_never_echo_the_body() {
        let samples: [&[u8]; 4] = [
            br#"{"hcode":"AbCdEfGhIjKlMnOpQrStUvWxY12","device":{"name":"Pixel"}}"#,
            br"not-json-alk_test_SECRET123",
            b"",
            br#"{"hcode":1}"#,
        ];
        for sample in samples {
            assert!(
                redeem_body_is_safe(sample),
                "unsafe redeem parse for {sample:?}"
            );
            if let Err(err) = parse_redeem_body(sample) {
                assert!(!error_mentions(sample, &err));
            }
        }
    }

    #[test]
    fn random_redeem_bodies_do_not_panic_or_echo() {
        let mut state = 0x0fed_cba9_8765_4321u64;
        for _ in 0..800 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let len = (state % 180) as usize;
            let mut buf = vec![0u8; len];
            for byte in &mut buf {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = (state >> 33) as u8;
            }
            assert!(redeem_body_is_safe(&buf));
        }
    }

    const URL_SAFE_27: &str = "AbCdEfGhIjKlMnOpQrStUvWxY12";
}
