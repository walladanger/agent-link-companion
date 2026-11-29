//! Device tokens and pairing-code hashes.
//!
//! A device token is 256 random bits, prefixed `alk_` so the redaction layer
//! can see it in a log line (the WP-01 acceptance string is `alk_test_SECRET123`).
//! The hub stores only `SHA-256(pepper || domain || secret)`. The pepper lives
//! in Credential Manager, never in `config.toml`.
//!
//! Pairing codes are 160 random bits, base64url, with no `alk_` prefix. They
//! use the same pepper and a different domain string so a code hash cannot be
//! replayed as a device token.

use crate::secret_string::SecretString;
use crate::secrets::{
    agent_secret_account, SecretError, SecretStore, CF_ACCESS_CLIENT_ID, CF_ACCESS_CLIENT_SECRET,
    CREDENTIAL_SERVICE, PEPPER_ACCOUNT,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime};

pub const DEVICE_TOKEN_PREFIX: &str = "alk_";
pub const DEVICE_TOKEN_BYTES: usize = 32;
pub const PAIRING_CODE_BYTES: usize = 20;
pub const DEVICE_TOKEN_TTL_DAYS: u64 = 90;
pub const PAIRING_CODE_TTL: Duration = Duration::from_secs(5 * 60);
const DOMAIN_DEVICE: &str = "device-token";
const DOMAIN_PAIRING: &str = "pairing-code";

pub fn device_token_ttl() -> Duration {
    Duration::from_secs(DEVICE_TOKEN_TTL_DAYS * 24 * 60 * 60)
}

pub struct TokenVault<S> {
    store: S,
    service: String,
}

impl<S> TokenVault<S> {
    pub fn new(store: S) -> Self {
        Self {
            store,
            service: CREDENTIAL_SERVICE.to_string(),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }
}

impl TokenVault<crate::secrets::MemorySecretStore> {
    pub fn memory() -> Self {
        Self::new(crate::secrets::MemorySecretStore::new())
    }
}

#[cfg(windows)]
impl TokenVault<crate::secrets::WindowsCredentialStore> {
    pub fn windows() -> Self {
        Self::new(crate::secrets::WindowsCredentialStore)
    }
}

impl<S: SecretStore> TokenVault<S> {
    pub fn issue_device_token(&self) -> Result<IssuedDeviceToken, SecretError> {
        let mut raw = [0u8; DEVICE_TOKEN_BYTES];
        fill_random(&mut raw)?;
        let token = format!("{DEVICE_TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw));
        raw.fill(0);
        let hash_hex = self.hash_device_token(&token)?;
        Ok(IssuedDeviceToken {
            token: SecretString::new(token),
            hash_hex,
        })
    }

    pub fn hash_device_token(&self, token: &str) -> Result<String, SecretError> {
        self.hash_domain(DOMAIN_DEVICE, token)
    }

    pub fn verify_device_token(&self, token: &str, hash_hex: &str) -> Result<bool, SecretError> {
        let actual = self.hash_device_token(token)?;
        Ok(constant_hex_eq(&actual, hash_hex))
    }

    pub fn issue_pairing_code(&self) -> Result<IssuedPairingCode, SecretError> {
        let mut raw = [0u8; PAIRING_CODE_BYTES];
        fill_random(&mut raw)?;
        let code = URL_SAFE_NO_PAD.encode(raw);
        raw.fill(0);
        if !pairing_code_well_formed(&code) {
            return Err(SecretError::Backend);
        }
        let hash_hex = self.hash_pairing_code(&code)?;
        Ok(IssuedPairingCode {
            code: SecretString::new(code),
            hash_hex,
            ttl: PAIRING_CODE_TTL,
        })
    }

    pub fn hash_pairing_code(&self, code: &str) -> Result<String, SecretError> {
        self.hash_domain(DOMAIN_PAIRING, code)
    }

    pub fn put_agent_api_key(
        &self,
        agent_id: &str,
        env_name: &str,
        value: &str,
    ) -> Result<(), SecretError> {
        let account = agent_secret_account(agent_id, env_name)?;
        self.store.set(&self.service, &account, value)
    }

    pub fn get_agent_api_key(
        &self,
        agent_id: &str,
        env_name: &str,
    ) -> Result<Option<SecretString>, SecretError> {
        let account = agent_secret_account(agent_id, env_name)?;
        self.store.get(&self.service, &account)
    }

    pub fn put_cloudflare_access(
        &self,
        client_id: &str,
        client_secret: &str,
    ) -> Result<(), SecretError> {
        self.store
            .set(&self.service, CF_ACCESS_CLIENT_ID, client_id)?;
        self.store
            .set(&self.service, CF_ACCESS_CLIENT_SECRET, client_secret)?;
        Ok(())
    }

    pub fn cloudflare_access(&self) -> Result<Option<CloudflareAccessSecrets>, SecretError> {
        let id = self.store.get(&self.service, CF_ACCESS_CLIENT_ID)?;
        let secret = self.store.get(&self.service, CF_ACCESS_CLIENT_SECRET)?;
        match (id, secret) {
            (None, None) => Ok(None),
            (Some(client_id), Some(client_secret)) => Ok(Some(CloudflareAccessSecrets {
                client_id,
                client_secret,
            })),
            _ => Err(SecretError::Backend),
        }
    }

    fn hash_domain(&self, domain: &str, secret: &str) -> Result<String, SecretError> {
        let pepper = self.pepper()?;
        let digest = keyed_hash(&pepper, domain, secret);
        Ok(hex_encode(&digest))
    }

    fn pepper(&self) -> Result<[u8; 32], SecretError> {
        if let Some(existing) = self.store.get(&self.service, PEPPER_ACCOUNT)? {
            return decode_pepper(existing.expose());
        }
        let mut pepper = [0u8; 32];
        fill_random(&mut pepper)?;
        let encoded = URL_SAFE_NO_PAD.encode(pepper);
        self.store.set(&self.service, PEPPER_ACCOUNT, &encoded)?;
        Ok(pepper)
    }
}

fn decode_pepper(encoded: &str) -> Result<[u8; 32], SecretError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| SecretError::CorruptPepper)?;
    let pepper: [u8; 32] = bytes.try_into().map_err(|_| SecretError::CorruptPepper)?;
    Ok(pepper)
}

fn keyed_hash(pepper: &[u8; 32], domain: &str, secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(pepper);
    hasher.update([0u8]);
    hasher.update(domain.as_bytes());
    hasher.update([0u8]);
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

fn fill_random(buf: &mut [u8]) -> Result<(), SecretError> {
    getrandom::getrandom(buf).map_err(|_| SecretError::Unavailable)
}

pub fn pairing_code_well_formed(code: &str) -> bool {
    if code.len() != 27 || !code.bytes().all(url_safe_byte) {
        return false;
    }
    match URL_SAFE_NO_PAD.decode(code) {
        Ok(bytes) => bytes.len() == PAIRING_CODE_BYTES,
        Err(_) => false,
    }
}

fn url_safe_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

pub fn constant_hex_eq(left: &str, right: &str) -> bool {
    use subtle::ConstantTimeEq;
    if left.len() != right.len() || !left.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(a) = decode_hex(left) else {
        return false;
    };
    let Ok(b) = decode_hex(right) else {
        return false;
    };
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_slice().ct_eq(b.as_slice()))
}

fn decode_hex(text: &str) -> Result<Vec<u8>, ()> {
    if !text.len().is_multiple_of(2) {
        return Err(());
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

pub struct IssuedDeviceToken {
    pub token: SecretString,
    pub hash_hex: String,
}

impl std::fmt::Debug for IssuedDeviceToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedDeviceToken")
            .field("token", &self.token)
            .field("hash_hex", &"[redacted]")
            .finish()
    }
}

pub struct IssuedPairingCode {
    pub code: SecretString,
    pub hash_hex: String,
    pub ttl: Duration,
}

impl std::fmt::Debug for IssuedPairingCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedPairingCode")
            .field("code", &self.code)
            .field("hash_hex", &"[redacted]")
            .field("ttl", &self.ttl)
            .finish()
    }
}

pub struct CloudflareAccessSecrets {
    pub client_id: SecretString,
    pub client_secret: SecretString,
}

impl std::fmt::Debug for CloudflareAccessSecrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareAccessSecrets")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret)
            .finish()
    }
}

pub fn expiry_from(now: SystemTime, ttl: Duration) -> SystemTime {
    now + ttl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_token_is_prefixed_and_not_stored_in_the_vault() {
        let vault = TokenVault::memory();
        let issued = vault.issue_device_token().unwrap();
        let raw = issued.token.expose();
        assert!(raw.starts_with("alk_"));
        assert_eq!(raw.len(), 4 + 43);
        assert!(vault.verify_device_token(raw, &issued.hash_hex).unwrap());
        assert!(!vault
            .verify_device_token(
                "alk_other_token_value_not_the_same_one_xxx",
                &issued.hash_hex
            )
            .unwrap());
        assert!(!vault.store().contains_value_substring(raw).unwrap());
        assert!(!vault
            .store()
            .contains_value_substring(&issued.hash_hex)
            .unwrap());
        let rendered = format!("{issued:?}");
        assert!(!rendered.contains("alk_"));
        assert!(rendered.contains("[redacted]"));
    }

    #[test]
    fn pairing_code_is_160_bits_and_hashes_apart_from_tokens() {
        let vault = TokenVault::memory();
        let issued = vault.issue_pairing_code().unwrap();
        assert!(pairing_code_well_formed(issued.code.expose()));
        assert_eq!(issued.ttl, PAIRING_CODE_TTL);
        let as_token = vault.hash_device_token(issued.code.expose()).unwrap();
        assert_ne!(as_token, issued.hash_hex);
        let rendered = format!("{issued:?}");
        assert!(!rendered.contains(issued.code.expose()));
    }

    #[test]
    fn the_same_secret_hashes_the_same_and_a_new_vault_differs() {
        let vault = TokenVault::memory();
        let token = "alk_test_SECRET123";
        let first = vault.hash_device_token(token).unwrap();
        let second = vault.hash_device_token(token).unwrap();
        assert_eq!(first, second);
        let other = TokenVault::memory().hash_device_token(token).unwrap();
        assert_ne!(first, other);
    }

    #[test]
    fn corrupt_pepper_is_not_replaced() {
        let vault = TokenVault::memory();
        vault
            .store()
            .set(CREDENTIAL_SERVICE, PEPPER_ACCOUNT, "not-a-pepper")
            .unwrap();
        assert_eq!(
            vault.issue_device_token().unwrap_err(),
            SecretError::CorruptPepper
        );
    }

    #[test]
    fn agent_keys_and_access_secrets_roundtrip_without_debug_leaks() {
        let vault = TokenVault::memory();
        vault
            .put_agent_api_key(
                "gemini",
                "GEMINI_API_KEY",
                "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            )
            .unwrap();
        let key = vault
            .get_agent_api_key("gemini", "GEMINI_API_KEY")
            .unwrap()
            .unwrap();
        assert!(key.expose().starts_with("AIza"));
        assert_eq!(format!("{key:?}"), "[redacted]");
        vault
            .put_cloudflare_access("client-id-value", "client-secret-value")
            .unwrap();
        let access = vault.cloudflare_access().unwrap().unwrap();
        let rendered = format!("{access:?}");
        assert!(!rendered.contains("client-secret-value"));
        assert!(!rendered.contains("client-id-value"));
        assert_eq!(access.client_secret.expose(), "client-secret-value");
    }

    #[test]
    fn token_lifetime_is_ninety_days() {
        assert_eq!(DEVICE_TOKEN_TTL_DAYS, 90);
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let exp = expiry_from(now, device_token_ttl());
        assert_eq!(exp.duration_since(now).unwrap(), device_token_ttl());
    }

    #[test]
    fn malformed_pairing_codes_are_rejected() {
        assert!(!pairing_code_well_formed("short"));
        assert!(!pairing_code_well_formed("AAAAAAAAAAAAAAAAAAAAAAAAAA+"));
        assert!(!pairing_code_well_formed("alk_test_SECRET123456789012345"));
        assert!(pairing_code_well_formed(
            &URL_SAFE_NO_PAD.encode([7u8; PAIRING_CODE_BYTES])
        ));
    }
}
