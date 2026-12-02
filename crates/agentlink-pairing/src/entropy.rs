use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;

/// Supplies pairing secrets. Production uses the operating system RNG.
///
/// A test double can override `pairing_code` and leave the other methods on
/// the default RNG so a QR fixture can name the hub code ahead of time.
pub trait Entropy: Send + Sync {
    /// 160-bit pairing code, base64url, no padding (27 characters).
    fn pairing_code(&self) -> String {
        random_code()
    }

    /// 256-bit device token with the `alk_` prefix used by the redaction layer.
    fn device_token(&self) -> String {
        random_token()
    }

    fn device_id(&self) -> String {
        random_id("dev_")
    }

    fn pairing_id(&self) -> String {
        random_id("pr_")
    }

    fn hub_id(&self) -> String {
        uuid::Uuid::new_v4().to_string()
    }
}

#[derive(Debug, Default)]
pub struct SystemEntropy;

impl Entropy for SystemEntropy {}

/// Always returns the same pairing code. Other secrets stay random.
#[derive(Debug, Clone)]
pub struct FixedPairingCode {
    pub code: String,
}

impl Entropy for FixedPairingCode {
    fn pairing_code(&self) -> String {
        self.code.clone()
    }
}

pub fn random_code() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("alk_{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn random_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{prefix}{}", hex_encode(&bytes))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_160_bits_of_base64url() {
        let code = random_code();
        assert_eq!(code.len(), 27);
        assert!(code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert!(!code.contains('='));
        assert!(!code.contains('+'));
        assert!(!code.contains('/'));
    }

    #[test]
    fn token_is_256_bits_with_prefix() {
        let token = random_token();
        assert!(token.starts_with("alk_"));
        let raw = token.trim_start_matches("alk_");
        // 32 bytes, unpadded base64url is 43 characters.
        assert_eq!(raw.len(), 43);
    }
}
