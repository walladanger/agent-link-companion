use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Pinned cloudflared build. The SHA-256 was checked against the GitHub release asset
/// `cloudflared-windows-amd64.exe` version 2026.11.2 (Apache-2.0).
pub const CLOUDFLARED_VERSION: &str = "2026.11.2";
pub const CLOUDFLARED_FILE_NAME: &str = "cloudflared-windows-amd64.exe";
pub const CLOUDFLARED_URL: &str =
    "https://github.com/cloudflare/cloudflared/releases/download/2026.11.2/cloudflared-windows-amd64.exe";
pub const CLOUDFLARED_SHA256: &str =
    "555b46c85582461d189cac30d14ad05480d612613801be9f110b8ce08c5b2113";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflaredPin {
    pub version: String,
    pub file_name: String,
    pub url: String,
    pub sha256: String,
    pub license: String,
}

impl CloudflaredPin {
    pub fn bundled() -> Self {
        Self {
            version: CLOUDFLARED_VERSION.to_string(),
            file_name: CLOUDFLARED_FILE_NAME.to_string(),
            url: CLOUDFLARED_URL.to_string(),
            sha256: CLOUDFLARED_SHA256.to_string(),
            license: "Apache-2.0".to_string(),
        }
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

pub fn verify_sha256(bytes: &[u8], expected: &str) -> bool {
    sha256_hex(bytes).eq_ignore_ascii_case(expected.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_of_abc_matches_the_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(verify_sha256(
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        ));
        assert!(!verify_sha256(b"abc", "00"));
    }

    #[test]
    fn pin_json_matches_the_compiled_constant() {
        let file = include_str!("../cloudflared.pin.json");
        let pin: CloudflaredPin = serde_json::from_str(file).expect("pin json");
        let compiled = CloudflaredPin::bundled();
        assert_eq!(pin, compiled);
        assert_eq!(pin.sha256.len(), 64);
    }
}
