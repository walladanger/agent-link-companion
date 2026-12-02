//! Redaction applied before any log sink.
//!
//! Pairing codes, device tokens, API keys, and Authorization headers become
//! `[redacted]`. Call [`register_secret`] for a value that does not match a
//! pattern (a live pairing code, for example).

use std::sync::{Mutex, OnceLock};

use regex::Regex;

static EXTRA: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Remember an exact secret. Values shorter than 8 characters are ignored
/// so ordinary words are not wiped out of the log.
pub fn register_secret(secret: &str) {
    if secret.chars().count() < 8 {
        return;
    }
    let mut guard = EXTRA.lock().unwrap_or_else(|err| err.into_inner());
    if !guard.iter().any(|existing| existing == secret) {
        guard.push(secret.to_string());
    }
}

pub fn redact(input: &str) -> String {
    let mut out = input.to_string();
    {
        let guard = EXTRA.lock().unwrap_or_else(|err| err.into_inner());
        let mut secrets: Vec<&str> = guard.iter().map(String::as_str).collect();
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        for secret in secrets {
            if out.contains(secret) {
                out = out.replace(secret, "[redacted]");
            }
        }
    }
    out = replace(json_secrets(), &out, "$1[redacted]$2");
    out = replace(query_secrets(), &out, "$1[redacted]");
    out = replace(authorization(), &out, "$1[redacted]");
    out = replace(bearer(), &out, "Bearer [redacted]");
    out = replace(alk(), &out, "[redacted]");
    out = replace(prefixed_keys(), &out, "[redacted]");
    out
}

fn replace(pattern: &Regex, input: &str, replacement: &str) -> String {
    pattern.replace_all(input, replacement).into_owned()
}

fn pattern(source: &str) -> Regex {
    Regex::new(source).expect("redaction pattern compiles")
}

fn json_secrets() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        pattern(
            r#"(?i)("(?:hcode|token|access_token|refresh_token|api_key|apiKey|authorization|secret|password|deviceToken|device_token)"\s*:\s*")[^"]*(")"#,
        )
    })
}

fn query_secrets() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| pattern(r"(?i)([?&](?:hcode|code|token|access_token)=)[^&\s]+"))
}

fn authorization() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| pattern(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?\S+"))
}

fn bearer() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| pattern(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"))
}

fn alk() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| pattern(r"alk_[A-Za-z0-9_]+"))
}

fn prefixed_keys() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| pattern(r"sk-[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z\-_]{20,}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_device_token_is_removed() {
        let line = "connected token alk_test_SECRET123 from phone";
        let redacted = redact(line);
        assert!(redacted.contains("[redacted]"));
        assert!(!redacted.contains("SECRET123"));
        assert!(!redacted.contains("alk_test_"));
        assert_eq!(redact(&redacted), redacted);
    }

    #[test]
    fn headers_query_codes_and_api_keys_are_removed() {
        let line = concat!(
            "Authorization: Bearer abcdefghijklmnop ",
            "https://agentlink.example/pair?hcode=supersecretvalue&n=pc ",
            "sk-abcdefghijklmnopqrstuvwxyz ",
            r#"{"hcode":"another-secret-value"}"#
        );
        let redacted = redact(line);
        assert!(!redacted.contains("abcdefghijklmnop"));
        assert!(!redacted.contains("supersecretvalue"));
        assert!(!redacted.contains("abcdefghijklmnopqrstuvwxyz"));
        assert!(!redacted.contains("another-secret-value"));
        assert!(redacted.contains("n=pc"));
        assert!(redacted.contains("[redacted]"));
    }

    #[test]
    fn registered_secret_is_removed() {
        register_secret("pairing-code-160bits-example");
        let redacted = redact("code pairing-code-160bits-example used");
        assert!(!redacted.contains("pairing-code-160bits"));
        assert!(redacted.contains("[redacted]"));
    }
}
