//! Redacts tokens before they are stored or written.
//!
//! The hub's central redaction layer (WP-01 / WP-13) should replace this at
//! integration. The patterns here match the spec's examples, including
//! `alk_test_SECRET123`.

/// Replace secrets with `[redacted]`.
pub fn redact(input: &str) -> String {
    let mut out = redact_alk_tokens(input);
    out = redact_prefixed_keys(&out);
    out = redact_bearer(&out);
    out = redact_authorization(&out);
    out = redact_sk_tokens(&out);
    out = redact_google_keys(&out);
    out
}

fn redact_alk_tokens(input: &str) -> String {
    replace_token_prefix(input, "alk_", |rest| {
        rest.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count()
    })
}

fn redact_sk_tokens(input: &str) -> String {
    let mut out = replace_token_prefix(input, "sk-ant-", |rest| {
        rest.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count()
    });
    out = replace_token_prefix(&out, "sk-", |rest| {
        let n = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count();
        if n >= 16 {
            n
        } else {
            0
        }
    });
    out
}

fn redact_google_keys(input: &str) -> String {
    replace_token_prefix(input, "AIza", |rest| {
        let n = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .count();
        if n >= 20 {
            n
        } else {
            0
        }
    })
}

fn redact_bearer(input: &str) -> String {
    replace_case_insensitive_prefix(
        input,
        "bearer ",
        |rest| token_len(rest).max(1),
        "Bearer [redacted]",
    )
}

fn redact_authorization(input: &str) -> String {
    replace_case_insensitive_prefix(
        input,
        "authorization:",
        |rest| {
            let trimmed = rest.trim_start();
            let spaces = rest.len() - trimmed.len();
            spaces + token_len(trimmed).max(1)
        },
        "Authorization: [redacted]",
    )
}

/// `api_key=...`, `token: ...`, `hcode=...`, and the same for password/secret.
fn redact_prefixed_keys(input: &str) -> String {
    let keys = [
        "api_key", "api-key", "apikey", "token", "hcode", "password", "secret",
    ];
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((key_len, value_len)) = match_key(&lower, i, &keys) {
            let key = &input[i..i + key_len];
            out.push_str(key);
            out.push_str("=[redacted]");
            i += key_len + value_len;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn match_key(lower: &str, i: usize, keys: &[&str]) -> Option<(usize, usize)> {
    let rest = &lower[i..];
    for key in keys {
        if !rest.starts_with(key) {
            continue;
        }
        let after = &rest[key.len()..];
        let sep = after.find(['=', ':'])?;
        if !after[..sep].chars().all(|c| c == ' ' || c == '\t') {
            continue;
        }
        let value = after[sep + 1..].trim_start_matches([' ', '\t']);
        let skipped = after.len() - value.len();
        let n = token_len(value);
        if n == 0 {
            continue;
        }
        return Some((key.len(), skipped + n));
    }
    None
}

fn token_len(rest: &str) -> usize {
    rest.chars()
        .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'' && *c != ',')
        .map(|c| c.len_utf8())
        .sum()
}

fn replace_token_prefix(input: &str, prefix: &str, value_len: impl Fn(&str) -> usize) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + prefix.len()..];
        let n = value_len(after);
        if n == 0 {
            out.push_str(prefix);
            rest = after;
            continue;
        }
        let value_bytes: usize = after.chars().take(n).map(|c| c.len_utf8()).sum();
        out.push_str("[redacted]");
        rest = &after[value_bytes..];
    }
    out.push_str(rest);
    out
}

fn replace_case_insensitive_prefix(
    input: &str,
    prefix: &str,
    value_len: impl Fn(&str) -> usize,
    replacement: &str,
) -> String {
    let mut out = String::with_capacity(input.len());
    let lower = input.to_ascii_lowercase();
    let mut start = 0;
    let mut search_from = 0;
    while let Some(rel) = lower[search_from..].find(prefix) {
        let idx = search_from + rel;
        out.push_str(&input[start..idx]);
        let after = &input[idx + prefix.len()..];
        let n = value_len(after);
        out.push_str(replacement);
        start = idx + prefix.len() + n.min(after.len());
        search_from = start;
    }
    out.push_str(&input[start..]);
    out
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redacts_the_spec_sample_token() {
        let out = redact("launch failed alk_test_SECRET123 trailing");
        assert!(out.contains("[redacted]"));
        assert!(!out.contains("SECRET123"));
        assert!(!out.contains("alk_test"));
        assert!(out.contains("trailing"));
    }

    #[test]
    fn redacts_headers_and_key_assignments() {
        let out = redact("Authorization: Bearer abc.def-ghi token=supersecret hcode:xyz");
        assert!(!out.contains("abc.def"));
        assert!(!out.contains("supersecret"));
        assert!(!out.contains("xyz"));
        assert!(out.contains("[redacted]"));
    }

    #[test]
    fn leaves_ordinary_version_text() {
        assert_eq!(redact("gemini 0.71.1"), "gemini 0.71.1");
    }
}
