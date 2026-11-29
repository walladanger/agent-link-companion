//! Small redaction pass for anything this crate writes to a log file.
//!
//! The hub owns the central redaction layer. This catches the same class of
//! secrets if a console or probe line is persisted here first.

/// Replace token-shaped substrings with `[redacted]`.
pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if let Some(len) = secret_len(&input[i..]) {
            out.push_str("[redacted]");
            i += len;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn starts_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn token_len(s: &str) -> usize {
    s.chars()
        .take_while(|c| !c.is_whitespace())
        .map(|c| c.len_utf8())
        .sum()
}

fn authorization_len(s: &str) -> Option<usize> {
    let mut i = "authorization".len() + 1;
    let bytes = s.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let rest = &s[i..];
    if starts_ci(rest, "bearer") {
        let after_word = "bearer".len();
        if rest.len() > after_word && rest.as_bytes()[after_word].is_ascii_whitespace() {
            let mut j = after_word;
            while j < rest.len() && rest.as_bytes()[j].is_ascii_whitespace() {
                j += 1;
            }
            let token = token_len(&rest[j..]);
            if token > 0 {
                return Some(i + j + token);
            }
        }
    }
    let token = token_len(rest);
    if token > 0 {
        Some(i + token)
    } else {
        None
    }
}

fn secret_len(s: &str) -> Option<usize> {
    if starts_ci(s, "authorization:") || starts_ci(s, "authorization ") {
        return authorization_len(s);
    }
    if starts_ci(s, "bearer ") || starts_ci(s, "bearer\t") {
        let rest = &s["bearer ".len()..];
        let token = token_len(rest);
        if token > 0 {
            return Some("bearer ".len() + token);
        }
    }
    for prefix in ["alk_", "sk-", "sk_"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let n = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .map(|c| c.len_utf8())
                .sum::<usize>();
            if n > 0 {
                return Some(prefix.len() + n);
            }
        }
    }
    let lower = s.to_ascii_lowercase();
    for key in ["api_key", "api-key", "apikey", "token", "hcode", "password"] {
        if lower.starts_with(key) {
            let after = &s[key.len()..];
            let after_trim = after.trim_start_matches([' ', '\t']);
            if after_trim.starts_with('=') || after_trim.starts_with(':') {
                let sep_pad = after.len() - after_trim.len();
                let value = after_trim[1..].trim_start();
                let value_pad = after_trim[1..].len() - value.len();
                let n = value
                    .chars()
                    .take_while(|c| !c.is_whitespace())
                    .map(|c| c.len_utf8())
                    .sum::<usize>();
                if n > 0 {
                    return Some(key.len() + sep_pad + 1 + value_pad + n);
                }
            }
        }
    }
    None
}

/// True when a manifest env value looks like a secret rather than a name or path.
pub fn looks_like_secret(value: &str) -> bool {
    redact(value) != value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_the_spec_sample_token() {
        let line = "paired with alk_test_SECRET123 and left";
        let clean = redact(line);
        assert!(!clean.contains("SECRET123"));
        assert!(clean.contains("[redacted]"));
        assert!(clean.contains("paired with"));
    }

    #[test]
    fn redacts_bearer_and_assignment() {
        let clean = redact("Authorization: Bearer abc.def and api_key=supersecret");
        assert!(!clean.contains("abc.def"));
        assert!(!clean.contains("supersecret"));
    }
}
