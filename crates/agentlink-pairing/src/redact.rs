/// Replace pairing codes, device tokens, and authorization material with `[redacted]`.
///
/// The hub's shared redaction layer (WP-01 / WP-13) should replace this helper at
/// integration. Until then every sink in this crate runs text through here first.
pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if let Some(len) = match_alk_token(&chars[i..]) {
            out.push_str("[redacted]");
            i += len;
            continue;
        }
        if let Some(len) = match_prefix_ci(&chars[i..], "bearer ") {
            // Keep the scheme so logs still show that an Authorization header existed.
            let rest = skip_token(&chars[i + len..]);
            out.push_str("Bearer [redacted]");
            i += len + rest;
            continue;
        }
        if let Some(len) = match_connect_path(&chars[i..]) {
            out.push_str("/auth/connect/[redacted]");
            i += len;
            continue;
        }
        if let Some((key_len, value_len)) = match_query_secret(&chars[i..]) {
            let key: String = chars[i..i + key_len].iter().collect();
            out.push_str(&key);
            out.push_str("[redacted]");
            i += key_len + value_len;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn match_alk_token(chars: &[char]) -> Option<usize> {
    const PREFIX: &str = "alk_";
    if chars.len() < PREFIX.len() + 8 {
        return None;
    }
    for (n, expected) in PREFIX.chars().enumerate() {
        if chars[n] != expected {
            return None;
        }
    }
    let mut end = PREFIX.len();
    while end < chars.len() && is_token_char(chars[end]) {
        end += 1;
    }
    if end - PREFIX.len() >= 8 {
        Some(end)
    } else {
        None
    }
}

fn match_prefix_ci(chars: &[char], prefix: &str) -> Option<usize> {
    let prefix: Vec<char> = prefix.chars().collect();
    if chars.len() < prefix.len() {
        return None;
    }
    for (n, expected) in prefix.iter().enumerate() {
        if !chars[n].eq_ignore_ascii_case(expected) {
            return None;
        }
    }
    Some(prefix.len())
}

fn match_connect_path(chars: &[char]) -> Option<usize> {
    const MARKER: &str = "/auth/connect/";
    if chars.len() <= MARKER.len() {
        return None;
    }
    for (n, expected) in MARKER.chars().enumerate() {
        if chars[n] != expected {
            return None;
        }
    }
    let mut end = MARKER.len();
    if end >= chars.len() || !is_token_char(chars[end]) {
        return None;
    }
    while end < chars.len() && is_path_char(chars[end]) {
        end += 1;
    }
    Some(end)
}

/// `?hcode=`, `&code=`, `&pair=`, `&token=` and the same keys after a start-of-string.
fn match_query_secret(chars: &[char]) -> Option<(usize, usize)> {
    const KEYS: &[&str] = &["hcode=", "code=", "pair=", "token=", "access_token="];
    let start = if chars.first() == Some(&'?') || chars.first() == Some(&'&') {
        1
    } else {
        return None;
    };
    for key in KEYS {
        let key_chars: Vec<char> = key.chars().collect();
        if chars.len() < start + key_chars.len() {
            continue;
        }
        let matched = key_chars
            .iter()
            .enumerate()
            .all(|(n, expected)| chars[start + n].eq_ignore_ascii_case(expected));
        if !matched {
            continue;
        }
        let value_at = start + key_chars.len();
        let value_len = skip_query_value(&chars[value_at..]);
        if value_len == 0 {
            continue;
        }
        return Some((value_at, value_len));
    }
    None
}

fn skip_token(chars: &[char]) -> usize {
    let mut n = 0;
    while n < chars.len() && !chars[n].is_whitespace() {
        n += 1;
    }
    n
}

fn skip_query_value(chars: &[char]) -> usize {
    let mut n = 0;
    while n < chars.len()
        && chars[n] != '&'
        && chars[n] != ' '
        && chars[n] != '"'
        && chars[n] != '\''
    {
        n += 1;
    }
    n
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

fn is_path_char(c: char) -> bool {
    is_token_char(c) || c == '.' || c == '~'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_the_wp01_sample_token_and_pairing_material() {
        let token = "alk_test_SECRET123";
        let code = "oneTimeCode_1234567890ab";
        let raw = format!(
            "Authorization: Bearer {token} and https://opencode.example.com/auth/connect/{code}?hcode={code}&code={code} token={token}"
        );
        let cleaned = redact(&raw);
        assert!(!cleaned.contains(token));
        assert!(!cleaned.contains(code));
        assert!(cleaned.contains("[redacted]"));
        assert!(cleaned.contains("Bearer [redacted]"));
        assert!(cleaned.contains("/auth/connect/[redacted]"));
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let text = "pair.start mode=combined pairingId=pr_31 hub is up";
        assert_eq!(redact(text), text);
    }
}
