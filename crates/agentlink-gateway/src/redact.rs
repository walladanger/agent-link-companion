//! Small redaction pass for lines this crate writes itself.
//! The hub-wide redaction layer belongs to WP-01; this only stops the gateway
//! from echoing bearer tokens and `alk_` device-token shapes into its own files.

pub fn redact(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &input[i..];
        if has_ignore_ascii_case(rest, "bearer ") {
            out.push_str("Bearer [redacted]");
            i += "bearer ".len();
            i = skip_token(bytes, i);
            continue;
        }
        if rest.starts_with("alk_") {
            out.push_str("[redacted]");
            i = skip_token(bytes, i);
            continue;
        }
        let ch = rest.chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn has_ignore_ascii_case(hay: &str, needle: &str) -> bool {
    let mut chars = hay.chars();
    for expected in needle.chars() {
        match chars.next() {
            Some(got) if got.eq_ignore_ascii_case(&expected) => {}
            _ => return false,
        }
    }
    true
}

fn skip_token(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b'"' || b == b',' || b == b'}' {
            break;
        }
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn redacts_bearer_and_alk_tokens() {
        let line = "Authorization: Bearer alk_test_SECRET123 and alk_other";
        let cleaned = redact(line);
        assert!(!cleaned.contains("SECRET123"));
        assert!(!cleaned.contains("alk_"));
        assert!(cleaned.contains("[redacted]"));
    }
}
