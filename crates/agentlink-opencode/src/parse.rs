use crate::error::OpenCodeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPair {
    pub code: String,
    /// Origin of the printed link, without `/auth/connect/...`.
    pub printed_origin: String,
}

/// Pull the one-time code out of `opencode pair` stdout.
///
/// Documented output is a line like `https://host/auth/connect/<code>` plus a QR
/// block. When several links are printed, the one whose origin matches
/// `requested_url` wins, then the first non-loopback link, then the first link.
/// A JSON `{"code":"..."}` line is accepted only when no link is present. That
/// JSON shape was the QR payload in an OpenCode issue, not the documented stdout.
pub fn parse_pair_output(stdout: &str, requested_url: &str) -> Result<ParsedPair, OpenCodeError> {
    let clean = strip_ansi(stdout);
    let links = find_links(&clean);
    if let Some(parsed) = choose_link(&links, requested_url) {
        return Ok(parsed);
    }
    if let Some(code) = json_code(&clean) {
        let origin = requested_origin(requested_url).unwrap_or_default();
        return Ok(ParsedPair {
            code,
            printed_origin: origin,
        });
    }
    Err(OpenCodeError::NoCode)
}

pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

fn find_links(text: &str) -> Vec<ParsedPair> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let rest = &text[index..];
        let https = rest.find("https://");
        let http = rest.find("http://");
        let Some(pos) = (match (https, http) {
            (Some(https_at), Some(http_at)) => Some(https_at.min(http_at)),
            (Some(https_at), None) => Some(https_at),
            (None, Some(http_at)) => Some(http_at),
            (None, None) => None,
        }) else {
            break;
        };
        let scheme_len = if rest[pos..].starts_with("https://") {
            8
        } else {
            7
        };
        let absolute = index + pos;
        let after = absolute + scheme_len;
        let end = text[after..]
            .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '<' || c == '>')
            .map(|rel| after + rel)
            .unwrap_or(text.len());
        let raw = text[absolute..end]
            .trim_end_matches(['.', ',', ')', ']'])
            .to_owned();
        if let Some(code) = code_from_link(&raw) {
            if let Some(origin) = origin_of(&raw) {
                found.push(ParsedPair {
                    code,
                    printed_origin: origin,
                });
            }
        }
        index = end.max(absolute + 1);
    }
    found
}

fn code_from_link(raw: &str) -> Option<String> {
    const MARKER: &str = "/auth/connect/";
    let start = raw.find(MARKER)? + MARKER.len();
    let code = raw[start..]
        .split(['?', '#', '/'])
        .next()
        .unwrap_or("")
        .trim();
    if code.is_empty() || code.chars().any(|c| c.is_whitespace()) {
        None
    } else {
        Some(code.to_owned())
    }
}

fn origin_of(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    let mut origin = format!("{}://{}", parsed.scheme(), host);
    if let Some(port) = parsed.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    Some(origin)
}

fn choose_link(links: &[ParsedPair], requested_url: &str) -> Option<ParsedPair> {
    let wanted = requested_origin(requested_url);
    if let Some(wanted) = &wanted {
        if let Some(matched) = links
            .iter()
            .find(|link| origins_match(&link.printed_origin, wanted))
        {
            return Some(matched.clone());
        }
    }
    links
        .iter()
        .find(|link| !is_loopback_origin(&link.printed_origin))
        .cloned()
        .or_else(|| links.first().cloned())
}

fn requested_origin(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw.trim()).ok()?;
    let host = parsed.host_str()?;
    let mut origin = format!("{}://{}", parsed.scheme(), host);
    if let Some(port) = parsed.port() {
        origin.push(':');
        origin.push_str(&port.to_string());
    }
    Some(origin)
}

fn origins_match(printed: &str, requested: &str) -> bool {
    printed.trim_end_matches('/') == requested.trim_end_matches('/')
}

fn is_loopback_origin(origin: &str) -> bool {
    origin.contains("://127.")
        || origin.contains("://localhost")
        || origin.contains("://[::1]")
        || origin.contains("://0.0.0.0")
}

fn json_code(text: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with('{') {
            continue;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if let Some(code) = value.get("code").and_then(|code| code.as_str()) {
            if !code.is_empty() {
                return Some(code.to_owned());
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSnapshot {
    pub running: bool,
    pub url: Option<String>,
    pub port: Option<u16>,
    pub disabled: bool,
}

/// `opencode service status` prints the service URL on stdout when it is up
/// (`http://127.0.0.1:49374` in the docs; Windows uses another port).
/// Output for a stopped service was not verified; a non-zero exit or stdout
/// with no URL is treated as not running.
pub fn parse_service_status(stdout: &str, exit_code: i32) -> ServiceSnapshot {
    let clean = strip_ansi(stdout);
    let disabled = clean.to_ascii_lowercase().contains("disabled");
    let url = first_origin(&clean);
    let port = url.as_deref().and_then(port_of);
    let running = exit_code == 0 && url.is_some() && !disabled;
    ServiceSnapshot {
        running,
        url,
        port,
        disabled,
    }
}

fn first_origin(text: &str) -> Option<String> {
    for token in text.split_whitespace() {
        let token = token.trim_matches(|c: char| c == '"' || c == '\'' || c == ',');
        if token.starts_with("http://") || token.starts_with("https://") {
            return origin_of(token);
        }
    }
    None
}

fn port_of(origin: &str) -> Option<u16> {
    url::Url::parse(origin).ok()?.port()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenCodeVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub raw: String,
}

pub fn parse_version(stdout: &str) -> Option<OpenCodeVersion> {
    let clean = strip_ansi(stdout);
    let bytes = clean.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if !bytes[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        let (major, next) = take_number(&clean, start)?;
        if next >= clean.len() || !clean[next..].starts_with('.') {
            index = start + 1;
            continue;
        }
        let (minor, next) = take_number(&clean, next + 1)?;
        if next >= clean.len() || !clean[next..].starts_with('.') {
            index = start + 1;
            continue;
        }
        let (patch, next) = take_number(&clean, next + 1)?;
        let raw = clean[start..next].to_owned();
        return Some(OpenCodeVersion {
            major,
            minor,
            patch,
            raw,
        });
    }
    None
}

fn take_number(text: &str, start: usize) -> Option<(u64, usize)> {
    let bytes = text.as_bytes();
    if start >= bytes.len() || !bytes[start].is_ascii_digit() {
        return None;
    }
    let mut end = start;
    while end < bytes.len() && bytes[end].is_ascii_digit() {
        end += 1;
    }
    let value = text[start..end].parse().ok()?;
    Some((value, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "
  Open a link to connect. Links work once and expire in 5 minutes.

  https://opencode.example.com/auth/connect/oneTimeCode_1234567890ab

  \u{2588}\u{2580}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2588}\u{2580}
";

    #[test]
    fn fixture_parses_the_documented_link() {
        let parsed = parse_pair_output(FIXTURE, "https://opencode.example.com").unwrap();
        assert_eq!(parsed.code, "oneTimeCode_1234567890ab");
        assert_eq!(parsed.printed_origin, "https://opencode.example.com");
    }

    #[test]
    fn prefers_the_requested_origin_over_loopback() {
        let stdout = "\
http://127.0.0.1:28894/auth/connect/localcode
https://opencode.example.com/auth/connect/publiccode
";
        let parsed = parse_pair_output(stdout, "https://opencode.example.com/").unwrap();
        assert_eq!(parsed.code, "publiccode");
    }

    #[test]
    fn status_url_means_running() {
        let status = parse_service_status("http://127.0.0.1:28894\n", 0);
        assert!(status.running);
        assert_eq!(status.port, Some(28894));
        let stopped = parse_service_status("stopped\n", 1);
        assert!(!stopped.running);
    }

    #[test]
    fn version_line() {
        let version = parse_version("2.2.6\n").unwrap();
        assert_eq!((version.major, version.minor, version.patch), (2, 2, 6));
    }
}
