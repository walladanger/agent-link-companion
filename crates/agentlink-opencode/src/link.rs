use url::Url;

use crate::error::AddDeviceError;
use crate::protocol_shim::LinkMode;

pub const SCHEME: &str = "opencodemobile://connect";
pub const COMBINED_VERSION: u32 = 1;
pub const HUB_VERSION: u32 = 2;

#[derive(Debug, Clone)]
pub struct LinkParts<'a> {
    pub mode: LinkMode,
    pub opencode_url: Option<&'a str>,
    pub opencode_code: Option<&'a str>,
    pub hub_urls: &'a [String],
    pub hcode: Option<&'a str>,
    pub hub_id: &'a str,
    pub pc_name: &'a str,
    pub exp: i64,
}

/// Build the connect link the QR encodes.
///
/// Combined and OpenCode-only stay at `v=1` and `type=opencode` so today's phone
/// app, which rejects `v` greater than 1 and ignores unknown query parameters,
/// still reads `url` and `code`. Hub addresses ride along as repeatable `hub`
/// parameters. Hub-only is `v=2` and `type=hub`.
pub fn build_link(parts: &LinkParts<'_>) -> Result<String, AddDeviceError> {
    let mut link = String::from(SCHEME);
    let mut first = true;
    match parts.mode {
        LinkMode::Combined => {
            let opencode_url = normalize_public(parts.opencode_url.unwrap_or(""))?;
            let code = require_code(parts.opencode_code)?;
            let hubs = normalize_all(parts.hub_urls)?;
            if hubs.is_empty() {
                return Err(AddDeviceError::NoHubAddress);
            }
            let hcode = require_code(parts.hcode)?;
            push(&mut link, &mut first, "v", "1");
            push(&mut link, &mut first, "type", "opencode");
            push(&mut link, &mut first, "url", &opencode_url);
            push(&mut link, &mut first, "code", code);
            for hub in &hubs {
                push(&mut link, &mut first, "hub", hub);
            }
            push(&mut link, &mut first, "hcode", hcode);
            push(&mut link, &mut first, "hid", parts.hub_id);
            push(&mut link, &mut first, "n", parts.pc_name);
            push(&mut link, &mut first, "exp", &parts.exp.to_string());
        }
        LinkMode::Hub => {
            let hubs = normalize_all(parts.hub_urls)?;
            if hubs.is_empty() {
                return Err(AddDeviceError::NoHubAddress);
            }
            let hcode = require_code(parts.hcode)?;
            push(&mut link, &mut first, "v", "2");
            push(&mut link, &mut first, "type", "hub");
            for hub in &hubs {
                push(&mut link, &mut first, "url", hub);
            }
            push(&mut link, &mut first, "hcode", hcode);
            push(&mut link, &mut first, "hid", parts.hub_id);
            push(&mut link, &mut first, "n", parts.pc_name);
            push(&mut link, &mut first, "exp", &parts.exp.to_string());
        }
        LinkMode::Opencode => {
            let opencode_url = normalize_public(parts.opencode_url.unwrap_or(""))?;
            let code = require_code(parts.opencode_code)?;
            push(&mut link, &mut first, "v", "1");
            push(&mut link, &mut first, "type", "opencode");
            push(&mut link, &mut first, "url", &opencode_url);
            push(&mut link, &mut first, "code", code);
            push(&mut link, &mut first, "n", parts.pc_name);
            push(&mut link, &mut first, "exp", &parts.exp.to_string());
        }
    }
    Ok(link)
}

pub fn normalize_all(addresses: &[String]) -> Result<Vec<String>, AddDeviceError> {
    let mut out = Vec::new();
    let mut saw_loopback = false;
    for address in addresses {
        match normalize_public(address) {
            Ok(origin) => out.push(origin),
            Err(AddDeviceError::Loopback) => saw_loopback = true,
            Err(err) => return Err(err),
        }
    }
    if out.is_empty() && saw_loopback {
        return Err(AddDeviceError::Loopback);
    }
    Ok(out)
}

/// Absolute http(s) origin with no userinfo and no loopback host.
pub fn normalize_public(raw: &str) -> Result<String, AddDeviceError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(AddDeviceError::Address("address is empty".into()));
    }
    let parsed = Url::parse(raw).map_err(|err| AddDeviceError::Address(err.to_string()))?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(AddDeviceError::Address(
            "address must be http or https".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AddDeviceError::Address(
            "address must not contain credentials".into(),
        ));
    }
    let host = parsed
        .host()
        .ok_or_else(|| AddDeviceError::Address("address has no host".into()))?;
    if is_loopback(host) {
        return Err(AddDeviceError::Loopback);
    }
    let mut origin = parsed;
    origin.set_path("");
    origin.set_query(None);
    origin.set_fragment(None);
    Ok(origin.to_string().trim_end_matches('/').to_owned())
}

fn is_loopback(host: url::Host<&str>) -> bool {
    match host {
        url::Host::Ipv4(ip) => ip.is_loopback() || ip.is_unspecified(),
        url::Host::Ipv6(ip) => ip.is_loopback() || ip.is_unspecified(),
        url::Host::Domain(domain) => {
            let domain = domain.trim_end_matches('.');
            domain.eq_ignore_ascii_case("localhost")
                || domain.eq_ignore_ascii_case("localhost.localdomain")
        }
    }
}

fn require_code(code: Option<&str>) -> Result<&str, AddDeviceError> {
    match code.map(str::trim).filter(|code| !code.is_empty()) {
        Some(code) if !code.chars().any(|c| c.is_whitespace() || c.is_control()) => Ok(code),
        _ => Err(AddDeviceError::Address("pairing code is missing".into())),
    }
}

fn push(link: &mut String, first: &mut bool, key: &str, value: &str) {
    link.push(if *first { '?' } else { '&' });
    *first = false;
    link.push_str(key);
    link.push('=');
    link.push_str(&urlencoding::encode(value));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_link_matches_the_spec_example() {
        let hubs = vec!["https://agentlink.example.com".into()];
        let link = build_link(&LinkParts {
            mode: LinkMode::Combined,
            opencode_url: Some("https://opencode.example.com"),
            opencode_code: Some("opencode-code"),
            hub_urls: &hubs,
            hcode: Some("hub-code"),
            hub_id: "11111111-1111-4111-8111-111111111111",
            pc_name: "DESKTOP-TTH7BLV",
            exp: 1_795_000_000,
        })
        .unwrap();
        assert_eq!(
            link,
            "opencodemobile://connect?v=1&type=opencode&url=https%3A%2F%2Fopencode.example.com&code=opencode-code&hub=https%3A%2F%2Fagentlink.example.com&hcode=hub-code&hid=11111111-1111-4111-8111-111111111111&n=DESKTOP-TTH7BLV&exp=1795000000"
        );
    }

    #[test]
    fn hub_only_repeats_url_and_uses_v2() {
        let hubs = vec![
            "https://agentlink.example.com".into(),
            "http://192.168.1.20:18765".into(),
        ];
        let link = build_link(&LinkParts {
            mode: LinkMode::Hub,
            opencode_url: None,
            opencode_code: None,
            hub_urls: &hubs,
            hcode: Some("hub-code"),
            hub_id: "hid",
            pc_name: "DESKTOP-TTH7BLV",
            exp: 1_795_000_000,
        })
        .unwrap();
        assert!(link.starts_with("opencodemobile://connect?v=2&type=hub&"));
        assert!(link.contains("url=https%3A%2F%2Fagentlink.example.com"));
        assert!(link.contains("url=http%3A%2F%2F192.168.1.20%3A18765"));
        assert!(!link.contains("type=opencode"));
    }

    #[test]
    fn loopback_and_credentials_are_refused() {
        assert!(matches!(
            normalize_public("http://127.0.0.1:18765"),
            Err(AddDeviceError::Loopback)
        ));
        assert!(matches!(
            normalize_public("http://localhost:28894"),
            Err(AddDeviceError::Loopback)
        ));
        assert!(matches!(
            normalize_public("https://user:secret@agentlink.example.com"),
            Err(AddDeviceError::Address(_))
        ));
    }
}
