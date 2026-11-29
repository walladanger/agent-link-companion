use std::time::Duration;

use agentlink_deps::{
    parse_tailscale_status, CommandRequest, CommandRunner, TailscaleSnapshot, UrlOpener, UtcStamp,
};

use crate::error::ReachError;
use crate::protocol_shim::{AddressRole, Ports, PublicAddress, ReachPath};

pub const TAILSCALE_PLAY_STORE: &str =
    "https://play.google.com/store/apps/details?id=com.tailscale.ipn";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TailscaleMode {
    Funnel,
    Serve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnableKind {
    SignIn,
    Https,
    Funnel,
    MachineAuth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleLink {
    pub kind: EnableKind,
    pub url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forward {
    pub url: String,
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TailscalePhase {
    Waiting { link: TailscaleLink },
    Ready { status: TailscaleSnapshot },
}

pub fn funnel_commands(ports: &Ports) -> Vec<CommandRequest> {
    vec![
        CommandRequest::new("tailscale").args([
            "funnel",
            "--bg",
            "--https=443",
            &ports.hub_origin(),
        ]),
        CommandRequest::new("tailscale").args([
            "funnel",
            "--bg",
            "--https=8443",
            &ports.opencode_origin(),
        ]),
    ]
}

pub fn serve_commands(ports: &Ports) -> Vec<CommandRequest> {
    vec![
        CommandRequest::new("tailscale").args([
            "serve",
            "--bg",
            "--https=443",
            &ports.hub_origin(),
        ]),
        CommandRequest::new("tailscale").args([
            "serve",
            "--bg",
            "--https=8443",
            &ports.opencode_origin(),
        ]),
    ]
}

pub fn off_commands(mode: TailscaleMode) -> Vec<CommandRequest> {
    let verb = match mode {
        TailscaleMode::Funnel => "funnel",
        TailscaleMode::Serve => "serve",
    };
    vec![
        CommandRequest::new("tailscale").args([verb, "--https=443", "off"]),
        CommandRequest::new("tailscale").args([verb, "--https=8443", "off"]),
    ]
}

pub fn addresses(mode: TailscaleMode, dns_name: &str) -> Vec<PublicAddress> {
    let dns = dns_name.trim_end_matches('.');
    let path = match mode {
        TailscaleMode::Funnel => ReachPath::TailscaleFunnel,
        TailscaleMode::Serve => ReachPath::TailscaleServe,
    };
    vec![
        PublicAddress {
            path,
            role: AddressRole::Hub,
            url: format!("https://{dns}"),
        },
        PublicAddress {
            path,
            role: AddressRole::OpenCode,
            url: format!("https://{dns}:8443"),
        },
    ]
}

/// OpenCode is targeted directly so its SSE stream is not rewritten by the hub.
/// Whether that stream survives Funnel is not verified in this crate.
pub const OPENCODE_SSE_VERIFIED: bool = false;

pub fn parse_forwards(text: &str) -> Vec<Forward> {
    let mut found = Vec::new();
    for line in text.lines() {
        let Some(arrow) = line.find("->") else {
            continue;
        };
        let left = line[..arrow].trim();
        let target = line[arrow + 2..].trim().to_string();
        let Some(url_at) = left.find("https://") else {
            continue;
        };
        let url_tail = &left[url_at..];
        let url = url_tail
            .split_whitespace()
            .next()
            .unwrap_or(url_tail)
            .trim_end_matches(|ch: char| matches!(ch, ')' | ','))
            .to_string();
        if !target.is_empty() {
            found.push(Forward { url, target });
        }
    }
    found
}

pub fn forwards_match(forwards: &[Forward], ports: &Ports) -> bool {
    let hub = ports.hub_origin();
    let opencode = ports.opencode_origin();
    let has = |target: &str| {
        forwards
            .iter()
            .any(|item| item.target.trim_end_matches('/') == target)
    };
    has(&hub) && has(&opencode)
}

pub fn extract_tailscale_urls(text: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let mut rest = text;
    while let Some(index) = rest.find("https://login.tailscale.com/") {
        let end = rest[index..]
            .find(char::is_whitespace)
            .map(|rel| index + rel)
            .unwrap_or(rest.len());
        let url = rest[index..end]
            .trim_end_matches(|ch: char| matches!(ch, '.' | ',' | ')' | ']' | '"'))
            .to_string();
        if !urls.contains(&url) {
            urls.push(url);
        }
        rest = &rest[end..];
    }
    urls
}

pub fn classify_url(url: &str) -> EnableKind {
    let lower = url.to_ascii_lowercase();
    if lower.contains("/a/") {
        EnableKind::SignIn
    } else if lower.contains("funnel") {
        EnableKind::Funnel
    } else if lower.contains("https") || lower.contains("cert") || lower.contains("/admin/dns") {
        EnableKind::Https
    } else {
        EnableKind::SignIn
    }
}

pub fn expiry_within_14_days(expiry: Option<&str>, now: UtcStamp) -> bool {
    let Some(expiry) = expiry.and_then(UtcStamp::parse_rfc3339) else {
        return false;
    };
    expiry.to_unix() - now.to_unix() <= 14 * 86_400
}

pub struct LoginOptions {
    pub attempts: u32,
    pub interval: Duration,
}

impl Default for LoginOptions {
    fn default() -> Self {
        Self {
            attempts: 300,
            interval: Duration::from_secs(2),
        }
    }
}

/// Poll `tailscale status --json`. Opens the sign-in URL at most once.
pub fn drive_login(
    runner: &dyn CommandRunner,
    opener: &dyn UrlOpener,
    sleeper: &dyn agentlink_deps::Sleeper,
    options: &LoginOptions,
) -> Result<TailscalePhase, ReachError> {
    let mut opened = false;
    let attempts = options.attempts.max(1);
    for attempt in 0..attempts {
        let output = runner.run(
            &CommandRequest::new("tailscale")
                .args(["status", "--json"])
                .timeout(Duration::from_secs(20)),
        )?;
        if !output.success() {
            if attempt + 1 == attempts {
                return Err(ReachError::message(output.combined()));
            }
            sleeper.sleep(options.interval);
            continue;
        }
        let status = parse_tailscale_status(&output.stdout).unwrap_or_default();
        if status.backend_state.as_deref() == Some("Running") {
            return Ok(TailscalePhase::Ready { status });
        }
        let url = status.auth_url.clone().or_else(|| {
            extract_tailscale_urls(&output.combined())
                .into_iter()
                .next()
        });
        if status.backend_state.as_deref() == Some("NeedsMachineAuth") {
            if let Some(url) = url.clone() {
                if !opened {
                    opener.open(&url)?;
                }
                return Ok(TailscalePhase::Waiting {
                    link: TailscaleLink {
                        kind: EnableKind::MachineAuth,
                        url,
                    },
                });
            }
        }
        if let Some(url) = url {
            if !opened {
                opener.open(&url)?;
                opened = true;
            }
            if attempt + 1 == attempts {
                return Ok(TailscalePhase::Waiting {
                    link: TailscaleLink {
                        kind: classify_url(&url),
                        url,
                    },
                });
            }
        } else if !opened {
            let login = runner.run(
                &CommandRequest::new("tailscale")
                    .args(["login"])
                    .timeout(Duration::from_secs(20)),
            )?;
            if let Some(url) = extract_tailscale_urls(&login.combined()).into_iter().next() {
                opener.open(&url)?;
                opened = true;
                if attempt + 1 == attempts {
                    return Ok(TailscalePhase::Waiting {
                        link: TailscaleLink {
                            kind: EnableKind::SignIn,
                            url,
                        },
                    });
                }
            }
        }
        sleeper.sleep(options.interval);
    }
    Err(ReachError::message("Tailscale did not reach Running"))
}

pub fn read_forwards(
    runner: &dyn CommandRunner,
    mode: TailscaleMode,
) -> Result<Vec<Forward>, ReachError> {
    let verb = match mode {
        TailscaleMode::Funnel => "funnel",
        TailscaleMode::Serve => "serve",
    };
    let output = runner.run(&CommandRequest::new("tailscale").args([verb, "status"]))?;
    if !output.success() {
        return Ok(Vec::new());
    }
    Ok(parse_forwards(&output.combined()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyResult {
    pub phase: ApplyPhase,
    pub addresses: Vec<PublicAddress>,
    pub commands: Vec<String>,
    pub opencode_sse_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyPhase {
    Applied,
    Waiting(TailscaleLink),
    AlreadyApplied,
}

pub fn apply_mode(
    runner: &dyn CommandRunner,
    opener: &dyn UrlOpener,
    mode: TailscaleMode,
    ports: &Ports,
    dns_name: &str,
) -> Result<ApplyResult, ReachError> {
    let current = read_forwards(runner, mode)?;
    if forwards_match(&current, ports) {
        return Ok(ApplyResult {
            phase: ApplyPhase::AlreadyApplied,
            addresses: addresses(mode, dns_name),
            commands: Vec::new(),
            opencode_sse_verified: OPENCODE_SSE_VERIFIED,
        });
    }
    let commands = match mode {
        TailscaleMode::Funnel => funnel_commands(ports),
        TailscaleMode::Serve => serve_commands(ports),
    };
    let mut ran = Vec::new();
    for command in &commands {
        let output = runner.run(command)?;
        ran.push(command.display());
        if let Some(url) = extract_tailscale_urls(&output.combined())
            .into_iter()
            .next()
        {
            opener.open(&url)?;
            return Ok(ApplyResult {
                phase: ApplyPhase::Waiting(TailscaleLink {
                    kind: classify_url(&url),
                    url,
                }),
                addresses: Vec::new(),
                commands: ran,
                opencode_sse_verified: OPENCODE_SSE_VERIFIED,
            });
        }
        if !output.success() {
            return Err(ReachError::message(format!(
                "{} failed: {}",
                command.display(),
                output.combined()
            )));
        }
    }
    Ok(ApplyResult {
        phase: ApplyPhase::Applied,
        addresses: addresses(mode, dns_name),
        commands: ran,
        opencode_sse_verified: OPENCODE_SSE_VERIFIED,
    })
}

pub fn teardown(
    runner: &dyn CommandRunner,
    mode: TailscaleMode,
) -> Result<Vec<String>, ReachError> {
    let mut ran = Vec::new();
    for command in off_commands(mode) {
        let output = runner.run(&command)?;
        ran.push(command.display());
        if !output.success() && !output.combined().to_ascii_lowercase().contains("off") {
            return Err(ReachError::message(output.combined()));
        }
    }
    Ok(ran)
}

pub fn play_store_qr_svg() -> Result<String, ReachError> {
    let code = qrcode::QrCode::new(TAILSCALE_PLAY_STORE.as_bytes())
        .map_err(|err| ReachError::message(err.to_string()))?;
    Ok(code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(200, 200)
        .build())
}
