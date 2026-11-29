use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use crate::catalog::{
    manual_link, DependencyId, ItemStatus, ManualLink, FIREWALL_DISPLAY_PREFIX, HUB_TASK_NAME,
    MIN_NODE_MAJOR, TRAY_RUN_VALUE, WEBVIEW2_CLIENT_GUID,
};
use crate::host::{Fs, HostPaths};
use crate::runner::{CommandOutput, CommandRequest, CommandRunner};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedItem {
    pub id: DependencyId,
    pub name: &'static str,
    pub status: ItemStatus,
    pub version: Option<String>,
    pub path: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CloudflaredSnapshot {
    pub binary: Option<String>,
    pub version: Option<String>,
    pub service_installed: bool,
    pub image_path: Option<String>,
    pub dashboard_managed: bool,
    pub config_arg: Option<String>,
    pub cert_pem: bool,
    pub config_yml: bool,
    pub credential_files: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TailscaleSnapshot {
    pub installed: bool,
    pub path: Option<String>,
    pub backend_state: Option<String>,
    pub dns_name: Option<String>,
    pub auth_url: Option<String>,
    pub key_expiry: Option<String>,
    pub cert_domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanReport {
    pub items: Vec<DetectedItem>,
    pub cloudflared: CloudflaredSnapshot,
    pub tailscale: TailscaleSnapshot,
    pub manual: Vec<ManualLink>,
}

impl ScanReport {
    pub fn item(&self, id: DependencyId) -> Option<&DetectedItem> {
        self.items.iter().find(|item| item.id == id)
    }

    pub fn status(&self, id: DependencyId) -> ItemStatus {
        self.item(id)
            .map(|item| item.status)
            .unwrap_or(ItemStatus::Missing)
    }
}

pub struct ScanInput<'a> {
    pub runner: &'a dyn CommandRunner,
    pub fs: &'a dyn Fs,
    pub paths: &'a HostPaths,
}

pub fn scan(input: &ScanInput<'_>) -> ScanReport {
    let winget = probe_version(input.runner, DependencyId::Winget, "winget", &["--version"]);
    let opencode = probe_opencode(input.runner);
    let node = probe_node(input.runner);
    let gemini = probe_where(input.runner, DependencyId::GeminiCli, "gemini");
    let claude = probe_where(input.runner, DependencyId::ClaudeAcp, "claude-agent-acp");
    let codex = probe_where(input.runner, DependencyId::CodexAcp, "codex-acp");
    let goose = probe_where(input.runner, DependencyId::Goose, "goose");
    let zcode = probe_zcode(input.runner);
    let (cloudflared_item, cloudflared) = probe_cloudflared(input);
    let (tailscale_item, tailscale) = probe_tailscale(input.runner);
    let firewall = probe_firewall(input.runner);
    let startup = probe_startup(input.runner);
    let webview = probe_webview2(input.runner);
    let openssh = probe_where(input.runner, DependencyId::OpenSsh, "sshd");
    let botconsole = probe_botconsole(input.fs, input.paths);
    let logs = probe_logs(input.fs, input.paths);

    let items = vec![
        winget,
        opencode,
        node,
        gemini,
        claude,
        codex,
        goose,
        zcode,
        cloudflared_item,
        tailscale_item,
        firewall,
        startup,
        webview,
        openssh,
        botconsole,
        logs,
    ];
    let manual = items
        .iter()
        .filter(|item| item.status == ItemStatus::Missing || item.status == ItemStatus::Outdated)
        .filter(|item| {
            !matches!(
                item.id,
                DependencyId::FirewallRule
                    | DependencyId::StartAtLogin
                    | DependencyId::DebugLogsFolder
                    | DependencyId::BotConsole
            )
        })
        .map(|item| manual_link(item.id))
        .collect();
    ScanReport {
        items,
        cloudflared,
        tailscale,
        manual,
    }
}

fn probe_version(
    runner: &dyn CommandRunner,
    id: DependencyId,
    program: &str,
    args: &[&str],
) -> DetectedItem {
    match run(runner, program, args, 15) {
        Some(output) => DetectedItem {
            id,
            name: id.name(),
            status: ItemStatus::Ready,
            version: first_line(&output.stdout),
            path: None,
            detail: first_line(&output.stdout).unwrap_or_default(),
        },
        None => missing(id, format!("{program} is not available")),
    }
}

fn probe_where(runner: &dyn CommandRunner, id: DependencyId, exe: &str) -> DetectedItem {
    match run(runner, "where", &[exe], 10) {
        Some(output) => {
            let path = first_line(&output.stdout);
            DetectedItem {
                id,
                name: id.name(),
                status: ItemStatus::Ready,
                version: None,
                path: path.clone(),
                detail: path.unwrap_or_else(|| format!("{exe} is on PATH")),
            }
        }
        None => missing(id, format!("{exe} is not on PATH")),
    }
}

fn probe_opencode(runner: &dyn CommandRunner) -> DetectedItem {
    let Some(located) = run(runner, "where", &["opencode"], 10) else {
        return missing(DependencyId::OpenCode, "opencode is not on PATH");
    };
    let path = first_line(&located.stdout);
    let version =
        run(runner, "opencode", &["--version"], 5).and_then(|out| first_line(&out.stdout));
    let service = run(runner, "opencode", &["service", "status"], 15);
    let status = if version.is_none() {
        ItemStatus::Partial
    } else if service.is_some() {
        ItemStatus::Ready
    } else {
        ItemStatus::Partial
    };
    let detail = match &service {
        Some(output) => first_line(&output.stdout).unwrap_or_else(|| "service status ok".into()),
        None => {
            "binary found; opencode service status failed (pairing needs the shared service)".into()
        }
    };
    DetectedItem {
        id: DependencyId::OpenCode,
        name: DependencyId::OpenCode.name(),
        status,
        version,
        path,
        detail,
    }
}

fn probe_node(runner: &dyn CommandRunner) -> DetectedItem {
    match run(runner, "node", &["--version"], 5) {
        Some(output) => {
            let version = first_line(&output.stdout);
            let major = version.as_deref().and_then(parse_node_major);
            let status = match major {
                Some(major) if major >= MIN_NODE_MAJOR => ItemStatus::Ready,
                Some(_) => ItemStatus::Outdated,
                None => ItemStatus::Partial,
            };
            DetectedItem {
                id: DependencyId::Node,
                name: DependencyId::Node.name(),
                status,
                version,
                path: None,
                detail: format!("minimum major {MIN_NODE_MAJOR}"),
            }
        }
        None => missing(DependencyId::Node, "node is not on PATH"),
    }
}

pub fn parse_node_major(version: &str) -> Option<u32> {
    let trimmed = version.trim().trim_start_matches('v');
    trimmed
        .split(['.', '+', '-', ' ', '\r'])
        .next()?
        .parse()
        .ok()
}

fn probe_zcode(runner: &dyn CommandRunner) -> DetectedItem {
    let bridge = run(runner, "where", &["zcode-acp"], 10);
    let desktop = run(runner, "where", &["zcode"], 10);
    if bridge.is_some() {
        DetectedItem {
            id: DependencyId::ZcodeBridge,
            name: DependencyId::ZcodeBridge.name(),
            status: ItemStatus::Ready,
            version: None,
            path: bridge.and_then(|out| first_line(&out.stdout)),
            detail: "experimental".into(),
        }
    } else if desktop.is_some() {
        DetectedItem {
            id: DependencyId::ZcodeBridge,
            name: DependencyId::ZcodeBridge.name(),
            status: ItemStatus::Partial,
            version: None,
            path: desktop.and_then(|out| first_line(&out.stdout)),
            detail: "Zcode CLI found; zcode-acp bridge is not on PATH".into(),
        }
    } else {
        missing(
            DependencyId::ZcodeBridge,
            "zcode-acp is not installed (desktop install path is unverified, so only PATH is checked)",
        )
    }
}

fn probe_cloudflared(input: &ScanInput<'_>) -> (DetectedItem, CloudflaredSnapshot) {
    let located = run(input.runner, "where", &["cloudflared"], 10);
    let binary = located.as_ref().and_then(|out| first_line(&out.stdout));
    let version = if binary.is_some() {
        run(input.runner, "cloudflared", &["--version"], 10)
            .and_then(|out| first_line(&out.combined()))
    } else {
        None
    };
    let service_text = run(input.runner, "sc.exe", &["qc", "cloudflared"], 15)
        .map(|out| out.combined())
        .unwrap_or_default();
    let image = parse_sc_qc_image_path(&service_text);
    let parsed = image.as_deref().map(parse_image_path).unwrap_or_default();
    let cert = input.fs.exists(&input.paths.cert_pem());
    let config = input.fs.exists(&input.paths.user_config_yml());
    let credentials = list_credentials(input.fs, &input.paths.cloudflared_dir());
    let snapshot = CloudflaredSnapshot {
        binary: binary.clone(),
        version: version.clone(),
        service_installed: image.is_some(),
        image_path: image,
        dashboard_managed: parsed.dashboard_managed,
        config_arg: parsed.config_arg,
        cert_pem: cert,
        config_yml: config,
        credential_files: credentials,
    };
    let item = if binary.is_some() {
        DetectedItem {
            id: DependencyId::Cloudflared,
            name: DependencyId::Cloudflared.name(),
            status: ItemStatus::Ready,
            version,
            path: binary,
            detail: if snapshot.dashboard_managed {
                "dashboard-managed service (--token)".into()
            } else if snapshot.service_installed {
                "service installed".into()
            } else if cert {
                "binary present, cert.pem present, service not installed".into()
            } else {
                "binary present".into()
            },
        }
    } else {
        missing(DependencyId::Cloudflared, "cloudflared is not on PATH")
    };
    (item, snapshot)
}

fn list_credentials(fs: &dyn Fs, dir: &Path) -> Vec<String> {
    let Ok(entries) = fs.list(dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for path in entries {
        if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = fs.read_string(&path) {
            if text.contains("TunnelID") && text.contains("TunnelSecret") {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    files.push(name.to_string());
                }
            }
        }
    }
    files
}

fn probe_tailscale(runner: &dyn CommandRunner) -> (DetectedItem, TailscaleSnapshot) {
    let located = run(runner, "where", &["tailscale"], 10);
    let path = located.as_ref().and_then(|out| first_line(&out.stdout));
    if path.is_none() {
        return (
            missing(DependencyId::Tailscale, "tailscale is not on PATH"),
            TailscaleSnapshot::default(),
        );
    }
    let status_out = run(runner, "tailscale", &["status", "--json"], 15);
    let parsed = status_out
        .as_ref()
        .and_then(|out| parse_tailscale_status(&out.stdout));
    let mut snapshot = parsed.unwrap_or_default();
    snapshot.installed = true;
    snapshot.path = path.clone();
    let running = snapshot.backend_state.as_deref() == Some("Running");
    let item = DetectedItem {
        id: DependencyId::Tailscale,
        name: DependencyId::Tailscale.name(),
        status: if running {
            ItemStatus::Ready
        } else {
            ItemStatus::Partial
        },
        version: None,
        path,
        detail: snapshot
            .backend_state
            .clone()
            .unwrap_or_else(|| "installed, status unavailable".into()),
    };
    (item, snapshot)
}

pub fn parse_tailscale_status(text: &str) -> Option<TailscaleSnapshot> {
    let value: Value = serde_json::from_str(text.trim()).ok()?;
    let backend = value
        .get("BackendState")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let auth = value
        .get("AuthURL")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let self_node = value.get("Self");
    let dns = self_node
        .and_then(|node| node.get("DNSName"))
        .and_then(|v| v.as_str())
        .map(|name| name.trim_end_matches('.').to_string())
        .filter(|name| !name.is_empty());
    let key_expiry = ["KeyExpiry"].into_iter().find_map(|key| {
        json_string(value.get(key))
            .or_else(|| self_node.and_then(|node| json_string(node.get(key))))
    });
    let cert_domains = value
        .get("CertDomains")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Some(TailscaleSnapshot {
        installed: true,
        path: None,
        backend_state: backend,
        dns_name: dns,
        auth_url: auth,
        key_expiry,
        cert_domains,
    })
}

fn json_string(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) if !text.is_empty() => Some(text.clone()),
        Value::Null => None,
        _ => None,
    }
}

fn probe_firewall(runner: &dyn CommandRunner) -> DetectedItem {
    let command = format!(
        "Get-NetFirewallRule -DisplayName '{FIREWALL_DISPLAY_PREFIX}*' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName"
    );
    match run(
        runner,
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", &command],
        20,
    ) {
        Some(output) if !output.stdout.trim().is_empty() => DetectedItem {
            id: DependencyId::FirewallRule,
            name: DependencyId::FirewallRule.name(),
            status: ItemStatus::Ready,
            version: None,
            path: None,
            detail: first_line(&output.stdout).unwrap_or_default(),
        },
        _ => missing(
            DependencyId::FirewallRule,
            "no Agent Link firewall rule (created only if LAN bind is chosen)",
        ),
    }
}

fn probe_startup(runner: &dyn CommandRunner) -> DetectedItem {
    let task = run(
        runner,
        "schtasks",
        &["/Query", "/TN", HUB_TASK_NAME, "/FO", "LIST"],
        15,
    )
    .is_some();
    let run_key = run(
        runner,
        "reg",
        &[
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            TRAY_RUN_VALUE,
        ],
        15,
    )
    .is_some();
    let status = match (task, run_key) {
        (true, true) => ItemStatus::Ready,
        (false, false) => ItemStatus::Missing,
        _ => ItemStatus::Partial,
    };
    DetectedItem {
        id: DependencyId::StartAtLogin,
        name: DependencyId::StartAtLogin.name(),
        status,
        version: None,
        path: None,
        detail: format!("task {HUB_TASK_NAME}: {task}, run value {TRAY_RUN_VALUE}: {run_key}"),
    }
}

fn probe_webview2(runner: &dyn CommandRunner) -> DetectedItem {
    let keys = [
        format!(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
        format!(r"HKLM\SOFTWARE\Microsoft\EdgeUpdate\Clients\{WEBVIEW2_CLIENT_GUID}"),
    ];
    for key in keys {
        if let Some(output) = run(runner, "reg", &["query", &key, "/v", "pv"], 10) {
            return DetectedItem {
                id: DependencyId::WebView2,
                name: DependencyId::WebView2.name(),
                status: ItemStatus::Ready,
                version: first_line(&output.stdout),
                path: Some(key),
                detail: "WebView2 runtime registered".into(),
            };
        }
    }
    missing(DependencyId::WebView2, "WebView2 runtime not found")
}

fn probe_botconsole(fs: &dyn Fs, paths: &HostPaths) -> DetectedItem {
    if fs.exists(&paths.botconsole_script) {
        DetectedItem {
            id: DependencyId::BotConsole,
            name: DependencyId::BotConsole.name(),
            status: ItemStatus::Ready,
            version: None,
            path: Some(paths.botconsole_script.display().to_string()),
            detail: "BotConsole.ps1 found".into(),
        }
    } else {
        DetectedItem {
            id: DependencyId::BotConsole,
            name: DependencyId::BotConsole.name(),
            status: ItemStatus::UsingFallback,
            version: None,
            path: None,
            detail: "BotConsole.ps1 not found; consoles use the yellow PowerShell fallback".into(),
        }
    }
}

fn probe_logs(fs: &dyn Fs, paths: &HostPaths) -> DetectedItem {
    if fs.exists(&paths.debug_logs_root) {
        DetectedItem {
            id: DependencyId::DebugLogsFolder,
            name: DependencyId::DebugLogsFolder.name(),
            status: ItemStatus::Ready,
            version: None,
            path: Some(paths.debug_logs_root.display().to_string()),
            detail: "house-rule log root is present".into(),
        }
    } else {
        DetectedItem {
            id: DependencyId::DebugLogsFolder,
            name: DependencyId::DebugLogsFolder.name(),
            status: ItemStatus::UsingFallback,
            version: None,
            path: Some(
                paths
                    .local_app_data
                    .join("AgentLink")
                    .join("logs")
                    .display()
                    .to_string(),
            ),
            detail:
                "D:\\DEBUGGING LOGS is absent; logs fall back to %LOCALAPPDATA%\\AgentLink\\logs"
                    .into(),
        }
    }
}

fn missing(id: DependencyId, detail: impl Into<String>) -> DetectedItem {
    DetectedItem {
        id,
        name: id.name(),
        status: ItemStatus::Missing,
        version: None,
        path: None,
        detail: detail.into(),
    }
}

fn run(
    runner: &dyn CommandRunner,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Option<CommandOutput> {
    let request = CommandRequest::new(program)
        .args(args.iter().copied())
        .timeout(Duration::from_secs(timeout_secs));
    match runner.run(&request) {
        Ok(output) if output.success() => Some(output),
        _ => None,
    }
}

fn first_line(text: &str) -> Option<String> {
    let line = text
        .lines()
        .find(|line| !line.trim().is_empty())?
        .trim()
        .to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImagePathInfo {
    pub executable: Option<String>,
    pub dashboard_managed: bool,
    pub config_arg: Option<String>,
    pub token_present: bool,
}

pub fn parse_sc_qc_image_path(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("BINARY_PATH_NAME") {
            let raw_rest = &trimmed[trimmed.len() - rest.len()..];
            let value = raw_rest.trim_start_matches(|ch: char| ch == ':' || ch.is_whitespace());
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub fn parse_image_path(image: &str) -> ImagePathInfo {
    let tokens = tokenize_command(image);
    let mut info = ImagePathInfo::default();
    if let Some(first) = tokens.first() {
        info.executable = Some(first.clone());
    }
    let mut index = 1;
    while index < tokens.len() {
        let token = &tokens[index];
        if let Some(value) = token.strip_prefix("--token=") {
            info.token_present = !value.is_empty();
        } else if token == "--token" {
            info.token_present = tokens.get(index + 1).is_some();
            index += 1;
        } else if let Some(value) = token.strip_prefix("--config=") {
            info.config_arg = Some(value.to_string());
        } else if token == "--config" {
            if let Some(value) = tokens.get(index + 1) {
                info.config_arg = Some(value.clone());
                index += 1;
            }
        }
        index += 1;
    }
    info.dashboard_managed = info.token_present;
    info
}

fn tokenize_command(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_major_parses_v_prefix() {
        assert_eq!(parse_node_major("v22.11.0"), Some(22));
        assert_eq!(parse_node_major("v20.18.1\n"), Some(20));
    }

    #[test]
    fn image_path_token_means_dashboard_managed() {
        let image = r#""C:\Program Files\cloudflared\cloudflared.exe" --token eyJabc --config "C:\Windows\System32\config\systemprofile\.cloudflared\config.yml""#;
        let info = parse_image_path(image);
        assert!(info.dashboard_managed);
        assert_eq!(
            info.config_arg.as_deref(),
            Some(r"C:\Windows\System32\config\systemprofile\.cloudflared\config.yml")
        );
        let sc = "BINARY_PATH_NAME   : C:\\cloudflared.exe --token secret-token\n";
        let extracted = parse_sc_qc_image_path(sc).unwrap();
        assert!(parse_image_path(&extracted).dashboard_managed);
        assert!(extracted.contains("--token"));
    }

    #[test]
    fn tailscale_status_json_parses_dns_and_expiry() {
        let raw = r#"{"BackendState":"Running","AuthURL":"","Self":{"DNSName":"desktop.tailnet.ts.net.","Online":true,"KeyExpiry":"2026-12-20T00:00:00Z"},"CertDomains":["desktop.tailnet.ts.net"]}"#;
        let parsed = parse_tailscale_status(raw).unwrap();
        assert_eq!(parsed.backend_state.as_deref(), Some("Running"));
        assert_eq!(parsed.dns_name.as_deref(), Some("desktop.tailnet.ts.net"));
        assert_eq!(parsed.key_expiry.as_deref(), Some("2026-12-20T00:00:00Z"));
        assert_eq!(
            parsed.cert_domains,
            vec!["desktop.tailnet.ts.net".to_string()]
        );
    }
}
