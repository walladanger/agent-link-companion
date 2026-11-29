use serde::{Deserialize, Serialize};

/// Packages the wizard's Fix all list can install or report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyId {
    Winget,
    OpenCode,
    Node,
    GeminiCli,
    ClaudeAcp,
    CodexAcp,
    Goose,
    ZcodeBridge,
    Cloudflared,
    Tailscale,
    FirewallRule,
    StartAtLogin,
    WebView2,
    OpenSsh,
    BotConsole,
    DebugLogsFolder,
}

impl DependencyId {
    pub fn name(self) -> &'static str {
        match self {
            Self::Winget => "winget",
            Self::OpenCode => "OpenCode",
            Self::Node => "Node.js 22+",
            Self::GeminiCli => "Gemini CLI",
            Self::ClaudeAcp => "Claude ACP adapter",
            Self::CodexAcp => "Codex ACP adapter",
            Self::Goose => "Goose",
            Self::ZcodeBridge => "Zcode bridge",
            Self::Cloudflared => "cloudflared",
            Self::Tailscale => "Tailscale",
            Self::FirewallRule => "Firewall rule",
            Self::StartAtLogin => "Start at login",
            Self::WebView2 => "WebView2",
            Self::OpenSsh => "OpenSSH Server",
            Self::BotConsole => "BotConsole",
            Self::DebugLogsFolder => "Debug logs folder",
        }
    }

    /// The five packages the clean-VM acceptance test installs together.
    pub fn fix_all_targets() -> &'static [DependencyId] {
        &[
            Self::OpenCode,
            Self::Node,
            Self::GeminiCli,
            Self::Cloudflared,
            Self::Tailscale,
        ]
    }
}

/// Spec-verified winget ids. `OpenJS.NodeJS.LTS` is listed as unverified in the spec
/// and is still the id we pass through, because that is the id the spec names.
pub const WINGET_OPENCODE: &str = "Anomaly.OpenCode";
pub const WINGET_NODE_LTS: &str = "OpenJS.NodeJS.LTS";
pub const WINGET_CLOUDFLARED: &str = "Cloudflare.cloudflared";
pub const WINGET_TAILSCALE: &str = "Tailscale.Tailscale";

pub const NPM_GEMINI: &str = "@google/gemini-cli";

pub const HUB_TASK_NAME: &str = "Agent Link Hub";
pub const TRAY_RUN_VALUE: &str = "Agent Link Companion";
pub const FIREWALL_DISPLAY_PREFIX: &str = "Agent Link";

/// Well-known Edge WebView2 runtime client guid.
pub const WEBVIEW2_CLIENT_GUID: &str = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";

pub const MIN_NODE_MAJOR: u32 = 22;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallScope {
    /// `--scope user`. Used when the package is known to ship a per-user installer.
    User,
    /// `--scope machine`. Joins the single UAC batch.
    Machine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    Ready,
    Missing,
    Outdated,
    /// Binary exists but a required follow-up (service, sign-in) does not.
    Partial,
    /// A usable fallback path is in effect.
    UsingFallback,
}

impl ItemStatus {
    pub fn needs_install(self) -> bool {
        matches!(self, Self::Missing | Self::Outdated)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualLink {
    pub id: DependencyId,
    pub label: String,
    pub url: String,
}

pub fn manual_link(id: DependencyId) -> ManualLink {
    let (label, url) = match id {
        DependencyId::Winget => (
            "Install App Installer from the Microsoft Store",
            "ms-windows-store://search/?query=App%20Installer",
        ),
        DependencyId::OpenCode => ("Download OpenCode", "https://opencode.ai/download"),
        DependencyId::Node => ("Download Node.js", "https://nodejs.org/en/download"),
        DependencyId::GeminiCli => (
            "Gemini CLI install instructions",
            "https://github.com/google-gemini/gemini-cli",
        ),
        DependencyId::ClaudeAcp | DependencyId::CodexAcp | DependencyId::Goose => (
            "ACP registry (package names unverified)",
            "https://agentclientprotocol.com/get-started/registry",
        ),
        DependencyId::ZcodeBridge => (
            "zcode-acp readme",
            "https://github.com/william0wang/zcode-acp",
        ),
        DependencyId::Cloudflared => (
            "cloudflared downloads",
            "https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/",
        ),
        DependencyId::Tailscale => (
            "Download Tailscale for Windows",
            "https://tailscale.com/download/windows",
        ),
        DependencyId::WebView2 => (
            "WebView2 runtime",
            "https://developer.microsoft.com/microsoft-edge/webview2/",
        ),
        DependencyId::OpenSsh => (
            "OpenSSH Server is an optional Windows feature",
            "https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse",
        ),
        _ => ("Manual step", "https://github.com/walladanger/agent-link-companion"),
    };
    ManualLink {
        id,
        label: label.to_string(),
        url: url.to_string(),
    }
}
