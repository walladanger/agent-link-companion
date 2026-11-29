use agentlink_deps::{CommandRequest, ConsoleLaunch, ElevationPlan};
use serde::{Deserialize, Serialize};

use crate::backup::BackupRecord;
use crate::error::ReachError;
use crate::protocol_shim::{AddressPush, PublicAddress, ReachPath};
use crate::tailscale::TailscaleLink;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SetupPhase {
    Complete,
    Waiting,
    NeedsConfirmation,
    Deferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanKind {
    TailscaleSignIn,
    TailscaleEnableHttps,
    TailscaleEnableFunnel,
    TailscaleApproveMachine,
    CloudflareLogin,
    CloudflareSignUp,
    CloudflareDomain,
    CertHygiene,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanStep {
    pub kind: HumanKind,
    pub url: Option<String>,
    pub console: Option<ConsoleLaunch>,
    pub instructions: String,
}

impl HumanStep {
    pub fn from_tailscale(link: &TailscaleLink) -> Self {
        let kind = match link.kind {
            crate::tailscale::EnableKind::SignIn => HumanKind::TailscaleSignIn,
            crate::tailscale::EnableKind::Https => HumanKind::TailscaleEnableHttps,
            crate::tailscale::EnableKind::Funnel => HumanKind::TailscaleEnableFunnel,
            crate::tailscale::EnableKind::MachineAuth => HumanKind::TailscaleApproveMachine,
        };
        Self {
            kind,
            url: Some(link.url.clone()),
            console: None,
            instructions:
                "Open the Tailscale page, finish the prompt, and the companion will continue."
                    .into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardEntry {
    pub hostname: String,
    pub service_url: String,
    /// Shown to the user. Does not tell them to edit the OpenCode hostname.
    pub instructions: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReachEvent {
    AddressChanged {
        previous: Option<String>,
        current: String,
        push: AddressPush,
    },
    Progress {
        stage: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupReport {
    pub path: ReachPath,
    pub phase: SetupPhase,
    pub addresses: Vec<PublicAddress>,
    pub human: Vec<HumanStep>,
    pub admin: Option<ElevationPlan>,
    pub admin_executed: bool,
    pub backups: Vec<BackupRecord>,
    pub dashboard: Option<DashboardEntry>,
    pub warnings: Vec<String>,
    pub opencode_sse_verified: bool,
    pub events: Vec<ReachEvent>,
    pub preview: String,
    pub cert_hygiene_offered: bool,
    /// User-session process the hub should supervise. Never a `service install`.
    pub child_command: Option<CommandRequest>,
    /// Play Store QR for Tailscale Serve. Funnel does not need the phone app.
    pub serve_qr_svg: Option<String>,
}

impl SetupReport {
    pub fn waiting(path: ReachPath, human: Vec<HumanStep>, preview: String) -> Self {
        Self {
            path,
            phase: SetupPhase::Waiting,
            addresses: Vec::new(),
            human,
            admin: None,
            admin_executed: false,
            backups: Vec::new(),
            dashboard: None,
            warnings: Vec::new(),
            opencode_sse_verified: false,
            events: Vec::new(),
            preview,
            cert_hygiene_offered: false,
            child_command: None,
            serve_qr_svg: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredReach {
    pub path: Option<ReachPath>,
    pub hub_url: Option<String>,
    pub opencode_url: Option<String>,
    pub quick_url: Option<String>,
}

impl Default for StoredReach {
    fn default() -> Self {
        Self {
            path: None,
            hub_url: None,
            opencode_url: None,
            quick_url: None,
        }
    }
}

pub fn load_state(
    fs: &dyn agentlink_deps::Fs,
    paths: &agentlink_deps::HostPaths,
) -> Result<StoredReach, ReachError> {
    let path = paths.reach_state_path();
    if !fs.exists(&path) {
        return Ok(StoredReach::default());
    }
    let text = fs.read_string(&path)?;
    serde_json::from_str(&text).map_err(|err| ReachError::message(err.to_string()))
}

pub fn save_state(
    fs: &dyn agentlink_deps::Fs,
    paths: &agentlink_deps::HostPaths,
    state: &StoredReach,
) -> Result<(), ReachError> {
    let text =
        serde_json::to_string_pretty(state).map_err(|err| ReachError::message(err.to_string()))?;
    fs.write_string(&paths.reach_state_path(), &text)?;
    Ok(())
}
