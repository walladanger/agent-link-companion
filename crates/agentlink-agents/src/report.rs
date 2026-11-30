use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::Value;

use crate::locate::LocateSource;
use crate::manifest::{EnvValue, Manifest, Maturity, PermissionDefault, Protocol};
use crate::protocol_shim::{AgentListItem, AuthHint};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentStatus {
    Ready,
    NeedsLogin,
    NotInstalled,
    FailedProbe,
}

impl AgentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NeedsLogin => "needs login",
            Self::NotInstalled => "not installed",
            Self::FailedProbe => "failed probe",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentReport {
    pub id: String,
    pub display_name: String,
    pub protocol: Protocol,
    pub maturity: Maturity,
    pub status: AgentStatus,
    pub enabled: bool,
    pub version: Option<String>,
    pub path: Option<PathBuf>,
    pub locate_source: Option<LocateSource>,
    pub launch_program: Option<PathBuf>,
    pub launch_args: Vec<String>,
    pub env: BTreeMap<String, EnvValue>,
    pub install_hint: String,
    pub permission_default: PermissionDefault,
    pub native_service: bool,
    pub notes: Vec<String>,
    pub auth_hints: Vec<AuthHint>,
    pub capabilities: Option<Value>,
    pub registry_id: Option<String>,
}

impl AgentReport {
    pub fn experimental(&self) -> bool {
        self.maturity == Maturity::Experimental
    }

    pub fn to_list_item(&self) -> AgentListItem {
        AgentListItem {
            id: self.id.clone(),
            display_name: self.display_name.clone(),
            protocol: self.protocol.as_str().to_string(),
            version: self.version.clone(),
            path: self.path.as_ref().map(|path| path.display().to_string()),
            status: self.status.as_str().to_string(),
            maturity: self.maturity.as_str().to_string(),
            experimental: self.experimental(),
            auth_hints: self.auth_hints.clone(),
            install_hint: self.install_hint.clone(),
            enabled: self.enabled,
            native_service: self.native_service,
            capabilities: self.capabilities.clone(),
            notes: self.notes.clone(),
        }
    }
}

pub(crate) fn report_shell(manifest: &Manifest) -> AgentReport {
    AgentReport {
        id: manifest.id.clone(),
        display_name: manifest.display_name.clone(),
        protocol: manifest.protocol,
        maturity: manifest.maturity,
        status: AgentStatus::NotInstalled,
        enabled: manifest.enabled,
        version: None,
        path: None,
        locate_source: None,
        launch_program: None,
        launch_args: manifest.launch.args.clone(),
        env: manifest.launch.env.clone(),
        install_hint: manifest.install.hint.clone(),
        permission_default: manifest.permissions.preset,
        native_service: manifest.native_service,
        notes: if manifest.notes.is_empty() {
            Vec::new()
        } else {
            vec![manifest.notes.clone()]
        },
        auth_hints: Vec::new(),
        capabilities: None,
        registry_id: manifest.registry_id.clone(),
    }
}
