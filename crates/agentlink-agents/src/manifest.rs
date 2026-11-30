//! TOML manifest schema from the spec.
//!
//! ```toml
//! id = "gemini"
//! display_name = "Gemini CLI"
//! protocol = "acp"                 # acp | opencode-http | pty
//! detect.commands = ["gemini"]
//! detect.version_args = ["--version"]
//! launch.command = "gemini"
//! launch.args = ["--acp"]
//! launch.env = {}                  # secret = "name" reads Credential Manager
//! launch.cwd = "project"           # must be inside an allowed root
//! status = "stable"                # stable | experimental
//! install.hint = "npm install -g @google/gemini-cli"
//! permissions.default = "ask"
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AgentsError;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AgentId(String);

impl AgentId {
    pub fn new(id: impl Into<String>) -> Result<Self, AgentsError> {
        let id = id.into();
        if is_valid_id(&id) {
            Ok(Self(id))
        } else {
            Err(AgentsError::Message(format!(
                "agent id '{id}' must match [a-z0-9][a-z0-9_-]*"
            )))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for AgentId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for AgentId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn is_valid_id(id: &str) -> bool {
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && id.len() <= 64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Acp,
    #[serde(rename = "opencode-http")]
    OpenCodeHttp,
    Pty,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acp => "acp",
            Self::OpenCodeHttp => "opencode-http",
            Self::Pty => "pty",
        }
    }
}

/// Manifest `status`: how mature the adapter is, not whether it is installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Maturity {
    Stable,
    Experimental,
}

impl Maturity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stable => "stable",
            Self::Experimental => "experimental",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PermissionDefault {
    #[serde(rename = "ask")]
    #[default]
    Ask,
    #[serde(rename = "allow-reads")]
    AllowReads,
    #[serde(rename = "allow-edits")]
    AllowEdits,
}

impl PermissionDefault {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ask => "ask",
            Self::AllowReads => "allow-reads",
            Self::AllowEdits => "allow-edits",
        }
    }
}

/// A literal environment value, or a Credential Manager secret name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EnvValue {
    Literal(String),
    Secret { secret: String },
}

impl EnvValue {
    pub fn secret_name(&self) -> Option<&str> {
        match self {
            Self::Secret { secret } => Some(secret.as_str()),
            Self::Literal(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detect {
    #[serde(default)]
    pub commands: Vec<String>,
    #[serde(default = "default_version_args")]
    pub version_args: Vec<String>,
}

impl Default for Detect {
    fn default() -> Self {
        Self {
            commands: Vec::new(),
            version_args: default_version_args(),
        }
    }
}

fn default_version_args() -> Vec<String> {
    vec!["--version".to_string()]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Launch {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Used when [`Self::command`] is not on PATH. zcode-acp's CLI is the
    /// fallback for the `zcode-acp-server` bin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, EnvValue>,
    /// Spec value is `project`: the hub picks a directory inside an allowed root.
    #[serde(default = "default_cwd")]
    pub cwd: String,
}

fn default_cwd() -> String {
    "project".to_string()
}

impl Launch {
    pub fn cwd_is_project(&self) -> bool {
        self.cwd == "project" || self.cwd.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Install {
    #[serde(default)]
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Permissions {
    #[serde(rename = "default", default)]
    pub preset: PermissionDefault,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub id: String,
    pub display_name: String,
    pub protocol: Protocol,
    #[serde(default)]
    pub detect: Detect,
    pub launch: Launch,
    /// File field `status`: `stable` or `experimental`.
    #[serde(rename = "status", default = "default_maturity")]
    pub maturity: Maturity,
    #[serde(default)]
    pub install: Install,
    #[serde(default)]
    pub permissions: Permissions,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// OpenCode's phone path is its own HTTP service. `launch` is optional ACP.
    #[serde(default)]
    pub native_service: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    /// ACP registry id when it differs from [`Self::id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_id: Option<String>,
}

fn default_maturity() -> Maturity {
    Maturity::Stable
}

fn default_enabled() -> bool {
    true
}

impl Manifest {
    pub fn parse(toml_text: &str, origin: &str) -> Result<Self, AgentsError> {
        let manifest: Self =
            toml::from_str(toml_text).map_err(|err| AgentsError::InvalidManifest {
                path: origin.to_string(),
                message: err.to_string(),
            })?;
        manifest.validate(origin)?;
        Ok(manifest)
    }

    pub fn validate(&self, origin: &str) -> Result<(), AgentsError> {
        if !is_valid_id(&self.id) {
            return Err(AgentsError::InvalidManifest {
                path: origin.to_string(),
                message: format!("id '{}' is not [a-z0-9][a-z0-9_-]*", self.id),
            });
        }
        if self.display_name.trim().is_empty() {
            return Err(AgentsError::InvalidManifest {
                path: origin.to_string(),
                message: "display_name is empty".into(),
            });
        }
        if self.launch.command.trim().is_empty() {
            return Err(AgentsError::InvalidManifest {
                path: origin.to_string(),
                message: "launch.command is empty".into(),
            });
        }
        if !self.launch.cwd_is_project() {
            return Err(AgentsError::InvalidManifest {
                path: origin.to_string(),
                message: "launch.cwd must be \"project\" (the hub supplies a directory inside an allowed root)".into(),
            });
        }
        if self.detect.commands.is_empty() {
            return Err(AgentsError::InvalidManifest {
                path: origin.to_string(),
                message: "detect.commands is empty".into(),
            });
        }
        Ok(())
    }

    pub fn to_toml(&self) -> Result<String, AgentsError> {
        toml::to_string_pretty(self).map_err(|err| AgentsError::Message(err.to_string()))
    }

    /// A URL or sentence is shown to the user. A shell command is run only
    /// after they click Install.
    pub fn install_command(&self) -> Option<&str> {
        let hint = self.install.hint.trim();
        if hint.is_empty() || hint.contains("://") {
            None
        } else {
            Some(hint)
        }
    }
}

/// Merge a partial user TOML document over a full manifest.
pub fn merge_manifest(
    base: &Manifest,
    overlay_toml: &str,
    origin: &Path,
) -> Result<Manifest, AgentsError> {
    let base_text = base.to_toml()?;
    let mut base_value: toml::Value =
        toml::from_str(&base_text).map_err(|err| AgentsError::InvalidManifest {
            path: origin.display().to_string(),
            message: err.to_string(),
        })?;
    let overlay_value: toml::Value =
        toml::from_str(overlay_toml).map_err(|err| AgentsError::InvalidManifest {
            path: origin.display().to_string(),
            message: err.to_string(),
        })?;
    merge_value(&mut base_value, overlay_value);
    let text = toml::to_string(&base_value).map_err(|err| AgentsError::Message(err.to_string()))?;
    Manifest::parse(&text, &origin.display().to_string())
}

fn merge_value(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, value) in overlay_table {
                if let Some(existing) = base_table.get_mut(&key) {
                    merge_value(existing, value);
                } else {
                    base_table.insert(key, value);
                }
            }
        }
        (slot, overlay) => *slot = overlay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_GEMINI: &str = r#"
id = "gemini"
display_name = "Gemini CLI"
protocol = "acp"
detect.commands = ["gemini"]
detect.version_args = ["--version"]
launch.command = "gemini"
launch.args = ["--acp"]
launch.env = {}
launch.cwd = "project"
status = "stable"
install.hint = "npm install -g @google/gemini-cli"
permissions.default = "ask"
"#;

    #[test]
    fn parses_the_spec_gemini_example() {
        let manifest = Manifest::parse(SPEC_GEMINI, "gemini.toml").unwrap();
        assert_eq!(manifest.id, "gemini");
        assert_eq!(manifest.display_name, "Gemini CLI");
        assert_eq!(manifest.protocol, Protocol::Acp);
        assert_eq!(manifest.detect.commands, vec!["gemini".to_string()]);
        assert_eq!(manifest.detect.version_args, vec!["--version".to_string()]);
        assert_eq!(manifest.launch.command, "gemini");
        assert_eq!(manifest.launch.args, vec!["--acp".to_string()]);
        assert!(manifest.launch.env.is_empty());
        assert_eq!(manifest.launch.cwd, "project");
        assert_eq!(manifest.maturity, Maturity::Stable);
        assert_eq!(manifest.install.hint, "npm install -g @google/gemini-cli");
        assert_eq!(manifest.permissions.preset, PermissionDefault::Ask);
        assert!(manifest.enabled);
    }

    #[test]
    fn secret_env_values_round_trip() {
        let text = r#"
id = "gemini"
display_name = "Gemini CLI"
protocol = "acp"
detect.commands = ["gemini"]
launch.command = "gemini"
launch.args = ["--acp"]
launch.cwd = "project"
status = "stable"
install.hint = "npm install -g @google/gemini-cli"
permissions.default = "ask"

[launch.env]
GEMINI_API_KEY = { secret = "gemini-api-key" }
PLAIN = "visible"
"#;
        let manifest = Manifest::parse(text, "gemini.toml").unwrap();
        assert_eq!(
            manifest.launch.env.get("GEMINI_API_KEY"),
            Some(&EnvValue::Secret {
                secret: "gemini-api-key".into()
            })
        );
        assert_eq!(
            manifest.launch.env.get("PLAIN"),
            Some(&EnvValue::Literal("visible".into()))
        );
    }

    #[test]
    fn overlay_can_disable_a_builtin_without_copying_it() {
        let base = Manifest::parse(SPEC_GEMINI, "builtin").unwrap();
        let merged = merge_manifest(
            &base,
            "id = \"gemini\"\nenabled = false\n",
            Path::new("user"),
        )
        .unwrap();
        assert!(!merged.enabled);
        assert_eq!(merged.launch.args, vec!["--acp".to_string()]);
    }
}
