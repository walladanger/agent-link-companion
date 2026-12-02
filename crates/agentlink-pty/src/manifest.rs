//! Agent manifest shape from the design spec (`%APPDATA%\AgentLink\agents\*.toml`).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Protocol {
    Acp,
    OpencodeHttp,
    Pty,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stability {
    Stable,
    Experimental,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentManifest {
    pub id: String,
    pub display_name: String,
    pub protocol: Protocol,
    pub detect: DetectSpec,
    pub launch: LaunchSpec,
    pub status: Stability,
    pub install: InstallSpec,
    pub permissions: PermissionsSpec,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectSpec {
    pub commands: Vec<String>,
    pub version_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchSpec {
    pub command: String,
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub cwd: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallSpec {
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsSpec {
    pub default: String,
}

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
}

impl AgentManifest {
    pub fn parse(text: &str) -> Result<Self, ManifestError> {
        Ok(toml::from_str(text)?)
    }

    pub fn load(path: &Path) -> Result<Self, ManifestError> {
        let text = std::fs::read_to_string(path)?;
        Self::parse(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_spec_gemini_example() {
        let text = r#"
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
        let m = AgentManifest::parse(text).unwrap();
        assert_eq!(m.protocol, Protocol::Acp);
        assert_eq!(m.status, Stability::Stable);
        assert_eq!(m.launch.args, vec!["--acp"]);
        assert_eq!(m.permissions.default, "ask");
    }

    #[test]
    fn example_pty_manifest_uses_cmd_exe() {
        let text = include_str!("../../../adapters/pty/example-cli.toml");
        let manifest = AgentManifest::parse(text).unwrap();
        assert_eq!(manifest.protocol, Protocol::Pty);
        assert_eq!(manifest.launch.command, "cmd.exe");
        assert_eq!(manifest.status, Stability::Stable);
    }
}
