//! Turn an ACP registry document into a user manifest.
//!
//! The hub fetches [`ACP_REGISTRY_URL`] when the user clicks import. This
//! crate does not download archives or run `npm`. Nothing installs itself.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::error::AgentsError;
use crate::manifest::{EnvValue, Manifest};

pub const ACP_REGISTRY_URL: &str =
    "https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    Wrote {
        id: String,
        path: std::path::PathBuf,
    },
    AlreadyCovered {
        builtin_id: String,
        registry_id: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryFile {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub agents: Vec<RegistryAgent>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RegistryAgent {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub repository: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub distribution: Distribution,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Distribution {
    #[serde(default)]
    pub binary: BTreeMap<String, BinaryTarget>,
    pub npx: Option<PackageDist>,
    pub uvx: Option<PackageDist>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BinaryTarget {
    #[serde(default)]
    pub archive: String,
    #[serde(default)]
    pub cmd: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PackageDist {
    pub package: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

pub fn parse_registry(json: &str) -> Result<RegistryFile, AgentsError> {
    serde_json::from_str(json)
        .map_err(|err| AgentsError::Message(format!("ACP registry JSON: {err}")))
}

pub fn host_platform_key() -> &'static str {
    if cfg!(all(windows, target_arch = "x86_64")) {
        "windows-x86_64"
    } else if cfg!(all(windows, target_arch = "aarch64")) {
        "windows-aarch64"
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x86_64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-aarch64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "darwin-aarch64"
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        "darwin-x86_64"
    } else {
        "unknown"
    }
}

pub fn manifest_from_registry_agent(
    agent: &RegistryAgent,
    platform: &str,
) -> Result<Manifest, AgentsError> {
    if let Some(binary) = agent.distribution.binary.get(platform) {
        if !binary.cmd.trim().is_empty() {
            return binary_manifest(agent, binary);
        }
    }
    if let Some(npx) = &agent.distribution.npx {
        return package_manifest(agent, npx, "npm install -g");
    }
    if let Some(uvx) = &agent.distribution.uvx {
        return package_manifest(agent, uvx, "uv tool install");
    }
    Err(AgentsError::Message(format!(
        "registry agent '{}' has no {} binary, npx, or uvx distribution",
        agent.id, platform
    )))
}

fn binary_manifest(agent: &RegistryAgent, binary: &BinaryTarget) -> Result<Manifest, AgentsError> {
    let command = command_stem(&binary.cmd);
    if command.is_empty() {
        return Err(AgentsError::Message(format!(
            "registry agent '{}' has an empty binary command",
            agent.id
        )));
    }
    let mut notes = vec![format!(
        "Imported from the ACP registry ({}) as a {} binary. The archive is not downloaded.",
        agent.id, command
    )];
    if !binary.archive.is_empty() {
        notes.push(format!("archive: {}", binary.archive));
    }
    if !binary.sha256.is_empty() {
        notes.push(format!("sha256: {}", binary.sha256));
    }
    if !agent.version.is_empty() {
        notes.push(format!("registry version: {}", agent.version));
    }
    build_manifest(
        agent,
        &command,
        binary.args.clone(),
        &binary.archive,
        env_literals(&binary.env),
        &notes.join(" "),
    )
}

fn package_manifest(
    agent: &RegistryAgent,
    dist: &PackageDist,
    installer: &str,
) -> Result<Manifest, AgentsError> {
    let spec = strip_npm_version(&dist.package);
    let guess = spec.rsplit('/').next().unwrap_or(spec).to_string();
    if guess.is_empty() {
        return Err(AgentsError::Message(format!(
            "registry agent '{}' has an empty package name",
            agent.id
        )));
    }
    let notes = format!(
        "Imported from the ACP registry ({}). The bin name '{}' is guessed from the package name '{}'; edit detect.commands and launch.command if the package's bin differs. Nothing was installed.",
        agent.id, guess, dist.package
    );
    let hint = format!("{installer} {spec}");
    build_manifest(
        agent,
        &guess,
        dist.args.clone(),
        &hint,
        env_literals(&dist.env),
        &notes,
    )
}

fn build_manifest(
    agent: &RegistryAgent,
    command: &str,
    args: Vec<String>,
    install_hint: &str,
    env: BTreeMap<String, EnvValue>,
    notes: &str,
) -> Result<Manifest, AgentsError> {
    let id = sanitize_id(&agent.id)?;
    let mut commands = vec![command.to_string()];
    if id != command && is_command_like(&id) {
        commands.push(id.clone());
    }
    commands.sort();
    commands.dedup();
    let detect_commands = toml_string_array(&commands);
    let launch_args = toml_string_array(&args);
    let hint = install_hint.replace('"', "'");
    let display = agent.name.replace('"', "'");
    let text = format!(
        r#"id = "{id}"
display_name = "{display}"
protocol = "acp"
registry_id = "{registry_id}"
detect.commands = {detect_commands}
detect.version_args = ["--version"]
launch.command = "{command}"
launch.args = {launch_args}
launch.cwd = "project"
status = "stable"
install.hint = "{hint}"
permissions.default = "ask"
enabled = true
notes = "{notes}"
"#,
        registry_id = agent.id.replace('"', ""),
        notes = notes.replace('"', "'"),
    );
    let mut manifest = Manifest::parse(&text, &format!("registry:{}", agent.id))?;
    manifest.launch.env = env;
    Ok(manifest)
}

fn env_literals(env: &BTreeMap<String, String>) -> BTreeMap<String, EnvValue> {
    env.iter()
        .map(|(key, value)| (key.clone(), EnvValue::Literal(value.clone())))
        .collect()
}

fn command_stem(cmd: &str) -> String {
    let name = cmd
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(cmd)
        .trim()
        .trim_start_matches("./");
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".cmd"))
        .or_else(|| name.strip_suffix(".bat"))
        .unwrap_or(name);
    stem.to_string()
}

fn strip_npm_version(package: &str) -> &str {
    if let Some(rest) = package.strip_prefix('@') {
        if let Some(idx) = rest.find('@') {
            return &package[..idx + 1];
        }
        return package;
    }
    package
        .split_once('@')
        .map(|(name, _)| name)
        .unwrap_or(package)
}

fn sanitize_id(id: &str) -> Result<String, AgentsError> {
    let cleaned: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_uppercase() {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect();
    if crate::manifest::AgentId::new(&cleaned).is_ok() {
        Ok(cleaned)
    } else {
        Err(AgentsError::Message(format!(
            "registry id '{id}' is not a usable agent id"
        )))
    }
}

fn is_command_like(id: &str) -> bool {
    crate::manifest::AgentId::new(id).is_ok()
}

fn toml_string_array(values: &[String]) -> String {
    let parts: Vec<String> = values
        .iter()
        .map(|value| format!("\"{}\"", value.replace('"', "")))
        .collect();
    format!("[{}]", parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_binary_beats_nothing_and_keeps_args() {
        let json = r#"
        {"version":"1.0.0","agents":[{
          "id":"goose","name":"goose","version":"1.61.1",
          "distribution":{"binary":{"windows-x86_64":{
            "archive":"https://example.test/goose.zip",
            "cmd":"./goose-package\\goose.exe",
            "args":["acp"],
            "sha256":"abcd"
          }}}
        }]}
        "#;
        let file = parse_registry(json).unwrap();
        let manifest = manifest_from_registry_agent(&file.agents[0], "windows-x86_64").unwrap();
        assert_eq!(manifest.launch.command, "goose");
        assert_eq!(manifest.launch.args, vec!["acp".to_string()]);
        assert!(manifest
            .install
            .hint
            .contains("https://example.test/goose.zip"));
        assert!(manifest.install_command().is_none());
        assert!(manifest.notes.contains("abcd"));
    }

    #[test]
    fn npx_is_used_when_the_platform_has_no_binary() {
        let json = r#"
        {"version":"1.0.0","agents":[{
          "id":"claude-acp","name":"Claude Agent","version":"0.113.0",
          "distribution":{
            "binary":{"linux-x86_64":{"cmd":"./claude-agent-acp","archive":"https://example.test/c.tar.gz"}},
            "npx":{"package":"@agentclientprotocol/claude-agent-acp@0.113.0","args":[]}
          }
        }]}
        "#;
        let file = parse_registry(json).unwrap();
        let manifest = manifest_from_registry_agent(&file.agents[0], "windows-x86_64").unwrap();
        assert_eq!(manifest.id, "claude-acp");
        assert!(manifest
            .detect
            .commands
            .iter()
            .any(|command| command == "claude-agent-acp"));
        assert_eq!(
            manifest.install.hint,
            "npm install -g @agentclientprotocol/claude-agent-acp"
        );
        assert!(manifest.notes.contains("guessed"));
    }
}
