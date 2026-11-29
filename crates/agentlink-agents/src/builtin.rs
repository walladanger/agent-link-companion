//! Built-in manifests for the agents in the spec's adapter table.
//!
//! Launch and install lines were checked on 2026-11-29 against the ACP
//! registry (`https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json`)
//! and the zcode-acp README, except where a note says the spec's own command
//! was kept.

use crate::error::AgentsError;
use crate::manifest::Manifest;

const OPENCODE: &str = r#"
id = "opencode"
display_name = "OpenCode"
protocol = "opencode-http"
registry_id = "opencode"
detect.commands = ["opencode"]
detect.version_args = ["--version"]
launch.command = "opencode"
launch.args = ["acp"]
launch.env = {}
launch.cwd = "project"
status = "stable"
install.hint = "winget install -e --id Anomaly.OpenCode"
permissions.default = "ask"
native_service = true
notes = "Native path is the OpenCode shared HTTP service. launch.args are used only when a hub runtime is started in ACP mode (opencode acp). Service status is owned by the OpenCode package (WP-06)."
"#;

const GEMINI: &str = r#"
id = "gemini"
display_name = "Gemini CLI"
protocol = "acp"
registry_id = "gemini"
detect.commands = ["gemini"]
detect.version_args = ["--version"]
launch.command = "gemini"
launch.args = ["--acp"]
launch.env = {}
launch.cwd = "project"
status = "stable"
install.hint = "npm install -g @google/gemini-cli"
permissions.default = "ask"
notes = "ACP registry gemini 0.71.1 launches @google/gemini-cli with --acp. The older --experimental-acp flag is deprecated."
"#;

const GOOSE: &str = r#"
id = "goose"
display_name = "Goose"
protocol = "acp"
registry_id = "goose"
detect.commands = ["goose"]
detect.version_args = ["--version"]
launch.command = "goose"
launch.args = ["acp"]
launch.env = {}
launch.cwd = "project"
status = "stable"
install.hint = "https://block.github.io/goose/docs/getting-started/installation"
permissions.default = "ask"
notes = "Launch is goose acp. The ACP registry ships a windows-x86_64 zip (goose.exe, args acp) rather than an npm script, so Install shows the docs URL and does not download anything."
"#;

const CLAUDE: &str = r#"
id = "claude"
display_name = "Claude (ACP)"
protocol = "acp"
registry_id = "claude-acp"
detect.commands = ["claude-agent-acp"]
detect.version_args = ["--version"]
launch.command = "claude-agent-acp"
launch.args = []
launch.env = {}
launch.cwd = "project"
status = "stable"
install.hint = "npm install -g @agentclientprotocol/claude-agent-acp"
permissions.default = "ask"
notes = "npm package @agentclientprotocol/claude-agent-acp provides the claude-agent-acp bin. Registry id is claude-acp. On 2026-11-29 the registry had no windows-x86_64 binary for this agent, so Windows uses npm."
"#;

const CODEX: &str = r#"
id = "codex"
display_name = "Codex"
protocol = "acp"
registry_id = "codex-acp"
detect.commands = ["codex-acp"]
detect.version_args = ["--version"]
launch.command = "codex-acp"
launch.args = []
launch.env = {}
launch.cwd = "project"
status = "stable"
install.hint = "npm install -g @agentclientprotocol/codex-acp"
permissions.default = "ask"
notes = "npm package @agentclientprotocol/codex-acp. The bin is the ACP server; it takes no extra --acp flag."
"#;

const ZCODE: &str = r#"
id = "zcode"
display_name = "Zcode"
protocol = "acp"
detect.commands = ["zcode-acp-server", "zcode-acp", "zcode"]
detect.version_args = ["--version"]
launch.command = "zcode-acp-server"
launch.args = []
launch.fallback_command = "zcode-acp"
launch.fallback_args = ["server"]
launch.env = {}
launch.cwd = "project"
status = "experimental"
install.hint = "npm install -g zcode-acp-server"
permissions.default = "ask"
notes = "Community bridge zcode-acp-server drives zcode app-server --stdio. Editors launch zcode-acp-server; the zcode-acp CLI serves ACP via `zcode-acp server`. Windows bundle (verified in the zcode-acp README): %LOCALAPPDATA%\\Programs\\ZCode\\resources\\glm\\zcode.cjs. Experimental. The spec table names the bin zcode-acp; the current README says editors must launch zcode-acp-server, because bare zcode-acp starts the terminal UI."
"#;

pub fn builtin_manifests() -> Result<Vec<Manifest>, AgentsError> {
    [OPENCODE, GEMINI, GOOSE, CLAUDE, CODEX, ZCODE]
        .into_iter()
        .map(|text| Manifest::parse(text, "builtin"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::builtin_manifests;
    use crate::manifest::{Maturity, Protocol};

    #[test]
    fn builtins_cover_the_six_named_agents() {
        let manifests = builtin_manifests().unwrap();
        let ids: Vec<_> = manifests.iter().map(|m| m.id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["opencode", "gemini", "goose", "claude", "codex", "zcode"]
        );
        let claude = manifests.iter().find(|m| m.id == "claude").unwrap();
        assert_eq!(claude.launch.command, "claude-agent-acp");
        let codex = manifests.iter().find(|m| m.id == "codex").unwrap();
        assert_eq!(codex.detect.commands, vec!["codex-acp".to_string()]);
        let opencode = manifests.iter().find(|m| m.id == "opencode").unwrap();
        assert_eq!(opencode.protocol, Protocol::OpenCodeHttp);
        assert!(opencode.native_service);
        assert_eq!(opencode.launch.args, vec!["acp".to_string()]);
        let zcode = manifests.iter().find(|m| m.id == "zcode").unwrap();
        assert_eq!(zcode.maturity, Maturity::Experimental);
        assert_eq!(zcode.launch.command, "zcode-acp-server");
    }
}
