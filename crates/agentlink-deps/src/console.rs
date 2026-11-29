use std::path::Path;

use crate::runner::CommandRequest;

pub const TITLE_PREFIX: &str = "Agent Link - ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleLaunch {
    pub program: String,
    pub args: Vec<String>,
    pub title: String,
    pub yellow_background: bool,
    pub black_text: bool,
    /// Set when `BotConsole.ps1` exists. Its parameter set beyond `-Name` is not in the spec.
    pub uses_botconsole: bool,
    pub inner_command: String,
}

impl ConsoleLaunch {
    pub fn request(&self) -> CommandRequest {
        CommandRequest::new(&self.program)
            .args(self.args.iter().cloned())
            .env("AGENTLINK_CONSOLE_TITLE", &self.title)
            .env("AGENTLINK_CONSOLE_COMMAND", &self.inner_command)
    }
}

/// Build the console command. The PowerShell fallback is the tested path from the spec.
/// When `C:\Tools\BotConsole\BotConsole.ps1` exists it is launched with `-Name "Agent Link"`.
pub fn build_console(
    purpose: &str,
    inner_command: &str,
    botconsole: Option<&Path>,
) -> ConsoleLaunch {
    let title = format!("{TITLE_PREFIX}{purpose}");
    if let Some(script) = botconsole {
        return ConsoleLaunch {
            program: "powershell.exe".to_string(),
            args: vec![
                "-NoProfile".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-File".into(),
                script.display().to_string(),
                "-Name".into(),
                "Agent Link".into(),
            ],
            title,
            yellow_background: false,
            black_text: false,
            uses_botconsole: true,
            inner_command: inner_command.to_string(),
        };
    }
    let script = powershell_fallback(&title, inner_command);
    ConsoleLaunch {
        program: "powershell.exe".to_string(),
        args: vec![
            "-NoProfile".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            script,
        ],
        title,
        yellow_background: true,
        black_text: true,
        uses_botconsole: false,
        inner_command: inner_command.to_string(),
    }
}

pub fn powershell_fallback(title: &str, inner_command: &str) -> String {
    format!(
        "$Host.UI.RawUI.WindowTitle = '{title}'; $Host.UI.RawUI.BackgroundColor = 'Yellow'; $Host.UI.RawUI.ForegroundColor = 'Black'; Clear-Host; {inner}",
        title = escape_ps_single(title),
        inner = inner_command,
    )
}

pub fn cmd_fallback(title: &str, inner_command: &str) -> CommandRequest {
    let quoted = format!("title {title} & color E0 & {inner_command}");
    CommandRequest::new("cmd.exe").args(["/k", &quoted])
}

fn escape_ps_single(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn fallback_is_yellow_black_and_titled() {
        let launch = build_console(
            "Install Gemini CLI",
            "npm install -g @google/gemini-cli",
            None,
        );
        assert_eq!(launch.title, "Agent Link - Install Gemini CLI");
        assert!(launch.yellow_background && launch.black_text);
        let script = launch.args.last().unwrap();
        assert!(script.contains("BackgroundColor = 'Yellow'"), "{script}");
        assert!(script.contains("ForegroundColor = 'Black'"), "{script}");
        assert!(
            script.contains("Agent Link - Install Gemini CLI"),
            "{script}"
        );
        assert!(
            script.contains("npm install -g @google/gemini-cli"),
            "{script}"
        );
        let cmd = cmd_fallback(&launch.title, "opencode pair");
        let joined = cmd.args.join(" ");
        assert!(joined.contains("color E0"), "{joined}");
        assert!(
            joined.contains("Agent Link - Install Gemini CLI"),
            "{joined}"
        );
    }

    #[test]
    fn botconsole_is_used_when_the_script_exists() {
        let launch = build_console(
            "Cloudflare login",
            "cloudflared tunnel login",
            Some(Path::new(r"C:\Tools\BotConsole\BotConsole.ps1")),
        );
        assert!(launch.uses_botconsole);
        assert!(launch.args.iter().any(|arg| arg == "-Name"));
        assert!(launch.args.iter().any(|arg| arg == "Agent Link"));
        assert!(launch.args.iter().any(|arg| arg.contains("BotConsole.ps1")));
        assert_eq!(launch.title, "Agent Link - Cloudflare login");
    }
}
