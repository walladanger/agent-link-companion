//! Yellow-on-black console plans.
//!
//! This crate does not spawn the process. It builds the argv the hub (WP-10)
//! must use so every console is bright yellow, black text, and titled
//! `Agent Link - <purpose>`.
//!
//! `C:\Tools\BotConsole\BotConsole.ps1 -Name "Agent Link"` is selected when that
//! script exists. The script's parameter for the child command is not in the
//! spec and is not invented here; the command is returned beside the argv.

use crate::redact::redact_text;
use std::path::Path;

pub const TITLE_PREFIX: &str = "Agent Link - ";
pub const BOT_CONSOLE_SCRIPT: &str = r"C:\Tools\BotConsole\BotConsole.ps1";
pub const BOT_CONSOLE_NAME: &str = "Agent Link";
/// NSIS/cmd color: E = bright yellow background, 0 = black text.
pub const CMD_COLOR: &str = "E0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsoleLaunch {
    /// Spec invocation. `command` is the work the console should run; how
    /// BotConsole.ps1 accepts it was not verified.
    BotConsole {
        script: &'static str,
        name: &'static str,
        title: String,
        command: String,
        argv: Vec<String>,
    },
    Cmd {
        title: String,
        /// Always `E0`.
        color: &'static str,
        command: String,
        argv: Vec<String>,
    },
}

impl ConsoleLaunch {
    pub fn title(&self) -> &str {
        match self {
            Self::BotConsole { title, .. } | Self::Cmd { title, .. } => title,
        }
    }

    pub fn argv(&self) -> &[String] {
        match self {
            Self::BotConsole { argv, .. } | Self::Cmd { argv, .. } => argv,
        }
    }

    /// A log line with secrets removed. Prefer this over printing `argv`.
    pub fn log_line(&self) -> String {
        let raw = match self {
            Self::BotConsole { title, command, .. } => {
                format!("console bot title={title} command={command}")
            }
            Self::Cmd { title, command, .. } => {
                format!("console cmd title={title} command={command}")
            }
        };
        redact_text(&raw)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConsoleError {
    #[error("console purpose must be 1..=80 of letters, digits, space, or -_.()")]
    Purpose,
    #[error("console command contains a character that can chain or break quoting")]
    Command,
}

pub fn console_title(purpose: &str) -> Result<String, ConsoleError> {
    validate_purpose(purpose)?;
    Ok(format!("{TITLE_PREFIX}{purpose}"))
}

pub fn select_console(
    purpose: &str,
    command: &str,
    bot_console_exists: bool,
) -> Result<ConsoleLaunch, ConsoleError> {
    let title = console_title(purpose)?;
    validate_command(command)?;
    if bot_console_exists {
        Ok(ConsoleLaunch::BotConsole {
            script: BOT_CONSOLE_SCRIPT,
            name: BOT_CONSOLE_NAME,
            title,
            command: command.to_string(),
            argv: vec![
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-File".to_string(),
                BOT_CONSOLE_SCRIPT.to_string(),
                "-Name".to_string(),
                BOT_CONSOLE_NAME.to_string(),
            ],
        })
    } else {
        let script = format!("title {title} & color {CMD_COLOR} & {command}");
        Ok(ConsoleLaunch::Cmd {
            title,
            color: CMD_COLOR,
            command: command.to_string(),
            argv: vec!["cmd.exe".to_string(), "/k".to_string(), script],
        })
    }
}

pub fn powershell_prelude(purpose: &str) -> Result<String, ConsoleError> {
    let title = console_title(purpose)?;
    // Single-quoted title. Purpose validation rejects quotes, so this cannot break out.
    Ok(format!(
        "$Host.UI.RawUI.WindowTitle = '{title}'\n\
         $Host.UI.RawUI.BackgroundColor = 'Yellow'\n\
         $Host.UI.RawUI.ForegroundColor = 'Black'\n\
         Clear-Host\n"
    ))
}

fn validate_purpose(purpose: &str) -> Result<(), ConsoleError> {
    if purpose.is_empty() || purpose.len() > 80 {
        return Err(ConsoleError::Purpose);
    }
    if purpose.chars().all(purpose_char) {
        Ok(())
    } else {
        Err(ConsoleError::Purpose)
    }
}

fn purpose_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | '(' | ')')
}

fn validate_command(command: &str) -> Result<(), ConsoleError> {
    if command.is_empty() || command.len() > 2000 {
        return Err(ConsoleError::Command);
    }
    if command.chars().all(command_char) {
        Ok(())
    } else {
        Err(ConsoleError::Command)
    }
}

fn command_char(c: char) -> bool {
    // `&`, `|`, quotes, and newlines are rejected so a command cannot chain
    // another program. Query strings that need `&` are percent-encoded by the
    // caller before they reach this builder.
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            ' ' | '-' | '_' | '.' | '/' | '\\' | ':' | '?' | '=' | '@' | '%' | '+' | ','
        )
}
pub fn bot_console_script_exists(path: &Path) -> bool {
    path == Path::new(BOT_CONSOLE_SCRIPT) && path.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_fallback_is_yellow_black_and_titled() {
        let plan = select_console(
            "Pair OpenCode",
            "opencode pair --url https://opencode.example.com",
            false,
        )
        .unwrap();
        match plan {
            ConsoleLaunch::Cmd {
                title, color, argv, ..
            } => {
                assert_eq!(title, "Agent Link - Pair OpenCode");
                assert_eq!(color, "E0");
                assert_eq!(argv[0], "cmd.exe");
                assert_eq!(argv[1], "/k");
                assert!(argv[2].contains("title Agent Link - Pair OpenCode"));
                assert!(argv[2].contains("color E0"));
                assert!(argv[2].contains("opencode pair --url https://opencode.example.com"));
            }
            other => panic!("expected cmd plan, got {other:?}"),
        }
    }

    #[test]
    fn powershell_prelude_sets_yellow_and_black() {
        let script = powershell_prelude("Install Gemini CLI").unwrap();
        assert!(script.contains("WindowTitle = 'Agent Link - Install Gemini CLI'"));
        assert!(script.contains("BackgroundColor = 'Yellow'"));
        assert!(script.contains("ForegroundColor = 'Black'"));
    }

    #[test]
    fn bot_console_uses_the_spec_arguments() {
        let plan = select_console(
            "Install Gemini CLI",
            "npm install -g @google/gemini-cli",
            true,
        )
        .unwrap();
        match plan {
            ConsoleLaunch::BotConsole {
                script,
                name,
                argv,
                command,
                title,
            } => {
                assert_eq!(script, BOT_CONSOLE_SCRIPT);
                assert_eq!(name, "Agent Link");
                assert_eq!(title, "Agent Link - Install Gemini CLI");
                assert_eq!(
                    argv,
                    vec![
                        "powershell.exe",
                        "-NoProfile",
                        "-File",
                        BOT_CONSOLE_SCRIPT,
                        "-Name",
                        "Agent Link",
                    ]
                );
                assert_eq!(command, "npm install -g @google/gemini-cli");
            }
            other => panic!("expected bot console, got {other:?}"),
        }
    }

    #[test]
    fn purpose_and_command_injection_are_rejected() {
        assert!(select_console("Pair\nOpenCode", "opencode", false).is_err());
        assert!(select_console("Pair OpenCode", "opencode & calc.exe", false).is_err());
        assert!(select_console("Pair \"quoted\"", "opencode", false).is_err());
        assert!(select_console("Pair OpenCode", "opencode\r\ncalc", false).is_err());
    }

    #[test]
    fn log_line_redacts_a_token_in_the_command() {
        let plan = select_console("Repair", "tool --token alk_test_SECRET123", false).unwrap();
        let line = plan.log_line();
        assert!(!line.contains("SECRET123"));
        assert!(line.contains("[redacted]"));
    }
}
