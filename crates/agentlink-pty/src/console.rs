//! Yellow console plans. Nothing is spawned until a [`ConsoleLauncher`] is asked.
//!
//! House rule: bright yellow background, black text, title `Agent Link - <purpose>`.
//! When `C:\Tools\BotConsole\BotConsole.ps1` exists it is invoked with `-Name`.
//! Parameters beyond `-Name` are not documented in the spec, so the plan also
//! sets the title and colors itself. The cmd fallback matches the spec
//! (`color E0` is bright yellow on black).

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::env::Environment;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleColor {
    Black,
    Yellow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsolePlan {
    pub title: String,
    pub background: ConsoleColor,
    pub foreground: ConsoleColor,
    /// The command a person is about to run, shown before the window opens.
    pub command: String,
    pub program: String,
    pub args: Vec<String>,
    pub uses_bot_console: bool,
}

pub fn plan(
    purpose: &str,
    command: &str,
    bot_console: Option<&PathBuf>,
    note: Option<&str>,
) -> ConsolePlan {
    let title = format!("Agent Link - {purpose}");
    let body = match note {
        Some(note) => format!("echo {note} & {command}"),
        None => command.to_string(),
    };
    if let Some(script) = bot_console {
        let ps = powershell_body(&title, script, command, note);
        ConsolePlan {
            title,
            background: ConsoleColor::Yellow,
            foreground: ConsoleColor::Black,
            command: command.to_string(),
            program: "powershell.exe".into(),
            args: vec![
                "-NoProfile".into(),
                "-ExecutionPolicy".into(),
                "Bypass".into(),
                "-Command".into(),
                ps,
            ],
            uses_bot_console: true,
        }
    } else {
        ConsolePlan {
            title: title.clone(),
            background: ConsoleColor::Yellow,
            foreground: ConsoleColor::Black,
            command: command.to_string(),
            program: "cmd.exe".into(),
            args: vec!["/k".into(), format!("title {title} & color E0 & {body}")],
            uses_bot_console: false,
        }
    }
}

fn powershell_body(title: &str, script: &Path, command: &str, note: Option<&str>) -> String {
    let title_ps = ps_single(title);
    let script_ps = ps_single(&script.display().to_string());
    let note_line = match note {
        Some(note) => format!("Write-Output {}\n", ps_single(note)),
        None => String::new(),
    };
    // The user command is a fixed string from the README or a manifest hint.
    // It is not passed through Invoke-Expression; it is the next statement.
    format!(
        "$Host.UI.RawUI.WindowTitle = {title_ps}\n\
         $Host.UI.RawUI.BackgroundColor = 'Yellow'\n\
         $Host.UI.RawUI.ForegroundColor = 'Black'\n\
         Clear-Host\n\
         & {script_ps} -Name {title_ps}\n\
         {note_line}{command}\n"
    )
}

fn ps_single(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

pub trait ConsoleLauncher: Send + Sync {
    fn open(&self, plan: &ConsolePlan) -> std::io::Result<()>;
}

/// Records plans. Does not start a process. Tests and headless runs use this.
#[derive(Debug, Default)]
pub struct RecordingLauncher {
    pub opened: Mutex<Vec<ConsolePlan>>,
}

impl ConsoleLauncher for RecordingLauncher {
    fn open(&self, plan: &ConsolePlan) -> std::io::Result<()> {
        self.opened.lock().expect("console lock").push(plan.clone());
        Ok(())
    }
}

impl RecordingLauncher {
    pub fn plans(&self) -> Vec<ConsolePlan> {
        self.opened.lock().expect("console lock").clone()
    }
}

/// Start the planned console. Windows only; the Linux build has no conhost.
#[cfg(windows)]
pub fn spawn_visible_console(plan: &ConsolePlan) -> std::io::Result<std::process::Child> {
    std::process::Command::new(&plan.program)
        .args(&plan.args)
        .spawn()
}

pub fn bot_console_from(env: &dyn Environment) -> Option<PathBuf> {
    env.bot_console_script()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_fallback_is_yellow_black_and_titled() {
        let plan = plan(
            "Install Zcode bridge",
            "npm install -g zcode-acp-server",
            None,
            None,
        );
        assert_eq!(plan.background, ConsoleColor::Yellow);
        assert_eq!(plan.foreground, ConsoleColor::Black);
        assert_eq!(plan.title, "Agent Link - Install Zcode bridge");
        assert_eq!(plan.program, "cmd.exe");
        let joined = plan.args.join(" ");
        assert!(joined.contains("color E0"));
        assert!(joined.contains("title Agent Link - Install Zcode bridge"));
        assert!(joined.contains("npm install -g zcode-acp-server"));
        assert!(!plan.uses_bot_console);
    }

    #[test]
    fn bot_console_is_used_when_the_script_exists() {
        let script = PathBuf::from(r"C:\Tools\BotConsole\BotConsole.ps1");
        let plan = plan(
            "Zcode login",
            "zcode-acp setup --provider zai",
            Some(&script),
            None,
        );
        assert!(plan.uses_bot_console);
        assert_eq!(plan.program, "powershell.exe");
        let body = plan.args.last().unwrap();
        assert!(body.contains("BackgroundColor = 'Yellow'"));
        assert!(body.contains("ForegroundColor = 'Black'"));
        assert!(body.contains("BotConsole.ps1"));
        assert!(body.contains("-Name"));
        assert!(body.contains("Agent Link - Zcode login"));
        assert!(body.contains("zcode-acp setup --provider zai"));
    }

    #[test]
    fn recording_launcher_does_not_imply_a_process() {
        let launcher = RecordingLauncher::default();
        assert!(launcher.plans().is_empty());
        let plan = plan(
            "Install Zcode bridge",
            "npm install -g zcode-acp-server",
            None,
            None,
        );
        launcher.open(&plan).unwrap();
        assert_eq!(launcher.plans().len(), 1);
    }
}
