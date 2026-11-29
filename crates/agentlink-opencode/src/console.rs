use std::path::Path;

/// House rule: a console opened for a person uses a yellow background, black text,
/// and a title `Agent Link - <purpose>`.
///
/// `opencode pair` itself is not launched this way. The hub captures its stdout so
/// the one-time code can be parsed and is not printed in a window. This helper is
/// for commands a person is meant to watch (install, login).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleCommand {
    pub title: String,
    pub background: &'static str,
    pub foreground: &'static str,
    pub command_line: String,
}

const BOT_CONSOLE: &str = r"C:\Tools\BotConsole\BotConsole.ps1";

pub fn yellow_console(purpose: &str, inner: &str) -> ConsoleCommand {
    let title = format!("Agent Link - {purpose}");
    let command_line = format!(r#"cmd.exe /k "title {title} & color E0 & {inner}""#);
    ConsoleCommand {
        title,
        background: "yellow",
        foreground: "black",
        command_line,
    }
}

/// Uses BotConsole.ps1 when that script exists, otherwise the cmd color fallback.
pub fn preferred_console(purpose: &str, inner: &str) -> ConsoleCommand {
    let title = format!("Agent Link - {purpose}");
    if Path::new(BOT_CONSOLE).is_file() {
        ConsoleCommand {
            title,
            background: "yellow",
            foreground: "black",
            command_line: format!(
                "powershell.exe -NoProfile -File \"{BOT_CONSOLE}\" -Name \"Agent Link\" -Command \"{inner}\""
            ),
        }
    } else {
        yellow_console(purpose, inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmd_fallback_is_yellow_black_and_named() {
        let command = yellow_console(
            "Pair OpenCode",
            "opencode pair --url https://opencode.example.com",
        );
        assert_eq!(command.background, "yellow");
        assert_eq!(command.foreground, "black");
        assert!(command
            .command_line
            .contains("title Agent Link - Pair OpenCode"));
        assert!(command.command_line.contains("color E0"));
        assert!(command
            .command_line
            .contains("opencode pair --url https://opencode.example.com"));
    }
}
