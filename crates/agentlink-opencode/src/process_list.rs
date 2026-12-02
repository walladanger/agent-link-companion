/// Command lines used to notice a standalone `opencode serve`.
/// The shared service is what `opencode pair` needs; a foreground `serve` is not.
pub trait ProcessList: Send + Sync {
    fn command_lines(&self) -> Vec<String>;
}

#[derive(Debug, Default, Clone)]
pub struct StaticProcesses {
    pub lines: Vec<String>,
}

impl ProcessList for StaticProcesses {
    fn command_lines(&self) -> Vec<String> {
        self.lines.clone()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemProcesses;

impl ProcessList for SystemProcesses {
    fn command_lines(&self) -> Vec<String> {
        system_command_lines()
    }
}

pub fn looks_like_standalone_serve(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    if !lower.contains("opencode") {
        return false;
    }
    lower.split_whitespace().any(|part| {
        let part = part.trim_matches(|c: char| c == '"' || c == '\'');
        part == "serve" || part.ends_with("/serve") || part.ends_with("\\serve")
    })
}

fn system_command_lines() -> Vec<String> {
    #[cfg(windows)]
    {
        windows_command_lines()
    }
    #[cfg(not(windows))]
    {
        linux_command_lines()
    }
}

#[cfg(not(windows))]
fn linux_command_lines() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten().take(4096) {
        if !entry
            .file_name()
            .to_string_lossy()
            .chars()
            .all(|c| c.is_ascii_digit())
        {
            continue;
        }
        let path = entry.path().join("cmdline");
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(&bytes).replace('\0', " ");
        if line.to_ascii_lowercase().contains("opencode") {
            out.push(line);
        }
    }
    out
}

#[cfg(windows)]
fn windows_command_lines() -> Vec<String> {
    // Not verified on a real Windows machine in this environment.
    let mut command = std::process::Command::new("powershell.exe");
    command.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance Win32_Process | Select-Object -ExpandProperty CommandLine",
    ]);
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    match command.output() {
        Ok(output) => String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|line| line.to_ascii_lowercase().contains("opencode"))
            .map(|line| line.trim().to_owned())
            .filter(|line| !line.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_is_standalone_and_service_is_not() {
        assert!(looks_like_standalone_serve(
            r"C:\Users\me\AppData\Local\opencode\opencode.exe serve --hostname 0.0.0.0 --port 4096"
        ));
        assert!(!looks_like_standalone_serve("opencode service status"));
        assert!(!looks_like_standalone_serve(
            "opencode pair --url https://example.com"
        ));
    }
}
