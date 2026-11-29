use std::path::PathBuf;

/// Logs default to `D:\DEBUGGING LOGS\Agent Link` when that parent folder
/// exists, otherwise the per-user fallback (`%LOCALAPPDATA%\AgentLink\logs`
/// on Windows, `$XDG_DATA_HOME` or `~/.local/share/AgentLink/logs` elsewhere).
pub fn default_log_dir() -> PathBuf {
    let debug_root = PathBuf::from(r"D:\DEBUGGING LOGS");
    if debug_root.is_dir() {
        return debug_root.join("Agent Link");
    }
    user_data_dir().join("logs")
}

/// State directory for replay spill files. Same fallback root as logs, without
/// the log-folder suffix.
pub fn default_state_dir() -> PathBuf {
    let debug_root = PathBuf::from(r"D:\DEBUGGING LOGS");
    if debug_root.is_dir() {
        return debug_root.join("Agent Link").join("state");
    }
    user_data_dir().join("state")
}

fn user_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.is_empty() {
            return PathBuf::from(local).join("AgentLink");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("AgentLink");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("AgentLink");
        }
    }
    PathBuf::from("AgentLink")
}

#[cfg(test)]
mod tests {
    use super::default_log_dir;

    #[test]
    fn default_log_dir_is_nonempty() {
        let dir = default_log_dir();
        assert!(!dir.as_os_str().is_empty());
    }
}
