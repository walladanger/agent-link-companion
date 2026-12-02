//! Path resolver.
//!
//! Logs default to `D:\DEBUGGING LOGS\Agent Link` when `D:\DEBUGGING LOGS`
//! exists, and backups to the matching Config Backups folder. Otherwise both
//! fall back under `%LOCALAPPDATA%\AgentLink`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::endpoint::AdminEndpoint;
use crate::error::Error;

/// Roots the resolver combines. Tests pass these in directly.
#[derive(Debug, Clone)]
pub struct PathRoots {
    pub app_data: PathBuf,
    pub local_app_data: PathBuf,
    /// `D:\DEBUGGING LOGS` when that directory exists.
    pub debug_logs_root: Option<PathBuf>,
}

/// Concrete files and directories for one hub process.
#[derive(Debug, Clone)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub config_file: PathBuf,
    pub agents_dir: PathBuf,
    pub state_dir: PathBuf,
    pub state_db: PathBuf,
    pub log_dir: PathBuf,
    pub runtime_log_dir: PathBuf,
    pub backup_dir: PathBuf,
    pub lock_file: PathBuf,
    pub endpoint_file: PathBuf,
    pub endpoint: AdminEndpoint,
}

impl Paths {
    /// Resolve from the process environment and the OS defaults.
    pub fn resolve() -> Result<Self, Error> {
        let roots = PathRoots::from_env()?;
        let endpoint = AdminEndpoint::from_roots(&roots)?;
        Ok(Self::resolve_with(roots, endpoint))
    }

    pub fn resolve_with(roots: PathRoots, endpoint: AdminEndpoint) -> Self {
        let config_dir = roots.app_data.join("AgentLink");
        let state_dir = roots.local_app_data.join("AgentLink");
        let (log_dir, backup_dir) = if let Some(root) = &roots.debug_logs_root {
            (
                root.join("Agent Link"),
                root.join("_Backups and Restore Points")
                    .join("Config Backups")
                    .join("Agent Link"),
            )
        } else {
            (state_dir.join("logs"), state_dir.join("backups"))
        };
        let runtime_log_dir = log_dir.join("runtimes");
        Self {
            config_file: config_dir.join("config.toml"),
            agents_dir: config_dir.join("agents"),
            config_dir,
            state_db: state_dir.join("hub.db"),
            log_dir,
            runtime_log_dir,
            backup_dir,
            lock_file: state_dir.join("hub.lock"),
            endpoint_file: state_dir.join("admin.endpoint"),
            state_dir,
            endpoint,
        }
    }

    pub fn ensure(&self) -> Result<(), Error> {
        for dir in [
            &self.config_dir,
            &self.agents_dir,
            &self.state_dir,
            &self.log_dir,
            &self.runtime_log_dir,
            &self.backup_dir,
        ] {
            fs::create_dir_all(dir)?;
            restrict_dir(dir)?;
        }
        Ok(())
    }

    /// Log directory after `logging.folder`. Empty means the house-rule default.
    pub fn effective_log_dir(&self, configured: &str) -> PathBuf {
        if configured.is_empty() {
            self.log_dir.clone()
        } else {
            PathBuf::from(configured)
        }
    }

    /// Backup directory after `backups.folder`. Empty means the house-rule default.
    pub fn effective_backup_dir(&self, configured: &str) -> PathBuf {
        if configured.is_empty() {
            self.backup_dir.clone()
        } else {
            PathBuf::from(configured)
        }
    }
}

impl PathRoots {
    pub fn from_env() -> Result<Self, Error> {
        let app_data = env_dir("AGENTLINK_APPDATA")
            .or_else(system_app_data)
            .ok_or_else(|| Error::message("could not locate %APPDATA%"))?;
        let local_app_data = env_dir("AGENTLINK_LOCALAPPDATA")
            .or_else(system_local_app_data)
            .ok_or_else(|| Error::message("could not locate %LOCALAPPDATA%"))?;
        Ok(Self {
            app_data,
            local_app_data,
            debug_logs_root: debug_logs_root(),
        })
    }
}

fn env_dir(name: &str) -> Option<PathBuf> {
    let value = std::env::var(name).ok()?;
    if value.is_empty() {
        None
    } else {
        Some(PathBuf::from(value))
    }
}

#[cfg(windows)]
fn system_app_data() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(PathBuf::from)
}

#[cfg(not(windows))]
fn system_app_data() -> Option<PathBuf> {
    dirs_config()
}

#[cfg(windows)]
fn system_local_app_data() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(PathBuf::from)
}

#[cfg(not(windows))]
fn system_local_app_data() -> Option<PathBuf> {
    dirs_data()
}

#[cfg(not(windows))]
fn dirs_config() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(xdg));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
}

#[cfg(not(windows))]
fn dirs_data() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return Some(PathBuf::from(xdg));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share"))
}

/// `D:\DEBUGGING LOGS` on Windows, or `AGENTLINK_DEBUG_LOGS_ROOT` when that
/// directory exists. A missing directory selects the local fallback.
pub fn debug_logs_root() -> Option<PathBuf> {
    if let Some(over) = env_dir("AGENTLINK_DEBUG_LOGS_ROOT") {
        return over.is_dir().then_some(over);
    }
    windows_debug_logs_root()
}

#[cfg(windows)]
fn windows_debug_logs_root() -> Option<PathBuf> {
    let path = PathBuf::from(r"D:\DEBUGGING LOGS");
    path.is_dir().then_some(path)
}

#[cfg(not(windows))]
fn windows_debug_logs_root() -> Option<PathBuf> {
    None
}

pub fn computer_name() -> String {
    hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

fn restrict_dir(path: &Path) -> Result<(), Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn house_rule_paths_when_debug_root_exists() {
        let app = PathBuf::from("roaming");
        let local = PathBuf::from("local");
        let root = PathBuf::from("debug-logs");
        let paths = Paths::resolve_with(
            PathRoots {
                app_data: app.clone(),
                local_app_data: local,
                debug_logs_root: Some(root.clone()),
            },
            AdminEndpoint::for_test(Path::new("ignored")),
        );
        assert_eq!(paths.log_dir, root.join("Agent Link"));
        assert_eq!(
            paths.runtime_log_dir,
            root.join("Agent Link").join("runtimes")
        );
        assert_eq!(
            paths.backup_dir,
            root.join("_Backups and Restore Points")
                .join("Config Backups")
                .join("Agent Link")
        );
        assert_eq!(paths.config_file, app.join("AgentLink").join("config.toml"));
    }

    #[test]
    fn fallback_paths_when_d_drive_is_missing() {
        let paths = Paths::resolve_with(
            PathRoots {
                app_data: PathBuf::from("/tmp/app"),
                local_app_data: PathBuf::from("/tmp/local"),
                debug_logs_root: None,
            },
            AdminEndpoint::for_test(Path::new("/tmp/local/agentlink.sock")),
        );
        assert_eq!(paths.log_dir, PathBuf::from("/tmp/local/AgentLink/logs"));
        assert_eq!(
            paths.backup_dir,
            PathBuf::from("/tmp/local/AgentLink/backups")
        );
        assert_eq!(paths.state_db, PathBuf::from("/tmp/local/AgentLink/hub.db"));
        assert!(paths.effective_log_dir("").ends_with("logs"));
        assert_eq!(
            paths.effective_log_dir("E:\\logs"),
            PathBuf::from("E:\\logs")
        );
    }
}
