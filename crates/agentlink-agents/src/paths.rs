//! House-rule paths from the spec.
//!
//! Logs: `D:\DEBUGGING LOGS\Agent Link` when `D:\DEBUGGING LOGS` exists,
//! otherwise `%LOCALAPPDATA%\AgentLink\logs`.
//! Backups: `D:\DEBUGGING LOGS\_Backups and Restore Points\Config Backups\Agent Link`
//! or `%LOCALAPPDATA%\AgentLink\backups`.
//! Manifests: `%APPDATA%\AgentLink\agents`.
//!
//! WP-01 owns the hub's canonical resolver. These rules match the spec so
//! either side can be used until they are unified.

use std::path::{Path, PathBuf};

use crate::error::AgentsError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathContext {
    pub app_data: PathBuf,
    pub local_app_data: PathBuf,
    pub user_profile: PathBuf,
    pub program_files: Option<PathBuf>,
    /// The folder the spec calls `D:\DEBUGGING LOGS`, when it exists.
    pub debugging_logs_root: Option<PathBuf>,
}

impl PathContext {
    /// Resolve paths from the process environment.
    ///
    /// `AGENTLINK_APPDATA`, `AGENTLINK_LOCALAPPDATA`, `AGENTLINK_USERPROFILE`,
    /// and `AGENTLINK_DEBUGGING_LOGS` override the Windows variables so tests
    /// and a future hub config can point elsewhere. On Windows the standard
    /// variables are `APPDATA`, `LOCALAPPDATA`, and `USERPROFILE`.
    pub fn from_env() -> Result<Self, AgentsError> {
        let app_data = env_path(&["AGENTLINK_APPDATA", "APPDATA"])?;
        let local_app_data = env_path(&["AGENTLINK_LOCALAPPDATA", "LOCALAPPDATA"])?;
        let user_profile = env_path(&["AGENTLINK_USERPROFILE", "USERPROFILE", "HOME"])?;
        let program_files = std::env::var_os("ProgramFiles").map(PathBuf::from);
        let debugging_logs_root = debugging_logs_root_from_env();
        Ok(Self {
            app_data,
            local_app_data,
            user_profile,
            program_files,
            debugging_logs_root,
        })
    }

    pub fn agents_dir(&self) -> PathBuf {
        self.app_data.join("AgentLink").join("agents")
    }

    pub fn log_dir(&self) -> PathBuf {
        match &self.debugging_logs_root {
            Some(root) => root.join("Agent Link"),
            None => self.local_app_data.join("AgentLink").join("logs"),
        }
    }

    pub fn backup_dir(&self) -> PathBuf {
        match &self.debugging_logs_root {
            Some(root) => root
                .join("_Backups and Restore Points")
                .join("Config Backups")
                .join("Agent Link"),
            None => self.local_app_data.join("AgentLink").join("backups"),
        }
    }

    pub fn npm_global_dir(&self) -> PathBuf {
        self.app_data.join("npm")
    }

    pub fn local_programs_dir(&self) -> PathBuf {
        self.local_app_data.join("Programs")
    }

    pub fn scoop_shims_dir(&self) -> PathBuf {
        self.user_profile.join("scoop").join("shims")
    }

    /// ZCode CLI bundle locations.
    ///
    /// `%LOCALAPPDATA%\Programs\ZCode\resources\glm\zcode.cjs` is the path
    /// documented by zcode-acp. The Program Files candidates are extra
    /// best-effort lookups and were not in that README.
    pub fn zcode_bundle_candidates(&self) -> Vec<PathBuf> {
        let mut paths = vec![
            self.local_app_data
                .join("Programs")
                .join("ZCode")
                .join("resources")
                .join("glm")
                .join("zcode.cjs"),
            self.local_app_data
                .join("ZCode")
                .join("resources")
                .join("glm")
                .join("zcode.cjs"),
        ];
        if let Some(program_files) = &self.program_files {
            paths.push(
                program_files
                    .join("ZCode")
                    .join("resources")
                    .join("glm")
                    .join("zcode.cjs"),
            );
        }
        paths
    }
}

fn env_path(keys: &[&str]) -> Result<PathBuf, AgentsError> {
    for key in keys {
        if let Some(value) = std::env::var_os(key) {
            if !value.is_empty() {
                return Ok(PathBuf::from(value));
            }
        }
    }
    Err(AgentsError::Message(format!(
        "none of these environment variables are set: {}",
        keys.join(", ")
    )))
}

fn debugging_logs_root_from_env() -> Option<PathBuf> {
    if let Some(value) = std::env::var_os("AGENTLINK_DEBUGGING_LOGS") {
        let path = PathBuf::from(value);
        if path.is_dir() {
            return Some(path);
        }
    }
    let windows_default = Path::new(r"D:\DEBUGGING LOGS");
    if windows_default.is_dir() {
        return Some(windows_default.to_path_buf());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::PathContext;

    fn ctx(root: Option<&std::path::Path>) -> PathContext {
        PathContext {
            app_data: std::path::PathBuf::from("/appdata"),
            local_app_data: std::path::PathBuf::from("/local"),
            user_profile: std::path::PathBuf::from("/home/user"),
            program_files: None,
            debugging_logs_root: root.map(|p| p.to_path_buf()),
        }
    }

    #[test]
    fn agents_dir_is_under_appdata() {
        let dir = ctx(None).agents_dir();
        assert_eq!(dir, std::path::PathBuf::from("/appdata/AgentLink/agents"));
    }

    #[test]
    fn logs_fall_back_when_the_debugging_drive_is_missing() {
        let dir = ctx(None).log_dir();
        assert_eq!(dir, std::path::PathBuf::from("/local/AgentLink/logs"));
    }

    #[test]
    fn logs_and_backups_use_the_house_rule_root_when_it_exists() {
        let root = std::path::Path::new(r"D:\DEBUGGING LOGS");
        let ctx = ctx(Some(root));
        assert_eq!(ctx.log_dir().file_name().unwrap(), "Agent Link");
        assert!(ctx.log_dir().starts_with(root));
        let backup = ctx.backup_dir();
        let names: Vec<_> = backup
            .components()
            .map(|component| component.as_os_str().to_string_lossy().into_owned())
            .collect();
        assert!(names
            .iter()
            .any(|name| name == "_Backups and Restore Points"));
        assert!(names.iter().any(|name| name == "Config Backups"));
        assert_eq!(names.last().map(String::as_str), Some("Agent Link"));
        assert!(backup.starts_with(root));
    }
}
