use std::path::{Path, PathBuf};

use crate::error::DepsError;
use crate::host::{Clock, Fs, HostPaths, UtcStamp};
use crate::redact::redact;

/// Logs live under `D:\DEBUGGING LOGS\Agent Link` when that drive marker exists.
pub fn resolve_log_dir(paths: &HostPaths, fs: &dyn Fs) -> PathBuf {
    if fs.exists(&paths.debug_logs_root) {
        paths.debug_logs_root.join("Agent Link")
    } else {
        paths.local_app_data.join("AgentLink").join("logs")
    }
}

/// Backups live next to the house-rule debugging folder when `D:\DEBUGGING LOGS` exists.
pub fn resolve_backup_root(paths: &HostPaths, fs: &dyn Fs) -> PathBuf {
    if fs.exists(&paths.debug_logs_root) {
        paths
            .debug_logs_root
            .join("_Backups and Restore Points")
            .join("Config Backups")
            .join("Agent Link")
    } else {
        paths.local_app_data.join("AgentLink").join("backups")
    }
}

pub fn append_log(
    fs: &dyn Fs,
    paths: &HostPaths,
    clock: &dyn Clock,
    channel: &str,
    message: &str,
) -> Result<(), DepsError> {
    let dir = resolve_log_dir(paths, fs);
    fs.create_dir_all(&dir)?;
    let stamp = clock.now_utc();
    let file = dir.join(format!(
        "{channel}-{:04}-{:02}-{:02}.jsonl",
        stamp.year, stamp.month, stamp.day
    ));
    let mut existing = if fs.exists(&file) {
        fs.read_string(&file)?
    } else {
        String::new()
    };
    let line = serde_json::json!({
        "time": stamp.format_rfc3339(),
        "message": redact(message),
    });
    existing.push_str(&line.to_string());
    existing.push('\n');
    fs.write_string(&file, &existing)
}

pub fn backup_folder(root: &Path, stamp: UtcStamp, slug: &str) -> PathBuf {
    let safe: String = slug
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    root.join(stamp.format_compact()).join(safe)
}
