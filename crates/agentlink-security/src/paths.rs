//! House-rule log and backup locations.
//!
//! The D: drive path is used only when a probe says `D:\DEBUGGING LOGS` exists.
//! Other machines, and this Linux test environment, get `%LOCALAPPDATA%\AgentLink\...`.
//! WP-01 should call this instead of copying the rule.

use std::path::{Path, PathBuf};

pub const DEBUGGING_LOGS_ROOT: &str = r"D:\DEBUGGING LOGS";
pub const LOG_DIR_NAME: &str = "Agent Link";
pub const BACKUP_DIR_RELATIVE: &str = r"_Backups and Restore Points\Config Backups\Agent Link";
pub const FALLBACK_LOGS_RELATIVE: &str = r"AgentLink\logs";
pub const FALLBACK_BACKUPS_RELATIVE: &str = r"AgentLink\backups";

pub trait HousePaths {
    fn debugging_logs_root_exists(&self) -> bool;
    fn local_app_data(&self) -> &Path;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPaths {
    pub logs: PathBuf,
    pub backups: PathBuf,
    pub using_house_drive: bool,
}

pub fn resolve_paths(probe: &impl HousePaths) -> ResolvedPaths {
    if probe.debugging_logs_root_exists() {
        let root = PathBuf::from(DEBUGGING_LOGS_ROOT);
        ResolvedPaths {
            logs: join_house(&root, LOG_DIR_NAME),
            backups: join_house(&root, BACKUP_DIR_RELATIVE),
            using_house_drive: true,
        }
    } else {
        let base = probe.local_app_data();
        ResolvedPaths {
            logs: join_house(base, FALLBACK_LOGS_RELATIVE),
            backups: join_house(base, FALLBACK_BACKUPS_RELATIVE),
            using_house_drive: false,
        }
    }
}

/// Join without letting the host separator rewrite a Windows path while this
/// crate is tested on Linux. A base that already uses `\` keeps `\`.
fn join_house(base: &Path, child: &str) -> PathBuf {
    let base_str = base.to_string_lossy();
    if base_str.contains('\\') {
        let child = child.replace('/', "\\");
        let base_str = base_str.trim_end_matches('\\');
        PathBuf::from(format!("{base_str}\\{child}"))
    } else {
        let mut path = base.to_path_buf();
        for part in child.split(['\\', '/']) {
            if !part.is_empty() {
                path.push(part);
            }
        }
        path
    }
}

/// Timestamp folder the backup service adds under the backups root.
/// The hub formats local time; this crate only checks the shape.
pub fn backup_slot(backups_root: &Path, stamp: &str) -> Result<PathBuf, &'static str> {
    if !valid_backup_stamp(stamp) {
        return Err("backup stamp must be yyyy-MM-dd_HHmmss");
    }
    Ok(backups_root.join(stamp))
}

pub fn valid_backup_stamp(stamp: &str) -> bool {
    let bytes = stamp.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    let ok_digit = |i: usize| bytes[i].is_ascii_digit();
    ok_digit(0)
        && ok_digit(1)
        && ok_digit(2)
        && ok_digit(3)
        && bytes[4] == b'-'
        && ok_digit(5)
        && ok_digit(6)
        && bytes[7] == b'-'
        && ok_digit(8)
        && ok_digit(9)
        && bytes[10] == b'_'
        && ok_digit(11)
        && ok_digit(12)
        && ok_digit(13)
        && ok_digit(14)
        && ok_digit(15)
        && ok_digit(16)
}

/// Probe that asks the real filesystem. On Linux the D: path is absent, so
/// resolution falls back. That is the intended non-Windows behaviour.
#[derive(Debug, Clone)]
pub struct FilesystemHouseProbe {
    pub local_app_data: PathBuf,
}

impl HousePaths for FilesystemHouseProbe {
    fn debugging_logs_root_exists(&self) -> bool {
        Path::new(DEBUGGING_LOGS_ROOT).is_dir()
    }

    fn local_app_data(&self) -> &Path {
        &self.local_app_data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        present: bool,
        local: PathBuf,
    }

    impl HousePaths for Fake {
        fn debugging_logs_root_exists(&self) -> bool {
            self.present
        }
        fn local_app_data(&self) -> &Path {
            &self.local
        }
    }

    #[test]
    fn house_drive_when_the_probe_says_it_exists() {
        let probe = Fake {
            present: true,
            local: PathBuf::from(r"C:\Users\ada\AppData\Local"),
        };
        let paths = resolve_paths(&probe);
        assert!(paths.using_house_drive);
        assert_eq!(paths.logs, PathBuf::from(r"D:\DEBUGGING LOGS\Agent Link"));
        assert_eq!(
            paths.backups,
            PathBuf::from(
                r"D:\DEBUGGING LOGS\_Backups and Restore Points\Config Backups\Agent Link"
            )
        );
    }

    #[test]
    fn fallback_when_the_drive_is_missing() {
        let probe = Fake {
            present: false,
            local: PathBuf::from(r"C:\Users\ada\AppData\Local"),
        };
        let paths = resolve_paths(&probe);
        assert!(!paths.using_house_drive);
        assert_eq!(
            paths.logs,
            PathBuf::from(r"C:\Users\ada\AppData\Local\AgentLink\logs")
        );
        assert_eq!(
            paths.backups,
            PathBuf::from(r"C:\Users\ada\AppData\Local\AgentLink\backups")
        );
    }

    #[test]
    fn backup_stamp_shape() {
        let root = PathBuf::from(
            r"D:\DEBUGGING LOGS\_Backups and Restore Points\Config Backups\Agent Link",
        );
        let slot = backup_slot(&root, "2026-11-29_194500").unwrap();
        assert!(slot.ends_with("2026-11-29_194500"));
        assert!(backup_slot(&root, "2026-11-29").is_err());
        assert!(backup_slot(&root, "../escape_000000").is_err());
    }
}
