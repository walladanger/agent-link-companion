use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use crate::error::OpenCodeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupReceipt {
    pub directory: PathBuf,
    pub source: PathBuf,
    pub absent: bool,
}

/// Called before any OpenCode config change. WP-10 owns the shared backup service;
/// [`FolderBackup`] is the stand-in that already follows the house-rule folder.
pub trait ConfigBackup: Send + Sync {
    fn backup_file(&self, path: &Path, reason: &str) -> Result<BackupReceipt, OpenCodeError>;
}

#[derive(Default)]
pub struct RecordingBackup {
    pub calls: Mutex<Vec<(PathBuf, String)>>,
}

impl RecordingBackup {
    pub fn calls(&self) -> Vec<(PathBuf, String)> {
        self.calls.lock().expect("backup").clone()
    }
}

impl ConfigBackup for RecordingBackup {
    fn backup_file(&self, path: &Path, reason: &str) -> Result<BackupReceipt, OpenCodeError> {
        self.calls
            .lock()
            .expect("backup")
            .push((path.to_path_buf(), reason.to_owned()));
        Ok(BackupReceipt {
            directory: PathBuf::from("recorded"),
            source: path.to_path_buf(),
            absent: !path.is_file(),
        })
    }
}

/// Copies `path` into `<root>\<yyyy-MM-dd_HHmmss>\` with a `manifest.json`.
pub struct FolderBackup {
    pub root: PathBuf,
}

impl FolderBackup {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
}

impl ConfigBackup for FolderBackup {
    fn backup_file(&self, path: &Path, reason: &str) -> Result<BackupReceipt, OpenCodeError> {
        let stamp = chrono::Utc::now().format("%Y-%m-%d_%H%M%S").to_string();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let directory = self.root.join(format!("{stamp}_{nanos}"));
        fs::create_dir_all(&directory).map_err(|err| OpenCodeError::Backup(err.to_string()))?;
        let absent = !path.is_file();
        let mut manifest = serde_json::json!({
            "source": path.display().to_string(),
            "reason": reason,
            "absent": absent,
        });
        if !absent {
            let bytes = fs::read(path).map_err(|err| OpenCodeError::Backup(err.to_string()))?;
            let hash = hex_encode(&Sha256::digest(&bytes));
            let name = path
                .file_name()
                .map(|name| name.to_os_string())
                .unwrap_or_else(|| "config".into());
            let dest = directory.join(name);
            fs::write(&dest, &bytes).map_err(|err| OpenCodeError::Backup(err.to_string()))?;
            manifest["sha256"] = serde_json::json!(hash);
            manifest["copiedTo"] = serde_json::json!(dest.display().to_string());
        }
        fs::write(
            directory.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest)
                .map_err(|err| OpenCodeError::Backup(err.to_string()))?,
        )
        .map_err(|err| OpenCodeError::Backup(err.to_string()))?;
        Ok(BackupReceipt {
            directory,
            source: path.to_path_buf(),
            absent,
        })
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}
