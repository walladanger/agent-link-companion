//! Copy a file before it is changed.
//!
//! Each backup is a directory named `yyyy-MM-dd_HHmmss` containing the file
//! and `manifest.json` (source path, sha256, reason). The newest
//! `keep_last` directories are kept.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Local;
use sha2::{Digest, Sha256};

use crate::error::Error;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    pub directory: PathBuf,
    pub copy: PathBuf,
    pub manifest: PathBuf,
}

pub fn backup_file(
    source: &Path,
    backup_root: &Path,
    reason: &str,
    keep_last: u32,
) -> Result<BackupRecord, Error> {
    let bytes = fs::read(source)?;
    let hash = sha256_hex(&bytes);
    fs::create_dir_all(backup_root)?;
    let stamp = Local::now().format("%Y-%m-%d_%H%M%S").to_string();
    let mut directory = backup_root.join(&stamp);
    let mut suffix = 1u32;
    while directory.exists() {
        directory = backup_root.join(format!("{stamp}-{suffix}"));
        suffix += 1;
        if suffix > 10_000 {
            return Err(Error::message("too many backups in the same second"));
        }
    }
    fs::create_dir_all(&directory)?;
    let file_name = source
        .file_name()
        .ok_or_else(|| Error::message("backup source has no file name"))?;
    let copy = directory.join(file_name);
    fs::write(&copy, &bytes)?;
    let manifest = directory.join("manifest.json");
    let body = serde_json::json!({
        "source": source.to_string_lossy(),
        "sha256": hash,
        "reason": reason,
        "taken_at": chrono::Utc::now().to_rfc3339(),
    });
    fs::write(&manifest, serde_json::to_vec_pretty(&body)?)?;
    prune(backup_root, keep_last)?;
    Ok(BackupRecord {
        directory,
        copy,
        manifest,
    })
}

fn prune(backup_root: &Path, keep_last: u32) -> Result<(), Error> {
    let mut dirs = Vec::new();
    for entry in fs::read_dir(backup_root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    let keep = usize::try_from(keep_last).unwrap_or(usize::MAX);
    if dirs.len() <= keep {
        return Ok(());
    }
    let remove = dirs.len() - keep;
    for dir in dirs.into_iter().take(remove) {
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0xf) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_writes_manifest_and_keeps_the_newest() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("config.toml");
        fs::write(&source, b"port = 18765\n").unwrap();
        let backups = root.path().join("backups");
        let record = backup_file(&source, &backups, "settings.set ui.popup_layout", 2).unwrap();
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(&record.manifest).unwrap()).unwrap();
        assert_eq!(manifest["reason"], "settings.set ui.popup_layout");
        assert_eq!(manifest["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(fs::read(&record.copy).unwrap(), b"port = 18765\n");

        fs::write(&source, b"port = 1\n").unwrap();
        backup_file(&source, &backups, "second", 2).unwrap();
        fs::write(&source, b"port = 2\n").unwrap();
        backup_file(&source, &backups, "third", 2).unwrap();
        let left = fs::read_dir(&backups).unwrap().count();
        assert_eq!(left, 2);
    }
}
