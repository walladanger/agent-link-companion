use std::path::{Path, PathBuf};

use serde::Serialize;

use agentlink_deps::{backup_folder, sha256_hex, Clock, Fs, HostPaths, UtcStamp};

use crate::error::ReachError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupRecord {
    pub source: PathBuf,
    pub backup_file: PathBuf,
    pub manifest_path: PathBuf,
    pub sha256: String,
    pub reason: String,
    pub taken_at: String,
}

#[derive(Serialize)]
struct Manifest<'a> {
    source: &'a str,
    sha256: &'a str,
    reason: &'a str,
    taken_at: &'a str,
}

pub fn backup_file(
    fs: &dyn Fs,
    paths: &HostPaths,
    clock: &dyn Clock,
    source: &Path,
    reason: &str,
) -> Result<BackupRecord, ReachError> {
    let bytes = fs.read(source)?;
    let stamp = clock.now_utc();
    let root = agentlink_deps::resolve_backup_root(paths, fs);
    let slug = source
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config");
    let mut folder = backup_folder(&root, stamp, slug);
    let mut n = 2;
    while fs.exists(&folder) {
        folder = backup_folder(&root, stamp, &format!("{slug}-{n}"));
        n += 1;
    }
    let backup_file = folder.join(slug);
    fs.write(&backup_file, &bytes)?;
    let sha = sha256_hex(&bytes);
    let taken_at = stamp.format_rfc3339();
    let source_owned = source.display().to_string();
    let manifest_path = folder.join("manifest.json");
    let body = serde_json::to_string_pretty(&Manifest {
        source: &source_owned,
        sha256: &sha,
        reason,
        taken_at: &taken_at,
    })
    .map_err(|err| ReachError::message(err.to_string()))?;
    fs.write_string(&manifest_path, &body)?;
    Ok(BackupRecord {
        source: source.to_path_buf(),
        backup_file,
        manifest_path,
        sha256: sha,
        reason: reason.to_string(),
        taken_at,
    })
}

pub fn restore_file(fs: &dyn Fs, record: &BackupRecord) -> Result<(), ReachError> {
    let bytes = fs.read(&record.backup_file)?;
    if sha256_hex(&bytes) != record.sha256 {
        return Err(ReachError::message(
            "backup hash does not match the manifest",
        ));
    }
    fs.write(&record.source, &bytes)?;
    Ok(())
}

/// Write `contents` only when they differ. A backup is taken only when an existing file changes.
pub fn write_if_changed(
    fs: &dyn Fs,
    paths: &HostPaths,
    clock: &dyn Clock,
    path: &Path,
    contents: &str,
    reason: &str,
) -> Result<Option<BackupRecord>, ReachError> {
    if fs.exists(path) {
        let current = fs.read(path)?;
        if current == contents.as_bytes() {
            return Ok(None);
        }
        let record = backup_file(fs, paths, clock, path, reason)?;
        fs.write(path, contents.as_bytes())?;
        Ok(Some(record))
    } else {
        fs.write(path, contents.as_bytes())?;
        Ok(None)
    }
}

pub fn stamp_nonce(stamp: UtcStamp) -> String {
    format!("n{}", stamp.format_compact().replace(['-', '_'], ""))
}
