//! Daily JSON-lines logs with retention, a size cap, and redaction.
//!
//! `hub-YYYY-MM-DD.jsonl` is the hub log. `audit.jsonl` is the audit log.
//! Both go through [`crate::redact`] before they hit disk.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use chrono::{Local, NaiveDate, Utc};
use serde_json::{json, Value};
use tracing_subscriber::filter::EnvFilter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::Layer;

use crate::error::Error;
use crate::redact::redact;

#[derive(Clone)]
pub struct HubLog {
    state: Arc<LogState>,
}

struct LogState {
    dir: PathBuf,
    retention_days: u64,
    cap_bytes: u64,
    audit_retention_days: u64,
    writes: AtomicU64,
}

struct LineWriter {
    state: Arc<LogState>,
    buf: Vec<u8>,
}

impl HubLog {
    pub fn open(
        dir: &Path,
        retention_days: u64,
        cap_mb: u64,
        audit_retention_days: u64,
    ) -> Result<Self, Error> {
        fs::create_dir_all(dir)?;
        let state = Arc::new(LogState {
            dir: dir.to_path_buf(),
            retention_days,
            cap_bytes: cap_mb.saturating_mul(1024 * 1024),
            audit_retention_days,
            writes: AtomicU64::new(0),
        });
        state.prune();
        state.prune_audit();
        Ok(Self { state })
    }

    pub fn directory(&self) -> &Path {
        &self.state.dir
    }

    pub fn fmt_layer<S>(&self) -> impl Layer<S> + Send + Sync + 'static
    where
        S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
    {
        let state = Arc::clone(&self.state);
        tracing_subscriber::fmt::layer()
            .json()
            .with_ansi(false)
            .with_writer(move || LineWriter {
                state: Arc::clone(&state),
                buf: Vec::new(),
            })
    }

    /// Install this log as the process-wide tracing subscriber.
    pub fn init_tracing(&self, level: &str) -> Result<(), Error> {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));
        tracing_subscriber::registry()
            .with(filter)
            .with(self.fmt_layer())
            .try_init()
            .map_err(|err| Error::message(format!("logging: {err}")))
    }

    pub fn audit(&self, event: &str, detail: Value) {
        let record = json!({
            "ts": Utc::now().to_rfc3339(),
            "event": event,
            "detail": detail,
        });
        let line = redact(&record.to_string());
        if self.state.append_named("audit.jsonl", &line).is_err() {
            // The hub keeps running if the audit file cannot be written.
        }
    }
}

impl LogState {
    fn append(&self, text: &str) -> io::Result<()> {
        let name = format!("hub-{}.jsonl", Local::now().format("%Y-%m-%d"));
        self.append_named(&name, text)?;
        let count = self.writes.fetch_add(1, Ordering::Relaxed);
        if count.is_multiple_of(32) {
            self.prune();
        }
        Ok(())
    }

    fn append_named(&self, name: &str, text: &str) -> io::Result<()> {
        let path = self.dir.join(name);
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(text.as_bytes())?;
        if !text.ends_with('\n') {
            file.write_all(b"\n")?;
        }
        file.flush()?;
        Ok(())
    }

    fn prune(&self) {
        let today = Local::now().date_naive();
        let mut files: Vec<(NaiveDate, PathBuf, u64)> = Vec::new();
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(date) = hub_date(name) else { continue };
            let len = entry.metadata().map(|meta| meta.len()).unwrap_or(0);
            let path = entry.path();
            let age = today.signed_duration_since(date).num_days();
            if age > i64::try_from(self.retention_days).unwrap_or(i64::MAX) {
                let _ = fs::remove_file(&path);
                continue;
            }
            files.push((date, path, len));
        }
        files.sort_by_key(|(date, _, _)| *date);
        let mut total: u64 = files.iter().map(|(_, _, len)| *len).sum();
        for (date, path, len) in files {
            if total <= self.cap_bytes || date == today {
                continue;
            }
            if fs::remove_file(&path).is_ok() {
                total = total.saturating_sub(len);
            }
        }
    }

    fn prune_audit(&self) {
        let path = self.dir.join("audit.jsonl");
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => return,
        };
        let cutoff = Utc::now()
            - chrono::Duration::days(i64::try_from(self.audit_retention_days).unwrap_or(i64::MAX));
        let mut kept = String::new();
        for line in text.lines() {
            let keep = serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|value| value.get("ts").and_then(Value::as_str).map(str::to_string))
                .and_then(|ts| chrono::DateTime::parse_from_rfc3339(&ts).ok())
                .map(|ts| ts.with_timezone(&Utc) >= cutoff)
                .unwrap_or(true);
            if keep {
                kept.push_str(line);
                kept.push('\n');
            }
        }
        if kept != text {
            let _ = fs::write(path, kept);
        }
    }
}

fn hub_date(name: &str) -> Option<NaiveDate> {
    let rest = name.strip_prefix("hub-")?.strip_suffix(".jsonl")?;
    NaiveDate::parse_from_str(rest, "%Y-%m-%d").ok()
}

impl Write for LineWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.buf);
        let redacted = redact(&text);
        self.state.append(&redacted)?;
        self.buf.clear();
        Ok(())
    }
}

impl Drop for LineWriter {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    #[test]
    fn tracing_sink_redacts_alk_test_secret() {
        let dir = tempfile::tempdir().unwrap();
        let log = HubLog::open(dir.path(), 14, 500, 90).unwrap();
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("info"))
            .with(log.fmt_layer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("saw alk_test_SECRET123 in the frame");
        });
        let name = format!("hub-{}.jsonl", Local::now().format("%Y-%m-%d"));
        let text = fs::read_to_string(dir.path().join(name)).unwrap();
        assert!(text.contains("[redacted]"), "{text}");
        assert!(!text.contains("SECRET123"), "{text}");
        assert!(!text.contains("alk_test_"), "{text}");
    }

    #[test]
    fn audit_line_is_redacted_and_old_lines_are_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let old = json!({"ts":"2000-01-01T00:00:00Z","event":"old","detail":{}});
        fs::write(dir.path().join("audit.jsonl"), format!("{old}\n")).unwrap();
        let log = HubLog::open(dir.path(), 14, 1, 90).unwrap();
        log.audit("pair", json!({"token": "alk_test_SECRET123"}));
        let text = fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(!text.contains("2000-01-01"));
        assert!(text.contains("pair"));
        assert!(!text.contains("SECRET123"));
    }

    #[test]
    fn old_hub_logs_outside_retention_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("hub-2000-01-01.jsonl"), b"old\n").unwrap();
        let _log = HubLog::open(dir.path(), 14, 500, 90).unwrap();
        assert!(!dir.path().join("hub-2000-01-01.jsonl").exists());
    }
}
