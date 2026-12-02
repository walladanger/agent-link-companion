use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use serde::Serialize;

use crate::clock::format_rfc3339;
use crate::paths::{self, PathProbe};
use crate::redact::redact;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKind {
    Pair,
    Revoke,
    AuthFailure,
    RedeemFailure,
    Lockout,
}

impl AuditKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pair => "pair",
            Self::Revoke => "revoke",
            Self::AuthFailure => "auth_failure",
            Self::RedeemFailure => "redeem_failure",
            Self::Lockout => "lockout",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub kind: AuditKind,
    pub at_ms: i64,
    pub device_id: Option<String>,
    pub pairing_id: Option<String>,
    pub ip: Option<String>,
    pub reason: Option<String>,
    pub actor: Option<String>,
}

pub trait AuditSink: Send + Sync {
    fn record(&self, event: &AuditEvent);
}

/// In-memory audit log for tests.
#[derive(Clone, Default)]
pub struct BufferAudit {
    events: std::sync::Arc<Mutex<Vec<AuditEvent>>>,
}

impl BufferAudit {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<AuditEvent> {
        self.events.lock().expect("audit lock").clone()
    }

    pub fn text(&self) -> String {
        self.events()
            .iter()
            .map(|event| format!("{:?}", event.kind))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl AuditSink for BufferAudit {
    fn record(&self, event: &AuditEvent) {
        self.events.lock().expect("audit lock").push(event.clone());
    }
}

/// Appends one JSON object per line to `audit.jsonl` under the house-rule log folder.
pub struct FileAudit {
    path: PathBuf,
    write: Mutex<()>,
}

impl FileAudit {
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            path: dir.join("audit.jsonl"),
            write: Mutex::new(()),
        }
    }

    pub fn house_default() -> Self {
        let dir = paths::resolve_log_dir(&PathProbe::system());
        Self::in_dir(dir)
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl AuditSink for FileAudit {
    fn record(&self, event: &AuditEvent) {
        let _guard = self.write.lock().expect("audit file lock");
        if let Some(parent) = self.path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let line = serde_json::to_string(&AuditLine::from(event)).unwrap_or_else(|_| "{}".into());
        let line = redact(&line);
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }
}

#[derive(Serialize)]
struct AuditLine<'a> {
    ts: String,
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pairing_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ip: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<&'a str>,
}

impl<'a> From<&'a AuditEvent> for AuditLine<'a> {
    fn from(event: &'a AuditEvent) -> Self {
        Self {
            ts: format_rfc3339(event.at_ms),
            kind: event.kind.as_str(),
            device_id: event.device_id.as_deref(),
            pairing_id: event.pairing_id.as_deref(),
            ip: event.ip.as_deref(),
            reason: event.reason.as_ref().map(|reason| redact(reason)),
            actor: event.actor.as_deref(),
        }
    }
}

/// Redacting text log. Lines go to `hub-YYYY-MM-DD.jsonl`.
pub trait LogSink: Send + Sync {
    fn record(&self, message: &str);
}

#[derive(Clone, Default)]
pub struct BufferLog {
    lines: std::sync::Arc<Mutex<Vec<String>>>,
}

impl BufferLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn text(&self) -> String {
        self.lines.lock().expect("log lock").join("\n")
    }
}

impl LogSink for BufferLog {
    fn record(&self, message: &str) {
        self.lines.lock().expect("log lock").push(redact(message));
    }
}

pub struct FileLog {
    dir: PathBuf,
    write: Mutex<()>,
}

impl FileLog {
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            write: Mutex::new(()),
        }
    }

    pub fn house_default() -> Self {
        Self::in_dir(paths::resolve_log_dir(&PathProbe::system()))
    }
}

impl LogSink for FileLog {
    fn record(&self, message: &str) {
        let _guard = self.write.lock().expect("log file lock");
        let _ = fs::create_dir_all(&self.dir);
        let day = chrono::Utc::now().format("%Y-%m-%d");
        let path = self.dir.join(format!("hub-{day}.jsonl"));
        let msg = redact(message);
        let line = serde_json::json!({
            "ts": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "msg": msg,
        });
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Discards log lines. Used when a caller has not attached a sink yet.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullLog;

impl LogSink for NullLog {
    fn record(&self, _message: &str) {}
}

#[derive(Debug, Default, Clone, Copy)]
pub struct NullAudit;

impl AuditSink for NullAudit {
    fn record(&self, _event: &AuditEvent) {}
}
