use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::redact::redact;

#[derive(Clone)]
pub struct AuditLog {
    path: PathBuf,
    file: Arc<Mutex<Option<File>>>,
}

impl AuditLog {
    pub fn new(log_dir: &Path) -> Self {
        Self {
            path: log_dir.join("audit.jsonl"),
            file: Arc::new(Mutex::new(None)),
        }
    }

    pub fn record(&self, mut value: Value) {
        if let Some(obj) = value.as_object_mut() {
            obj.entry("ts").or_insert_with(|| json!(now_rfc3339()));
        }
        let line = match serde_json::to_string(&value) {
            Ok(line) => redact(&line),
            Err(_) => return,
        };
        let mut guard = self.file.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            if let Some(parent) = self.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                Ok(file) => *guard = Some(file),
                Err(err) => {
                    tracing::error!(error = %err, "failed to open gateway audit log");
                    return;
                }
            }
        }
        if let Some(file) = guard.as_mut() {
            if let Err(err) = writeln!(file, "{line}") {
                tracing::error!(error = %err, "failed to write gateway audit log");
            }
            let _ = file.flush();
        }
    }
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "unknown".to_string())
}
