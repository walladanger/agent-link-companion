//! Refuse secrets in `config.toml`, and require a backup before a change.
//!
//! The backup itself is WP-10. This function calls the supplied backup hook
//! and only then returns the bytes the hub may write. A rejected secret does
//! not call the hook: there is nothing new to snapshot.

use crate::redact::contains_high_confidence_secret;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("config is not valid toml")]
    InvalidToml,
    #[error("config contains a secret ({kind}) at {path}")]
    Secret { kind: &'static str, path: String },
    #[error("backup failed before the config change")]
    Backup,
}

pub trait ConfigBackup {
    fn backup_before_change(&self, path: &Path, reason: &str) -> Result<(), ConfigError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedConfig {
    pub path: PathBuf,
    pub contents: String,
    pub reason: String,
}

pub fn prepare_config_change(
    path: &Path,
    new_contents: &str,
    reason: &str,
    backup: &impl ConfigBackup,
) -> Result<PreparedConfig, ConfigError> {
    if reason.trim().is_empty() {
        return Err(ConfigError::Backup);
    }
    ensure_no_secrets(new_contents)?;
    backup.backup_before_change(path, reason)?;
    Ok(PreparedConfig {
        path: path.to_path_buf(),
        contents: new_contents.to_string(),
        reason: reason.to_string(),
    })
}

pub fn ensure_no_secrets(contents: &str) -> Result<(), ConfigError> {
    let value: toml::Value = contents.parse().map_err(|_| ConfigError::InvalidToml)?;
    walk(&value, "config")?;
    Ok(())
}

fn walk(value: &toml::Value, path: &str) -> Result<(), ConfigError> {
    match value {
        toml::Value::String(text) => check_string(path, text),
        toml::Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                walk(item, &format!("{path}[{index}]"))?;
            }
            Ok(())
        }
        toml::Value::Table(table) => {
            for (key, child) in table {
                let child_path = format!("{path}.{key}");
                if sensitive_key(key) && !is_credential_ref(child) {
                    return Err(ConfigError::Secret {
                        kind: "sensitive key must be a credential reference",
                        path: child_path,
                    });
                }
                walk(child, &child_path)?;
            }
            Ok(())
        }
        toml::Value::Integer(_)
        | toml::Value::Float(_)
        | toml::Value::Boolean(_)
        | toml::Value::Datetime(_) => Ok(()),
    }
}

fn check_string(path: &str, text: &str) -> Result<(), ConfigError> {
    if text.starts_with("credential:") {
        return Ok(());
    }
    if text.contains("-----BEGIN ") {
        return Err(ConfigError::Secret {
            kind: "pem",
            path: path.to_string(),
        });
    }
    if contains_high_confidence_secret(text) {
        return Err(ConfigError::Secret {
            kind: "api key or token pattern",
            path: path.to_string(),
        });
    }
    Ok(())
}

fn is_credential_ref(value: &toml::Value) -> bool {
    match value {
        toml::Value::String(text) => text.starts_with("credential:"),
        toml::Value::Table(table) => {
            table.len() == 1
                && table
                    .get("credential")
                    .and_then(|v| v.as_str())
                    .is_some_and(|text| !text.is_empty())
        }
        _ => false,
    }
}

fn sensitive_key(key: &str) -> bool {
    let folded = key.replace(['-', '_'], "").to_ascii_lowercase();
    matches!(
        folded.as_str(),
        "secret"
            | "password"
            | "apikey"
            | "token"
            | "pepper"
            | "hcode"
            | "authorization"
            | "clientsecret"
            | "accesstoken"
            | "privatekey"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Recorder {
        calls: Mutex<Vec<String>>,
        fail: bool,
    }

    impl ConfigBackup for Recorder {
        fn backup_before_change(&self, path: &Path, reason: &str) -> Result<(), ConfigError> {
            if self.fail {
                return Err(ConfigError::Backup);
            }
            self.calls
                .lock()
                .unwrap()
                .push(format!("{} :: {reason}", path.display()));
            Ok(())
        }
    }

    #[test]
    fn a_clean_change_backs_up_once_and_returns_the_bytes() {
        let recorder = Recorder {
            calls: Mutex::new(Vec::new()),
            fail: false,
        };
        let contents = r#"
bind = "127.0.0.1"
port = 18765

[ui]
popup_layout = "B"

[agent.env]
GEMINI_API_KEY = { credential = "agent/gemini/GEMINI_API_KEY" }
"#;
        let prepared = prepare_config_change(
            Path::new(r"C:\Users\ada\AppData\Roaming\AgentLink\config.toml"),
            contents,
            "settings.set ui.popup_layout",
            &recorder,
        )
        .unwrap();
        assert_eq!(prepared.contents, contents);
        assert_eq!(recorder.calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn secrets_are_rejected_without_a_backup() {
        let recorder = Recorder {
            calls: Mutex::new(Vec::new()),
            fail: false,
        };
        let contents = r#"
[agent.env]
GEMINI_API_KEY = "AIzaSyA1234567890abcdefghijklmnopqrstuv"
"#;
        let err = prepare_config_change(Path::new("config.toml"), contents, "save", &recorder)
            .unwrap_err();
        assert!(matches!(err, ConfigError::Secret { .. }));
        assert!(recorder.calls.lock().unwrap().is_empty());
        assert!(!err.to_string().contains("AIza"));
    }

    #[test]
    fn a_sensitive_key_cannot_hold_a_plain_string() {
        let err = ensure_no_secrets("token = \"hello\"\n").unwrap_err();
        assert!(matches!(err, ConfigError::Secret { .. }));
        ensure_no_secrets("token = \"credential:device-token-pepper\"\n").unwrap();
    }

    #[test]
    fn backup_failure_stops_the_write() {
        let recorder = Recorder {
            calls: Mutex::new(Vec::new()),
            fail: true,
        };
        let err = prepare_config_change(
            Path::new("config.toml"),
            "port = 18765\n",
            "save",
            &recorder,
        )
        .unwrap_err();
        assert_eq!(err, ConfigError::Backup);
    }
}
