//! Setting keys accepted by `settings.get` and `settings.set`.
//!
//! `ui.popup_layout` is `A`, `B`, `C`, or `D`. `B` is the default. Other keys
//! follow the Settings screen. Unknown keys are rejected.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PopupLayout {
    #[serde(rename = "A")]
    A,
    #[default]
    #[serde(rename = "B")]
    B,
    #[serde(rename = "C")]
    C,
    #[serde(rename = "D")]
    D,
}

impl PopupLayout {
    pub const DEFAULT: Self = Self::B;

    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
            Self::C => "C",
            Self::D => "D",
        }
    }

    /// Accepts only `A`, `B`, `C`, and `D`. Anything else is invalid.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "A" => Some(Self::A),
            "B" => Some(Self::B),
            "C" => Some(Self::C),
            "D" => Some(Self::D),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    FollowWindows,
    Light,
    Dark,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BindMode {
    #[default]
    #[serde(rename = "127.0.0.1")]
    Loopback,
    #[serde(rename = "lan")]
    Lan,
}

impl BindMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "127.0.0.1",
            Self::Lan => "lan",
        }
    }
}

/// Reachability path stored in config and returned on the summary.
///
/// The summary example uses `cloudflare`. New configs default to `tailscale_funnel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilityPath {
    #[serde(rename = "cloudflare")]
    Cloudflare,
    #[default]
    TailscaleFunnel,
    TailscalePrivate,
    QuickTunnel,
    Lan,
}

impl ReachabilityPath {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::TailscaleFunnel => "tailscale_funnel",
            Self::TailscalePrivate => "tailscale_private",
            Self::QuickTunnel => "quick_tunnel",
            Self::Lan => "lan",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpdateCheck {
    #[default]
    Weekly,
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Error,
    Warn,
    #[default]
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PermissionDefault {
    #[default]
    AlwaysAsk,
    AllowReads,
    AllowEdits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AnswerPrompts {
    Phone,
    Tray,
    #[default]
    Both,
}

#[derive(Debug, Clone, Copy)]
pub struct SettingSpec {
    pub key: &'static str,
    /// The listener or log file does not pick this up until the hub restarts.
    pub restart_required: bool,
}

pub const UI_POPUP_LAYOUT: &str = "ui.popup_layout";
pub const UI_THEME: &str = "ui.theme";
pub const GENERAL_START_AT_LOGIN: &str = "general.start_at_login";
pub const GENERAL_LANGUAGE: &str = "general.language";
pub const GENERAL_UPDATE_CHANNEL: &str = "general.update_channel";
pub const GENERAL_CHECK_UPDATES: &str = "general.check_updates";
pub const NETWORK_PORT: &str = "network.port";
pub const NETWORK_BIND: &str = "network.bind";
pub const NETWORK_KEEPALIVE_SECS: &str = "network.keepalive_secs";
pub const REACHABILITY_PATH: &str = "reachability.path";
pub const OPENCODE_EXECUTABLE: &str = "opencode.executable";
pub const OPENCODE_SERVICE_HOSTNAME: &str = "opencode.service_hostname";
pub const OPENCODE_EXTERNAL_URL: &str = "opencode.external_url";
pub const AGENTS_IDLE_DETACHED_TTL_MINS: &str = "agents.idle_detached_ttl_mins";
pub const AGENTS_ALLOWED_ROOTS: &str = "agents.allowed_roots";
pub const PERMISSIONS_DEFAULT: &str = "permissions.default";
pub const PERMISSIONS_ANSWER_PROMPTS: &str = "permissions.answer_prompts";
pub const DEVICES_TOKEN_LIFETIME_DAYS: &str = "devices.token_lifetime_days";
pub const SECURITY_PAIRING_TTL_SECS: &str = "security.pairing_ttl_secs";
pub const SECURITY_FAILED_ATTEMPT_LOCKOUT: &str = "security.failed_attempt_lockout";
pub const SECURITY_LAN_PLAIN_HTTP: &str = "security.lan_plain_http";
pub const LOGGING_FOLDER: &str = "logging.folder";
pub const LOGGING_LEVEL: &str = "logging.level";
pub const LOGGING_RETENTION_DAYS: &str = "logging.retention_days";
pub const LOGGING_CAP_MB: &str = "logging.cap_mb";
pub const LOGGING_AUDIT_RETENTION_DAYS: &str = "logging.audit_retention_days";
pub const LOGGING_DEVELOPER_ACP_FRAMES: &str = "logging.developer_acp_frames";
pub const BACKUPS_FOLDER: &str = "backups.folder";
pub const BACKUPS_KEEP_LAST: &str = "backups.keep_last";
pub const CONSOLES_TITLE_PREFIX: &str = "consoles.title_prefix";
pub const CONSOLES_USE_BOT_CONSOLE: &str = "consoles.use_bot_console";

pub const SETTINGS: &[SettingSpec] = &[
    SettingSpec {
        key: UI_POPUP_LAYOUT,
        restart_required: false,
    },
    SettingSpec {
        key: UI_THEME,
        restart_required: false,
    },
    SettingSpec {
        key: GENERAL_START_AT_LOGIN,
        restart_required: false,
    },
    SettingSpec {
        key: GENERAL_LANGUAGE,
        restart_required: false,
    },
    SettingSpec {
        key: GENERAL_UPDATE_CHANNEL,
        restart_required: false,
    },
    SettingSpec {
        key: GENERAL_CHECK_UPDATES,
        restart_required: false,
    },
    SettingSpec {
        key: NETWORK_PORT,
        restart_required: true,
    },
    SettingSpec {
        key: NETWORK_BIND,
        restart_required: true,
    },
    SettingSpec {
        key: NETWORK_KEEPALIVE_SECS,
        restart_required: true,
    },
    SettingSpec {
        key: REACHABILITY_PATH,
        restart_required: false,
    },
    SettingSpec {
        key: OPENCODE_EXECUTABLE,
        restart_required: false,
    },
    SettingSpec {
        key: OPENCODE_SERVICE_HOSTNAME,
        restart_required: false,
    },
    SettingSpec {
        key: OPENCODE_EXTERNAL_URL,
        restart_required: false,
    },
    SettingSpec {
        key: AGENTS_IDLE_DETACHED_TTL_MINS,
        restart_required: false,
    },
    SettingSpec {
        key: AGENTS_ALLOWED_ROOTS,
        restart_required: false,
    },
    SettingSpec {
        key: PERMISSIONS_DEFAULT,
        restart_required: false,
    },
    SettingSpec {
        key: PERMISSIONS_ANSWER_PROMPTS,
        restart_required: false,
    },
    SettingSpec {
        key: DEVICES_TOKEN_LIFETIME_DAYS,
        restart_required: false,
    },
    SettingSpec {
        key: SECURITY_PAIRING_TTL_SECS,
        restart_required: false,
    },
    SettingSpec {
        key: SECURITY_FAILED_ATTEMPT_LOCKOUT,
        restart_required: false,
    },
    SettingSpec {
        key: SECURITY_LAN_PLAIN_HTTP,
        restart_required: false,
    },
    SettingSpec {
        key: LOGGING_FOLDER,
        restart_required: true,
    },
    SettingSpec {
        key: LOGGING_LEVEL,
        restart_required: true,
    },
    SettingSpec {
        key: LOGGING_RETENTION_DAYS,
        restart_required: true,
    },
    SettingSpec {
        key: LOGGING_CAP_MB,
        restart_required: true,
    },
    SettingSpec {
        key: LOGGING_AUDIT_RETENTION_DAYS,
        restart_required: true,
    },
    SettingSpec {
        key: LOGGING_DEVELOPER_ACP_FRAMES,
        restart_required: false,
    },
    SettingSpec {
        key: BACKUPS_FOLDER,
        restart_required: false,
    },
    SettingSpec {
        key: BACKUPS_KEEP_LAST,
        restart_required: false,
    },
    SettingSpec {
        key: CONSOLES_TITLE_PREFIX,
        restart_required: false,
    },
    SettingSpec {
        key: CONSOLES_USE_BOT_CONSOLE,
        restart_required: false,
    },
];

pub fn setting_restart_required(key: &str) -> bool {
    SETTINGS
        .iter()
        .find(|spec| spec.key == key)
        .is_some_and(|spec| spec.restart_required)
}

/// Check a `settings.set` value. Returns the canonical JSON value to store.
pub fn validate_setting(key: &str, value: &Value) -> Result<Value, String> {
    if !SETTINGS.iter().any(|spec| spec.key == key) {
        return Err(format!("unknown setting {key}"));
    }
    let canonical = match key {
        UI_POPUP_LAYOUT => enum_str(value, &["A", "B", "C", "D"])?,
        UI_THEME => enum_str(value, &["follow_windows", "light", "dark"])?,
        GENERAL_START_AT_LOGIN
        | SECURITY_FAILED_ATTEMPT_LOCKOUT
        | SECURITY_LAN_PLAIN_HTTP
        | LOGGING_DEVELOPER_ACP_FRAMES
        | CONSOLES_USE_BOT_CONSOLE => Value::Bool(expect_bool(value)?),
        GENERAL_LANGUAGE => Value::String(expect_short_string(value, 1, 32)?),
        GENERAL_UPDATE_CHANNEL => enum_str(value, &["stable", "beta"])?,
        GENERAL_CHECK_UPDATES => enum_str(value, &["weekly", "off"])?,
        NETWORK_PORT => Value::from(expect_u64(value, 1, u64::from(u16::MAX))?),
        NETWORK_BIND => enum_str(value, &["127.0.0.1", "lan"])?,
        NETWORK_KEEPALIVE_SECS => Value::from(expect_u64(value, 1, 600)?),
        REACHABILITY_PATH => enum_str(
            value,
            &[
                "cloudflare",
                "tailscale_funnel",
                "tailscale_private",
                "quick_tunnel",
                "lan",
            ],
        )?,
        OPENCODE_EXECUTABLE | OPENCODE_EXTERNAL_URL | LOGGING_FOLDER | BACKUPS_FOLDER => {
            Value::String(expect_short_string(value, 0, 1024)?)
        }
        OPENCODE_SERVICE_HOSTNAME => {
            let host = expect_short_string(value, 1, 255)?;
            if host != "127.0.0.1" && host != "0.0.0.0" {
                return Err("opencode.service_hostname must be 127.0.0.1 or 0.0.0.0".into());
            }
            Value::String(host)
        }
        AGENTS_IDLE_DETACHED_TTL_MINS => Value::from(expect_u64(value, 1, 24 * 60)?),
        AGENTS_ALLOWED_ROOTS => Value::Array(expect_string_array(value, 64)?),
        PERMISSIONS_DEFAULT => enum_str(value, &["always_ask", "allow_reads", "allow_edits"])?,
        PERMISSIONS_ANSWER_PROMPTS => enum_str(value, &["phone", "tray", "both"])?,
        DEVICES_TOKEN_LIFETIME_DAYS => Value::from(expect_u64(value, 1, 3650)?),
        SECURITY_PAIRING_TTL_SECS => Value::from(expect_u64(value, 30, 3600)?),
        LOGGING_LEVEL => enum_str(value, &["error", "warn", "info", "debug", "trace"])?,
        LOGGING_RETENTION_DAYS | LOGGING_AUDIT_RETENTION_DAYS => {
            Value::from(expect_u64(value, 1, 3650)?)
        }
        LOGGING_CAP_MB => Value::from(expect_u64(value, 1, 100_000)?),
        BACKUPS_KEEP_LAST => Value::from(expect_u64(value, 1, 1000)?),
        CONSOLES_TITLE_PREFIX => {
            let prefix = expect_short_string(value, 1, 80)?;
            if !prefix.starts_with("Agent Link") {
                return Err("consoles.title_prefix must start with \"Agent Link\"".into());
            }
            Value::String(prefix)
        }
        _ => return Err(format!("unknown setting {key}")),
    };
    Ok(canonical)
}

fn enum_str(value: &Value, allowed: &[&str]) -> Result<Value, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("expected one of {}", allowed.join(", ")))?;
    if allowed.contains(&text) {
        Ok(Value::String(text.to_string()))
    } else {
        Err(format!("expected one of {}", allowed.join(", ")))
    }
}

fn expect_bool(value: &Value) -> Result<bool, String> {
    value.as_bool().ok_or_else(|| "expected a boolean".into())
}

fn expect_u64(value: &Value, min: u64, max: u64) -> Result<u64, String> {
    let number = value
        .as_u64()
        .ok_or_else(|| format!("expected an integer {min}-{max}"))?;
    if !(min..=max).contains(&number) {
        return Err(format!("expected an integer {min}-{max}"));
    }
    Ok(number)
}

fn expect_short_string(value: &Value, min: usize, max: usize) -> Result<String, String> {
    let text = value
        .as_str()
        .ok_or_else(|| "expected a string".to_string())?;
    if text.chars().count() < min || text.chars().count() > max {
        return Err(format!("expected a string of {min}-{max} characters"));
    }
    Ok(text.to_string())
}

fn expect_string_array(value: &Value, max_items: usize) -> Result<Vec<Value>, String> {
    let items = value
        .as_array()
        .ok_or_else(|| "expected an array of strings".to_string())?;
    if items.len() > max_items {
        return Err(format!("expected at most {max_items} entries"));
    }
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let text = item
            .as_str()
            .filter(|text| !text.is_empty() && text.chars().count() <= 1024)
            .ok_or_else(|| "expected an array of non-empty strings".to_string())?;
        out.push(Value::String(text.to_string()));
    }
    Ok(out)
}
