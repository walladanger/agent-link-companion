//! `%APPDATA%\AgentLink\config.toml`.
//!
//! The file holds no secrets. Unknown tables are preserved. A backup is
//! taken before an existing file is rewritten. An invalid `ui.popup_layout`
//! falls back to B.

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use agentlink_protocol::settings::{self, PopupLayout, SETTINGS};
use agentlink_protocol::{
    AnswerPrompts, BindMode, LogLevel, PermissionDefault, ReachabilityPath, Theme, UpdateChannel,
    UpdateCheck, AUDIT_RETENTION_DAYS, BACKUP_KEEP, DEFAULT_LOCAL_PORT, DEFAULT_REMOTE_PORT,
    DEVICE_TOKEN_LIFETIME_DAYS, IDLE_DETACHED_TTL_MINS, KEEPALIVE_SECS, LOG_CAP_MB,
    LOG_RETENTION_DAYS, PAIRING_TTL_SECS,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use toml_edit::DocumentMut;

use crate::backup::backup_file;
use crate::error::Error;
use crate::paths::{computer_name, Paths};

const HEADER: &str = "\
# Agent Link Companion configuration.
# Do not put secrets in this file. Tokens and API keys belong in
# Windows Credential Manager.
";

thread_local! {
    static LAYOUT_FALLBACK: Cell<Option<String>> = const { Cell::new(None) };
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub hub: HubSection,
    pub general: GeneralSection,
    pub ui: UiSection,
    pub network: NetworkSection,
    pub reachability: ReachabilitySection,
    pub opencode: OpenCodeSection,
    pub agents: AgentsSection,
    pub permissions: PermissionsSection,
    pub devices: DevicesSection,
    pub security: SecuritySection,
    pub logging: LoggingSection,
    pub backups: BackupsSection,
    pub consoles: ConsolesSection,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HubSection {
    pub id: String,
    /// Empty means the machine's hostname.
    pub pc_name: String,
    pub remote_port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralSection {
    pub start_at_login: bool,
    pub language: String,
    pub update_channel: UpdateChannel,
    pub check_updates: UpdateCheck,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiSection {
    #[serde(default = "default_layout", deserialize_with = "de_layout")]
    pub popup_layout: PopupLayout,
    pub theme: Theme,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkSection {
    pub port: u16,
    pub bind: BindMode,
    pub keepalive_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReachabilitySection {
    pub path: ReachabilityPath,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenCodeSection {
    pub executable: String,
    pub service_hostname: String,
    pub external_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentsSection {
    pub idle_detached_ttl_mins: u64,
    pub allowed_roots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PermissionsSection {
    pub default: PermissionDefault,
    pub answer_prompts: AnswerPrompts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DevicesSection {
    pub token_lifetime_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySection {
    pub pairing_ttl_secs: u64,
    pub failed_attempt_lockout: bool,
    pub lan_plain_http: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingSection {
    pub folder: String,
    pub level: LogLevel,
    pub retention_days: u64,
    pub cap_mb: u64,
    pub audit_retention_days: u64,
    pub developer_acp_frames: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BackupsSection {
    pub folder: String,
    pub keep_last: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsolesSection {
    pub title_prefix: String,
    pub use_bot_console: bool,
}

fn default_layout() -> PopupLayout {
    PopupLayout::B
}

fn de_layout<'de, D: Deserializer<'de>>(deserializer: D) -> Result<PopupLayout, D::Error> {
    let raw = String::deserialize(deserializer)?;
    match PopupLayout::parse(&raw) {
        Some(layout) => Ok(layout),
        None => {
            LAYOUT_FALLBACK.with(|cell| cell.set(Some(raw)));
            Ok(PopupLayout::B)
        }
    }
}

impl Default for HubSection {
    fn default() -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            pc_name: String::new(),
            remote_port: DEFAULT_REMOTE_PORT,
        }
    }
}

impl Default for GeneralSection {
    fn default() -> Self {
        Self {
            start_at_login: true,
            language: "en".into(),
            update_channel: UpdateChannel::Stable,
            check_updates: UpdateCheck::Weekly,
        }
    }
}

impl Default for UiSection {
    fn default() -> Self {
        Self {
            popup_layout: PopupLayout::B,
            theme: Theme::FollowWindows,
        }
    }
}

impl Default for NetworkSection {
    fn default() -> Self {
        Self {
            port: DEFAULT_LOCAL_PORT,
            bind: BindMode::Loopback,
            keepalive_secs: KEEPALIVE_SECS,
        }
    }
}

impl Default for ReachabilitySection {
    fn default() -> Self {
        Self {
            path: ReachabilityPath::TailscaleFunnel,
        }
    }
}

impl Default for OpenCodeSection {
    fn default() -> Self {
        Self {
            executable: String::new(),
            service_hostname: "127.0.0.1".into(),
            external_url: String::new(),
        }
    }
}

impl Default for AgentsSection {
    fn default() -> Self {
        Self {
            idle_detached_ttl_mins: IDLE_DETACHED_TTL_MINS,
            allowed_roots: Vec::new(),
        }
    }
}

impl Default for PermissionsSection {
    fn default() -> Self {
        Self {
            default: PermissionDefault::AlwaysAsk,
            answer_prompts: AnswerPrompts::Both,
        }
    }
}

impl Default for DevicesSection {
    fn default() -> Self {
        Self {
            token_lifetime_days: DEVICE_TOKEN_LIFETIME_DAYS,
        }
    }
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            pairing_ttl_secs: PAIRING_TTL_SECS,
            failed_attempt_lockout: true,
            lan_plain_http: false,
        }
    }
}

impl Default for LoggingSection {
    fn default() -> Self {
        Self {
            folder: String::new(),
            level: LogLevel::Info,
            retention_days: LOG_RETENTION_DAYS,
            cap_mb: LOG_CAP_MB,
            audit_retention_days: AUDIT_RETENTION_DAYS,
            developer_acp_frames: false,
        }
    }
}

impl Default for BackupsSection {
    fn default() -> Self {
        Self {
            folder: String::new(),
            keep_last: BACKUP_KEEP,
        }
    }
}

impl Default for ConsolesSection {
    fn default() -> Self {
        Self {
            title_prefix: "Agent Link - ".into(),
            use_bot_console: true,
        }
    }
}

impl Config {
    pub fn pc_name(&self) -> String {
        if self.hub.pc_name.trim().is_empty() {
            computer_name()
        } else {
            self.hub.pc_name.clone()
        }
    }

    pub fn socket_addr(&self) -> std::net::SocketAddr {
        let ip = match self.network.bind {
            BindMode::Loopback => std::net::IpAddr::from([127, 0, 0, 1]),
            BindMode::Lan => std::net::IpAddr::from([0, 0, 0, 0]),
        };
        std::net::SocketAddr::new(ip, self.network.port)
    }

    fn setting(&self, key: &str) -> Option<Value> {
        let value = match key {
            settings::UI_POPUP_LAYOUT => to_json(&self.ui.popup_layout)?,
            settings::UI_THEME => to_json(&self.ui.theme)?,
            settings::GENERAL_START_AT_LOGIN => json!(self.general.start_at_login),
            settings::GENERAL_LANGUAGE => json!(self.general.language),
            settings::GENERAL_UPDATE_CHANNEL => to_json(&self.general.update_channel)?,
            settings::GENERAL_CHECK_UPDATES => to_json(&self.general.check_updates)?,
            settings::NETWORK_PORT => json!(self.network.port),
            settings::NETWORK_BIND => to_json(&self.network.bind)?,
            settings::NETWORK_KEEPALIVE_SECS => json!(self.network.keepalive_secs),
            settings::REACHABILITY_PATH => to_json(&self.reachability.path)?,
            settings::OPENCODE_EXECUTABLE => json!(self.opencode.executable),
            settings::OPENCODE_SERVICE_HOSTNAME => json!(self.opencode.service_hostname),
            settings::OPENCODE_EXTERNAL_URL => json!(self.opencode.external_url),
            settings::AGENTS_IDLE_DETACHED_TTL_MINS => json!(self.agents.idle_detached_ttl_mins),
            settings::AGENTS_ALLOWED_ROOTS => json!(self.agents.allowed_roots),
            settings::PERMISSIONS_DEFAULT => to_json(&self.permissions.default)?,
            settings::PERMISSIONS_ANSWER_PROMPTS => to_json(&self.permissions.answer_prompts)?,
            settings::DEVICES_TOKEN_LIFETIME_DAYS => json!(self.devices.token_lifetime_days),
            settings::SECURITY_PAIRING_TTL_SECS => json!(self.security.pairing_ttl_secs),
            settings::SECURITY_FAILED_ATTEMPT_LOCKOUT => {
                json!(self.security.failed_attempt_lockout)
            }
            settings::SECURITY_LAN_PLAIN_HTTP => json!(self.security.lan_plain_http),
            settings::LOGGING_FOLDER => json!(self.logging.folder),
            settings::LOGGING_LEVEL => to_json(&self.logging.level)?,
            settings::LOGGING_RETENTION_DAYS => json!(self.logging.retention_days),
            settings::LOGGING_CAP_MB => json!(self.logging.cap_mb),
            settings::LOGGING_AUDIT_RETENTION_DAYS => json!(self.logging.audit_retention_days),
            settings::LOGGING_DEVELOPER_ACP_FRAMES => json!(self.logging.developer_acp_frames),
            settings::BACKUPS_FOLDER => json!(self.backups.folder),
            settings::BACKUPS_KEEP_LAST => json!(self.backups.keep_last),
            settings::CONSOLES_TITLE_PREFIX => json!(self.consoles.title_prefix),
            settings::CONSOLES_USE_BOT_CONSOLE => json!(self.consoles.use_bot_console),
            _ => return None,
        };
        Some(value)
    }
}

fn to_json<T: Serialize>(value: &T) -> Option<Value> {
    serde_json::to_value(value).ok()
}

fn assign(config: &mut Config, key: &str, value: &Value) -> Result<(), Error> {
    match key {
        settings::UI_POPUP_LAYOUT => config.ui.popup_layout = from_json(value)?,
        settings::UI_THEME => config.ui.theme = from_json(value)?,
        settings::GENERAL_START_AT_LOGIN => config.general.start_at_login = from_json(value)?,
        settings::GENERAL_LANGUAGE => config.general.language = from_json(value)?,
        settings::GENERAL_UPDATE_CHANNEL => config.general.update_channel = from_json(value)?,
        settings::GENERAL_CHECK_UPDATES => config.general.check_updates = from_json(value)?,
        settings::NETWORK_PORT => config.network.port = from_json(value)?,
        settings::NETWORK_BIND => config.network.bind = from_json(value)?,
        settings::NETWORK_KEEPALIVE_SECS => config.network.keepalive_secs = from_json(value)?,
        settings::REACHABILITY_PATH => config.reachability.path = from_json(value)?,
        settings::OPENCODE_EXECUTABLE => config.opencode.executable = from_json(value)?,
        settings::OPENCODE_SERVICE_HOSTNAME => config.opencode.service_hostname = from_json(value)?,
        settings::OPENCODE_EXTERNAL_URL => config.opencode.external_url = from_json(value)?,
        settings::AGENTS_IDLE_DETACHED_TTL_MINS => {
            config.agents.idle_detached_ttl_mins = from_json(value)?
        }
        settings::AGENTS_ALLOWED_ROOTS => config.agents.allowed_roots = from_json(value)?,
        settings::PERMISSIONS_DEFAULT => config.permissions.default = from_json(value)?,
        settings::PERMISSIONS_ANSWER_PROMPTS => {
            config.permissions.answer_prompts = from_json(value)?
        }
        settings::DEVICES_TOKEN_LIFETIME_DAYS => {
            config.devices.token_lifetime_days = from_json(value)?
        }
        settings::SECURITY_PAIRING_TTL_SECS => config.security.pairing_ttl_secs = from_json(value)?,
        settings::SECURITY_FAILED_ATTEMPT_LOCKOUT => {
            config.security.failed_attempt_lockout = from_json(value)?
        }
        settings::SECURITY_LAN_PLAIN_HTTP => config.security.lan_plain_http = from_json(value)?,
        settings::LOGGING_FOLDER => config.logging.folder = from_json(value)?,
        settings::LOGGING_LEVEL => config.logging.level = from_json(value)?,
        settings::LOGGING_RETENTION_DAYS => config.logging.retention_days = from_json(value)?,
        settings::LOGGING_CAP_MB => config.logging.cap_mb = from_json(value)?,
        settings::LOGGING_AUDIT_RETENTION_DAYS => {
            config.logging.audit_retention_days = from_json(value)?
        }
        settings::LOGGING_DEVELOPER_ACP_FRAMES => {
            config.logging.developer_acp_frames = from_json(value)?
        }
        settings::BACKUPS_FOLDER => config.backups.folder = from_json(value)?,
        settings::BACKUPS_KEEP_LAST => config.backups.keep_last = from_json(value)?,
        settings::CONSOLES_TITLE_PREFIX => config.consoles.title_prefix = from_json(value)?,
        settings::CONSOLES_USE_BOT_CONSOLE => config.consoles.use_bot_console = from_json(value)?,
        _ => return Err(Error::Setting(format!("unknown setting {key}"))),
    }
    Ok(())
}

fn from_json<T: for<'de> Deserialize<'de>>(value: &Value) -> Result<T, Error> {
    serde_json::from_value(value.clone()).map_err(|err| Error::Setting(err.to_string()))
}

pub struct ConfigStore {
    path: PathBuf,
    paths: Paths,
    config: RwLock<Config>,
    doc: RwLock<DocumentMut>,
    layout_warning: Option<String>,
}

impl ConfigStore {
    pub fn load(paths: &Paths) -> Result<Self, Error> {
        Self::load_at(&paths.config_file, paths)
    }

    pub fn load_at(path: &Path, paths: &Paths) -> Result<Self, Error> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if !path.exists() {
            let config = Config::default();
            let doc = to_document(&config)?;
            atomic_write(path, &render(&doc))?;
            return Ok(Self {
                path: path.to_path_buf(),
                paths: paths.clone(),
                config: RwLock::new(config),
                doc: RwLock::new(doc),
                layout_warning: None,
            });
        }

        let text = fs::read_to_string(path)?;
        let doc: DocumentMut = text
            .parse()
            .map_err(|err: toml_edit::TomlError| Error::message(format!("config: {err}")))?;
        LAYOUT_FALLBACK.with(|cell| cell.set(None));
        let mut config: Config =
            toml::from_str(&text).map_err(|err| Error::message(format!("config: {err}")))?;
        let layout_raw = LAYOUT_FALLBACK.with(|cell| cell.take());
        let mut doc = doc;
        let mut warning = None;
        let mut dirty = false;
        if let Some(raw) = layout_raw {
            warning = Some(format!(
                "invalid ui.popup_layout value {raw:?} in {}; falling back to B",
                path.display()
            ));
            config.ui.popup_layout = PopupLayout::B;
            set_toml_key(&mut doc, settings::UI_POPUP_LAYOUT, &json!("B"))?;
            dirty = true;
        }
        if hub_id_missing(&doc) {
            if config.hub.id.is_empty() {
                config.hub.id = uuid::Uuid::new_v4().to_string();
            }
            set_toml_key(&mut doc, "hub.id", &json!(config.hub.id))?;
            dirty = true;
        }
        if dirty {
            backup_file(
                path,
                &paths.effective_backup_dir(&config.backups.folder),
                "repair config",
                config.backups.keep_last,
            )?;
            atomic_write(path, &render(&doc))?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            paths: paths.clone(),
            config: RwLock::new(config),
            doc: RwLock::new(doc),
            layout_warning: warning,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn snapshot(&self) -> Config {
        self.config
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    /// Warning produced when an invalid popup layout was replaced with B.
    pub fn take_layout_warning(&mut self) -> Option<String> {
        self.layout_warning.take()
    }

    pub fn get_setting(&self, key: &str) -> Option<Value> {
        self.config
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .setting(key)
    }

    pub fn all_settings(&self) -> std::collections::BTreeMap<String, Value> {
        let config = self.config.read().unwrap_or_else(|err| err.into_inner());
        SETTINGS
            .iter()
            .filter_map(|spec| {
                config
                    .setting(spec.key)
                    .map(|value| (spec.key.to_string(), value))
            })
            .collect()
    }

    pub fn set_setting(
        &self,
        key: &str,
        value: &Value,
    ) -> Result<agentlink_protocol::SettingsSetResult, Error> {
        let canonical = settings::validate_setting(key, value).map_err(Error::Setting)?;
        let restart_required = settings::setting_restart_required(key);
        if self.get_setting(key).as_ref() == Some(&canonical) {
            return Ok(agentlink_protocol::SettingsSetResult {
                key: key.to_string(),
                value: canonical,
                restart_required,
            });
        }
        let mut next = self.snapshot();
        assign(&mut next, key, &canonical)?;
        let mut doc = self
            .doc
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        set_toml_key(&mut doc, key, &canonical)?;
        if self.path.exists() {
            let current = self.snapshot();
            backup_file(
                &self.path,
                &self.paths.effective_backup_dir(&current.backups.folder),
                &format!("settings.set {key}"),
                current.backups.keep_last,
            )?;
        }
        atomic_write(&self.path, &render(&doc))?;
        *self.config.write().unwrap_or_else(|err| err.into_inner()) = next;
        *self.doc.write().unwrap_or_else(|err| err.into_inner()) = doc;
        Ok(agentlink_protocol::SettingsSetResult {
            key: key.to_string(),
            value: canonical,
            restart_required,
        })
    }
}

fn hub_id_missing(doc: &DocumentMut) -> bool {
    doc.get("hub")
        .and_then(|item| item.as_table())
        .and_then(|table| table.get("id"))
        .and_then(|item| item.as_str())
        .map(str::is_empty)
        .unwrap_or(true)
}

fn to_document(config: &Config) -> Result<DocumentMut, Error> {
    let body =
        toml::to_string_pretty(config).map_err(|err| Error::message(format!("config: {err}")))?;
    body.parse()
        .map_err(|err: toml_edit::TomlError| Error::message(format!("config: {err}")))
}

fn set_toml_key(doc: &mut DocumentMut, key: &str, value: &Value) -> Result<(), Error> {
    let (table_name, field) = key
        .split_once('.')
        .ok_or_else(|| Error::Setting(format!("invalid setting {key}")))?;
    let item = json_to_item(value)?;
    let root = doc.as_table_mut();
    if !root.contains_key(table_name) {
        root.insert(table_name, toml_edit::table());
    }
    let section = root
        .get_mut(table_name)
        .and_then(|item| item.as_table_mut())
        .ok_or_else(|| Error::Setting(format!("{table_name} is not a table")))?;
    section.insert(field, item);
    Ok(())
}

fn json_to_item(value: &Value) -> Result<toml_edit::Item, Error> {
    match value {
        Value::String(text) => Ok(toml_edit::value(text.as_str())),
        Value::Bool(flag) => Ok(toml_edit::value(*flag)),
        Value::Number(number) => {
            let integer = number
                .as_i64()
                .ok_or_else(|| Error::Setting("number does not fit in an integer".into()))?;
            Ok(toml_edit::value(integer))
        }
        Value::Array(items) => {
            let mut array = toml_edit::Array::new();
            for item in items {
                let Value::String(text) = item else {
                    return Err(Error::Setting("array settings must contain strings".into()));
                };
                array.push(text.as_str());
            }
            Ok(toml_edit::Item::Value(toml_edit::Value::Array(array)))
        }
        _ => Err(Error::Setting("unsupported setting value".into())),
    }
}

fn render(doc: &DocumentMut) -> String {
    let body = doc.to_string();
    if body.starts_with("# Agent Link Companion configuration.") {
        body
    } else {
        format!("{HEADER}\n{body}")
    }
}

fn atomic_write(path: &Path, contents: &str) -> Result<(), Error> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("config.toml");
    let tmp = parent.join(format!(".{name}.tmp"));
    fs::write(&tmp, contents)?;
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            let _ = fs::remove_file(path);
            fs::rename(&tmp, path)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::AdminEndpoint;
    use crate::paths::PathRoots;
    use serde_json::json;

    fn paths(dir: &Path) -> Paths {
        Paths::resolve_with(
            PathRoots {
                app_data: dir.join("app"),
                local_app_data: dir.join("local"),
                debug_logs_root: None,
            },
            AdminEndpoint::for_test(&dir.join("admin.sock")),
        )
    }

    #[test]
    fn new_config_uses_recommended_defaults_and_no_backup() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        paths.ensure().unwrap();
        let store = ConfigStore::load(&paths).unwrap();
        let config = store.snapshot();
        assert_eq!(config.ui.popup_layout, PopupLayout::B);
        assert_eq!(config.reachability.path, ReachabilityPath::TailscaleFunnel);
        assert_eq!(config.network.port, 18765);
        assert_eq!(config.network.bind, BindMode::Loopback);
        assert!(!config.hub.id.is_empty());
        assert!(store.get_setting(settings::UI_POPUP_LAYOUT) == Some(json!("B")));
        assert_eq!(fs::read_dir(&paths.backup_dir).unwrap().count(), 0);
        let text = fs::read_to_string(&paths.config_file).unwrap();
        assert!(text.contains("Do not put secrets"));
        assert!(!text.to_ascii_lowercase().contains("token ="));
    }

    #[test]
    fn invalid_layout_falls_back_to_b_and_is_backed_up() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        paths.ensure().unwrap();
        fs::create_dir_all(&paths.config_dir).unwrap();
        fs::write(
            &paths.config_file,
            "[ui]\npopup_layout = \"nope\"\n[hub]\nid = \"hub-1\"\n",
        )
        .unwrap();
        let mut store = ConfigStore::load(&paths).unwrap();
        assert_eq!(store.snapshot().ui.popup_layout, PopupLayout::B);
        let warning = store.take_layout_warning().unwrap();
        assert!(warning.contains("nope"));
        assert!(warning.contains("falling back to B"));
        let text = fs::read_to_string(&paths.config_file).unwrap();
        assert!(text.contains("popup_layout = \"B\""));
        assert!(fs::read_dir(&paths.backup_dir).unwrap().count() >= 1);
    }

    #[test]
    fn set_setting_backs_up_once_and_rejects_a_bad_layout() {
        let dir = tempfile::tempdir().unwrap();
        let paths = paths(dir.path());
        paths.ensure().unwrap();
        let store = ConfigStore::load(&paths).unwrap();
        let changed = store
            .set_setting(settings::UI_POPUP_LAYOUT, &json!("A"))
            .unwrap();
        assert_eq!(changed.value, json!("A"));
        assert!(!changed.restart_required);
        assert_eq!(fs::read_dir(&paths.backup_dir).unwrap().count(), 1);
        store
            .set_setting(settings::UI_POPUP_LAYOUT, &json!("A"))
            .unwrap();
        assert_eq!(fs::read_dir(&paths.backup_dir).unwrap().count(), 1);
        let err = store
            .set_setting(settings::UI_POPUP_LAYOUT, &json!("Z"))
            .unwrap_err();
        assert!(err.to_string().contains("A"));
        assert_eq!(store.snapshot().ui.popup_layout, PopupLayout::A);
        let port = store
            .set_setting(settings::NETWORK_PORT, &json!(18766))
            .unwrap();
        assert!(port.restart_required);
    }
}
