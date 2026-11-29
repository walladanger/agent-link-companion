use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentlink_pairing::{redact, LogSink};
use async_trait::async_trait;

use crate::backup::ConfigBackup;
use crate::cli::{CommandOutput, OpenCodeCli};
use crate::error::OpenCodeError;
use crate::link::normalize_public;
use crate::parse::{self, OpenCodeVersion, ServiceSnapshot};
use crate::process_list::{looks_like_standalone_serve, ProcessList};
use crate::AddDeviceError;

const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const STATUS_TIMEOUT: Duration = Duration::from_secs(10);
const PAIR_TIMEOUT: Duration = Duration::from_secs(20);
const MUTATE_TIMEOUT: Duration = Duration::from_secs(20);

/// Windows default from the OpenCode docs. Callers must prefer the port from
/// `opencode service status`; a community page has also quoted 45278, so this
/// constant is a hint only.
pub const WINDOWS_DEFAULT_PORT_HINT: u16 = 28894;

#[derive(Debug, Clone)]
pub struct OpenCodeSettings {
    pub executable: PathBuf,
    pub external_url: Option<String>,
    /// Bind address passed to `opencode service set hostname`. Loopback is the safe default.
    pub service_hostname: String,
}

impl Default for OpenCodeSettings {
    fn default() -> Self {
        Self {
            executable: PathBuf::from("opencode"),
            external_url: None,
            service_hostname: "127.0.0.1".into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenCodeReport {
    pub installed: bool,
    pub version: Option<OpenCodeVersion>,
    pub service_running: bool,
    pub service_url: Option<String>,
    pub service_port: Option<u16>,
    pub bind_hostname: Option<String>,
    pub disabled: bool,
    pub standalone_warning: Option<String>,
    pub pairing_available: bool,
    pub note: Option<String>,
}

impl OpenCodeReport {
    fn missing() -> Self {
        Self {
            installed: false,
            version: None,
            service_running: false,
            service_url: None,
            service_port: None,
            bind_hostname: None,
            disabled: false,
            standalone_warning: None,
            pairing_available: false,
            note: Some("OpenCode is not installed".into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchPreview {
    pub hostname: String,
    pub backup_reason: String,
    pub commands: Vec<Vec<String>>,
}

struct Inner {
    cli: Arc<dyn OpenCodeCli>,
    settings: Mutex<OpenCodeSettings>,
    backup: Arc<dyn ConfigBackup>,
    log: Arc<dyn LogSink>,
    processes: Arc<dyn ProcessList>,
}

/// Detection, `opencode pair`, and the switch from standalone `serve` to the shared service.
#[derive(Clone)]
pub struct OpenCodeService {
    inner: Arc<Inner>,
}

impl OpenCodeService {
    pub fn new(
        cli: Arc<dyn OpenCodeCli>,
        settings: OpenCodeSettings,
        backup: Arc<dyn ConfigBackup>,
        log: Arc<dyn LogSink>,
        processes: Arc<dyn ProcessList>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                cli,
                settings: Mutex::new(settings),
                backup,
                log,
                processes,
            }),
        }
    }

    pub fn external_url(&self) -> Option<String> {
        self.inner
            .settings
            .lock()
            .expect("settings")
            .external_url
            .clone()
    }

    pub fn set_external_url(&self, url: Option<String>) {
        self.inner.settings.lock().expect("settings").external_url = url;
    }

    pub fn service_hostname(&self) -> String {
        self.inner
            .settings
            .lock()
            .expect("settings")
            .service_hostname
            .clone()
    }

    pub fn log(&self, message: &str) {
        self.inner.log.record(message);
    }

    pub async fn detect(&self) -> Result<OpenCodeReport, OpenCodeError> {
        let version_out = match self.inner.cli.run(&["--version"], VERSION_TIMEOUT).await {
            Err(OpenCodeError::NotInstalled) => return Ok(OpenCodeReport::missing()),
            Err(err) => return Err(err),
            Ok(output) => output,
        };
        if version_out.status != 0
            && parse::parse_version(&version_out.stdout).is_none()
            && (version_out
                .stderr
                .to_ascii_lowercase()
                .contains("not found")
                || version_out.status == 127)
        {
            return Ok(OpenCodeReport::missing());
        }
        let version = parse::parse_version(&version_out.stdout);
        let status_out = self
            .inner
            .cli
            .run(&["service", "status"], STATUS_TIMEOUT)
            .await?;
        let snapshot = parse::parse_service_status(&status_out.stdout, status_out.status);
        let bind_hostname = match self
            .inner
            .cli
            .run(&["service", "get", "hostname"], STATUS_TIMEOUT)
            .await
        {
            Ok(output) if output.status == 0 => {
                let line = output.stdout.trim();
                if line.is_empty() {
                    None
                } else {
                    Some(line.to_owned())
                }
            }
            _ => None,
        };
        self.finish_report(version, snapshot, bind_hostname)
    }

    fn finish_report(
        &self,
        version: Option<OpenCodeVersion>,
        snapshot: ServiceSnapshot,
        bind_hostname: Option<String>,
    ) -> Result<OpenCodeReport, OpenCodeError> {
        let standalone = self
            .inner
            .processes
            .command_lines()
            .into_iter()
            .find(|line| looks_like_standalone_serve(line));
        let standalone_warning = match (&standalone, snapshot.running) {
            (Some(_), false) => Some(
                "OpenCode is running only as a standalone `opencode serve`. Pairing needs the shared service."
                    .into(),
            ),
            (Some(_), true) => Some(
                "A standalone `opencode serve` is also running. Pairing uses the shared service."
                    .into(),
            ),
            _ => None,
        };
        let old_major = version.as_ref().is_some_and(|version| version.major < 2);
        let pairing_available = !old_major && snapshot.running && !snapshot.disabled;
        let note = if old_major {
            Some(
                "OpenCode 1 has no pairing QR. Pairing needs the OpenCode 2 shared service.".into(),
            )
        } else if snapshot.disabled {
            Some(
                "The shared service is disabled. Unset disabled and start it before pairing."
                    .into(),
            )
        } else if !snapshot.running {
            Some("The shared service is not running.".into())
        } else {
            None
        };
        Ok(OpenCodeReport {
            installed: true,
            version,
            service_running: snapshot.running,
            service_url: snapshot.url,
            service_port: snapshot.port,
            bind_hostname,
            disabled: snapshot.disabled,
            standalone_warning,
            pairing_available,
            note,
        })
    }

    /// Run `opencode pair --url <external>` and return only the one-time code.
    /// Stdout is logged after redaction. The code itself is not logged.
    pub async fn pair(&self, external_url: &str) -> Result<String, OpenCodeError> {
        let url = normalize_public(external_url).map_err(|err| match err {
            AddDeviceError::Loopback => {
                OpenCodeError::Address("loopback addresses are refused".into())
            }
            other => OpenCodeError::Address(other.to_string()),
        })?;
        let output = self
            .inner
            .cli
            .run(&["pair", "--url", &url], PAIR_TIMEOUT)
            .await?;
        self.log_output("opencode pair", &output);
        match parse::parse_pair_output(&output.stdout, &url) {
            Ok(parsed) => {
                self.inner
                    .log
                    .record("parsed opencode pairing code [redacted]");
                Ok(parsed.code)
            }
            Err(err) => {
                if output.status != 0 {
                    Err(OpenCodeError::Command(format!(
                        "opencode pair exited {}",
                        output.status
                    )))
                } else {
                    Err(err)
                }
            }
        }
    }

    pub fn preview_switch(&self, hostname: &str) -> Result<SwitchPreview, OpenCodeError> {
        validate_hostname(hostname)?;
        Ok(SwitchPreview {
            hostname: hostname.to_owned(),
            backup_reason: switch_reason().into(),
            commands: vec![
                vec![
                    "opencode".into(),
                    "debug".into(),
                    "paths".into(),
                    "config".into(),
                ],
                vec![
                    "opencode".into(),
                    "service".into(),
                    "set".into(),
                    "hostname".into(),
                    hostname.into(),
                ],
                vec!["opencode".into(), "service".into(), "start".into()],
            ],
        })
    }

    /// Back up the OpenCode config path, then point the shared service at `hostname` and start it.
    /// A standalone `opencode serve` process is left running; stopping it would drop that server's sessions.
    pub async fn apply_switch(&self, hostname: &str) -> Result<OpenCodeReport, OpenCodeError> {
        validate_hostname(hostname)?;
        let status_out = self
            .inner
            .cli
            .run(&["service", "status"], STATUS_TIMEOUT)
            .await?;
        let snapshot = parse::parse_service_status(&status_out.stdout, status_out.status);
        let paths = self
            .inner
            .cli
            .run(&["debug", "paths", "config"], STATUS_TIMEOUT)
            .await?;
        if paths.status != 0 {
            return Err(OpenCodeError::Command(
                "opencode debug paths config failed".into(),
            ));
        }
        let config_path = config_path_from_stdout(&paths.stdout)?;
        self.inner
            .backup
            .backup_file(Path::new(&config_path), switch_reason())?;
        if snapshot.disabled {
            let unset = self
                .inner
                .cli
                .run(&["service", "unset", "disabled"], MUTATE_TIMEOUT)
                .await?;
            if unset.status != 0 {
                return Err(OpenCodeError::Command(
                    "opencode service unset disabled failed".into(),
                ));
            }
        }
        let set = self
            .inner
            .cli
            .run(&["service", "set", "hostname", hostname], MUTATE_TIMEOUT)
            .await?;
        if set.status != 0 {
            return Err(OpenCodeError::Command(
                "opencode service set hostname failed".into(),
            ));
        }
        let start = self
            .inner
            .cli
            .run(&["service", "start"], MUTATE_TIMEOUT)
            .await?;
        if start.status != 0 {
            return Err(OpenCodeError::Command(
                "opencode service start failed".into(),
            ));
        }
        self.detect().await
    }

    fn log_output(&self, label: &str, output: &CommandOutput) {
        self.inner
            .log
            .record(&format!("{label} stdout: {}", redact(&output.stdout)));
        if !output.stderr.is_empty() {
            self.inner
                .log
                .record(&format!("{label} stderr: {}", redact(&output.stderr)));
        }
    }
}

fn switch_reason() -> &'static str {
    "switch standalone opencode serve to the shared service"
}

fn validate_hostname(hostname: &str) -> Result<(), OpenCodeError> {
    let bad = hostname.is_empty()
        || hostname.len() > 255
        || hostname.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '"' | '\'' | '&' | ';' | '|' | '$' | '`' | '\\')
        });
    if bad {
        Err(OpenCodeError::Address(
            "hostname must be a single bind address".into(),
        ))
    } else {
        Ok(())
    }
}

fn config_path_from_stdout(stdout: &str) -> Result<PathBuf, OpenCodeError> {
    stdout
        .lines()
        .map(str::trim)
        .rfind(|line| !line.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| OpenCodeError::Command("opencode debug paths config printed nothing".into()))
}

/// Hub-facing OpenCode control. The hub calls this; it does not spawn the CLI itself.
#[async_trait]
pub trait OpenCodeControl: Send + Sync {
    async fn detect(&self) -> Result<OpenCodeReport, OpenCodeError>;
    async fn pair(&self, external_url: &str) -> Result<String, OpenCodeError>;
    async fn apply_switch(&self, hostname: &str) -> Result<OpenCodeReport, OpenCodeError>;
}

#[async_trait]
impl OpenCodeControl for OpenCodeService {
    async fn detect(&self) -> Result<OpenCodeReport, OpenCodeError> {
        OpenCodeService::detect(self).await
    }

    async fn pair(&self, external_url: &str) -> Result<String, OpenCodeError> {
        OpenCodeService::pair(self, external_url).await
    }

    async fn apply_switch(&self, hostname: &str) -> Result<OpenCodeReport, OpenCodeError> {
        OpenCodeService::apply_switch(self, hostname).await
    }
}
