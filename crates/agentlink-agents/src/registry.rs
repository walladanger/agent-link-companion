//! Load manifests, scan for binaries, and answer `GET /v1/agents`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::backup::backup_file;
use crate::builtin::builtin_manifests;
use crate::console::{open_yellow_console, yellow_console_plan, ConsolePlan};
use crate::error::AgentsError;
use crate::locate::{locate, path_dirs_from_env, LocateContext, LocateSource};
use crate::manifest::{merge_manifest, Manifest};
use crate::paths::PathContext;
use crate::probe::{probe_acp, ProbeOutcome};
use crate::protocol_shim::AgentsResponse;
use crate::registry_import::{manifest_from_registry_agent, parse_registry, ImportOutcome};
use crate::report::{report_shell, AgentReport, AgentStatus};
use crate::summary::AgentSectionSummary;
use crate::version::capture_version;

#[derive(Debug, Clone)]
pub struct RegistryConfig {
    pub paths: PathContext,
    pub version_timeout: Duration,
    pub probe_timeout: Duration,
    pub scan_interval: Duration,
    /// `None` uses the process PATH. Tests pass an explicit list.
    pub path_dirs: Option<Vec<PathBuf>>,
}

impl RegistryConfig {
    pub fn new(paths: PathContext) -> Self {
        Self {
            paths,
            version_timeout: Duration::from_secs(5),
            probe_timeout: Duration::from_secs(5),
            scan_interval: Duration::from_secs(10 * 60),
            path_dirs: None,
        }
    }
}

#[derive(Debug, Clone)]
enum ManifestSource {
    Builtin,
    User(PathBuf),
}

struct LoadedManifest {
    manifest: Manifest,
    source: ManifestSource,
}

struct Inner {
    loaded: Vec<LoadedManifest>,
    reports: Vec<AgentReport>,
    scan_count: u64,
}

pub struct AgentRegistry {
    config: RegistryConfig,
    inner: Mutex<Inner>,
    scan_lock: Mutex<()>,
    cv: Condvar,
}

pub struct ScanHandle {
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for ScanHandle {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub trait AgentCatalog: Send + Sync {
    fn list_agents(&self) -> AgentsResponse;
    fn rescan(&self) -> Result<AgentsResponse, AgentsError>;
    fn probe(&self, agent_id: &str) -> Result<AgentReport, AgentsError>;
    fn install_console_plan(&self, agent_id: &str) -> Result<ConsolePlan, AgentsError>;
    fn open_install_console(&self, agent_id: &str) -> Result<(), AgentsError>;
    fn set_enabled(&self, agent_id: &str, enabled: bool) -> Result<(), AgentsError>;
    fn import_registry_json(
        &self,
        json: &str,
        registry_agent_id: &str,
        platform: &str,
        replace_builtin: bool,
    ) -> Result<ImportOutcome, AgentsError>;
    fn section_summary(&self) -> AgentSectionSummary;
    fn get(&self, agent_id: &str) -> Option<AgentReport>;
}

impl AgentRegistry {
    /// Load manifests and scan once. Call [`Self::start_periodic_scan`] for
    /// the 10 minute repeat. The two are split so tests can scan without a
    /// background thread.
    pub fn open(config: RegistryConfig) -> Result<Arc<Self>, AgentsError> {
        let registry = Arc::new(Self {
            config,
            inner: Mutex::new(Inner {
                loaded: Vec::new(),
                reports: Vec::new(),
                scan_count: 0,
            }),
            scan_lock: Mutex::new(()),
            cv: Condvar::new(),
        });
        registry.rescan()?;
        Ok(registry)
    }

    pub fn open_and_watch(config: RegistryConfig) -> Result<(Arc<Self>, ScanHandle), AgentsError> {
        let registry = Self::open(config)?;
        let handle = registry.start_periodic_scan();
        Ok((registry, handle))
    }

    pub fn start_periodic_scan(self: &Arc<Self>) -> ScanHandle {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let registry = Arc::clone(self);
        let interval = self.config.scan_interval;
        let thread = std::thread::Builder::new()
            .name("agentlink-agent-scan".into())
            .spawn(move || {
                while !flag.load(std::sync::atomic::Ordering::SeqCst) {
                    if !sleep_interruptible(interval, &flag) {
                        break;
                    }
                    if flag.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    if let Err(err) = registry.rescan() {
                        tracing::warn!(error = %err, "periodic agent scan failed");
                    }
                }
            })
            .expect("spawn agent scan thread");
        ScanHandle {
            stop,
            thread: Some(thread),
        }
    }

    pub fn wait_for_scans(&self, min_count: u64, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.lock_inner();
        while guard.scan_count < min_count {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let (next, result) = self
                .cv
                .wait_timeout(guard, deadline.saturating_duration_since(now))
                .unwrap_or_else(|err| err.into_inner());
            guard = next;
            if result.timed_out() && guard.scan_count < min_count {
                return false;
            }
        }
        true
    }

    pub fn scan_count(&self) -> u64 {
        self.lock_inner().scan_count
    }

    fn lock_inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn path_dirs(&self) -> Vec<PathBuf> {
        self.config
            .path_dirs
            .clone()
            .unwrap_or_else(path_dirs_from_env)
    }
}

impl AgentCatalog for AgentRegistry {
    fn list_agents(&self) -> AgentsResponse {
        AgentsResponse {
            agents: self
                .lock_inner()
                .reports
                .iter()
                .map(AgentReport::to_list_item)
                .collect(),
        }
    }

    fn rescan(&self) -> Result<AgentsResponse, AgentsError> {
        let _scan = self.scan_lock.lock().unwrap_or_else(|err| err.into_inner());
        let loaded = load_manifests(&self.config.paths)?;
        let path_dirs = self.path_dirs();
        let ctx = LocateContext {
            paths: &self.config.paths,
            path_dirs: &path_dirs,
            search_host_path: self.config.path_dirs.is_none(),
        };
        let reports: Vec<AgentReport> = loaded
            .iter()
            .map(|loaded| detect_manifest(&loaded.manifest, &ctx, self.config.version_timeout))
            .collect();
        let response = AgentsResponse {
            agents: reports.iter().map(AgentReport::to_list_item).collect(),
        };
        let mut inner = self.lock_inner();
        inner.loaded = loaded;
        inner.reports = reports;
        inner.scan_count += 1;
        self.cv.notify_all();
        Ok(response)
    }

    fn probe(&self, agent_id: &str) -> Result<AgentReport, AgentsError> {
        let (program, args, manifest) = {
            let inner = self.lock_inner();
            let report = inner
                .reports
                .iter()
                .find(|report| report.id == agent_id)
                .ok_or_else(|| AgentsError::UnknownAgent(agent_id.to_string()))?;
            let manifest = inner
                .loaded
                .iter()
                .find(|loaded| loaded.manifest.id == agent_id)
                .map(|loaded| loaded.manifest.clone())
                .ok_or_else(|| AgentsError::UnknownAgent(agent_id.to_string()))?;
            let program = report.launch_program.clone().ok_or_else(|| {
                AgentsError::Message(format!("agent '{agent_id}' is not installed"))
            })?;
            (program, report.launch_args.clone(), manifest)
        };
        let outcome = probe_acp(&manifest, &program, &args, self.config.probe_timeout)?;
        let mut inner = self.lock_inner();
        let report = inner
            .reports
            .iter_mut()
            .find(|report| report.id == agent_id)
            .ok_or_else(|| AgentsError::UnknownAgent(agent_id.to_string()))?;
        apply_probe(report, outcome);
        Ok(report.clone())
    }

    fn install_console_plan(&self, agent_id: &str) -> Result<ConsolePlan, AgentsError> {
        let hint = {
            let inner = self.lock_inner();
            let report = inner
                .reports
                .iter()
                .find(|report| report.id == agent_id)
                .ok_or_else(|| AgentsError::UnknownAgent(agent_id.to_string()))?;
            report.install_hint.clone()
        };
        let command = install_command_from_hint(&hint)
            .ok_or_else(|| AgentsError::NoInstallCommand(hint.clone()))?;
        let purpose = format!("Install {}", self.display_name(agent_id));
        yellow_console_plan(&purpose, command)
    }

    fn open_install_console(&self, agent_id: &str) -> Result<(), AgentsError> {
        let plan = self.install_console_plan(agent_id)?;
        open_yellow_console(&plan)
    }

    fn set_enabled(&self, agent_id: &str, enabled: bool) -> Result<(), AgentsError> {
        let path = {
            let inner = self.lock_inner();
            let loaded = inner
                .loaded
                .iter()
                .find(|loaded| loaded.manifest.id == agent_id)
                .ok_or_else(|| AgentsError::UnknownAgent(agent_id.to_string()))?;
            match &loaded.source {
                ManifestSource::User(path) => path.clone(),
                ManifestSource::Builtin => self
                    .config
                    .paths
                    .agents_dir()
                    .join(format!("{agent_id}.toml")),
            }
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|err| AgentsError::io_path(parent, err))?;
        }
        if path.is_file() {
            backup_file(
                &self.config.paths,
                &path,
                &format!("set enabled={enabled} on {agent_id}"),
            )?;
        }
        write_enabled(&path, agent_id, enabled)?;
        self.rescan()?;
        Ok(())
    }

    fn import_registry_json(
        &self,
        json: &str,
        registry_agent_id: &str,
        platform: &str,
        replace_builtin: bool,
    ) -> Result<ImportOutcome, AgentsError> {
        let file = parse_registry(json)?;
        let agent = file
            .agents
            .iter()
            .find(|agent| agent.id == registry_agent_id)
            .ok_or_else(|| {
                AgentsError::Message(format!("ACP registry has no agent '{registry_agent_id}'"))
            })?;
        if let Some(builtin) = self.covered_builtin(&agent.id) {
            if !replace_builtin {
                return Ok(ImportOutcome::AlreadyCovered {
                    builtin_id: builtin,
                    registry_id: agent.id.clone(),
                });
            }
        }
        let mut manifest = manifest_from_registry_agent(agent, platform)?;
        if let Some(builtin_id) = self.covered_builtin(&agent.id) {
            manifest.id = builtin_id;
        }
        let dir = self.config.paths.agents_dir();
        fs::create_dir_all(&dir).map_err(|err| AgentsError::io_path(&dir, err))?;
        let path = dir.join(format!("{}.toml", manifest.id));
        if path.is_file() {
            backup_file(
                &self.config.paths,
                &path,
                &format!("import ACP registry entry {}", agent.id),
            )?;
        }
        let text = manifest.to_toml()?;
        fs::write(&path, text).map_err(|err| AgentsError::io_path(&path, err))?;
        self.rescan()?;
        Ok(ImportOutcome::Wrote {
            id: manifest.id,
            path,
        })
    }

    fn section_summary(&self) -> AgentSectionSummary {
        AgentSectionSummary::from_reports(&self.lock_inner().reports)
    }

    fn get(&self, agent_id: &str) -> Option<AgentReport> {
        self.lock_inner()
            .reports
            .iter()
            .find(|report| report.id == agent_id)
            .cloned()
    }
}

impl AgentRegistry {
    fn display_name(&self, agent_id: &str) -> String {
        self.lock_inner()
            .reports
            .iter()
            .find(|report| report.id == agent_id)
            .map(|report| report.display_name.clone())
            .unwrap_or_else(|| agent_id.to_string())
    }

    fn covered_builtin(&self, registry_id: &str) -> Option<String> {
        self.lock_inner().loaded.iter().find_map(|loaded| {
            let manifest = &loaded.manifest;
            let covered =
                manifest.id == registry_id || manifest.registry_id.as_deref() == Some(registry_id);
            covered.then(|| manifest.id.clone())
        })
    }
}

fn install_command_from_hint(hint: &str) -> Option<&str> {
    let hint = hint.trim();
    if hint.is_empty() || hint.contains("://") {
        None
    } else {
        Some(hint)
    }
}

fn apply_probe(report: &mut AgentReport, outcome: ProbeOutcome) {
    report.status = outcome.status;
    report.auth_hints = outcome.auth_methods;
    if let Some(raw) = outcome.raw {
        let mut capabilities = serde_json::Map::new();
        if let Some(version) = outcome.protocol_version {
            capabilities.insert("protocolVersion".into(), version);
        }
        if let Some(caps) = outcome.agent_capabilities {
            capabilities.insert("agentCapabilities".into(), caps);
        }
        if let Some(info) = outcome.agent_info {
            capabilities.insert("agentInfo".into(), info);
        }
        capabilities.insert("initialize".into(), raw);
        report.capabilities = Some(serde_json::Value::Object(capabilities));
    }
    if let Some(message) = outcome.message {
        report.notes.push(message);
    }
}

fn detect_manifest(manifest: &Manifest, ctx: &LocateContext<'_>, timeout: Duration) -> AgentReport {
    let mut report = report_shell(manifest);
    if let Some((hit, args)) = resolve_launch(manifest, ctx) {
        let version = if hit.source == LocateSource::ZcodeInstall {
            tracing::info!(
                agent = %manifest.id,
                path = %hit.path.display(),
                "skipping version probe for a Zcode bundle"
            );
            None
        } else {
            capture_version(&hit.path, &manifest.detect.version_args, timeout).version
        };
        report.status = AgentStatus::Ready;
        report.version = version;
        report.path = Some(hit.path.clone());
        report.locate_source = Some(hit.source);
        report.launch_program = Some(hit.path);
        report.launch_args = args;
        return report;
    }

    let mut seen = Vec::new();
    for command in &manifest.detect.commands {
        for hit in locate(command, ctx) {
            let note = format!(
                "found {} at {} ({}) but it is not the ACP launch command",
                command,
                hit.path.display(),
                hit.source.as_str()
            );
            if !seen.contains(&note) {
                seen.push(note);
            }
        }
    }
    if manifest.id == "zcode" {
        for bundle in ctx.paths.zcode_bundle_candidates() {
            if bundle.is_file() {
                seen.push(format!(
                    "Zcode bundle found at {}; install the zcode-acp-server bridge",
                    bundle.display()
                ));
            }
        }
    }
    report.notes.extend(seen);
    tracing::info!(
        agent = %manifest.id,
        status = "not installed",
        "agent not installed"
    );
    report
}

fn resolve_launch(
    manifest: &Manifest,
    ctx: &LocateContext<'_>,
) -> Option<(crate::locate::LocatedCommand, Vec<String>)> {
    if let Some(hit) = locate(&manifest.launch.command, ctx).into_iter().next() {
        return Some((hit, manifest.launch.args.clone()));
    }
    if let Some(fallback) = &manifest.launch.fallback_command {
        if let Some(hit) = locate(fallback, ctx).into_iter().next() {
            let args = if manifest.launch.fallback_args.is_empty() {
                manifest.launch.args.clone()
            } else {
                manifest.launch.fallback_args.clone()
            };
            return Some((hit, args));
        }
    }
    None
}

fn load_manifests(paths: &PathContext) -> Result<Vec<LoadedManifest>, AgentsError> {
    let mut loaded: Vec<LoadedManifest> = builtin_manifests()?
        .into_iter()
        .map(|manifest| LoadedManifest {
            manifest,
            source: ManifestSource::Builtin,
        })
        .collect();
    let dir = paths.agents_dir();
    if !dir.is_dir() {
        return Ok(loaded);
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .map_err(|err| AgentsError::io_path(&dir, err))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
        })
        .collect();
    files.sort();
    for path in files {
        match load_user_manifest(&path, &loaded) {
            Ok(manifest) => {
                if let Some(existing) = loaded
                    .iter_mut()
                    .find(|item| item.manifest.id == manifest.id)
                {
                    existing.manifest = manifest;
                    existing.source = ManifestSource::User(path);
                } else {
                    loaded.push(LoadedManifest {
                        manifest,
                        source: ManifestSource::User(path),
                    });
                }
            }
            Err(err) => {
                tracing::warn!(path = %path.display(), error = %err, "skipping user agent manifest");
            }
        }
    }
    Ok(loaded)
}

fn load_user_manifest(path: &Path, loaded: &[LoadedManifest]) -> Result<Manifest, AgentsError> {
    let text = fs::read_to_string(path).map_err(|err| AgentsError::io_path(path, err))?;
    let value: toml::Value = toml::from_str(&text).map_err(|err| AgentsError::InvalidManifest {
        path: path.display().to_string(),
        message: err.to_string(),
    })?;
    let id =
        value
            .get("id")
            .and_then(|id| id.as_str())
            .ok_or_else(|| AgentsError::InvalidManifest {
                path: path.display().to_string(),
                message: "user manifest is missing id".into(),
            })?;
    if let Some(base) = loaded.iter().find(|item| item.manifest.id == id) {
        merge_manifest(&base.manifest, &text, path)
    } else {
        Manifest::parse(&text, &path.display().to_string())
    }
}

fn write_enabled(path: &Path, id: &str, enabled: bool) -> Result<(), AgentsError> {
    let mut value = if path.is_file() {
        let text = fs::read_to_string(path).map_err(|err| AgentsError::io_path(path, err))?;
        toml::from_str(&text).map_err(|err| AgentsError::InvalidManifest {
            path: path.display().to_string(),
            message: err.to_string(),
        })?
    } else {
        let mut table = toml::map::Map::new();
        table.insert("id".into(), toml::Value::String(id.to_string()));
        toml::Value::Table(table)
    };
    if let toml::Value::Table(table) = &mut value {
        table.insert("enabled".into(), toml::Value::Boolean(enabled));
    } else {
        return Err(AgentsError::InvalidManifest {
            path: path.display().to_string(),
            message: "manifest root must be a table".into(),
        });
    }
    let text = toml::to_string(&value).map_err(|err| AgentsError::Message(err.to_string()))?;
    fs::write(path, text).map_err(|err| AgentsError::io_path(path, err))
}

fn sleep_interruptible(total: Duration, stop: &std::sync::atomic::AtomicBool) -> bool {
    let step = Duration::from_millis(50);
    let mut left = total;
    while !left.is_zero() {
        if stop.load(std::sync::atomic::Ordering::SeqCst) {
            return false;
        }
        let slice = if left < step { left } else { step };
        std::thread::sleep(slice);
        left = left.saturating_sub(slice);
    }
    true
}
