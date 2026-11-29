//! Owns agent processes for the hub.
//!
//! A phone disconnect does not stop a runtime. Only [`ProcessSupervisor::stop`]
//! (and dropping the supervisor, which stops everything) kills the tree.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use agentlink_agents::{AgentReport, EnvValue, Protocol};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{broadcast, Notify};

use crate::error::SupervisorError;
use crate::kill::KillHandle;
use crate::log_writer::{log_path, spawn_stderr_log};
use crate::policy::RestartPolicy;
use crate::protocol_shim::RuntimeMode;
use crate::secrets::SecretStore;
use crate::spawn::spawn_child;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessPhase {
    Starting,
    Running,
    Restarting,
    Exited,
    Stopped,
}

impl ProcessPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Restarting => "restarting",
            Self::Exited => "exited",
            Self::Stopped => "stopped",
        }
    }

    pub fn is_alive(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Restarting)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attachment {
    Attached,
    Detached,
}

impl Attachment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attached => "attached",
            Self::Detached => "detached",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub runtime_id: String,
    pub agent_id: String,
    pub phase: ProcessPhase,
    pub attachment: Attachment,
    pub pid: Option<u32>,
    pub exit_code: Option<i32>,
    pub restarts: u32,
    pub log_path: PathBuf,
    pub mode: RuntimeMode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeEvent {
    Started {
        runtime_id: String,
        pid: u32,
    },
    ClientDetached {
        runtime_id: String,
    },
    RestartScheduled {
        runtime_id: String,
        attempt: u32,
        backoff: Duration,
    },
    Exited {
        runtime_id: String,
        code: Option<i32>,
    },
    Stopped {
        runtime_id: String,
    },
}

#[derive(Debug, Clone)]
pub struct StartRequest {
    pub agent_id: String,
    pub runtime_id: Option<String>,
    pub program: OsString,
    pub args: Vec<OsString>,
    pub cwd: PathBuf,
    pub allowed_roots: Vec<PathBuf>,
    pub env: BTreeMap<String, EnvValue>,
    pub restart: RestartPolicy,
    pub log_dir: PathBuf,
    pub mode: RuntimeMode,
}

impl StartRequest {
    pub fn for_agent(
        report: &AgentReport,
        cwd: impl Into<PathBuf>,
        allowed_roots: Vec<PathBuf>,
        log_dir: impl Into<PathBuf>,
        restart: RestartPolicy,
    ) -> Result<Self, SupervisorError> {
        let program = report
            .launch_program
            .clone()
            .ok_or_else(|| SupervisorError::NotInstalled(report.id.clone()))?;
        let mode = if report.protocol == Protocol::Pty {
            RuntimeMode::Pty
        } else {
            RuntimeMode::Acp
        };
        Ok(Self {
            agent_id: report.id.clone(),
            runtime_id: None,
            program: program.into(),
            args: report.launch_args.iter().map(OsString::from).collect(),
            cwd: cwd.into(),
            allowed_roots,
            env: report.env.clone(),
            restart,
            log_dir: log_dir.into(),
            mode,
        })
    }
}

pub struct StartedRuntime {
    pub info: RuntimeInfo,
    pub stdin: ChildStdin,
    pub stdout: ChildStdout,
}

struct Slot {
    info: RuntimeInfo,
    kill: Option<Arc<KillHandle>>,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
    restarted_stdio: Option<(ChildStdin, ChildStdout)>,
}

struct Shared {
    secrets: Arc<dyn SecretStore>,
    runtimes: Mutex<HashMap<String, Slot>>,
    events: broadcast::Sender<RuntimeEvent>,
}

pub struct Supervisor {
    shared: Arc<Shared>,
}

impl Supervisor {
    pub fn new(secrets: Arc<dyn SecretStore>) -> Self {
        let (events, _) = broadcast::channel(128);
        Self {
            shared: Arc::new(Shared {
                secrets,
                runtimes: Mutex::new(HashMap::new()),
                events,
            }),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<RuntimeEvent> {
        self.shared.events.subscribe()
    }

    /// Stdio from a restart. The original pair was returned by [`Self::start`].
    pub fn take_restarted_stdio(&self, runtime_id: &str) -> Option<(ChildStdin, ChildStdout)> {
        let mut runtimes = lock(&self.shared.runtimes);
        runtimes
            .get_mut(runtime_id)
            .and_then(|slot| slot.restarted_stdio.take())
    }
}

pub trait ProcessSupervisor {
    fn start(
        &self,
        request: StartRequest,
    ) -> impl std::future::Future<Output = Result<StartedRuntime, SupervisorError>> + Send;

    fn stop(
        &self,
        runtime_id: &str,
    ) -> impl std::future::Future<Output = Result<(), SupervisorError>> + Send;

    fn stop_all(&self) -> impl std::future::Future<Output = Result<(), SupervisorError>> + Send;

    /// The phone went away. The agent process keeps running.
    fn note_client_disconnected(&self, runtime_id: &str) -> Result<(), SupervisorError>;

    fn list(&self) -> Vec<RuntimeInfo>;
    fn get(&self, runtime_id: &str) -> Option<RuntimeInfo>;
}

impl ProcessSupervisor for Supervisor {
    async fn start(&self, request: StartRequest) -> Result<StartedRuntime, SupervisorError> {
        let runtime_id = match &request.runtime_id {
            Some(id) => validate_runtime_id(id)?,
            None => new_runtime_id(),
        };
        let cwd = ensure_cwd_allowed(&request.cwd, &request.allowed_roots)?;
        let env = resolve_env(self.shared.secrets.as_ref(), &request.env)?;
        {
            let runtimes = lock(&self.shared.runtimes);
            if runtimes
                .get(&runtime_id)
                .is_some_and(|slot| slot.info.phase.is_alive())
            {
                return Err(SupervisorError::AlreadyRunning(runtime_id));
            }
        }
        let file = log_path(&request.log_dir, &request.agent_id, &runtime_id);
        let spawned = spawn_child(&request.program, &request.args, &cwd, &env).await?;
        let pid = spawned.kill.pid();
        let info = RuntimeInfo {
            runtime_id: runtime_id.clone(),
            agent_id: request.agent_id.clone(),
            phase: ProcessPhase::Running,
            attachment: Attachment::Attached,
            pid: Some(pid),
            exit_code: None,
            restarts: 0,
            log_path: file.clone(),
            mode: request.mode,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let spec = RunSpec {
            agent_id: request.agent_id.clone(),
            runtime_id: runtime_id.clone(),
            program: request.program.clone(),
            args: request.args.clone(),
            cwd,
            env,
            restart: request.restart.clone(),
            log_path: file,
            mode: request.mode,
        };
        {
            let mut runtimes = lock(&self.shared.runtimes);
            runtimes.insert(
                runtime_id.clone(),
                Slot {
                    info: info.clone(),
                    kill: Some(Arc::clone(&spawned.kill)),
                    stop: Arc::clone(&stop),
                    notify: Arc::clone(&notify),
                    restarted_stdio: None,
                },
            );
        }
        tracing::info!(
            agent = %request.agent_id,
            runtime = %runtime_id,
            pid,
            "agent runtime started"
        );
        let _ = self.shared.events.send(RuntimeEvent::Started {
            runtime_id: runtime_id.clone(),
            pid,
        });
        let shared = Arc::clone(&self.shared);
        tokio::spawn(async move {
            supervise(
                shared,
                spec,
                spawned.child,
                spawned.stderr,
                spawned.kill,
                stop,
                notify,
            )
            .await;
        });
        Ok(StartedRuntime {
            info,
            stdin: spawned.stdin,
            stdout: spawned.stdout,
        })
    }

    async fn stop(&self, runtime_id: &str) -> Result<(), SupervisorError> {
        self.shared.request_stop(runtime_id)
    }

    async fn stop_all(&self) -> Result<(), SupervisorError> {
        let ids: Vec<String> = lock(&self.shared.runtimes).keys().cloned().collect();
        for id in ids {
            let _ = self.shared.request_stop(&id);
        }
        Ok(())
    }

    fn note_client_disconnected(&self, runtime_id: &str) -> Result<(), SupervisorError> {
        let mut runtimes = lock(&self.shared.runtimes);
        let slot = runtimes
            .get_mut(runtime_id)
            .ok_or_else(|| SupervisorError::RuntimeNotFound(runtime_id.to_string()))?;
        if !slot.info.phase.is_alive() {
            return Err(SupervisorError::RuntimeNotFound(runtime_id.to_string()));
        }
        slot.info.attachment = Attachment::Detached;
        let _ = self.shared.events.send(RuntimeEvent::ClientDetached {
            runtime_id: runtime_id.to_string(),
        });
        tracing::info!(
            runtime = %runtime_id,
            "client disconnected; agent process kept running"
        );
        Ok(())
    }

    fn list(&self) -> Vec<RuntimeInfo> {
        lock(&self.shared.runtimes)
            .values()
            .map(|slot| slot.info.clone())
            .collect()
    }

    fn get(&self, runtime_id: &str) -> Option<RuntimeInfo> {
        lock(&self.shared.runtimes)
            .get(runtime_id)
            .map(|slot| slot.info.clone())
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        let ids: Vec<String> = lock(&self.shared.runtimes).keys().cloned().collect();
        for id in ids {
            let _ = self.shared.request_stop(&id);
        }
    }
}

impl Shared {
    fn request_stop(&self, runtime_id: &str) -> Result<(), SupervisorError> {
        let runtimes = lock(&self.runtimes);
        let slot = runtimes
            .get(runtime_id)
            .ok_or_else(|| SupervisorError::RuntimeNotFound(runtime_id.to_string()))?;
        slot.stop.store(true, Ordering::SeqCst);
        slot.notify.notify_one();
        if let Some(kill) = &slot.kill {
            let _ = kill.kill();
        }
        Ok(())
    }
}

struct RunSpec {
    agent_id: String,
    runtime_id: String,
    program: OsString,
    args: Vec<OsString>,
    cwd: PathBuf,
    env: BTreeMap<String, String>,
    restart: RestartPolicy,
    log_path: PathBuf,
    mode: RuntimeMode,
}

async fn supervise(
    shared: Arc<Shared>,
    spec: RunSpec,
    mut child: Child,
    mut stderr: ChildStderr,
    mut kill: Arc<KillHandle>,
    stop: Arc<AtomicBool>,
    notify: Arc<Notify>,
) {
    let mut completed_starts = 0u32;
    loop {
        let header = format!(
            "# agentlink runtime log\n# agent={} runtime={} mode={:?}\n# stderr is redacted\n",
            spec.agent_id, spec.runtime_id, spec.mode
        );
        let logger = spawn_stderr_log(stderr, spec.log_path.clone(), header);
        let status = child.wait().await.ok();
        let _ = logger.await;
        let _ = kill.kill();
        let code = status.and_then(|status| status.code());
        if stop.load(Ordering::SeqCst) {
            finish(&shared, &spec.runtime_id, ProcessPhase::Stopped, code, None);
            let _ = shared.events.send(RuntimeEvent::Stopped {
                runtime_id: spec.runtime_id.clone(),
            });
            break;
        }
        let next_attempt = completed_starts + 1;
        if code != Some(0) {
            if let Some(delay) = spec.restart.delay_for_attempt(next_attempt) {
                set_phase(
                    &shared,
                    &spec.runtime_id,
                    ProcessPhase::Restarting,
                    None,
                    Some(next_attempt),
                );
                let _ = shared.events.send(RuntimeEvent::RestartScheduled {
                    runtime_id: spec.runtime_id.clone(),
                    attempt: next_attempt,
                    backoff: delay,
                });
                if !stop.load(Ordering::SeqCst) {
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = notify.notified() => {}
                    }
                }
                if stop.load(Ordering::SeqCst) {
                    finish(&shared, &spec.runtime_id, ProcessPhase::Stopped, code, None);
                    let _ = shared.events.send(RuntimeEvent::Stopped {
                        runtime_id: spec.runtime_id.clone(),
                    });
                    break;
                }
                match spawn_child(&spec.program, &spec.args, &spec.cwd, &spec.env).await {
                    Ok(spawned) => {
                        let pid = spawned.kill.pid();
                        {
                            let mut runtimes = lock(&shared.runtimes);
                            if let Some(slot) = runtimes.get_mut(&spec.runtime_id) {
                                slot.kill = Some(Arc::clone(&spawned.kill));
                                slot.restarted_stdio = Some((spawned.stdin, spawned.stdout));
                                slot.info.phase = ProcessPhase::Running;
                                slot.info.pid = Some(pid);
                                slot.info.restarts = next_attempt;
                                slot.info.exit_code = None;
                            }
                        }
                        child = spawned.child;
                        stderr = spawned.stderr;
                        kill = spawned.kill;
                        completed_starts = next_attempt;
                        let _ = shared.events.send(RuntimeEvent::Started {
                            runtime_id: spec.runtime_id.clone(),
                            pid,
                        });
                        continue;
                    }
                    Err(err) => {
                        tracing::warn!(
                            runtime = %spec.runtime_id,
                            error = %err,
                            "agent restart failed"
                        );
                    }
                }
            }
        }
        finish(&shared, &spec.runtime_id, ProcessPhase::Exited, code, None);
        let _ = shared.events.send(RuntimeEvent::Exited {
            runtime_id: spec.runtime_id.clone(),
            code,
        });
        break;
    }
}

fn finish(
    shared: &Shared,
    runtime_id: &str,
    phase: ProcessPhase,
    code: Option<i32>,
    pid: Option<Option<u32>>,
) {
    let mut runtimes = lock(&shared.runtimes);
    if let Some(slot) = runtimes.get_mut(runtime_id) {
        slot.info.phase = phase;
        slot.info.exit_code = code;
        if let Some(pid) = pid {
            slot.info.pid = pid;
        }
        slot.kill = None;
    }
}

fn set_phase(
    shared: &Shared,
    runtime_id: &str,
    phase: ProcessPhase,
    code: Option<i32>,
    restarts: Option<u32>,
) {
    let mut runtimes = lock(&shared.runtimes);
    if let Some(slot) = runtimes.get_mut(runtime_id) {
        slot.info.phase = phase;
        if let Some(code) = code {
            slot.info.exit_code = Some(code);
        }
        if let Some(restarts) = restarts {
            slot.info.restarts = restarts;
        }
    }
}

pub fn ensure_cwd_allowed(cwd: &Path, roots: &[PathBuf]) -> Result<PathBuf, SupervisorError> {
    if roots.is_empty() {
        return Err(SupervisorError::Forbidden(
            "no allowed project roots are configured".into(),
        ));
    }
    let resolved = cwd.canonicalize().map_err(|err| {
        SupervisorError::Forbidden(format!("{} cannot be resolved ({err})", cwd.display()))
    })?;
    for root in roots {
        let Ok(root) = root.canonicalize() else {
            continue;
        };
        if resolved == root || resolved.starts_with(&root) {
            return Ok(resolved);
        }
    }
    Err(SupervisorError::Forbidden(format!(
        "{} is outside the allowed project roots",
        resolved.display()
    )))
}

fn resolve_env(
    secrets: &dyn SecretStore,
    bindings: &BTreeMap<String, EnvValue>,
) -> Result<BTreeMap<String, String>, SupervisorError> {
    let mut resolved = BTreeMap::new();
    for (key, value) in bindings {
        match value {
            EnvValue::Literal(text) => {
                resolved.insert(key.clone(), text.clone());
            }
            EnvValue::Secret { secret } => match secrets.get(secret) {
                Ok(Some(text)) => {
                    resolved.insert(key.clone(), text);
                }
                Ok(None) => return Err(SupervisorError::SecretMissing(secret.clone())),
                Err(message) => {
                    return Err(SupervisorError::SecretBackend {
                        name: secret.clone(),
                        message,
                    });
                }
            },
        }
    }
    Ok(resolved)
}

fn validate_runtime_id(id: &str) -> Result<String, SupervisorError> {
    let ok = !id.is_empty()
        && id.len() <= 80
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if ok {
        Ok(id.to_string())
    } else {
        Err(SupervisorError::Invalid(format!(
            "runtime id '{id}' must be [A-Za-z0-9_-]{{1,80}}"
        )))
    }
}

fn new_runtime_id() -> String {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("rt_{nanos:x}{n:x}")
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}
