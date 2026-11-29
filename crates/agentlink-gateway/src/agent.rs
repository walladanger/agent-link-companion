use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use async_trait::async_trait;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};

use crate::error::GatewayError;
use crate::redact::redact;

/// What the gateway knows about a runtime when it asks for a process.
/// Resolving `agent_id` to a command line is the factory's job (WP-02 manifests).
#[derive(Debug, Clone)]
pub struct AgentSpawn {
    pub agent_id: String,
    pub runtime_id: String,
    pub cwd: PathBuf,
    pub stderr_log: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct CommandLine {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
}

/// A live ACP process, or a fake that behaves like one.
/// Messages are JSON values, one ACP JSON-RPC object each (newline-delimited on stdio).
pub struct SpawnedAgent {
    pub from_agent: mpsc::Receiver<Value>,
    pub to_agent: mpsc::Sender<Value>,
    exit_rx: watch::Receiver<Option<i32>>,
    kill: Option<oneshot::Sender<()>>,
}

impl SpawnedAgent {
    pub fn from_parts(
        from_agent: mpsc::Receiver<Value>,
        to_agent: mpsc::Sender<Value>,
        exit_rx: watch::Receiver<Option<i32>>,
        kill: Option<oneshot::Sender<()>>,
    ) -> Self {
        Self {
            from_agent,
            to_agent,
            exit_rx,
            kill,
        }
    }

    pub fn exit_code(&self) -> Option<i32> {
        *self.exit_rx.borrow()
    }

    pub async fn shutdown(mut self) -> Option<i32> {
        if let Some(tx) = self.kill.take() {
            let _ = tx.send(());
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if self.exit_rx.borrow().is_some() {
                return *self.exit_rx.borrow();
            }
            if tokio::time::Instant::now() >= deadline {
                return *self.exit_rx.borrow();
            }
            tokio::select! {
                changed = self.exit_rx.changed() => {
                    if changed.is_err() {
                        return *self.exit_rx.borrow();
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
        *self.exit_rx.borrow()
    }
}

impl Drop for SpawnedAgent {
    fn drop(&mut self) {
        if let Some(tx) = self.kill.take() {
            let _ = tx.send(());
        }
    }
}

/// Process side of the gateway. The hub's supervisor (WP-03) should implement
/// this with a Windows Job Object. [`StdioAgentFactory`] is the portable default
/// used in tests: it pipes stdio and, on Windows, sets `CREATE_NO_WINDOW`.
#[async_trait]
pub trait AgentFactory: Send + Sync {
    async fn spawn(&self, spec: &AgentSpawn) -> Result<SpawnedAgent, GatewayError>;
}

#[async_trait]
pub trait AgentCommand: Send + Sync {
    async fn command_for(&self, agent_id: &str) -> Result<CommandLine, GatewayError>;
}

#[derive(Debug, Default, Clone)]
pub struct StaticCommands {
    map: HashMap<String, CommandLine>,
}

impl StaticCommands {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, agent_id: impl Into<String>, command: CommandLine) {
        self.map.insert(agent_id.into(), command);
    }
}

#[async_trait]
impl AgentCommand for StaticCommands {
    async fn command_for(&self, agent_id: &str) -> Result<CommandLine, GatewayError> {
        self.map
            .get(agent_id)
            .cloned()
            .ok_or(GatewayError::UnknownAgent)
    }
}

pub struct StdioAgentFactory<C> {
    commands: C,
}

impl<C> StdioAgentFactory<C> {
    pub fn new(commands: C) -> Self {
        Self { commands }
    }
}

#[async_trait]
impl<C> AgentFactory for StdioAgentFactory<C>
where
    C: AgentCommand,
{
    async fn spawn(&self, spec: &AgentSpawn) -> Result<SpawnedAgent, GatewayError> {
        let command = self.commands.command_for(&spec.agent_id).await?;
        spawn_stdio(&command, &spec.cwd, spec.stderr_log.as_deref()).await
    }
}

async fn spawn_stdio(
    command: &CommandLine,
    cwd: &Path,
    stderr_log: Option<&Path>,
) -> Result<SpawnedAgent, GatewayError> {
    let mut cmd = Command::new(&command.program);
    cmd.args(&command.args)
        .current_dir(cwd)
        .envs(command.env.iter().cloned())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    hide_console(&mut cmd);
    let mut child = cmd.spawn().map_err(|err| {
        GatewayError::Agent(format!("failed to spawn {}: {err}", command.program))
    })?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| GatewayError::Agent("stdout missing".into()))?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| GatewayError::Agent("stdin missing".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| GatewayError::Agent("stderr missing".into()))?;

    let (from_tx, from_rx) = mpsc::channel(256);
    let (to_tx, mut to_rx) = mpsc::channel::<Value>(64);
    let (kill_tx, kill_rx) = oneshot::channel::<()>();
    let (exit_tx, exit_rx) = watch::channel(None);

    if let Some(path) = stderr_log {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let log_path = stderr_log.map(Path::to_path_buf);
    tokio::spawn(async move {
        let mut lines = BufReader::new(stderr).lines();
        let mut file = log_path.and_then(|path| {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
        });
        while let Ok(Some(line)) = lines.next_line().await {
            let cleaned = redact(&truncate_chars(&line, 2000));
            tracing::debug!(target = "agentlink_gateway::agent", "{cleaned}");
            if let Some(file) = file.as_mut() {
                use std::io::Write;
                let _ = writeln!(file, "{cleaned}");
            }
        }
    });

    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(line) {
                Ok(value) => {
                    if from_tx.send(value).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        target = "agentlink_gateway::agent",
                        error = %err,
                        "ignored a non-JSON stdout line from the agent"
                    );
                }
            }
        }
    });

    tokio::spawn(async move {
        let mut stdin = stdin;
        while let Some(msg) = to_rx.recv().await {
            let mut bytes = match serde_json::to_vec(&msg) {
                Ok(bytes) => bytes,
                Err(_) => continue,
            };
            bytes.push(b'\n');
            if stdin.write_all(&bytes).await.is_err() || stdin.flush().await.is_err() {
                break;
            }
        }
    });

    let child = std::sync::Arc::new(tokio::sync::Mutex::new(child));
    let child_kill = child.clone();
    tokio::spawn(async move {
        let _ = kill_rx.await;
        if let Ok(mut child) = child_kill.try_lock() {
            let _ = child.start_kill();
        } else {
            let mut child = child_kill.lock().await;
            let _ = child.start_kill();
        }
    });
    tokio::spawn(async move {
        loop {
            let status = {
                let mut child = child.lock().await;
                match child.try_wait() {
                    Ok(Some(status)) => Some(status),
                    Ok(None) => None,
                    Err(_) => {
                        let _ = exit_tx.send(None);
                        return;
                    }
                }
            };
            if let Some(status) = status {
                let _ = exit_tx.send(status.code());
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    });

    Ok(SpawnedAgent::from_parts(
        from_rx,
        to_tx,
        exit_rx,
        Some(kill_tx),
    ))
}

fn truncate_chars(input: &str, max: usize) -> String {
    if input.chars().count() <= max {
        return input.to_string();
    }
    input.chars().take(max).collect()
}

#[cfg(windows)]
fn hide_console(cmd: &mut Command) {
    // tokio::process::Command::creation_flags is the Windows hook. 0x08000000
    // is CREATE_NO_WINDOW, so starting an agent does not flash a console.
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_cmd: &mut Command) {}
