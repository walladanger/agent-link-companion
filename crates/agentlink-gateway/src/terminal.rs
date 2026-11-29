use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::{watch, Mutex};

use crate::audit::AuditLog;
use crate::fs::{confine, ConfineError};

struct Terminal {
    output: Arc<Mutex<String>>,
    truncated: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    exit_rx: watch::Receiver<Option<ExitInfo>>,
}

#[derive(Clone, Debug)]
struct ExitInfo {
    code: Option<i32>,
    signal: Option<String>,
}

#[derive(Clone)]
struct LiveTerminal {
    output: Arc<Mutex<String>>,
    truncated: Arc<AtomicBool>,
    child: Arc<Mutex<Option<Child>>>,
    exit_rx: watch::Receiver<Option<ExitInfo>>,
}

#[derive(Clone, Default)]
pub struct TerminalSet {
    inner: Arc<Mutex<HashMap<String, Terminal>>>,
}

impl TerminalSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn handle(
        &self,
        method: &str,
        id: &Value,
        params: &Value,
        root: &Path,
        audit: &AuditLog,
        runtime_id: &str,
    ) -> Value {
        if params.get("sessionId").and_then(|v| v.as_str()).is_none() {
            return rpc_error(id, -32602, "sessionId is required");
        }
        let result = match method {
            "terminal/create" => self.create(params, root).await,
            "terminal/output" => self.output(params).await,
            "terminal/wait_for_exit" => self.wait_for_exit(params).await,
            "terminal/kill" => self.kill(params).await,
            "terminal/release" => self.release(params).await,
            other => Err(TermError::Invalid(format!(
                "unsupported terminal method {other}"
            ))),
        };
        match result {
            Ok(value) => json!({"jsonrpc": "2.0", "id": id, "result": value}),
            Err(TermError::Outside(path)) => {
                audit.record(json!({
                    "kind": "fs_refusal",
                    "runtimeId": runtime_id,
                    "method": method,
                    "path": path,
                    "message": "path outside session root"
                }));
                tracing::warn!(
                    target = "agentlink_gateway::terminal",
                    runtime_id,
                    method,
                    path = %path,
                    "refused terminal path outside session root"
                );
                rpc_error(id, -32001, "path outside session root")
            }
            Err(TermError::Unknown) => rpc_error(id, -32003, "unknown terminal"),
            Err(TermError::Invalid(message)) => rpc_error(id, -32602, &message),
            Err(TermError::Failed(message)) => rpc_error(id, -32603, &message),
        }
    }

    async fn create(&self, params: &Value, root: &Path) -> Result<Value, TermError> {
        let command = params
            .get("command")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| TermError::Invalid("command is required".into()))?;
        let args = params
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let cwd = if let Some(raw) = params.get("cwd").and_then(|v| v.as_str()) {
            match confine(root, Path::new(raw)) {
                Ok(path) if path.is_dir() => path,
                Ok(_) => return Err(TermError::Invalid("cwd is not a directory".into())),
                Err(ConfineError::Outside) => return Err(TermError::Outside(raw.to_string())),
                Err(ConfineError::Io(msg)) => return Err(TermError::Failed(msg)),
            }
        } else {
            root.to_path_buf()
        };
        let limit = params
            .get("outputByteLimit")
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(1024 * 1024);

        let mut child_cmd = Command::new(command);
        child_cmd
            .args(&args)
            .current_dir(&cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        hide_console(&mut child_cmd);
        if let Some(env) = params.get("env").and_then(|v| v.as_array()) {
            for item in env {
                if let (Some(name), Some(value)) = (
                    item.get("name").and_then(|v| v.as_str()),
                    item.get("value").and_then(|v| v.as_str()),
                ) {
                    child_cmd.env(name, value);
                }
            }
        }
        let mut child = child_cmd
            .spawn()
            .map_err(|err| TermError::Failed(format!("failed to start command: {err}")))?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let output = Arc::new(Mutex::new(String::new()));
        let truncated = Arc::new(AtomicBool::new(false));
        let (exit_tx, exit_rx) = watch::channel(None);
        if let Some(stdout) = stdout {
            spawn_reader(stdout, output.clone(), truncated.clone(), limit);
        }
        if let Some(stderr) = stderr {
            spawn_reader(stderr, output.clone(), truncated.clone(), limit);
        }
        let child = Arc::new(Mutex::new(Some(child)));
        let child_wait = child.clone();
        tokio::spawn(async move {
            loop {
                let status = {
                    let mut slot = child_wait.lock().await;
                    match slot.as_mut() {
                        Some(child) => match child.try_wait() {
                            Ok(Some(status)) => Some(Ok(status)),
                            Ok(None) => None,
                            Err(err) => Some(Err(err)),
                        },
                        None => Some(Err(std::io::Error::other("terminal missing"))),
                    }
                };
                match status {
                    None => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
                    Some(Ok(status)) => {
                        let _ = exit_tx.send(Some(ExitInfo {
                            code: status.code(),
                            signal: signal_of(&status),
                        }));
                        return;
                    }
                    Some(Err(_)) => {
                        let _ = exit_tx.send(Some(ExitInfo {
                            code: None,
                            signal: None,
                        }));
                        return;
                    }
                }
            }
        });
        let terminal_id = format!("term_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        self.inner.lock().await.insert(
            terminal_id.clone(),
            Terminal {
                output,
                truncated,
                child,
                exit_rx,
            },
        );
        Ok(json!({ "terminalId": terminal_id }))
    }

    async fn output(&self, params: &Value) -> Result<Value, TermError> {
        let live = self.live(params).await?;
        let output = live.output.lock().await.clone();
        let truncated = live.truncated.load(Ordering::Relaxed);
        let exit_status = exit_json(live.exit_rx.borrow().clone());
        Ok(json!({
            "output": output,
            "truncated": truncated,
            "exitStatus": exit_status
        }))
    }

    async fn wait_for_exit(&self, params: &Value) -> Result<Value, TermError> {
        let live = self.live(params).await?;
        let mut rx = live.exit_rx;
        if rx.borrow().is_none() && rx.changed().await.is_err() {
            return Err(TermError::Failed("terminal closed".into()));
        }
        let info = rx.borrow().clone().unwrap_or(ExitInfo {
            code: None,
            signal: None,
        });
        Ok(json!({ "exitCode": info.code, "signal": info.signal }))
    }

    async fn kill(&self, params: &Value) -> Result<Value, TermError> {
        let live = self.live(params).await?;
        if let Some(child) = live.child.lock().await.as_mut() {
            let _ = child.start_kill();
        }
        Ok(json!({}))
    }

    async fn release(&self, params: &Value) -> Result<Value, TermError> {
        let id = required_id(params)?;
        let Some(terminal) = self.inner.lock().await.remove(&id) else {
            return Err(TermError::Unknown);
        };
        if let Some(child) = terminal.child.lock().await.as_mut() {
            let _ = child.start_kill();
        }
        Ok(json!({}))
    }

    async fn live(&self, params: &Value) -> Result<LiveTerminal, TermError> {
        let id = required_id(params)?;
        let map = self.inner.lock().await;
        let terminal = map.get(&id).ok_or(TermError::Unknown)?;
        Ok(LiveTerminal {
            output: terminal.output.clone(),
            truncated: terminal.truncated.clone(),
            child: terminal.child.clone(),
            exit_rx: terminal.exit_rx.clone(),
        })
    }
}

enum TermError {
    Outside(String),
    Unknown,
    Invalid(String),
    Failed(String),
}

fn required_id(params: &Value) -> Result<String, TermError> {
    params
        .get("terminalId")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or_else(|| TermError::Invalid("terminalId is required".into()))
}

fn exit_json(info: Option<ExitInfo>) -> Value {
    match info {
        Some(info) => json!({ "exitCode": info.code, "signal": info.signal }),
        None => Value::Null,
    }
}

fn spawn_reader(
    mut pipe: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    output: Arc<Mutex<String>>,
    truncated: Arc<AtomicBool>,
    limit: usize,
) {
    tokio::spawn(async move {
        let mut buf = [0_u8; 4096];
        loop {
            match pipe.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buf[..n]);
                    let mut slot = output.lock().await;
                    append_output(&mut slot, &chunk, limit, &truncated);
                }
            }
        }
    });
}

fn append_output(buf: &mut String, extra: &str, limit: usize, truncated: &AtomicBool) {
    if limit == 0 {
        if !buf.is_empty() || !extra.is_empty() {
            truncated.store(true, Ordering::Relaxed);
        }
        buf.clear();
        return;
    }
    buf.push_str(extra);
    if buf.len() <= limit {
        return;
    }
    let mut start = buf.len().saturating_sub(limit);
    while start < buf.len() && !buf.is_char_boundary(start) {
        start += 1;
    }
    buf.drain(..start);
    truncated.store(true, Ordering::Relaxed);
}

#[cfg(unix)]
fn signal_of(status: &std::process::ExitStatus) -> Option<String> {
    use std::os::unix::process::ExitStatusExt;
    status.signal().map(|signal| match signal {
        1 => "SIGHUP".to_string(),
        2 => "SIGINT".to_string(),
        9 => "SIGKILL".to_string(),
        15 => "SIGTERM".to_string(),
        other => format!("SIG{other}"),
    })
}

#[cfg(not(unix))]
fn signal_of(_status: &std::process::ExitStatus) -> Option<String> {
    None
}

#[cfg(windows)]
fn hide_console(cmd: &mut Command) {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_cmd: &mut Command) {}

fn rpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}
