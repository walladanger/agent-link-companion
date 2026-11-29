//! Optional ACP initialize probe.
//!
//! Stdio framing is newline-delimited JSON (ACP NDJSON). One `initialize`
//! request is sent. The process is then killed. Assumption: current ACP
//! agents speak NDJSON rather than LSP `Content-Length` frames. A
//! `Content-Length` header is still accepted so a fixture can use either.

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};

use crate::error::AgentsError;
use crate::manifest::Manifest;
use crate::redact::redact;
use crate::report::AgentStatus;

#[derive(Debug, Clone, PartialEq)]
pub struct ProbeOutcome {
    pub status: AgentStatus,
    pub protocol_version: Option<Value>,
    pub agent_capabilities: Option<Value>,
    pub auth_methods: Vec<crate::protocol_shim::AuthHint>,
    pub agent_info: Option<Value>,
    pub raw: Option<Value>,
    pub message: Option<String>,
}

pub fn initialize_request() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": 1,
            "clientCapabilities": {
                "fs": { "readTextFile": true, "writeTextFile": true },
                "terminal": true
            },
            "clientInfo": {
                "name": "agentlink-hub",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

pub fn probe_acp(
    manifest: &Manifest,
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<ProbeOutcome, AgentsError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(crate::CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    unsafe {
        use std::os::unix::process::CommandExt;
        command.pre_exec(|| {
            // Safety: runs in the forked child before exec. setpgid is async-signal-safe.
            if setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|err| {
        AgentsError::Message(format!(
            "probe could not start {} ({}): {err}",
            manifest.id,
            program.display()
        ))
    })?;
    let pid = child.id();
    let mut stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let request = initialize_request().to_string();
    if let Some(stdin) = stdin.as_mut() {
        if let Err(err) = writeln!(stdin, "{request}") {
            kill_tree(pid, &mut child);
            return Err(AgentsError::Message(format!(
                "probe could not write initialize: {err}"
            )));
        }
        let _ = stdin.flush();
    }

    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(stdout) = stdout {
        thread::spawn(move || {
            let reader = BufReader::new(stdout);
            let mut pending_body: Option<usize> = None;
            let mut body = String::new();
            for line in reader.lines() {
                let Ok(line) = line else { break };
                if let Some(len) = pending_body {
                    body.push_str(&line);
                    if body.len() >= len {
                        let _ = tx.send(body.clone());
                        break;
                    }
                    continue;
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Some(rest) = trimmed
                    .strip_prefix("Content-Length:")
                    .or_else(|| trimmed.strip_prefix("content-length:"))
                {
                    if let Ok(len) = rest.trim().parse::<usize>() {
                        pending_body = Some(len);
                    }
                    continue;
                }
                if trimmed.starts_with('{') {
                    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
                        if value.get("id") == Some(&json!(1)) && value.get("method").is_none() {
                            let _ = tx.send(trimmed.to_string());
                            break;
                        }
                    }
                }
            }
        });
    }

    let message = rx.recv_timeout(timeout);
    kill_tree(pid, &mut child);

    let Ok(line) = message else {
        tracing::warn!(agent = %manifest.id, "ACP probe timed out");
        return Ok(ProbeOutcome::failed("probe timed out"));
    };
    let value: Value = match serde_json::from_str(&line) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(agent = %manifest.id, "ACP probe returned non-JSON");
            return Ok(ProbeOutcome::failed(&format!(
                "probe returned non-JSON ({err})"
            )));
        }
    };
    if let Some(error) = value.get("error") {
        let message = error
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("initialize failed");
        let redacted = redact(message);
        if looks_like_auth(&redacted) {
            tracing::info!(agent = %manifest.id, "ACP probe needs login");
            return Ok(ProbeOutcome {
                status: AgentStatus::NeedsLogin,
                protocol_version: None,
                agent_capabilities: None,
                auth_methods: Vec::new(),
                agent_info: None,
                raw: Some(value),
                message: Some(redacted),
            });
        }
        tracing::warn!(agent = %manifest.id, "ACP probe failed");
        return Ok(ProbeOutcome::failed(&redacted));
    }
    let result = value.get("result").cloned().unwrap_or(value.clone());
    let auth_methods = result
        .get("authMethods")
        .and_then(Value::as_array)
        .map(|methods| {
            methods
                .iter()
                .filter_map(|method| {
                    let id = method.get("id")?.as_str()?.to_string();
                    let name = method
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or(&id)
                        .to_string();
                    let description = method
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    Some(crate::protocol_shim::AuthHint {
                        id,
                        name,
                        description,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(ProbeOutcome {
        status: AgentStatus::Ready,
        protocol_version: result.get("protocolVersion").cloned(),
        agent_capabilities: result.get("agentCapabilities").cloned(),
        auth_methods,
        agent_info: result.get("agentInfo").cloned(),
        raw: Some(result),
        message: None,
    })
}

impl ProbeOutcome {
    fn failed(message: &str) -> Self {
        Self {
            status: AgentStatus::FailedProbe,
            protocol_version: None,
            agent_capabilities: None,
            auth_methods: Vec::new(),
            agent_info: None,
            raw: None,
            message: Some(redact(message)),
        }
    }
}

fn looks_like_auth(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    ["auth", "login", "sign in", "unauthorized", "not logged"]
        .iter()
        .any(|needle| lower.contains(needle))
}

fn kill_tree(pid: u32, child: &mut std::process::Child) {
    if pid > 1 {
        #[cfg(unix)]
        unsafe {
            let _ = kill(-(pid as i32), 9);
            let _ = kill(pid as i32, 9);
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(unix)]
extern "C" {
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
}
