//! Minimal ACP stdio client for the zcode-acp bridge.
//!
//! Speaks newline-delimited JSON-RPC, which is the ACP stdio transport
//! (one JSON object per line, no batches). The client sends `initialize` once,
//! caches the result, then `session/new` and `session/prompt`.
//! `session/request_permission` is answered by a [`PermissionDecider`].
//! File and terminal requests are rejected here; the hub gateway (WP-04) serves
//! those inside the session root.
//!
//! [`FakeZcode`] is a test double. It is not a translator for Zcode's private protocol.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout};

use serde_json::{json, Value};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AcpError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("agent error: {0}")]
    Agent(String),
    #[error("unexpected ACP message: {0}")]
    Unexpected(String),
    #[error("ACP session closed")]
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionOption {
    pub option_id: String,
    pub name: String,
    pub kind: String,
}

#[derive(Debug, Clone)]
pub struct PermissionRequest {
    pub id: Value,
    pub session_id: String,
    pub title: Option<String>,
    pub options: Vec<PermissionOption>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionDecision {
    Selected { option_id: String },
    Cancelled,
}

pub trait PermissionDecider {
    fn decide(&mut self, request: &PermissionRequest) -> PermissionDecision;
}

/// Picks the first option whose `kind` matches, otherwise cancels.
/// `permissions.default = "ask"` means the caller must supply a decider;
/// nothing in this crate selects allow on its own.
pub struct SelectKind {
    pub kind: String,
}

impl PermissionDecider for SelectKind {
    fn decide(&mut self, request: &PermissionRequest) -> PermissionDecision {
        match request.options.iter().find(|o| o.kind == self.kind) {
            Some(opt) => PermissionDecision::Selected {
                option_id: opt.option_id.clone(),
            },
            None => PermissionDecision::Cancelled,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct InitializeCache {
    pub result: Option<Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PromptRoundTrip {
    pub session_id: String,
    pub stop_reason: String,
    pub updates: Vec<Value>,
    pub permission_option_ids: Vec<String>,
    pub initialize_sent: bool,
}

pub struct AcpConversation<R, W> {
    reader: R,
    writer: W,
    pub cache: InitializeCache,
    session_id: Option<String>,
    next_id: u64,
    pub client_name: String,
    pub client_version: String,
}

impl<R: BufRead, W: Write> AcpConversation<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            cache: InitializeCache::default(),
            session_id: None,
            next_id: 1,
            client_name: "agentlink-hub".into(),
            client_version: "0.1.0".into(),
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Send one prompt. The first call performs `initialize` and `session/new`.
    /// A later call reuses the cached initialize result and does not send it again.
    pub fn prompt<D: PermissionDecider>(
        &mut self,
        cwd: &str,
        text: &str,
        decider: &mut D,
    ) -> Result<PromptRoundTrip, AcpError> {
        let initialize_sent = if self.cache.result.is_none() {
            let result = self.initialize()?;
            self.cache.result = Some(result);
            true
        } else {
            false
        };
        if self.session_id.is_none() {
            let id = self.session_new(cwd)?;
            self.session_id = Some(id);
        }
        let session_id = self.session_id.clone().unwrap();
        let (stop_reason, updates, permission_option_ids) =
            self.session_prompt(&session_id, text, decider)?;
        Ok(PromptRoundTrip {
            session_id,
            stop_reason,
            updates,
            permission_option_ids,
            initialize_sent,
        })
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn initialize(&mut self) -> Result<Value, AcpError> {
        let id = self.alloc_id();
        let params = json!({
            "protocolVersion": 1,
            "clientCapabilities": {
                "fs": { "readTextFile": true, "writeTextFile": true },
                "terminal": true
            },
            "clientInfo": {
                "name": self.client_name,
                "version": self.client_version
            }
        });
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": params
        }))?;
        let response = self.recv_response(id)?;
        Ok(response)
    }

    fn session_new(&mut self, cwd: &str) -> Result<String, AcpError> {
        let id = self.alloc_id();
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/new",
            "params": { "cwd": cwd, "mcpServers": [] }
        }))?;
        let response = self.recv_response(id)?;
        response
            .get("sessionId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| AcpError::Unexpected("session/new result missing sessionId".into()))
    }

    fn session_prompt<D: PermissionDecider>(
        &mut self,
        session_id: &str,
        text: &str,
        decider: &mut D,
    ) -> Result<(String, Vec<Value>, Vec<String>), AcpError> {
        let id = self.alloc_id();
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": text }]
            }
        }))?;
        let mut updates = Vec::new();
        let mut decisions = Vec::new();
        for _ in 0..100 {
            let msg = read_message(&mut self.reader)?;
            if msg.get("method").and_then(|m| m.as_str()) == Some("session/update") {
                updates.push(msg);
                continue;
            }
            if let Some(method) = msg.get("method").and_then(|m| m.as_str()) {
                if msg.get("id").is_some() {
                    self.answer_server_request(&msg, method, decider, &mut decisions)?;
                    continue;
                }
            }
            if msg.get("id").and_then(|v| v.as_u64()) == Some(id) {
                if let Some(err) = msg.get("error") {
                    return Err(AcpError::Agent(err.to_string()));
                }
                let stop = msg
                    .get("result")
                    .and_then(|r| r.get("stopReason"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("end_turn")
                    .to_string();
                return Ok((stop, updates, decisions));
            }
            return Err(AcpError::Unexpected(msg.to_string()));
        }
        Err(AcpError::Unexpected(
            "too many messages during session/prompt".into(),
        ))
    }

    fn answer_server_request<D: PermissionDecider>(
        &mut self,
        msg: &Value,
        method: &str,
        decider: &mut D,
        decisions: &mut Vec<String>,
    ) -> Result<(), AcpError> {
        let id = msg.get("id").cloned().unwrap_or(Value::Null);
        if method == "session/request_permission" {
            let params = msg.get("params").cloned().unwrap_or(Value::Null);
            let request = parse_permission(id.clone(), &params)?;
            let decision = decider.decide(&request);
            if let PermissionDecision::Selected { option_id } = &decision {
                decisions.push(option_id.clone());
            }
            let result = match &decision {
                PermissionDecision::Selected { option_id } => json!({
                    "outcome": { "outcome": "selected", "optionId": option_id }
                }),
                PermissionDecision::Cancelled => json!({
                    "outcome": { "outcome": "cancelled" }
                }),
            };
            self.send(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result
            }))?;
            return Ok(());
        }
        if method.starts_with("fs/") || method.starts_with("terminal/") {
            self.send(&json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32000,
                    "message": "fs and terminal methods are served by the hub gateway, confined to the session root"
                }
            }))?;
            return Ok(());
        }
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("method not handled by agentlink-pty: {method}") }
        }))?;
        Ok(())
    }

    fn recv_response(&mut self, id: u64) -> Result<Value, AcpError> {
        for _ in 0..50 {
            let msg = read_message(&mut self.reader)?;
            if msg.get("id").and_then(|v| v.as_u64()) == Some(id) && msg.get("method").is_none() {
                if let Some(err) = msg.get("error") {
                    return Err(AcpError::Agent(err.to_string()));
                }
                return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
            }
            // Ignore notifications that arrive before the response.
            if msg.get("id").is_none() {
                continue;
            }
            return Err(AcpError::Unexpected(msg.to_string()));
        }
        Err(AcpError::Unexpected("no response".into()))
    }

    fn send(&mut self, value: &Value) -> Result<(), AcpError> {
        write_message(&mut self.writer, value)
    }
}

fn parse_permission(id: Value, params: &Value) -> Result<PermissionRequest, AcpError> {
    let session_id = params
        .get("sessionId")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let title = params
        .pointer("/toolCall/title")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let options = params
        .get("options")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|opt| {
                    Some(PermissionOption {
                        option_id: opt.get("optionId")?.as_str()?.to_string(),
                        name: opt
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        kind: opt
                            .get("kind")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(PermissionRequest {
        id,
        session_id,
        title,
        options,
    })
}

pub fn write_message<W: Write>(writer: &mut W, value: &Value) -> Result<(), AcpError> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    writer.write_all(line.as_bytes())?;
    writer.flush()?;
    Ok(())
}

pub fn read_message<R: BufRead>(reader: &mut R) -> Result<Value, AcpError> {
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(AcpError::Closed);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') {
            return Err(AcpError::Unexpected(
                "ACP does not use JSON-RPC batches".into(),
            ));
        }
        return Ok(serde_json::from_str(trimmed)?);
    }
}

/// Test double that behaves like an ACP agent: initialize, session/new, and a
/// prompt that asks for permission before it finishes.
pub struct FakeZcode {
    pub initialize_count: usize,
    pub initialize_params: Option<Value>,
    pub prompts: usize,
    pub permission_option_ids: Vec<String>,
    pub saw_fs_rejection: bool,
}

impl FakeZcode {
    pub fn new() -> Self {
        Self {
            initialize_count: 0,
            initialize_params: None,
            prompts: 0,
            permission_option_ids: Vec::new(),
            saw_fs_rejection: false,
        }
    }

    pub fn serve<R: BufRead, W: Write>(
        &mut self,
        reader: &mut R,
        writer: &mut W,
    ) -> Result<(), AcpError> {
        loop {
            let msg = match read_message(reader) {
                Ok(msg) => msg,
                Err(AcpError::Closed) => return Ok(()),
                Err(err) => return Err(err),
            };
            let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");
            let id = msg.get("id").cloned().unwrap_or(Value::Null);
            match method {
                "initialize" => {
                    self.initialize_count += 1;
                    self.initialize_params = msg.get("params").cloned();
                    write_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": 1,
                                "agentCapabilities": { "loadSession": false },
                                "authMethods": [{ "id": "fake-zcode", "name": "Fake Zcode" }],
                                "agentInfo": { "name": "fake-zcode-acp", "version": "test" }
                            }
                        }),
                    )?;
                }
                "session/new" => {
                    write_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "sessionId": "sess_test" }
                        }),
                    )?;
                }
                "session/prompt" => {
                    self.prompts += 1;
                    let session_id = msg
                        .pointer("/params/sessionId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("sess_test");
                    if self.prompts == 1 {
                        write_message(
                            writer,
                            &json!({
                                "jsonrpc": "2.0",
                                "id": 9001,
                                "method": "session/request_permission",
                                "params": {
                                    "sessionId": session_id,
                                    "toolCall": {
                                        "toolCallId": "call_1",
                                        "title": "Edit src/app.ts",
                                        "kind": "edit",
                                        "status": "pending"
                                    },
                                    "options": [
                                        { "optionId": "allow", "name": "Allow once", "kind": "allow_once" },
                                        { "optionId": "reject", "name": "Reject", "kind": "reject_once" }
                                    ]
                                }
                            }),
                        )?;
                        let answer = read_message(reader)?;
                        if let Some(option) = answer
                            .pointer("/result/outcome/optionId")
                            .and_then(|v| v.as_str())
                        {
                            self.permission_option_ids.push(option.to_string());
                        }
                    }
                    write_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": session_id,
                                "update": {
                                    "sessionUpdate": "agent_message_chunk",
                                    "content": { "type": "text", "text": "done" }
                                }
                            }
                        }),
                    )?;
                    write_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": { "stopReason": "end_turn" }
                        }),
                    )?;
                }
                "fs/read_text_file" => {
                    // The client should reject this. Record whatever it replies.
                    let reply = read_message(reader)?;
                    self.saw_fs_rejection = reply.get("error").is_some();
                }
                _ => {
                    write_message(
                        writer,
                        &json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32601, "message": "fake does not implement this" }
                        }),
                    )?;
                }
            }
        }
    }
}

impl Default for FakeZcode {
    fn default() -> Self {
        Self::new()
    }
}

pub struct SpawnedProcess {
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
    pub child: Child,
    pub pid: u32,
}

impl SpawnedProcess {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn conversation(
        &mut self,
    ) -> Option<AcpConversation<BufReader<ChildStdout>, &mut ChildStdin>> {
        let stdout = self.stdout.take()?;
        let stdin = self.stdin.as_mut()?;
        Some(AcpConversation::new(BufReader::new(stdout), stdin))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::duplex;
    use std::io::BufReader;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[test]
    fn prompt_completes_and_permission_round_trips_without_a_second_initialize() {
        let ((client_r, client_w), (agent_r, agent_w)) = duplex();
        let report = Arc::new(Mutex::new(FakeZcode::new()));
        let report_thread = Arc::clone(&report);
        let agent_thread = thread::spawn(move || {
            let mut reader = BufReader::new(agent_r);
            let mut writer = agent_w;
            report_thread
                .lock()
                .expect("fake lock")
                .serve(&mut reader, &mut writer)
                .expect("fake agent");
        });

        let mut conv = AcpConversation::new(BufReader::new(client_r), client_w);
        let mut decider = SelectKind {
            kind: "allow_once".into(),
        };
        let first = conv.prompt("/work/app", "say hi", &mut decider).unwrap();
        assert_eq!(first.stop_reason, "end_turn");
        assert_eq!(first.permission_option_ids, vec!["allow".to_string()]);
        assert!(first.initialize_sent);
        assert_eq!(first.updates.len(), 1);
        assert!(first.updates[0].to_string().contains("done"));

        let second = conv.prompt("/work/app", "again", &mut decider).unwrap();
        assert!(!second.initialize_sent);
        assert!(second.permission_option_ids.is_empty());
        assert_eq!(second.stop_reason, "end_turn");
        assert_eq!(conv.session_id(), Some("sess_test"));

        drop(conv);
        agent_thread.join().unwrap();
        let fake = report.lock().unwrap();
        assert_eq!(fake.initialize_count, 1);
        assert_eq!(fake.prompts, 2);
        assert_eq!(fake.permission_option_ids, vec!["allow".to_string()]);
        let params = fake.initialize_params.as_ref().unwrap();
        assert_eq!(params["protocolVersion"], 1);
        assert_eq!(params["clientCapabilities"]["fs"]["readTextFile"], true);
        assert_eq!(params["clientCapabilities"]["fs"]["writeTextFile"], true);
        assert_eq!(params["clientCapabilities"]["terminal"], true);
    }
}
