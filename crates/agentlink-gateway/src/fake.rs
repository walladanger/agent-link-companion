//! In-memory ACP agent used by gateway tests and available to other crates.
//!
//! It speaks the same JSON-RPC methods the relay expects: `initialize`,
//! `session/new`, `session/prompt`, `session/cancel`, plus optional client
//! calls (`session/request_permission`, `fs/*`, `terminal/*`) during a prompt.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};

use crate::agent::{AgentFactory, AgentSpawn, SpawnedAgent};
use crate::error::GatewayError;

#[derive(Debug, Clone)]
pub enum PromptMode {
    /// Emit `session/update` chunks, then `stopReason: end_turn`.
    Complete { chunks: Vec<String> },
    /// Emit one chunk and wait until [`FakeAcpAgent::release`] or `session/cancel`.
    Wait { chunk: String },
    /// Ask for permission, wait for the result, then end the turn.
    Permission,
    /// Call `fs/write_text_file`, then end the turn.
    Write { path: String, content: String },
    /// Call `fs/read_text_file`, then end the turn.
    Read { path: String },
    /// Create a terminal, wait for it to exit, then end the turn.
    Terminal {
        command: String,
        args: Vec<String>,
        cwd: Option<String>,
    },
}

impl Default for PromptMode {
    fn default() -> Self {
        Self::Complete {
            chunks: vec!["ok".to_string()],
        }
    }
}

struct Shared {
    mode: StdMutex<PromptMode>,
    inbound: Mutex<Vec<Value>>,
    results: Mutex<Vec<Value>>,
    release: Notify,
    release_n: AtomicU64,
}

/// Fake ACP peer. Clone the `Arc` into [`AgentFactory`] and keep a handle to
/// change [`PromptMode`] between turns.
#[derive(Clone)]
pub struct FakeAcpAgent {
    shared: Arc<Shared>,
}

impl FakeAcpAgent {
    pub fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                mode: StdMutex::new(PromptMode::default()),
                inbound: Mutex::new(Vec::new()),
                results: Mutex::new(Vec::new()),
                release: Notify::new(),
                release_n: AtomicU64::new(0),
            }),
        }
    }

    pub fn set_mode(&self, mode: PromptMode) {
        *self
            .shared
            .mode
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = mode;
    }

    /// Unblock a prompt that was started in [`PromptMode::Wait`].
    pub fn release(&self) {
        self.shared.release_n.fetch_add(1, Ordering::SeqCst);
        self.shared.release.notify_waiters();
    }

    pub async fn inbound(&self) -> Vec<Value> {
        self.shared.inbound.lock().await.clone()
    }

    pub async fn inbound_methods(&self) -> Vec<String> {
        self.inbound()
            .await
            .into_iter()
            .filter_map(|msg| {
                msg.get("method")
                    .and_then(|m| m.as_str())
                    .map(str::to_string)
            })
            .collect()
    }

    pub async fn method_count(&self, method: &str) -> usize {
        self.inbound_methods()
            .await
            .into_iter()
            .filter(|m| m == method)
            .count()
    }

    pub async fn results(&self) -> Vec<Value> {
        self.shared.results.lock().await.clone()
    }
}

impl Default for FakeAcpAgent {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl AgentFactory for FakeAcpAgent {
    async fn spawn(&self, _spec: &AgentSpawn) -> Result<SpawnedAgent, GatewayError> {
        let (to_fake_tx, to_fake_rx) = mpsc::channel(64);
        let (from_fake_tx, from_fake_rx) = mpsc::channel(64);
        let (kill_tx, kill_rx) = oneshot::channel();
        let (exit_tx, exit_rx) = watch::channel(None);
        let shared = self.shared.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = kill_rx => {}
                _ = run_fake(to_fake_rx, from_fake_tx, shared) => {}
            }
            let _ = exit_tx.send(Some(0));
        });
        Ok(SpawnedAgent::from_parts(
            from_fake_rx,
            to_fake_tx,
            exit_rx,
            Some(kill_tx),
        ))
    }
}

async fn run_fake(mut rx: mpsc::Receiver<Value>, tx: mpsc::Sender<Value>, shared: Arc<Shared>) {
    let mut ids = 0_u64;
    while let Some(msg) = rx.recv().await {
        shared.inbound.lock().await.push(msg.clone());
        let method = msg
            .get("method")
            .and_then(|m| m.as_str())
            .map(str::to_string);
        let Some(method) = method else {
            if msg.get("result").is_some() || msg.get("error").is_some() {
                shared.results.lock().await.push(msg);
            }
            continue;
        };
        match method.as_str() {
            "initialize" => {
                let _ = tx
                    .send(json!({
                        "jsonrpc": "2.0",
                        "id": msg.get("id").cloned().unwrap_or(Value::Null),
                        "result": {
                            "protocolVersion": 1,
                            "agentCapabilities": { "loadSession": false },
                            "agentInfo": { "name": "fake-acp", "version": "0" }
                        }
                    }))
                    .await;
            }
            "session/new" => {
                let _ = tx
                    .send(json!({
                        "jsonrpc": "2.0",
                        "id": msg.get("id").cloned().unwrap_or(Value::Null),
                        "result": { "sessionId": "sess_fake" }
                    }))
                    .await;
            }
            "session/prompt" => {
                let prompt_id = msg.get("id").cloned().unwrap_or(Value::Null);
                let mode = shared
                    .mode
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .clone();
                if !handle_prompt(&mode, &prompt_id, &mut rx, &tx, &shared, &mut ids).await {
                    break;
                }
            }
            "session/cancel" => {}
            _ => {
                if msg.get("id").is_some() {
                    let _ = tx
                        .send(json!({
                            "jsonrpc": "2.0",
                            "id": msg["id"],
                            "error": { "code": -32601, "message": "method not implemented by fake" }
                        }))
                        .await;
                }
            }
        }
    }
}

async fn handle_prompt(
    mode: &PromptMode,
    prompt_id: &Value,
    rx: &mut mpsc::Receiver<Value>,
    tx: &mpsc::Sender<Value>,
    shared: &Shared,
    ids: &mut u64,
) -> bool {
    match mode {
        PromptMode::Complete { chunks } => {
            for chunk in chunks {
                if !send_chunk(tx, chunk).await {
                    return false;
                }
            }
            send_stop(tx, prompt_id, "end_turn").await
        }
        PromptMode::Wait { chunk } => {
            let seen = shared.release_n.load(Ordering::SeqCst);
            if !send_chunk(tx, chunk).await {
                return false;
            }
            match wait_release_or_cancel(rx, tx, shared, prompt_id, seen).await {
                WaitResult::Dead => return false,
                WaitResult::Cancelled => return true,
                WaitResult::Released => {}
            }
            // Produced only after the phone may already have dropped, so replay can prove it.
            send_chunk(tx, "resumed").await && send_stop(tx, prompt_id, "end_turn").await
        }
        PromptMode::Permission => {
            *ids += 1;
            let req_id = format!("fake:{ids}");
            let request = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "session/request_permission",
                "params": {
                    "sessionId": "sess_fake",
                    "toolCall": { "toolCallId": "call_1", "title": "write file", "kind": "edit" },
                    "options": [
                        { "optionId": "allow_once", "name": "Allow once", "kind": "allow_once" },
                        { "optionId": "reject_once", "name": "Reject", "kind": "reject_once" }
                    ]
                }
            });
            if tx.send(request).await.is_err() {
                return false;
            }
            let outcome = wait_for_id(rx, shared, &json!(req_id)).await;
            let stop = if outcome_is_cancelled(&outcome) {
                "cancelled"
            } else {
                "end_turn"
            };
            send_stop(tx, prompt_id, stop).await
        }
        PromptMode::Write { path, content } => {
            *ids += 1;
            let req_id = format!("fake:{ids}");
            let request = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "fs/write_text_file",
                "params": { "sessionId": "sess_fake", "path": path, "content": content }
            });
            if tx.send(request).await.is_err() {
                return false;
            }
            let _ = wait_for_id(rx, shared, &json!(req_id)).await;
            send_stop(tx, prompt_id, "end_turn").await
        }
        PromptMode::Read { path } => {
            *ids += 1;
            let req_id = format!("fake:{ids}");
            let request = json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "fs/read_text_file",
                "params": { "sessionId": "sess_fake", "path": path }
            });
            if tx.send(request).await.is_err() {
                return false;
            }
            let _ = wait_for_id(rx, shared, &json!(req_id)).await;
            send_stop(tx, prompt_id, "end_turn").await
        }
        PromptMode::Terminal { command, args, cwd } => {
            *ids += 1;
            let create_id = format!("fake:{ids}");
            let mut params = json!({
                "sessionId": "sess_fake",
                "command": command,
                "args": args
            });
            if let Some(cwd) = cwd {
                params["cwd"] = json!(cwd);
            }
            if tx
                .send(json!({
                    "jsonrpc": "2.0",
                    "id": create_id,
                    "method": "terminal/create",
                    "params": params
                }))
                .await
                .is_err()
            {
                return false;
            }
            let created = wait_for_id(rx, shared, &json!(create_id)).await;
            if let Some(terminal_id) = created
                .get("result")
                .and_then(|r| r.get("terminalId"))
                .cloned()
            {
                *ids += 1;
                let wait_id = format!("fake:{ids}");
                if tx
                    .send(json!({
                        "jsonrpc": "2.0",
                        "id": wait_id,
                        "method": "terminal/wait_for_exit",
                        "params": { "sessionId": "sess_fake", "terminalId": terminal_id }
                    }))
                    .await
                    .is_err()
                {
                    return false;
                }
                let _ = wait_for_id(rx, shared, &json!(wait_id)).await;
                *ids += 1;
                let out_id = format!("fake:{ids}");
                if tx
                    .send(json!({
                        "jsonrpc": "2.0",
                        "id": out_id,
                        "method": "terminal/output",
                        "params": { "sessionId": "sess_fake", "terminalId": terminal_id }
                    }))
                    .await
                    .is_err()
                {
                    return false;
                }
                let _ = wait_for_id(rx, shared, &json!(out_id)).await;
                *ids += 1;
                let rel_id = format!("fake:{ids}");
                if tx
                    .send(json!({
                        "jsonrpc": "2.0",
                        "id": rel_id,
                        "method": "terminal/release",
                        "params": { "sessionId": "sess_fake", "terminalId": terminal_id }
                    }))
                    .await
                    .is_err()
                {
                    return false;
                }
                let _ = wait_for_id(rx, shared, &json!(rel_id)).await;
            }
            send_stop(tx, prompt_id, "end_turn").await
        }
    }
}

fn outcome_is_cancelled(msg: &Value) -> bool {
    msg.pointer("/result/outcome/outcome")
        .and_then(|v| v.as_str())
        == Some("cancelled")
        || msg.get("error").is_some()
}

enum WaitResult {
    Released,
    Cancelled,
    Dead,
}

async fn wait_release_or_cancel(
    rx: &mut mpsc::Receiver<Value>,
    tx: &mpsc::Sender<Value>,
    shared: &Shared,
    prompt_id: &Value,
    seen: u64,
) -> WaitResult {
    loop {
        if shared.release_n.load(Ordering::SeqCst) != seen {
            return WaitResult::Released;
        }
        tokio::select! {
            _ = shared.release.notified() => {
                if shared.release_n.load(Ordering::SeqCst) != seen {
                    return WaitResult::Released;
                }
            }
            incoming = rx.recv() => {
                let Some(msg) = incoming else { return WaitResult::Dead; };
                shared.inbound.lock().await.push(msg.clone());
                if msg.get("method").and_then(|m| m.as_str()) == Some("session/cancel") {
                    let _ = send_stop(tx, prompt_id, "cancelled").await;
                    return WaitResult::Cancelled;
                }
                if msg.get("result").is_some() || msg.get("error").is_some() {
                    shared.results.lock().await.push(msg);
                }
            }
        }
    }
}

async fn wait_for_id(rx: &mut mpsc::Receiver<Value>, shared: &Shared, id: &Value) -> Value {
    let mut queued = VecDeque::new();
    let found = loop {
        let Some(msg) = rx.recv().await else {
            return Value::Null;
        };
        if msg.get("id") == Some(id) && msg.get("method").is_none() {
            break msg;
        }
        // A cancel can arrive while a client request is outstanding.
        if msg.get("method").and_then(|m| m.as_str()) == Some("session/cancel") {
            shared.inbound.lock().await.push(msg);
            return json!({"result": {"outcome": {"outcome": "cancelled"}}});
        }
        queued.push_back(msg);
    };
    shared.results.lock().await.push(found.clone());
    for msg in queued {
        shared.inbound.lock().await.push(msg);
    }
    found
}

async fn send_chunk(tx: &mpsc::Sender<Value>, text: &str) -> bool {
    tx.send(json!({
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": "sess_fake",
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": text }
            }
        }
    }))
    .await
    .is_ok()
}

async fn send_stop(tx: &mpsc::Sender<Value>, prompt_id: &Value, stop: &str) -> bool {
    tx.send(json!({
        "jsonrpc": "2.0",
        "id": prompt_id,
        "result": { "stopReason": stop }
    }))
    .await
    .is_ok()
}
