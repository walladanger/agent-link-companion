//! WebSocket envelopes on `/v1/runtimes/{id}/stream`.
//!
//! Frames are JSON text, one message per frame. `msg` is an ACP JSON-RPC
//! object passed through unchanged. `data` on a pty frame is base64 text.

use serde::{Deserialize, Serialize};

use crate::model::RuntimeState;

/// Hub to phone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerFrame {
    Acp { seq: u64, msg: serde_json::Value },
    State { seq: u64, state: RuntimeState },
    Pty { seq: u64, data: String },
    Exit { seq: u64, code: i32 },
}

/// Phone to hub.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientFrame {
    Acp { msg: serde_json::Value },
    Ack { seq: u64 },
    Auth { token: String },
    Ping,
}
