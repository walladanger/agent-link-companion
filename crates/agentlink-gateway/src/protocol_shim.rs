//! Wire types for the Hub protocol section of the design spec.
//!
//! Replace this module with `agentlink-protocol` at integration. Field names
//! match the spec's JSON (`t`, `seq`, `afterSeq`, `agentId`, camelCase REST).

use serde::{Deserialize, Serialize};

/// Phone -> hub WebSocket text frames. Binary frames are ignored by the server.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientFrame {
    Acp { msg: serde_json::Value },
    Ack { seq: u64 },
    Auth { token: String },
    Ping,
}

/// Runtime lifecycle shown to the phone and the tray.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    Starting,
    Ready,
    Busy,
    AwaitingPermission,
    Detached,
    Idle,
    Exited,
}

impl RuntimeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Ready => "ready",
            Self::Busy => "busy",
            Self::AwaitingPermission => "awaiting_permission",
            Self::Detached => "detached",
            Self::Idle => "idle",
            Self::Exited => "exited",
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeMode {
    Acp,
    Pty,
}

#[cfg(test)]
mod tests {
    use super::ClientFrame;

    #[test]
    fn parses_spec_examples() {
        let acp: ClientFrame = serde_json::from_str(
            r#"{"t":"acp","msg":{"jsonrpc":"2.0","id":7,"method":"session/prompt","params":{}}}"#,
        )
        .unwrap();
        assert!(matches!(acp, ClientFrame::Acp { .. }));
        let ack: ClientFrame = serde_json::from_str(r#"{"t":"ack","seq":1045}"#).unwrap();
        assert_eq!(ack, ClientFrame::Ack { seq: 1045 });
        let ping: ClientFrame = serde_json::from_str(r#"{"t":"ping"}"#).unwrap();
        assert_eq!(ping, ClientFrame::Ping);
        let auth: ClientFrame =
            serde_json::from_str(r#"{"t":"auth","token":"device-token"}"#).unwrap();
        assert!(matches!(auth, ClientFrame::Auth { .. }));
    }
}
