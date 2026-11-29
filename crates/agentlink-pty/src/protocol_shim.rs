//! Stand-in for `agentlink-protocol`.
//!
//! Frames match the Hub protocol section of the design spec. Replace this
//! module with the Foundation crate at integration; keep the JSON shape.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Runtime states from the hub-side state table.
pub mod runtime_state {
    pub const STARTING: &str = "starting";
    pub const READY: &str = "ready";
    pub const BUSY: &str = "busy";
    pub const AWAITING_PERMISSION: &str = "awaiting_permission";
    pub const DETACHED: &str = "detached";
    pub const IDLE: &str = "idle";
    pub const EXITED: &str = "exited";
}

pub use runtime_state as RuntimeState;

/// Hub → phone envelope. One JSON object per WebSocket text frame.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum HubToPhone {
    #[serde(rename = "acp")]
    Acp { seq: u64, msg: Value },
    #[serde(rename = "state")]
    State { seq: u64, state: String },
    #[serde(rename = "pty")]
    Pty { seq: u64, data: String },
    #[serde(rename = "exit")]
    Exit { seq: u64, code: i32 },
}

impl HubToPhone {
    pub fn seq(&self) -> u64 {
        match self {
            HubToPhone::Acp { seq, .. }
            | HubToPhone::State { seq, .. }
            | HubToPhone::Pty { seq, .. }
            | HubToPhone::Exit { seq, .. } => *seq,
        }
    }
}

/// Phone → hub frames from the Hub protocol section.
///
/// `pty` (keystrokes) and `resize` are assumptions. The spec shows `t: pty`
/// on the hub → phone path and does not define a resize frame. xterm needs
/// both, so this crate accepts them. `auth` is recognized and ignored here;
/// device auth belongs to the gateway.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t")]
pub enum PhoneToHub {
    #[serde(rename = "acp")]
    Acp { msg: Value },
    #[serde(rename = "ack")]
    Ack { seq: u64 },
    #[serde(rename = "auth")]
    Auth { token: String },
    #[serde(rename = "ping")]
    Ping,
    #[serde(rename = "pty")]
    Pty { data: String },
    #[serde(rename = "resize")]
    Resize { cols: u16, rows: u16 },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_examples_round_trip() {
        let pty: HubToPhone =
            serde_json::from_str(r#"{"t":"pty","seq":1044,"data":"aGk="}"#).unwrap();
        assert_eq!(
            pty,
            HubToPhone::Pty {
                seq: 1044,
                data: "aGk=".into()
            }
        );
        let state: HubToPhone =
            serde_json::from_str(r#"{"t":"state","seq":1043,"state":"awaiting_permission"}"#)
                .unwrap();
        assert!(matches!(state, HubToPhone::State { seq: 1043, .. }));
        let exit: HubToPhone = serde_json::from_str(r#"{"t":"exit","seq":1045,"code":0}"#).unwrap();
        assert_eq!(exit, HubToPhone::Exit { seq: 1045, code: 0 });

        let ack: PhoneToHub = serde_json::from_str(r#"{"t":"ack","seq":1045}"#).unwrap();
        assert_eq!(ack, PhoneToHub::Ack { seq: 1045 });
        let ping: PhoneToHub = serde_json::from_str(r#"{"t":"ping"}"#).unwrap();
        assert_eq!(ping, PhoneToHub::Ping);
    }
}
