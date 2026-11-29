//! Stand-in for the `POST /v1/runtimes` body in `agentlink-protocol`.
//! Swap for the shared crate at integration.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuntimeMode {
    Acp,
    Pty,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateRuntimeBody {
    pub agent_id: String,
    pub cwd: PathBuf,
    pub mode: RuntimeMode,
}
