//! Stand-in for `agentlink-protocol` (WP-01).
//!
//! Swap this module for the shared crate at integration. Field names follow
//! the Hub protocol section: `GET /v1/agents` returns detected agents,
//! versions, protocol, status, and auth hints.
//!
//! Operational status strings are the spec's words: `ready`, `needs login`,
//! `not installed`, `failed probe`. `experimental` is the manifest maturity
//! (Zcode is ready and experimental in the mockup), not a fifth operational
//! status.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentsResponse {
    pub agents: Vec<AgentListItem>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentListItem {
    pub id: String,
    pub display_name: String,
    pub protocol: String,
    pub version: Option<String>,
    pub path: Option<String>,
    pub status: String,
    pub maturity: String,
    pub experimental: bool,
    pub auth_hints: Vec<AuthHint>,
    pub install_hint: String,
    pub enabled: bool,
    pub native_service: bool,
    pub capabilities: Option<Value>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthHint {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}
