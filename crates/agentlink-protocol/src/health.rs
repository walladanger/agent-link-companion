//! `GET /v1/health`.

use serde::{Deserialize, Serialize};

/// Public health body. No PC name and no agent list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub ok: bool,
    pub hub_version: String,
    pub protocol: String,
}
