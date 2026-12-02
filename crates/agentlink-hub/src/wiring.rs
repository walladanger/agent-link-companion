//! Where the other packages attach.
//!
//! `register` overwrites a placeholder that has the same method name.
//! Settings and `ui.subscribe` are already implemented in `agentlink-core`.
//! Do not log request params here: pairing links and tokens must stay out of logs.

use std::sync::Arc;

use agentlink_core::AdminApi;
use agentlink_protocol::ipc::methods;
use agentlink_protocol::{JsonRpcError, TrayCall};
use serde_json::Value;

/// Register a JSON-RPC error for every protocol method this binary does not
/// implement yet. The `package` name is the crate that should replace it.
pub fn register_placeholders(api: &AdminApi) {
    // agentlink-ui-ipc (WP-19): summaries, section details, badges, attention.
    placeholder(api, methods::UI_SUMMARY_GET, "agentlink-ui-ipc");
    placeholder(api, methods::UI_SECTION_GET, "agentlink-ui-ipc");
    // agentlink-pairing (WP-05) and agentlink-opencode (WP-06): Add device.
    placeholder(api, methods::PAIR_START, "agentlink-pairing");
    placeholder(api, methods::PAIR_CANCEL, "agentlink-pairing");
    placeholder(api, methods::PAIR_UNDO, "agentlink-pairing");
    placeholder(api, methods::DEVICES_RENAME, "agentlink-pairing");
    placeholder(api, methods::DEVICES_REVOKE, "agentlink-pairing");
    // agentlink-reach (WP-08/09) plus agentlink-health (WP-17).
    placeholder(api, methods::CONNECTION_GET, "agentlink-reach");
    placeholder(api, methods::CONNECTION_ACTION, "agentlink-reach");
    placeholder(api, methods::REACHABILITY_CHECK_NOW, "agentlink-health");
    placeholder(api, methods::REACHABILITY_REPAIR, "agentlink-health");
    // agentlink-agents (WP-02).
    placeholder(api, methods::AGENTS_INSTALL, "agentlink-agents");
    placeholder(api, methods::AGENTS_LOGIN, "agentlink-agents");
    placeholder(api, methods::AGENTS_RESCAN, "agentlink-agents");
    // agentlink-gateway (WP-04) and agentlink-supervisor (WP-03).
    placeholder(api, methods::SESSIONS_APPROVE, "agentlink-gateway");
    placeholder(api, methods::SESSIONS_STOP, "agentlink-supervisor");
    // agentlink-core already writes the log files. Opening the folder and
    // building the diagnostics zip is agentlink-windows / the tray.
    placeholder(api, methods::LOGS_TAIL, "agentlink-health");
    placeholder(api, methods::LOGS_OPEN_FOLDER, "agentlink-windows");
    placeholder(api, methods::DIAGNOSTICS_EXPORT, "agentlink-security");
}

fn placeholder(api: &AdminApi, method: &'static str, package: &'static str) {
    let owned = method.to_string();
    api.register_if_absent(
        method,
        Arc::new(move |_api, call: &TrayCall| not_wired(package, call, &owned)),
    );
}

fn not_wired(package: &str, call: &TrayCall, method: &str) -> Result<Value, JsonRpcError> {
    let _ = call;
    Err(JsonRpcError::not_wired(package, method))
}
