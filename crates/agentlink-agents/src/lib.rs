//! Agent registry and auto-detection (WP-02).
//!
//! The hub binary (WP-01 / WP-04) wires this in through [`AgentCatalog`].
//! Wire types that belong in `agentlink-protocol` live in [`protocol_shim`]
//! until that crate lands; swap the import at integration.
//!
//! # What the hub calls
//!
//! * [`AgentRegistry::open`] loads built-in manifests plus `%APPDATA%\AgentLink\agents\*.toml`
//!   and scans once.
//! * [`AgentRegistry::start_periodic_scan`] repeats the scan every 10 minutes.
//! * [`AgentCatalog::list_agents`] is the body of `GET /v1/agents`.
//! * [`AgentCatalog::probe`] is the optional ACP `initialize` probe.
//! * [`AgentCatalog::install_console_plan`] / [`AgentCatalog::open_install_console`]
//!   back the tray `agents.install` action. Nothing is installed during a scan.
//!
//! User manifest writes are copied to the house-rule backup folder first.
//! A missing binary is reported as `not installed` and is not an error log.

mod backup;
mod builtin;
mod console;
mod error;
mod locate;
mod manifest;
mod paths;
mod probe;
mod protocol_shim;
mod redact;
mod registry;
mod registry_import;
mod report;
mod summary;
mod version;

pub use backup::{backup_file, BackupRecord};
pub use console::{yellow_console_plan, ConsolePlan, BOTCONSOLE_SCRIPT};
pub use error::AgentsError;
pub use locate::{LocateSource, LocatedCommand};
pub use manifest::{
    AgentId, EnvValue, Install, Launch, Manifest, Maturity, PermissionDefault, Protocol,
};
pub use paths::PathContext;
pub use probe::{initialize_request, ProbeOutcome};
pub use protocol_shim::{AgentListItem, AgentsResponse, AuthHint};
pub use redact::redact;
pub use registry::{AgentCatalog, AgentRegistry, RegistryConfig, ScanHandle};
pub use registry_import::{
    host_platform_key, manifest_from_registry_agent, parse_registry, ImportOutcome, RegistryFile,
    ACP_REGISTRY_URL,
};
pub use report::{AgentReport, AgentStatus};
pub use summary::{AgentSectionSummary, Badge};

/// Win32 `CREATE_NO_WINDOW`. Version probes and the ACP probe use this flag
/// so a console does not flash. The yellow install console does not.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Win32 `CREATE_NEW_CONSOLE`, used only when opening an install console.
pub const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;
