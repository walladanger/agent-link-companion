//! Hub core: configuration, paths, logging, the single-instance lock, and the
//! admin pipe.
//!
//! Windows-only pipe ACLs live behind `cfg(windows)`. The JSON-RPC framing is
//! the same on a Unix socket so the logic can be tested on Linux.

mod admin;
mod backup;
mod config;
mod endpoint;
mod error;
mod http;
mod lock;
mod logging;
mod paths;
mod pipe;
mod ports;
mod redact;
mod state;
#[cfg(windows)]
mod win_identity;

pub use admin::AdminApi;
pub use backup::{backup_file, BackupRecord};
pub use config::{Config, ConfigStore};
pub use endpoint::AdminEndpoint;
pub use error::Error;
pub use http::serve_health;
pub use lock::InstanceLock;
pub use logging::HubLog;
pub use paths::{computer_name, PathRoots, Paths};
pub use pipe::serve_admin;
pub use ports::{
    check_port, excluded_ranges, exclusion_message, parse_netsh_excluded, ExclusionQuery, PortRange,
};
pub use redact::{redact, register_secret};
pub use state::StateDb;
