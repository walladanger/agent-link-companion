//! Experimental Zcode support and a PTY fallback for Agent Link Companion.
//!
//! The hub ([`agentlink-hub`](https://github.com/walladanger/agent-link-companion),
//! WP-04) should call [`ZcodeAdapter`] and [`PtyFallback`]. Wire the child
//! process into the process supervisor (WP-03) using [`PtySession::pid`] and
//! [`zcode::SpawnedProcess::pid`]; this crate does not create Windows Job Objects.
//!
//! [`protocol_shim`] follows the Hub protocol in the design spec. Swap it for
//! `agentlink-protocol` when that crate lands.

#![forbid(unsafe_code)]

pub mod console;
pub mod env;
pub mod manifest;
pub mod paths;
pub mod protocol_shim;
pub mod pty;
pub mod redact;
pub mod replay;
pub mod testing;
pub mod zcode;

pub use console::{ConsoleColor, ConsoleLauncher, ConsolePlan, RecordingLauncher};
pub use env::{Environment, MapEnvironment, ProbeError, ProbeOutput, SystemEnvironment};
pub use manifest::{AgentManifest, ManifestError, Protocol, Stability};
pub use paths::{backup_then_write, resolve_paths, BackupRecord, PathError, PathRoots};
pub use protocol_shim::{HubToPhone, PhoneToHub, RuntimeState};
pub use pty::{PtyError, PtyFallback, PtySession, PtySpec};
pub use zcode::{
    AcpConversation, AcpError, LaunchError, LaunchPlan, PermissionDecision, Presence,
    PromptRoundTrip, SelectKind, Verification, ZcodeAdapter, ZcodeReport,
};
