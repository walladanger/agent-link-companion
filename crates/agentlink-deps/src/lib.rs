//! Dependency detection and auto-install for Agent Link Companion (WP-18).
//!
//! The hub and the setup wizard call [`scan`] and [`execute_fix_all`]. Windows
//! commands are described as data so the same plan can be tested on Linux.
//! Replace nothing here with `agentlink-protocol`; this crate does not own hub
//! frames. Reachability (WP-08 / WP-09) lives in `agentlink-reach` and calls
//! this crate when Tailscale or cloudflared is missing.
//!
//! # Assumptions
//!
//! - `OpenJS.NodeJS.LTS` and `Tailscale.Tailscale` join one machine-scope UAC batch.
//! - `Anomaly.OpenCode` and `Cloudflare.cloudflared` use `winget --scope user`.
//! - Gemini CLI is `npm install -g @google/gemini-cli` after Node is present.
//! - Claude, Codex, Goose, and zcode-acp are detected only. Their install
//!   commands are unverified in the spec, so Fix all does not run them.
//! - Firewall rules and the logon task are reported, not created (WP-10).

#![forbid(unsafe_code)]

mod bundled;
mod catalog;
mod console;
mod detect;
mod error;
mod fake;
mod host;
mod house;
mod install;
mod redact;
mod runner;

pub use bundled::{
    sha256_hex, verify_sha256, CloudflaredPin, CLOUDFLARED_FILE_NAME, CLOUDFLARED_SHA256,
    CLOUDFLARED_URL, CLOUDFLARED_VERSION,
};
pub use catalog::{
    manual_link, DependencyId, InstallScope, ItemStatus, ManualLink, FIREWALL_DISPLAY_PREFIX,
    HUB_TASK_NAME, MIN_NODE_MAJOR, NPM_GEMINI, TRAY_RUN_VALUE, WEBVIEW2_CLIENT_GUID,
    WINGET_CLOUDFLARED, WINGET_NODE_LTS, WINGET_OPENCODE, WINGET_TAILSCALE,
};
pub use console::{build_console, cmd_fallback, powershell_fallback, ConsoleLaunch, TITLE_PREFIX};
pub use detect::{
    parse_image_path, parse_node_major, parse_sc_qc_image_path, parse_tailscale_status, scan,
    CloudflaredSnapshot, DetectedItem, ImagePathInfo, ScanInput, ScanReport, TailscaleSnapshot,
};
pub use error::DepsError;
pub use fake::{
    BytesDownloader, RecordingElevator, RecordingOpener, ScriptedChild, ScriptedHttp,
    ScriptedRunner, ScriptedSpawner,
};
pub use host::{
    unix_to_stamp, Clock, Downloader, FixedClock, Fs, HostPaths, HttpGet, HttpResponse, MemoryFs,
    NoopSleeper, OsUrlOpener, Sleeper, StdFs, SystemClock, ThreadSleeper, UrlOpener, UtcStamp,
};
#[cfg(feature = "network")]
pub use host::{UreqDownloader, UreqHttp};
pub use house::{append_log, backup_folder, resolve_backup_root, resolve_log_dir};
#[cfg(windows)]
pub use install::WindowsElevator;
pub use install::{
    build_elevation, execute_fix_all, execute_uninstall, grant_start_stop_sddl,
    install_pinned_cloudflared, merge_admin, plan_fix_all, plan_fix_ids, plan_uninstall,
    windows_uac_command, winget_install, winget_uninstall, AdminCommand, ElevationPlan, Elevator,
    ExecEnv, FixPlan, FixReport, InstallLedger, InstallMethod, InstallRecord, PlannedStep,
    StepKind, UninstallPlan, UninstallStep,
};
pub use redact::redact;
pub use runner::{
    ChildProcess, CommandOutput, CommandRequest, CommandRunner, ProcessSpawner, StdCommandRunner,
    StdProcessSpawner,
};
