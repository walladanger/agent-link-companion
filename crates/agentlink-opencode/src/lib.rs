//! OpenCode detection, `opencode pair`, and the combined QR.
//!
//! The hub wires this through [`OpenCodeControl`], [`AddDeviceApi`], and [`router`].
//! Link and repair JSON live in [`protocol_shim`] until `agentlink-protocol` exists.
//!
//! # Assumptions
//!
//! - Today's Agent Link build rejects `v` greater than 1 and, for `type=opencode`,
//!   reads `url` and `code` (or `pair`) while ignoring other parameters. That behavior
//!   is taken from the spec's note on `lib/pairing/universal.ts`. This crate was not
//!   run against the phone repository; WP-15 is paused.
//! - `opencode pair` prints an `https?://<host>/auth/connect/<code>` line. The docs
//!   show that shape. A JSON `{"code":...}` fallback is accepted only when no link
//!   is present, and that fallback was not verified against a current binary.
//! - `opencode service status` prints a URL when the service is up. Stopped output
//!   was not verified; no URL, or a non-zero exit, is treated as not running.
//! - The combined QR puts the configured external OpenCode origin in `url` and the
//!   parsed code in `code`. `--url` changes the address OpenCode prints; the code
//!   still belongs to the local server.
//! - `opencode pair` is captured with no console window (`CREATE_NO_WINDOW` on
//!   Windows). A yellow console would show the one-time code. [`console`] builds
//!   that yellow command for install and login, which a person is meant to watch.
//! - Switching off standalone `opencode serve` backs up `opencode debug paths config`
//!   and then runs `service set hostname` and `service start`. The standalone process
//!   is not killed. Other files `service set` might touch were not verified.
//! - The Windows Credential Manager pepper and `CREATE_NO_WINDOW` were not executed
//!   on a real Windows machine in this environment.

#![forbid(unsafe_code)]

mod backup;
mod cli;
mod console;
mod detect;
mod error;
mod flow;
mod http;
mod link;
mod parse;
mod process_list;
mod qr;

pub mod protocol_shim;

pub use backup::{BackupReceipt, ConfigBackup, FolderBackup, RecordingBackup};
pub use cli::{CommandOutput, OpenCodeCli, ProcessCli, ScriptedCli};
pub use console::{preferred_console, yellow_console, ConsoleCommand};
pub use detect::{
    OpenCodeControl, OpenCodeReport, OpenCodeService, OpenCodeSettings, SwitchPreview,
    WINDOWS_DEFAULT_PORT_HINT,
};
pub use error::{AddDeviceError, OpenCodeError};
pub use flow::{AddDeviceApi, AddDeviceService};
pub use http::router;
pub use link::{build_link, normalize_public, LinkParts, COMBINED_VERSION, HUB_VERSION, SCHEME};
pub use parse::{parse_pair_output, parse_service_status, parse_version, ParsedPair};
pub use process_list::{
    looks_like_standalone_serve, ProcessList, StaticProcesses, SystemProcesses,
};
pub use qr::{render_qr_png, render_qr_svg};
