//! Device pairing, device tokens, revocation, and redeem rate limits.
//!
//! The hub binary wires this in through [`DevicePairing`] and [`router`].
//! HTTP and WebSocket shapes live in [`protocol_shim`] until `agentlink-protocol`
//! exists; swap that module at integration rather than duplicating the fields.
//!
//! # Assumptions
//!
//! - Pairing codes are 160 random bits, base64url without padding, stored as SHA-256.
//!   Device tokens are 256 random bits, prefixed `alk_` so logs can find them, and stored
//!   as HMAC-SHA256 with a 32-byte pepper. The spec says "SHA-256 with a pepper"; HMAC is
//!   that construction.
//! - The 6th failed redeem from one address inside 60 seconds starts a 10 minute lockout.
//!   The first five return 401. A lockout rejects the attempt before the code is consumed.
//! - Re-pairing the same phone replaces the device row when `device.installId` or
//!   `device.deviceId` matches. `hid` in the QR is the hub id (phone-side match). The
//!   spec does not name the phone's stable id; `installId` is the stand-in.
//! - `DELETE /v1/devices/{id}` revokes only the caller. The tray revokes any device
//!   through [`PairingService::revoke`].
//! - Rolling renewal extends the 90 day expiry on each successful `authenticate` call.
//!   Call it once per connection, not once per frame.
//! - Rate limiting uses the socket address. Tunnel traffic arrives from `127.0.0.1`,
//!   so the remote ingress should pass a trusted client address into `redeem` when it has one.
//! - Windows stores the pepper in Credential Manager (`AgentLink` / `device-token-pepper`).
//!   That path is compiled but has not been run on a real Windows machine here.
//!   Other platforms use a `0600` file beside the hub database.
//! - Logs go to `D:\DEBUGGING LOGS\Agent Link` when `D:\DEBUGGING LOGS` exists, otherwise
//!   `%LOCALAPPDATA%\AgentLink\logs`.

#![forbid(unsafe_code)]

mod audit;
mod clock;
mod entropy;
mod error;
mod http;
mod paths;
mod pepper;
mod redact;
mod service;
mod store;
mod ws;

pub mod protocol_shim;

pub use audit::{
    AuditEvent, AuditKind, AuditSink, BufferAudit, BufferLog, FileAudit, FileLog, LogSink,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use entropy::{Entropy, FixedPairingCode, SystemEntropy};
pub use error::{AuthError, PairingError, RedeemError};
pub use http::{authenticate_headers, bearer_token, router};
pub use paths::{resolve_backup_dir, resolve_log_dir, PathProbe};
pub use pepper::{system_pepper, FilePepper, MemoryPepper, PepperStore};
pub use redact::redact;
pub use service::{
    client_key, AuthenticatedDevice, DevicePairing, DeviceView, IssuedCode, PairingBuilder,
    PairingCodeStatus, PairingConfig, PairingNotice, PairingService, SocketLease,
};
pub use ws::authenticate_websocket;
