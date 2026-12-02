//! Security controls for Agent Link Companion.
//!
//! The hub binary should construct a [`SecurityHub`] and call it. Windows
//! Credential Manager and DPAPI are compiled only on Windows; tests use
//! [`MemorySecretStore`].
//!
//! # Integration
//!
//! - Swap [`protocol_shim`] for `agentlink-protocol` when that crate lands.
//! - Call [`prepare_config_change`] before every config write (WP-01 / WP-10
//!   own the backup files).
//! - Call [`redact_text`] or [`RedactingWriter`] before every log and audit sink.
//! - Call [`confine_lexical`] / [`confine_canonical`] from the supervisor and
//!   the hub-side fs/terminal handlers.
//! - Build tray pipes with [`pipe_acl_for_sid`].
//! - Open consoles from [`select_console`] so they stay yellow with black text.
//!
//! `protocol_shim` follows the spec's Hub protocol section. It is not the
//! shared crate.

#![deny(unsafe_code)]

mod secret_string;

mod approval;
mod checklist;
mod config_guard;
mod confine;
mod console;
mod dpapi;
mod frame;
mod hub;
mod origin;
mod pairing_guard;
mod paths;
mod pipe_acl;
pub mod protocol_shim;
mod redact;
mod secrets;
mod token;

pub use approval::{
    may_auto_approve, ApprovalMode, DisclosedElevation, ElevationError, ElevationRequest,
    PermissionKind, PERMISSION_DECISIONS_ARE_AUDITED,
};
pub use checklist::{threat_checklist, ControlStatus, ThreatControl};
pub use config_guard::{
    ensure_no_secrets, prepare_config_change, ConfigBackup, ConfigError, PreparedConfig,
};
pub use confine::{confine_canonical, confine_lexical, ConfineError, ConfinedPath};
pub use console::{
    bot_console_script_exists, console_title, powershell_prelude, select_console, ConsoleError,
    ConsoleLaunch, BOT_CONSOLE_NAME, BOT_CONSOLE_SCRIPT, CMD_COLOR, TITLE_PREFIX,
};
pub use dpapi::{dpapi_available, protect_current_user, unprotect_current_user, DpapiError};
pub use frame::{frame_parser_panics, parse_frame, FrameError, ParsedFrame, MAX_FRAME_BYTES};
pub use hub::SecurityHub;
pub use origin::{
    check_origin, client_rate_key, decide_access, AccessDecision, AccessMode, DenyReason,
    GateStatus, InboundRequest, ListenerKind, OriginPolicy, TransportScheme,
};
pub use pairing_guard::{
    hashes_equal, parse_redeem_body, redeem_body_is_safe, redeem_client_key, ArmedCode, CodeTake,
    MemoryPairingCodes, PairingCodeStore, PairingGuard, RedeemError, RedeemRateLimiter,
    RedeemSuccess, FAILURES_BEFORE_LOCKOUT, FAILURE_WINDOW, LOCKOUT_DURATION,
};
pub use paths::{
    backup_slot, resolve_paths, valid_backup_stamp, FilesystemHouseProbe, HousePaths,
    ResolvedPaths, BACKUP_DIR_RELATIVE, DEBUGGING_LOGS_ROOT, FALLBACK_BACKUPS_RELATIVE,
    FALLBACK_LOGS_RELATIVE, LOG_DIR_NAME,
};
pub use pipe_acl::{
    pipe_acl_for_sid, pipe_name_is_user_scoped, security_descriptor_bytes, validate_sid,
    NamedPipeAcl, PipeError, PIPE_PREFIX,
};
pub use redact::{
    allowed_network_fetches, audit_jsonl, contains_high_confidence_secret, default_logging_policy,
    redact_text, redact_text_with, LoggingPolicy, RedactingWriter, RedactionPolicy, REDACTED,
};
pub use secrets::{
    agent_secret_account, MemorySecretStore, SecretError, SecretStore, CF_ACCESS_CLIENT_ID,
    CF_ACCESS_CLIENT_SECRET, CREDENTIAL_SERVICE, PEPPER_ACCOUNT,
};
pub use token::{
    constant_hex_eq, device_token_ttl, expiry_from, pairing_code_well_formed,
    CloudflareAccessSecrets, IssuedDeviceToken, IssuedPairingCode, TokenVault, DEVICE_TOKEN_BYTES,
    DEVICE_TOKEN_PREFIX, DEVICE_TOKEN_TTL_DAYS, PAIRING_CODE_BYTES, PAIRING_CODE_TTL,
};

#[cfg(windows)]
pub use secrets::WindowsCredentialStore;

pub use secret_string::SecretString;
