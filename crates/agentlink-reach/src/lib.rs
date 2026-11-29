//! Tailscale and Cloudflare reachability for Agent Link Companion (WP-08 and WP-09).
//!
//! Call [`ReachabilityProvider`] from the hub. Windows programs are described as
//! command values so the decisions can be tested on Linux. `protocol_shim` is a
//! stand-in for `agentlink-protocol` and should be deleted at integration.
//!
//! # Assumptions
//!
//! - Tailscale Funnel is the default when nothing is configured.
//! - A dashboard-managed (`--token`) cloudflared service is never reinstalled.
//!   A separate user-session tunnel is prepared, and the exact public-hostname
//!   entry is returned for the existing tunnel.
//! - `opencode.*` ingress rules are copied verbatim. Only `agentlink.*` routes are added or removed.
//! - `cert.pem` is moved only when the caller sets `accept_cert_hygiene`.
//! - Quick-tunnel URL changes are events. Pushing them to phones is WP-17.
//! - OpenCode SSE through Funnel is not claimed; `opencode_sse_verified` stays false.
//! - The service SDDL script is generated here and was not executed on Windows.

#![forbid(unsafe_code)]

mod backup;
mod cloudflare;
mod engine;
mod error;
mod ingress;
mod protocol_shim;
mod recommend;
mod report;
mod tailscale;
mod wizard;

pub use backup::{backup_file, restore_file, write_if_changed};
pub use cloudflare::{
    dashboard_entry, detect, parse_created_id, probe_public, setup_named, start_quick, CfCtx,
    CfDetect, NamedOptions, Strategy,
};
pub use engine::{PathChoice, ReachEngine, ReachabilityProvider};
pub use error::ReachError;
pub use ingress::{
    hub_host_from_opencode, hub_host_from_zone, is_opencode_hostname, remove_owned_routes,
    tunnel_name, upsert_ingress, DesiredRoute,
};
pub use protocol_shim::{
    AddressPush, AddressRole, HealthProbeRequest, Ports, PublicAddress, ReachPath, HUB_LOCAL_PORT,
    HUB_REMOTE_PORT, OPENCODE_DEFAULT_PORT,
};
pub use recommend::{recommend, Alternative, ReachSignals, Recommendation};
pub use report::{
    DashboardEntry, HumanKind, HumanStep, ReachEvent, SetupPhase, SetupReport, StoredReach,
};
pub use tailscale::{
    addresses, apply_mode, classify_url, drive_login, expiry_within_14_days, funnel_commands,
    off_commands, parse_forwards, play_store_qr_svg, serve_commands, teardown, ApplyPhase,
    ApplyResult, EnableKind, Forward, LoginOptions, TailscaleMode, TailscalePhase,
    OPENCODE_SSE_VERIFIED, TAILSCALE_PLAY_STORE,
};
pub use wizard::{
    advance_clock, load_wizard, lookup_ns, nameservers_are_cloudflare, observe_nameservers,
    parse_doh_ns, save_wizard, signup_guide, NsPoll, SignupGuide, WizardState, WizardStep,
    NS_POLL_INTERVAL_SECS, SIGNUP_URL,
};

#[cfg(test)]
mod source_policy {
    #[test]
    fn pilot_host_and_pc_are_not_hardcoded() {
        let files = [
            include_str!("cloudflare.rs"),
            include_str!("engine.rs"),
            include_str!("ingress.rs"),
            include_str!("recommend.rs"),
            include_str!("tailscale.rs"),
            include_str!("protocol_shim.rs"),
            include_str!("wizard.rs"),
        ];
        for file in files {
            assert!(!file.contains("8466crosstimbers"), "hard-coded pilot zone");
            assert!(!file.contains("DESKTOP-TTH7BLV"), "hard-coded pilot PC");
        }
    }
}
