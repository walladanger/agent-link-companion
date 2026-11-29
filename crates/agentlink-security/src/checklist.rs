//! The spec's Security table, one row per risk, with where the control lives.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlStatus {
    /// The check runs in this crate and has a unit test.
    Implemented,
    /// The mechanism is in this crate. The hub (or another package) must call it.
    ReadyToWire,
    /// Another work package owns the behaviour. The row records that owner.
    Delegated { owner: &'static str },
    /// Not executed on a real Windows session, or not checked against a vendor.
    Unverified { reason: &'static str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreatControl {
    pub risk: &'static str,
    pub control: &'static str,
    pub status: ControlStatus,
    pub tests: &'static [&'static str],
}

/// Rows in the same order as the spec's Security table.
pub fn threat_checklist() -> &'static [ThreatControl] {
    &CHECKLIST
}

const CHECKLIST: [ThreatControl; 12] = [
    ThreatControl {
        risk: "Stolen QR photo or screenshot",
        control: "160-bit code, 5 min TTL, single use. Phone confirm screen and the tray Undo toast are tray/phone work.",
        status: ControlStatus::ReadyToWire,
        tests: &["a_code_is_single_use_and_reuse_says_expired", "expired_codes_are_rejected"],
    },
    ThreatControl {
        risk: "Brute-forcing pairing",
        control: "Five failed redeems per client per minute arm a 10 minute lockout. The sixth request is 429. Codes are not logged.",
        status: ControlStatus::Implemented,
        tests: &["six_bad_codes_in_a_minute_lock_for_ten_minutes", "redeem_errors_never_echo_the_body"],
    },
    ThreatControl {
        risk: "Lost or stolen phone",
        control: "Device tokens are returned once and stored as SHA-256 with a Credential Manager pepper. Closing live sockets is the hub.",
        status: ControlStatus::ReadyToWire,
        tests: &["device_token_is_prefixed_and_not_stored_in_the_vault"],
    },
    ThreatControl {
        risk: "Traffic sniffing",
        control: "LAN plain HTTP is off unless chosen. Remote TLS is Cloudflare or Tailscale, not this crate.",
        status: ControlStatus::ReadyToWire,
        tests: &["lan_plain_http_is_off_until_chosen"],
    },
    ThreatControl {
        risk: "Hub exposed to the internet",
        control: "Loopback peers on the local and remote listeners, host allowlist, and GET /v1/health as the only unauthenticated route.",
        status: ControlStatus::Implemented,
        tests: &["only_get_health_is_public", "dns_rebinding_host_and_origin_are_forbidden"],
    },
    ThreatControl {
        risk: "Agent touching files outside projects",
        control: "Lexical confinement, plus canonicalize when the path exists so a symlink cannot leave the root.",
        status: ControlStatus::Implemented,
        tests: &[
            "accepts_children_and_rejects_siblings_and_dotdot",
            "windows_prefixes_do_not_collapse_into_a_sibling",
            "canonical_confine_accepts_a_real_child_and_rejects_a_symlink_escape",
        ],
    },
    ThreatControl {
        risk: "Silent approvals",
        control: "Default approval mode is always-ask. Outside-project edits are never automatic. Every decision is marked for the audit log.",
        status: ControlStatus::Implemented,
        tests: &["the_default_never_auto_approves", "audit_line_cannot_carry_a_token"],
    },
    ThreatControl {
        risk: "Privilege",
        control: "An elevated step is a value only after its commands are disclosed. UAC and the firewall rule are WP-10.",
        status: ControlStatus::ReadyToWire,
        tests: &["elevation_requires_the_command_list_first"],
    },
    ThreatControl {
        risk: "Secrets at rest",
        control: "Pepper, Cloudflare Access secrets, and agent API keys go through SecretStore. The Windows store is Credential Manager (DPAPI). config.toml is rejected when it holds a secret.",
        status: ControlStatus::ReadyToWire,
        tests: &[
            "secrets_are_rejected_without_a_backup",
            "agent_keys_and_access_secrets_roundtrip_without_debug_leaks",
        ],
    },
    ThreatControl {
        risk: "Secrets in logs",
        control: "One redaction layer before every sink. Bearer tokens, codes, hcode, API-key shapes, and Authorization headers become [redacted].",
        status: ControlStatus::Implemented,
        tests: &["acceptance_token_is_redacted", "corpus_patterns_leave_no_secret", "corpus_file_has_zero_secret_hits"],
    },
    ThreatControl {
        risk: "Admin API abuse by other local users",
        control: "Named pipe \\\\.\\pipe\\agentlink-hub-<SID> with an SDDL DACL that allows only that SID.",
        status: ControlStatus::ReadyToWire,
        tests: &["only_the_owner_sid_is_allowed"],
    },
    ThreatControl {
        risk: "Supply chain",
        control: "cargo-deny config in packaging/supply-chain. The release workflow runs it and npm audit when the tray package exists. Updater manifests are signed later with the Tauri key.",
        status: ControlStatus::ReadyToWire,
        tests: &["logging_defaults_match_the_spec"],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checklist_matches_the_spec_table() {
        let risks: Vec<_> = threat_checklist().iter().map(|row| row.risk).collect();
        assert_eq!(
            risks,
            vec![
                "Stolen QR photo or screenshot",
                "Brute-forcing pairing",
                "Lost or stolen phone",
                "Traffic sniffing",
                "Hub exposed to the internet",
                "Agent touching files outside projects",
                "Silent approvals",
                "Privilege",
                "Secrets at rest",
                "Secrets in logs",
                "Admin API abuse by other local users",
                "Supply chain",
            ]
        );
    }

    #[test]
    fn every_row_names_a_test_and_the_markdown_lists_the_risk() {
        let markdown = include_str!("../THREAT_CHECKLIST.md");
        for row in threat_checklist() {
            assert!(
                markdown.contains(row.risk),
                "missing risk in THREAT_CHECKLIST.md: {}",
                row.risk
            );
            assert!(!row.tests.is_empty(), "{}", row.risk);
            assert!(!row.control.is_empty(), "{}", row.risk);
        }
    }
}
