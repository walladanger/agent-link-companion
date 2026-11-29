use crate::protocol_shim::ReachPath;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReachSignals {
    pub cert_pem: bool,
    pub named_tunnel_config: bool,
    pub tailscale_running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alternative {
    pub path: ReachPath,
    pub label: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recommendation {
    pub primary: ReachPath,
    pub reason: &'static str,
    pub alternatives: Vec<Alternative>,
}

/// Default rules from the spec. Tailscale Funnel is the new-user default.
pub fn recommend(signals: &ReachSignals) -> Recommendation {
    if signals.cert_pem || signals.named_tunnel_config {
        return Recommendation {
            primary: ReachPath::CloudflareNamed,
            reason: "A Cloudflare certificate or named tunnel config is already on this PC.",
            alternatives: vec![
                alt(ReachPath::TailscaleFunnel, "Tailscale Funnel"),
                alt(ReachPath::TailscaleServe, "Tailscale private (Serve)"),
                alt(ReachPath::CloudflareQuick, "Just try it now"),
                alt(ReachPath::Lan, "LAN only"),
            ],
        };
    }
    if signals.tailscale_running {
        return Recommendation {
            primary: ReachPath::TailscaleFunnel,
            reason: "Tailscale is installed and signed in.",
            alternatives: vec![
                alt(ReachPath::CloudflareNamed, "I have or want my own domain"),
                alt(ReachPath::TailscaleServe, "Tailscale private (Serve)"),
                alt(ReachPath::CloudflareQuick, "Just try it now"),
                alt(ReachPath::Lan, "LAN only"),
            ],
        };
    }
    Recommendation {
        primary: ReachPath::TailscaleFunnel,
        reason: "Nothing is set up yet. Tailscale Funnel needs one sign-in and no domain.",
        alternatives: vec![
            alt(ReachPath::CloudflareNamed, "I have or want my own domain"),
            alt(ReachPath::CloudflareQuick, "Just try it now"),
            alt(ReachPath::TailscaleServe, "Tailscale private (Serve)"),
            alt(ReachPath::Lan, "LAN only"),
        ],
    }
}

fn alt(path: ReachPath, label: &'static str) -> Alternative {
    Alternative { path, label }
}
