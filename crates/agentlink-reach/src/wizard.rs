use serde::{Deserialize, Serialize};

use agentlink_deps::{Fs, HostPaths, HttpGet, UtcStamp};

use crate::error::ReachError;

pub const NS_POLL_INTERVAL_SECS: i64 = 120;
pub const SIGNUP_URL: &str = "https://dash.cloudflare.com/sign-up";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WizardStep {
    Explain,
    SignUp,
    ChooseDomain,
    WaitNameservers,
    FlowALogin,
    Done,
    SkippedToTailscale,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WizardState {
    pub step: WizardStep,
    pub domain: Option<String>,
    pub nameserver_last_check_unix: Option<i64>,
    pub updated_at: String,
}

impl WizardState {
    pub fn explain(now: UtcStamp) -> Self {
        Self {
            step: WizardStep::Explain,
            domain: None,
            nameserver_last_check_unix: None,
            updated_at: now.format_rfc3339(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignupGuide {
    pub summary: &'static str,
    pub signup_url: &'static str,
    pub checklist: &'static [&'static str],
    pub existing_domain_note: &'static str,
    pub buy_note: &'static str,
    pub skip_note: &'static str,
}

pub fn signup_guide() -> SignupGuide {
    SignupGuide {
        summary: "The Cloudflare account and tunnel are free, but a named tunnel needs a domain whose nameservers are on Cloudflare. CNAME (partial) setup is Business plan only, so it is not a free option.",
        signup_url: SIGNUP_URL,
        checklist: &[
            "Create the account with your email",
            "Choose a password",
            "Verify the email",
        ],
        existing_domain_note: "Add the domain as a site on the Free plan and change the nameservers at the registrar.",
        buy_note: "Cloudflare Registrar sells at cost, roughly $4 to $5 a year for the cheapest endings and about $10.50 for .com (Nov 2026, needs a payment method). Free domain services such as eu.org exist, but approval is manual and slow.",
        skip_note: "Use Tailscale Funnel now and switch later.",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NsPoll {
    NotDue,
    Waiting,
    Ready,
}

pub fn nameservers_are_cloudflare(names: &[String]) -> bool {
    names.iter().any(|name| {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        name.ends_with(".ns.cloudflare.com")
    })
}

/// Poll at most every two minutes. A propagated change is noticed on the next due check.
pub fn observe_nameservers(state: &mut WizardState, names: &[String], now: UtcStamp) -> NsPoll {
    if let Some(previous) = state.nameserver_last_check_unix {
        if now.to_unix() - previous < NS_POLL_INTERVAL_SECS {
            return NsPoll::NotDue;
        }
    }
    state.nameserver_last_check_unix = Some(now.to_unix());
    state.updated_at = now.format_rfc3339();
    if nameservers_are_cloudflare(names) {
        state.step = WizardStep::FlowALogin;
        NsPoll::Ready
    } else {
        state.step = WizardStep::WaitNameservers;
        NsPoll::Waiting
    }
}

pub fn save_wizard(fs: &dyn Fs, paths: &HostPaths, state: &WizardState) -> Result<(), ReachError> {
    let text =
        serde_json::to_string_pretty(state).map_err(|err| ReachError::message(err.to_string()))?;
    fs.write_string(&paths.wizard_state_path(), &text)?;
    Ok(())
}

pub fn load_wizard(fs: &dyn Fs, paths: &HostPaths) -> Result<Option<WizardState>, ReachError> {
    let path = paths.wizard_state_path();
    if !fs.exists(&path) {
        return Ok(None);
    }
    let text = fs.read_string(&path)?;
    serde_json::from_str(&text)
        .map_err(|err| ReachError::message(err.to_string()))
        .map(Some)
}

pub fn parse_doh_ns(body: &str) -> Result<Vec<String>, ReachError> {
    let value: serde_json::Value =
        serde_json::from_str(body).map_err(|err| ReachError::message(err.to_string()))?;
    let mut names = Vec::new();
    for section in ["Answer", "Authority"] {
        if let Some(items) = value.get(section).and_then(|item| item.as_array()) {
            for item in items {
                if let Some(data) = item.get("data").and_then(|data| data.as_str()) {
                    names.push(data.to_string());
                }
            }
        }
    }
    Ok(names)
}

pub fn lookup_ns(http: &dyn HttpGet, domain: &str) -> Result<Vec<String>, ReachError> {
    let url = format!("https://cloudflare-dns.com/dns-query?name={domain}&type=NS");
    let response = http.get(&url, &[("accept", "application/dns-json")])?;
    if response.status != 200 {
        return Err(ReachError::message(format!(
            "DNS-over-HTTPS status {}",
            response.status
        )));
    }
    parse_doh_ns(&response.text())
}

pub fn advance_clock(stamp: UtcStamp, seconds: i64) -> UtcStamp {
    agentlink_deps::unix_to_stamp(stamp.to_unix() + seconds)
}
