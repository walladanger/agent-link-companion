//! One-line Agents section for `ui.summary.get` (WP-19 reads this).

use serde::Serialize;

use crate::report::{AgentReport, AgentStatus};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Badge {
    pub count: u32,
    pub tone: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSectionSummary {
    pub summary: String,
    pub ready: u32,
    pub badge: Option<Badge>,
}

impl AgentSectionSummary {
    pub fn from_reports(reports: &[AgentReport]) -> Self {
        let enabled: Vec<_> = reports.iter().filter(|report| report.enabled).collect();
        let ready = enabled
            .iter()
            .filter(|report| report.status == AgentStatus::Ready)
            .count() as u32;
        let needs = enabled
            .iter()
            .filter(|report| {
                matches!(
                    report.status,
                    AgentStatus::NeedsLogin | AgentStatus::NotInstalled | AgentStatus::FailedProbe
                )
            })
            .count() as u32;
        let summary = if ready == 1 {
            "1 ready".to_string()
        } else {
            format!("{ready} ready")
        };
        let badge = if needs > 0 {
            Some(Badge {
                count: needs,
                tone: "info",
            })
        } else {
            None
        };
        Self {
            summary,
            ready,
            badge,
        }
    }
}
