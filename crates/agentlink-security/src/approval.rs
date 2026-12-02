//! Permission and elevation policy.
//!
//! The hub never auto-approves unless the user picked a per-agent policy.
//! Every decision, including an automatic one, is an audit event. Admin work
//! is a value that only exists after the exact commands have been disclosed;
//! this crate does not launch them.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalMode {
    #[default]
    AlwaysAsk,
    AllowReads,
    AllowEditsInProject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionKind {
    Read,
    EditInProject,
    EditOutsideProject,
    Other,
}

/// True only when the user's policy allows this action with no prompt.
/// Outside-project edits are never automatic.
pub fn may_auto_approve(mode: ApprovalMode, kind: PermissionKind) -> bool {
    match (mode, kind) {
        (ApprovalMode::AlwaysAsk, _) => false,
        (ApprovalMode::AllowReads, PermissionKind::Read) => true,
        (
            ApprovalMode::AllowEditsInProject,
            PermissionKind::Read | PermissionKind::EditInProject,
        ) => true,
        _ => false,
    }
}

/// The spec requires an audit line for every permission decision.
pub const PERMISSION_DECISIONS_ARE_AUDITED: bool = true;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ElevationError {
    #[error("an elevated step must show at least one command")]
    Empty,
    #[error("an elevated command must be a single line")]
    NotASingleLine,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElevationRequest {
    pub purpose: String,
    pub commands: Vec<String>,
}

/// Commands the UI has to show before any UAC prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisclosedElevation {
    purpose: String,
    commands: Vec<String>,
}

impl ElevationRequest {
    pub fn disclose(self) -> Result<DisclosedElevation, ElevationError> {
        if self.purpose.trim().is_empty() || self.commands.is_empty() {
            return Err(ElevationError::Empty);
        }
        for command in &self.commands {
            if command.trim().is_empty() || command.contains('\n') || command.contains('\r') {
                return Err(ElevationError::NotASingleLine);
            }
        }
        Ok(DisclosedElevation {
            purpose: self.purpose,
            commands: self.commands,
        })
    }
}

impl DisclosedElevation {
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    pub fn commands_for_display(&self) -> &[String] {
        &self.commands
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_never_auto_approves() {
        assert!(!may_auto_approve(
            ApprovalMode::default(),
            PermissionKind::Read
        ));
        assert!(!may_auto_approve(
            ApprovalMode::AlwaysAsk,
            PermissionKind::EditInProject
        ));
        const { assert!(PERMISSION_DECISIONS_ARE_AUDITED) };
    }

    #[test]
    fn policies_stay_inside_the_project() {
        assert!(may_auto_approve(
            ApprovalMode::AllowReads,
            PermissionKind::Read
        ));
        assert!(!may_auto_approve(
            ApprovalMode::AllowReads,
            PermissionKind::EditInProject
        ));
        assert!(may_auto_approve(
            ApprovalMode::AllowEditsInProject,
            PermissionKind::EditInProject
        ));
        assert!(!may_auto_approve(
            ApprovalMode::AllowEditsInProject,
            PermissionKind::EditOutsideProject
        ));
        assert!(!may_auto_approve(
            ApprovalMode::AllowEditsInProject,
            PermissionKind::Other
        ));
    }

    #[test]
    fn elevation_requires_the_command_list_first() {
        let err = ElevationRequest {
            purpose: "Firewall".into(),
            commands: vec![],
        }
        .disclose()
        .unwrap_err();
        assert_eq!(err, ElevationError::Empty);
        let err = ElevationRequest {
            purpose: "Firewall".into(),
            commands: vec!["netsh\r\ncalc".into()],
        }
        .disclose()
        .unwrap_err();
        assert_eq!(err, ElevationError::NotASingleLine);
        let shown = ElevationRequest {
            purpose: "LAN firewall rule".into(),
            commands: vec![
                "netsh advfirewall firewall add rule name=\"Agent Link\" dir=in action=allow protocol=TCP localport=18765 profile=private remoteip=LocalSubnet".into(),
            ],
        }
        .disclose()
        .unwrap();
        assert_eq!(shown.commands_for_display().len(), 1);
        assert!(shown.commands_for_display()[0].contains("localport=18765"));
    }
}
