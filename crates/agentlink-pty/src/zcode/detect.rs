//! Detection: `zcode-acp` / `zcode-acp-server` on PATH, Node.js >= 22, and a
//! Zcode CLI or the desktop `zcode.cjs` bundle. Credential files are checked
//! for presence only; their contents are never read.

use std::path::{Path, PathBuf};

use crate::env::{Environment, ProbeOutput};
use crate::manifest::Stability;

use super::facts::{NODE_MIN_MAJOR, ZCODE_CLI_FULL_SUPPORT_FROM, ZCODE_CLI_INCOMPATIBLE_BELOW};
use super::{
    parse_dotted_version, version_at_least, LaunchPlan, Presence, Verification, ZcodeReport,
};

pub fn detect(env: &dyn Environment) -> ZcodeReport {
    let mut report = ZcodeReport {
        id: "zcode",
        display_name: "Zcode",
        presence: Presence::NotInstalled,
        stability: Stability::Experimental,
        reason: "zcode-acp is not on PATH".into(),
        bridge_path: None,
        bridge_version: None,
        node_version: None,
        zcode_path: None,
        zcode_version: None,
        zcode_version_claimed_compatible: None,
        credentials_file_present: credentials_present(env),
        tested_zcode_version: tested_version_label(None),
        live_round_trip: Verification::Unverified,
        launch: None,
    };

    let Some((program, args)) = find_launch(env) else {
        return report;
    };
    report.bridge_path = Some(program.clone());
    report.launch = Some(LaunchPlan {
        program: program.clone(),
        args: args.clone(),
        env: Vec::new(),
        no_window: true,
    });

    match probe(env, &program, &["--version".to_string()]) {
        Some(text) => report.bridge_version = first_line(&text),
        None => {
            report.presence = Presence::FailedProbe;
            report.reason = "zcode-acp --version failed".into();
            return report;
        }
    }

    match env.which("node") {
        Some(node) => match probe(env, &node, &["--version".to_string()]) {
            Some(text) => {
                report.node_version = first_line(&text);
                let ok = parse_dotted_version(&text)
                    .map(|(major, _, _)| major >= NODE_MIN_MAJOR)
                    .unwrap_or(false);
                if !ok {
                    report.presence = Presence::FailedProbe;
                    report.reason = format!(
                        "Node.js {NODE_MIN_MAJOR}+ is required (found {})",
                        report.node_version.as_deref().unwrap_or("unknown")
                    );
                    return report;
                }
            }
            None => {
                report.presence = Presence::FailedProbe;
                report.reason = "node --version failed".into();
                return report;
            }
        },
        None => {
            report.presence = Presence::FailedProbe;
            report.reason = format!("Node.js {NODE_MIN_MAJOR}+ is required and was not found");
            return report;
        }
    }

    match find_zcode(env) {
        Some(path) => {
            report.zcode_path = Some(path.clone());
            if let Some(plan) = report.launch.as_mut() {
                if env.which("zcode").is_none() {
                    plan.env
                        .push(("ZCODE_BIN".into(), path.display().to_string()));
                }
            }
            match probe(env, &path, &["--version".to_string()]) {
                Some(text) => {
                    report.zcode_version = first_line(&text);
                    report.tested_zcode_version =
                        tested_version_label(report.zcode_version.as_deref());
                    if let Some(found) = parse_dotted_version(&text) {
                        let floor = parse_dotted_version(ZCODE_CLI_INCOMPATIBLE_BELOW).unwrap();
                        let compatible = version_at_least(found, floor);
                        report.zcode_version_claimed_compatible = Some(compatible);
                        if !compatible {
                            report.presence = Presence::FailedProbe;
                            report.reason = format!(
                                "Zcode CLI {} is below {ZCODE_CLI_INCOMPATIBLE_BELOW} (bridge README; live run unverified)",
                                report.zcode_version.as_deref().unwrap_or("unknown")
                            );
                            return report;
                        }
                    }
                }
                None => {
                    report.tested_zcode_version = tested_version_label(None);
                    report.reason = "zcode --version failed; version unverified".into();
                }
            }
        }
        None => {
            report.presence = Presence::NotInstalled;
            report.reason = "zcode-acp is installed but Zcode was not found".into();
            report.launch = None;
            return report;
        }
    }

    if report.credentials_file_present {
        report.presence = Presence::Ready;
        if report.reason.contains("version unverified") {
            // keep that reason
        } else {
            report.reason = format!(
                "experimental; bridge claims full support for Zcode CLI >= {ZCODE_CLI_FULL_SUPPORT_FROM}"
            );
        }
    } else {
        report.presence = Presence::NeedsLogin;
        if !report.reason.contains("version unverified") {
            report.reason = "Zcode credentials file was not found (contents are not read)".into();
        }
    }
    report
}

/// Prefer `zcode-acp server`. Fall back to the `zcode-acp-server` bin, which
/// `src/cli.ts` treats as the stdio server even with no arguments.
pub fn find_launch(env: &dyn Environment) -> Option<(PathBuf, Vec<String>)> {
    if let Some(path) = env.which("zcode-acp") {
        return Some((path, vec!["server".into()]));
    }
    if let Some(path) = env.which("zcode-acp-server") {
        return Some((path, Vec::new()));
    }
    None
}

pub fn zcode_candidates(env: &dyn Environment) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(path) = env.which("zcode") {
        paths.push(path);
    }
    paths.push(
        env.local_app_data()
            .join("Programs")
            .join("ZCode")
            .join("resources")
            .join("glm")
            .join("zcode.cjs"),
    );
    let npm_name = if cfg!(windows) { "zcode.cmd" } else { "zcode" };
    paths.push(env.roaming_app_data().join("npm").join(npm_name));
    let shim = if cfg!(windows) { "zcode.exe" } else { "zcode" };
    paths.push(env.home_dir().join("scoop").join("shims").join(shim));
    // Documented Linux bundle paths. Not the Windows target; kept so a later port matches the README.
    paths.push(PathBuf::from("/opt/ZCode/resources/glm/zcode.cjs"));
    paths.push(PathBuf::from("/usr/lib/zcode/glm/zcode.cjs"));
    paths
}

fn find_zcode(env: &dyn Environment) -> Option<PathBuf> {
    zcode_candidates(env)
        .into_iter()
        .find(|path| env.which("zcode").as_ref() == Some(path) || env.is_file(path))
}

fn credentials_present(env: &dyn Environment) -> bool {
    let path = env.home_dir().join(".zcode").join("v2").join("config.json");
    env.is_file(&path)
}

fn probe(env: &dyn Environment, program: &Path, args: &[String]) -> Option<String> {
    match env.output(program, args) {
        Ok(ProbeOutput {
            exit_code: Some(0),
            stdout,
            ..
        }) if !stdout.trim().is_empty() => Some(stdout),
        Ok(ProbeOutput { stdout, stderr, .. }) => {
            let combined = format!("{stdout}\n{stderr}");
            if combined.trim().is_empty() {
                None
            } else if parse_dotted_version(&combined).is_some() {
                Some(combined)
            } else {
                None
            }
        }
        Err(_) => None,
    }
}

fn first_line(text: &str) -> Option<String> {
    text.lines()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
}

fn tested_version_label(detected: Option<&str>) -> String {
    match detected {
        Some(v) => format!(
            "{v} detected; live round-trip unverified (bridge README full support >= {ZCODE_CLI_FULL_SUPPORT_FROM})"
        ),
        None => format!(
            "unverified (bridge README full support >= {ZCODE_CLI_FULL_SUPPORT_FROM}; no Zcode binary was executed by this crate)"
        ),
    }
}
