use agentlink_deps::{
    execute_fix_all, plan_fix_all, plan_uninstall, scan, sha256_hex, CloudflaredPin, DependencyId,
    ExecEnv, FixedClock, Fs, HostPaths, ItemStatus, MemoryFs, RecordingElevator, ScanInput,
    ScriptedRunner, UtcStamp, WINGET_NODE_LTS, WINGET_OPENCODE, WINGET_TAILSCALE,
};

fn paths() -> HostPaths {
    HostPaths {
        user_profile: "/home/me".into(),
        local_app_data: "/home/me/AppData/Local".into(),
        app_data: "/home/me/AppData/Roaming".into(),
        debug_logs_root: r"D:\DEBUGGING LOGS".into(),
        botconsole_script: r"C:\Tools\BotConsole\BotConsole.ps1".into(),
        system_profile: r"C:\Windows\System32\config\systemprofile".into(),
    }
}

fn stamp() -> FixedClock {
    FixedClock::new(UtcStamp {
        year: 2026,
        month: 11,
        day: 29,
        hour: 22,
        min: 0,
        sec: 0,
    })
}

fn clean_runner() -> ScriptedRunner {
    let runner = ScriptedRunner::new();
    runner.when("winget", &["--version"]).then_ok("v1.9.0");
    runner
}

fn report_all_missing() -> (ScriptedRunner, MemoryFs, HostPaths) {
    let runner = clean_runner();
    let fs = MemoryFs::new();
    let paths = paths();
    (runner, fs, paths)
}

#[test]
fn clean_scan_marks_the_fix_all_packages_missing() {
    let (runner, fs, paths) = report_all_missing();
    let report = scan(&ScanInput {
        runner: &runner,
        fs: &fs,
        paths: &paths,
    });
    for id in DependencyId::fix_all_targets() {
        assert_eq!(report.status(*id), ItemStatus::Missing, "{}", id.name());
    }
    assert_eq!(report.status(DependencyId::Winget), ItemStatus::Ready);
    assert_eq!(
        report.status(DependencyId::DebugLogsFolder),
        ItemStatus::UsingFallback
    );
}

#[test]
fn node_below_22_is_outdated_and_v22_is_ready() {
    let old = ScriptedRunner::new();
    old.when("node", &["--version"]).then_ok("v20.18.1");
    let fs = MemoryFs::new();
    let paths = paths();
    let report = scan(&ScanInput {
        runner: &old,
        fs: &fs,
        paths: &paths,
    });
    assert_eq!(report.status(DependencyId::Node), ItemStatus::Outdated);

    let current = ScriptedRunner::new();
    current.when("node", &["--version"]).then_ok("v22.11.0");
    let report = scan(&ScanInput {
        runner: &current,
        fs: &fs,
        paths: &paths,
    });
    assert_eq!(report.status(DependencyId::Node), ItemStatus::Ready);
}

#[test]
fn fix_all_uses_one_uac_batch_for_the_five_packages() {
    let (runner, fs, paths) = report_all_missing();
    let report = scan(&ScanInput {
        runner: &runner,
        fs: &fs,
        paths: &paths,
    });
    let plan = plan_fix_all(&report);
    let preview = plan.preview();
    assert!(preview.contains(WINGET_OPENCODE), "{preview}");
    assert!(preview.contains(WINGET_NODE_LTS), "{preview}");
    assert!(preview.contains(WINGET_TAILSCALE), "{preview}");
    assert!(preview.contains("Cloudflare.cloudflared"), "{preview}");
    assert!(preview.contains("@google/gemini-cli"), "{preview}");
    assert!(plan.needs_uac());
    let script = plan.elevation().unwrap().script;
    assert!(script.contains("--scope machine"), "{script}");
    assert!(script.contains(WINGET_NODE_LTS) && script.contains(WINGET_TAILSCALE));
    assert!(script.contains("BackgroundColor = 'Yellow'"), "{script}");
    assert_eq!(
        script.matches("winget install").count(),
        2,
        "only machine installs are inside UAC: {script}"
    );

    let elevator = RecordingElevator::default();
    let clock = stamp();
    let pin = CloudflaredPin::bundled();
    let downloader = agentlink_deps::BytesDownloader::default();
    let mut ledger = agentlink_deps::InstallLedger::default();
    let env = ExecEnv {
        runner: &runner,
        fs: &fs,
        elevator: &elevator,
        downloader: &downloader,
        clock: &clock,
        paths: &paths,
        pin: &pin,
        bundled_bytes: None,
    };
    let denied = execute_fix_all(&plan, false, &env, &mut ledger).unwrap_err();
    assert!(denied.to_string().contains(WINGET_TAILSCALE));
    assert_eq!(elevator.count(), 0);

    runner
        .when("winget", &["install"])
        .then_ok("installed")
        .then_ok("installed")
        .then_ok("installed");
    runner.when("npm", &["install"]).then_ok("added");
    let report = execute_fix_all(&plan, true, &env, &mut ledger).expect("install");
    assert_eq!(report.uac_prompts, 1);
    assert_eq!(elevator.count(), 1);
    assert_eq!(ledger.records.len(), 5, "{:?}", ledger.records);
    let ids: Vec<_> = ledger.records.iter().map(|record| record.id).collect();
    for id in DependencyId::fix_all_targets() {
        assert!(ids.contains(id), "{id:?} missing from {ids:?}");
    }
    let displays = runner.call_displays();
    let user_winget = displays
        .iter()
        .filter(|line| line.contains("winget install") && line.contains("--scope user"))
        .count();
    assert_eq!(user_winget, 2, "{displays:?}");
    assert!(displays
        .iter()
        .any(|line| line.contains("npm install -g @google/gemini-cli")));

    let uninstall = plan_uninstall(&ledger);
    assert_eq!(uninstall.steps.len(), 5);
    assert!(uninstall
        .steps
        .iter()
        .all(|step| DependencyId::fix_all_targets().contains(&step.id)));
}

#[test]
fn second_fix_all_does_not_prompt_when_everything_is_present() {
    let runner = ScriptedRunner::new();
    runner.when("winget", &["--version"]).then_ok("v1.9.0");
    runner
        .when("where", &["opencode"])
        .then_ok(r"C:\opencode.exe");
    runner.when("opencode", &["--version"]).then_ok("1.2.3");
    runner
        .when("opencode", &["service", "status"])
        .then_ok("running");
    runner.when("node", &["--version"]).then_ok("v22.11.0");
    runner.when("where", &["gemini"]).then_ok(r"C:\gemini.cmd");
    runner
        .when("where", &["cloudflared"])
        .then_ok(r"C:\cloudflared.exe");
    runner
        .when("cloudflared", &["--version"])
        .then_ok("cloudflared version 2026.11.2");
    runner
        .when("where", &["tailscale"])
        .then_ok(r"C:\tailscale.exe");
    runner
        .when("tailscale", &["status", "--json"])
        .then_ok(r#"{"BackendState":"Running","Self":{"DNSName":"pc.tailnet.ts.net."}}"#);
    let fs = MemoryFs::new();
    let paths = paths();
    let report = scan(&ScanInput {
        runner: &runner,
        fs: &fs,
        paths: &paths,
    });
    let plan = plan_fix_all(&report);
    assert!(plan.steps.is_empty(), "{:?}", plan.preview());
    let elevator = RecordingElevator::default();
    let mut ledger = agentlink_deps::InstallLedger::default();
    let pin = CloudflaredPin::bundled();
    let downloader = agentlink_deps::BytesDownloader::default();
    let clock = stamp();
    let env = ExecEnv {
        runner: &runner,
        fs: &fs,
        elevator: &elevator,
        downloader: &downloader,
        clock: &clock,
        paths: &paths,
        pin: &pin,
        bundled_bytes: None,
    };
    let done = execute_fix_all(&plan, true, &env, &mut ledger).unwrap();
    assert_eq!(done.uac_prompts, 0);
    assert_eq!(elevator.count(), 0);
    assert!(ledger.records.is_empty());
}

#[test]
fn without_winget_cloudflared_is_hash_checked_and_the_rest_are_links() {
    let runner = ScriptedRunner::new();
    let fs = MemoryFs::new();
    let paths = paths();
    let report = scan(&ScanInput {
        runner: &runner,
        fs: &fs,
        paths: &paths,
    });
    assert_eq!(report.status(DependencyId::Winget), ItemStatus::Missing);
    let plan = plan_fix_all(&report);
    assert!(!plan.needs_uac());
    let manuals: Vec<_> = plan
        .steps
        .iter()
        .filter_map(|step| match &step.kind {
            agentlink_deps::StepKind::Manual(link) => Some(link.url.clone()),
            _ => None,
        })
        .collect();
    assert!(
        manuals.iter().any(|url| url.contains("opencode.ai")),
        "{manuals:?}"
    );
    assert!(
        manuals.iter().any(|url| url.contains("nodejs.org")),
        "{manuals:?}"
    );
    assert!(
        manuals.iter().any(|url| url.contains("tailscale.com")),
        "{manuals:?}"
    );
    assert!(
        manuals.iter().any(|url| url.contains("gemini-cli")),
        "{manuals:?}"
    );

    let bytes = b"pinned-cloudflared";
    let mut pin = CloudflaredPin::bundled();
    pin.sha256 = sha256_hex(bytes);
    let elevator = RecordingElevator::default();
    let downloader = agentlink_deps::BytesDownloader::default();
    let clock = stamp();
    let mut ledger = agentlink_deps::InstallLedger::default();
    let env = ExecEnv {
        runner: &runner,
        fs: &fs,
        elevator: &elevator,
        downloader: &downloader,
        clock: &clock,
        paths: &paths,
        pin: &pin,
        bundled_bytes: Some(bytes),
    };
    execute_fix_all(&plan, true, &env, &mut ledger).unwrap();
    assert_eq!(elevator.count(), 0);
    assert_eq!(ledger.records.len(), 1);
    assert_eq!(ledger.records[0].id, DependencyId::Cloudflared);
    let dest = paths.bin_dir().join(&pin.file_name);
    assert_eq!(fs.bytes(&dest).unwrap(), bytes);
}

#[test]
fn hash_mismatch_does_not_write_the_binary() {
    let runner = ScriptedRunner::new();
    let fs = MemoryFs::new();
    let paths = paths();
    let report = scan(&ScanInput {
        runner: &runner,
        fs: &fs,
        paths: &paths,
    });
    let plan = plan_fix_all(&report);
    let mut pin = CloudflaredPin::bundled();
    pin.sha256 = "ab".repeat(32);
    let elevator = RecordingElevator::default();
    let downloader = agentlink_deps::BytesDownloader::default();
    let clock = stamp();
    let mut ledger = agentlink_deps::InstallLedger::default();
    let env = ExecEnv {
        runner: &runner,
        fs: &fs,
        elevator: &elevator,
        downloader: &downloader,
        clock: &clock,
        paths: &paths,
        pin: &pin,
        bundled_bytes: Some(b"nope"),
    };
    let err = execute_fix_all(&plan, true, &env, &mut ledger).unwrap_err();
    assert!(err.to_string().contains("hash mismatch"), "{err}");
    assert!(ledger.records.is_empty());
    assert!(fs.bytes(&paths.bin_dir().join(&pin.file_name)).is_none());
}

#[test]
fn dashboard_managed_cloudflared_is_detected_without_printing_the_token_as_status() {
    let runner = ScriptedRunner::new();
    runner
        .when("where", &["cloudflared"])
        .then_ok(r"C:\cloudflared.exe");
    runner
        .when("cloudflared", &["--version"])
        .then_ok("cloudflared version 2026.11.2");
    runner.when("sc.exe", &["qc", "cloudflared"]).then_ok(
        "BINARY_PATH_NAME   : \"C:\\cloudflared.exe\" --token eyJsupersecrettoken.payload.sig\n",
    );
    let fs = MemoryFs::new();
    fs.insert("/home/me/.cloudflared/cert.pem", b"pem");
    fs.insert(
        "/home/me/.cloudflared/abcd.json",
        br#"{"AccountTag":"a","TunnelID":"abcd","TunnelSecret":"should-not-be-logged"}"#,
    );
    let paths = paths();
    let report = scan(&ScanInput {
        runner: &runner,
        fs: &fs,
        paths: &paths,
    });
    assert!(report.cloudflared.dashboard_managed);
    assert!(report.cloudflared.cert_pem);
    assert_eq!(
        report.cloudflared.credential_files,
        vec!["abcd.json".to_string()]
    );
    assert!(!report
        .item(DependencyId::Cloudflared)
        .unwrap()
        .detail
        .contains("eyJsupersecrettoken"));
}

#[test]
fn uninstall_plan_ignores_packages_the_companion_did_not_install() {
    let mut ledger = agentlink_deps::InstallLedger::default();
    ledger.record(agentlink_deps::InstallRecord {
        id: DependencyId::OpenCode,
        method: agentlink_deps::InstallMethod::Winget,
        package: WINGET_OPENCODE.into(),
        scope: Some("user".into()),
        installed_at: "2026-11-29T22:00:00Z".into(),
    });
    let plan = plan_uninstall(&ledger);
    assert_eq!(plan.steps.len(), 1);
    assert!(plan.steps[0].preview.contains(WINGET_OPENCODE));
    assert!(!plan
        .steps
        .iter()
        .any(|step| step.id == DependencyId::Tailscale));
}

#[test]
fn house_rule_log_dir_follows_the_d_drive_marker() {
    let paths = paths();
    let fs = MemoryFs::new();
    let fallback = agentlink_deps::resolve_log_dir(&paths, &fs);
    assert!(fallback.ends_with("logs"), "{fallback:?}");
    fs.create_dir_all(&paths.debug_logs_root).unwrap();
    let house = agentlink_deps::resolve_log_dir(&paths, &fs);
    assert_eq!(
        house,
        std::path::PathBuf::from(r"D:\DEBUGGING LOGS").join("Agent Link")
    );
    let backups = agentlink_deps::resolve_backup_root(&paths, &fs);
    assert!(backups.ends_with("Agent Link"), "{backups:?}");
    assert!(backups
        .components()
        .any(|c| c.as_os_str() == "_Backups and Restore Points"));
}
