use std::path::PathBuf;

use agentlink_deps::{
    Clock, CommandOutput, DepsError, FixedClock, Fs, HostPaths, HttpGet, HttpResponse, MemoryFs,
    NoopSleeper, RecordingElevator, RecordingOpener, ScriptedRunner, ScriptedSpawner, UtcStamp,
};
use agentlink_reach::{
    addresses, advance_clock, apply_mode, backup_file, classify_url, detect, drive_login,
    expiry_within_14_days, funnel_commands, hub_host_from_opencode, load_wizard,
    observe_nameservers, off_commands, parse_doh_ns, parse_forwards, recommend,
    remove_owned_routes, restore_file, save_wizard, setup_named, signup_guide, start_quick,
    upsert_ingress, CfCtx, DesiredRoute, EnableKind, LoginOptions, NamedOptions, NsPoll, ReachPath,
    ReachSignals, TailscaleMode, TailscalePhase, WizardState, WizardStep, OPENCODE_SSE_VERIFIED,
    TAILSCALE_PLAY_STORE,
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

fn clock() -> FixedClock {
    FixedClock::new(UtcStamp {
        year: 2026,
        month: 11,
        day: 29,
        hour: 22,
        min: 0,
        sec: 0,
    })
}

struct EchoHttp;

impl HttpGet for EchoHttp {
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, DepsError> {
        let nonce = headers
            .iter()
            .find(|(key, _)| *key == "x-agentlink-nonce")
            .map(|(_, value)| *value)
            .unwrap_or("");
        Ok(HttpResponse {
            status: 200,
            body: format!(r#"{{"ok":true,"nonce":"{nonce}","url":"{url}"}}"#).into_bytes(),
            headers: vec![("x-agentlink-nonce".into(), nonce.into())],
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn ctx<'a>(
    runner: &'a ScriptedRunner,
    spawner: &'a ScriptedSpawner,
    fs: &'a MemoryFs,
    paths: &'a HostPaths,
    clock: &'a FixedClock,
    elevator: &'a RecordingElevator,
    opener: &'a RecordingOpener,
    http: &'a dyn HttpGet,
) -> CfCtx<'a> {
    CfCtx {
        runner,
        spawner,
        fs,
        paths,
        clock,
        elevator,
        opener,
        http,
        ports: agentlink_reach::Ports::default(),
    }
}

const OPENCODE_CONFIG: &str = r#"tunnel: aaaa
credentials-file: /home/me/.cloudflared/aaaa.json

ingress:
  - hostname: opencode.example.com
    service: http://127.0.0.1:39999
  - service: http_status:404
"#;

#[test]
fn new_users_are_offered_tailscale_funnel() {
    let rec = recommend(&ReachSignals {
        cert_pem: false,
        named_tunnel_config: false,
        tailscale_running: false,
    });
    assert_eq!(rec.primary, ReachPath::TailscaleFunnel);
    assert!(rec
        .alternatives
        .iter()
        .any(|alt| alt.label.contains("own domain")));
    assert!(rec
        .alternatives
        .iter()
        .any(|alt| alt.label.contains("try it now")));

    let existing = recommend(&ReachSignals {
        cert_pem: true,
        named_tunnel_config: true,
        tailscale_running: true,
    });
    assert_eq!(existing.primary, ReachPath::CloudflareNamed);
}

#[test]
fn funnel_targets_the_remote_ingress_and_opencode_and_sse_is_unverified() {
    let commands = funnel_commands(&agentlink_reach::Ports::default());
    let rendered: Vec<_> = commands.iter().map(|command| command.display()).collect();
    assert_eq!(
        rendered,
        vec![
            "tailscale funnel --bg --https=443 http://127.0.0.1:18766".to_string(),
            "tailscale funnel --bg --https=8443 http://127.0.0.1:28894".to_string(),
        ]
    );
    const { assert!(!OPENCODE_SSE_VERIFIED) };
    let urls = addresses(TailscaleMode::Funnel, "desktop.tailnet.ts.net.");
    assert_eq!(urls[0].url, "https://desktop.tailnet.ts.net");
    assert_eq!(urls[1].url, "https://desktop.tailnet.ts.net:8443");
}

#[test]
fn tailscale_login_opens_the_url_once_and_funnel_can_be_removed() {
    let runner = ScriptedRunner::new();
    runner.when("tailscale", &["status", "--json"]).then_output(CommandOutput::ok(
        r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/secret-login"}"#,
    ));
    runner.when("tailscale", &["status", "--json"]).then_output(CommandOutput::ok(
        r#"{"BackendState":"Running","Self":{"DNSName":"desktop.tailnet.ts.net.","KeyExpiry":"2026-12-01T00:00:00Z"}}"#,
    ));
    let opener = RecordingOpener::default();
    let phase = drive_login(
        &runner,
        &opener,
        &NoopSleeper,
        &LoginOptions {
            attempts: 2,
            interval: std::time::Duration::from_millis(0),
        },
    )
    .unwrap();
    let TailscalePhase::Ready { status } = phase else {
        panic!("expected running")
    };
    assert_eq!(status.dns_name.as_deref(), Some("desktop.tailnet.ts.net"));
    let urls = opener.urls.lock().unwrap().clone();
    assert_eq!(
        urls,
        vec!["https://login.tailscale.com/a/secret-login".to_string()]
    );

    runner.when("tailscale", &["funnel", "status"]).then_ok("");
    runner
        .when("tailscale", &["funnel", "--bg", "--https=443"])
        .then_ok("ok");
    runner
        .when("tailscale", &["funnel", "--bg", "--https=8443"])
        .then_ok("ok");
    let applied = apply_mode(
        &runner,
        &opener,
        TailscaleMode::Funnel,
        &agentlink_reach::Ports::default(),
        "desktop.tailnet.ts.net",
    )
    .unwrap();
    assert!(applied
        .commands
        .iter()
        .any(|line| line.contains("--https=443")));
    assert!(applied.commands.iter().any(|line| line.contains("18766")));
    assert!(!applied.opencode_sse_verified);

    let off = off_commands(TailscaleMode::Funnel);
    assert!(off.iter().all(|command| command.display().contains("off")));
    runner
        .when("tailscale", &["funnel", "--https=443", "off"])
        .then_ok("off");
    runner
        .when("tailscale", &["funnel", "--https=8443", "off"])
        .then_ok("off");
    agentlink_reach::teardown(&runner, TailscaleMode::Funnel).unwrap();
    let displays = runner.call_displays();
    assert!(displays
        .iter()
        .any(|line| line.contains("funnel --https=443 off")));
    assert!(displays
        .iter()
        .any(|line| line.contains("funnel --https=8443 off")));
    assert!(expiry_within_14_days(
        Some("2026-12-01T00:00:00Z"),
        clock().now_utc()
    ));
    assert!(!expiry_within_14_days(
        Some("2027-06-01T00:00:00Z"),
        clock().now_utc()
    ));
}

#[test]
fn enable_funnel_link_is_classified_and_not_applied_twice() {
    let runner = ScriptedRunner::new();
    runner.when("tailscale", &["funnel", "status"]).then_ok(
        "https://desktop.tailnet.ts.net:443 (Funnel on) -> http://127.0.0.1:18766\nhttps://desktop.tailnet.ts.net:8443 (Funnel on) -> http://127.0.0.1:28894\n",
    );
    let opener = RecordingOpener::default();
    let applied = apply_mode(
        &runner,
        &opener,
        TailscaleMode::Funnel,
        &agentlink_reach::Ports::default(),
        "desktop.tailnet.ts.net",
    )
    .unwrap();
    assert!(applied.commands.is_empty());
    assert_eq!(
        parse_forwards("https://pc.ts.net:443 -> http://127.0.0.1:18766").len(),
        1
    );
    assert_eq!(
        classify_url("https://login.tailscale.com/f/funnel?node=1"),
        EnableKind::Funnel
    );
}

#[test]
fn serve_mode_offers_the_play_store_qr() {
    let svg = agentlink_reach::play_store_qr_svg().unwrap();
    assert!(svg.contains("<svg"));
    assert!(TAILSCALE_PLAY_STORE.contains("com.tailscale.ipn"));
    let commands = agentlink_reach::serve_commands(&agentlink_reach::Ports::default());
    assert!(commands[0].display().contains("serve --bg --https=443"));
}

#[test]
fn named_tunnel_preserves_opencode_and_uses_one_admin_batch() {
    let runner = ScriptedRunner::new();
    runner
        .when("cloudflared", &["--config"])
        .then_ok("valid")
        .then_ok("dns ok");
    let fs = MemoryFs::new();
    let paths = paths();
    let config = paths.user_config_yml();
    fs.insert(&config, OPENCODE_CONFIG);
    fs.insert(paths.cert_pem(), b"cert");
    let before = fs.bytes(&config).unwrap();
    let clock = clock();
    let elevator = RecordingElevator::default();
    let opener = RecordingOpener::default();
    let spawner = ScriptedSpawner::default();
    let http = EchoHttp;
    let context = ctx(
        &runner, &spawner, &fs, &paths, &clock, &elevator, &opener, &http,
    );

    let preview = setup_named(
        &context,
        &NamedOptions {
            confirmed: false,
            domain: None,
            computer_name: "desktop",
            hub_id: None,
            accept_cert_hygiene: false,
        },
    )
    .unwrap();
    assert_eq!(
        preview.phase,
        agentlink_reach::SetupPhase::NeedsConfirmation
    );
    assert_eq!(fs.bytes(&config).unwrap(), before);
    assert_eq!(elevator.count(), 0);
    assert!(preview.preview.contains("agentlink.example.com"));
    assert!(preview.preview.contains("service install"));
    assert!(preview.admin.as_ref().unwrap().script.contains("LCRPWP"));
    assert!(preview
        .admin
        .as_ref()
        .unwrap()
        .script
        .contains("BackgroundColor = 'Yellow'"));

    let applied = setup_named(
        &context,
        &NamedOptions {
            confirmed: true,
            domain: None,
            computer_name: "desktop",
            hub_id: Some("hub"),
            accept_cert_hygiene: false,
        },
    )
    .unwrap();
    assert_eq!(applied.phase, agentlink_reach::SetupPhase::Complete);
    assert_eq!(elevator.count(), 1);
    let text = String::from_utf8(fs.bytes(&config).unwrap()).unwrap();
    assert!(text.contains("hostname: opencode.example.com\n    service: http://127.0.0.1:39999\n"));
    assert!(text.contains("hostname: agentlink.example.com"));
    assert!(text.contains("tunnel: aaaa\n"));
    assert_eq!(applied.backups.len(), 1);
    let displays = runner.call_displays();
    assert!(displays.iter().any(|line| line.contains("route")
        && line.contains("dns")
        && line.contains("agentlink.example.com")));
    assert!(!displays
        .iter()
        .any(|line| line.contains("route") && line.contains("opencode.example.com")));
    assert_eq!(
        hub_host_from_opencode("opencode.example.com").as_deref(),
        Some("agentlink.example.com")
    );
    assert!(!applied.opencode_sse_verified);

    let record = backup_file(&fs, &paths, &clock, &config, "second snapshot").unwrap();
    let mutated = text.clone() + "\n# mutated\n";
    fs.write(&config, mutated.as_bytes()).unwrap();
    restore_file(&fs, &record).unwrap();
    assert_eq!(fs.bytes(&config).unwrap(), text.as_bytes());
}

#[test]
fn invalid_ingress_restores_the_original_bytes() {
    let runner = ScriptedRunner::new();
    runner
        .when("cloudflared", &["--config"])
        .then_output(CommandOutput::fail(1, "", "bad ingress"));
    let fs = MemoryFs::new();
    let paths = paths();
    fs.insert(paths.user_config_yml(), OPENCODE_CONFIG);
    fs.insert(paths.cert_pem(), b"cert");
    let clock = clock();
    let elevator = RecordingElevator::default();
    let opener = RecordingOpener::default();
    let spawner = ScriptedSpawner::default();
    let err = setup_named(
        &ctx(
            &runner, &spawner, &fs, &paths, &clock, &elevator, &opener, &EchoHttp,
        ),
        &NamedOptions {
            confirmed: true,
            domain: None,
            computer_name: "desktop",
            hub_id: None,
            accept_cert_hygiene: false,
        },
    )
    .unwrap_err();
    assert!(err.to_string().contains("restored"), "{err}");
    assert_eq!(
        fs.bytes(&paths.user_config_yml()).unwrap(),
        OPENCODE_CONFIG.as_bytes()
    );
    assert_eq!(elevator.count(), 0);
}

#[test]
fn dashboard_token_service_is_not_reinstalled_and_opencode_config_is_untouched() {
    let runner = ScriptedRunner::new();
    runner
        .when("sc.exe", &["qc", "cloudflared"])
        .then_default(CommandOutput::ok(
        "BINARY_PATH_NAME   : \"C:\\\\cloudflared.exe\" --token eyJsupersecrettoken.payload.sig\n",
    ));
    runner
        .when("cloudflared", &["tunnel", "create"])
        .then_ok("Created tunnel agentlink-desktop with id 11111111222233334444555555555555");
    runner
        .when("cloudflared", &["--config"])
        .then_ok("valid")
        .then_ok("dns");
    let fs = MemoryFs::new();
    let paths = paths();
    fs.insert(paths.user_config_yml(), OPENCODE_CONFIG);
    fs.insert(paths.cert_pem(), b"cert");
    let before = fs.bytes(&paths.user_config_yml()).unwrap();
    let clock = clock();
    let elevator = RecordingElevator::default();
    let opener = RecordingOpener::default();
    let spawner = ScriptedSpawner::default();
    let applied = setup_named(
        &ctx(
            &runner, &spawner, &fs, &paths, &clock, &elevator, &opener, &EchoHttp,
        ),
        &NamedOptions {
            confirmed: true,
            domain: None,
            computer_name: "desktop",
            hub_id: None,
            accept_cert_hygiene: false,
        },
    )
    .unwrap();
    assert_eq!(fs.bytes(&paths.user_config_yml()).unwrap(), before);
    assert_eq!(elevator.count(), 0);
    assert!(applied
        .dashboard
        .unwrap()
        .instructions
        .contains("Do not change the OpenCode hostname"));
    let run = applied.child_command.unwrap();
    let rendered = run.display();
    assert!(rendered.contains("tunnel run"), "{rendered}");
    assert!(!rendered.contains("service install"), "{rendered}");
    assert!(rendered.contains(&paths.separate_tunnel_dir().display().to_string()));
    let log_dir = agentlink_deps::resolve_log_dir(&paths, &fs);
    let log = fs
        .read_string(&log_dir.join("reach-2026-11-29.jsonl"))
        .unwrap();
    assert!(!log.contains("eyJsupersecrettoken"), "{log}");
    let detected = detect(&ctx(
        &runner, &spawner, &fs, &paths, &clock, &elevator, &opener, &EchoHttp,
    ))
    .unwrap();
    assert!(matches!(
        detected.strategy,
        agentlink_reach::Strategy::DashboardManaged
    ));
}

#[test]
fn quick_tunnel_uses_an_isolated_directory_and_emits_a_new_address() {
    let runner = ScriptedRunner::new();
    let fs = MemoryFs::new();
    let paths = paths();
    fs.insert(paths.user_config_yml(), OPENCODE_CONFIG);
    let before = fs.bytes(&paths.user_config_yml()).unwrap();
    let clock = clock();
    let elevator = RecordingElevator::default();
    let opener = RecordingOpener::default();
    let spawner = ScriptedSpawner::default();
    spawner.push_run(&["https://first-name.trycloudflare.com\n"]);
    let context = ctx(
        &runner, &spawner, &fs, &paths, &clock, &elevator, &opener, &EchoHttp,
    );
    let (first, mut child) = start_quick(&context, Some("hub-1"), None).unwrap();
    assert_eq!(first.addresses.len(), 1);
    assert!(first.addresses[0].url.contains("trycloudflare.com"));
    assert!(first
        .warnings
        .iter()
        .any(|warning| warning.contains("Server-Sent Events")));
    assert!(first.events.iter().any(|event| matches!(event, agentlink_reach::ReachEvent::AddressChanged { push, .. } if !push.includes_pairing_code)));
    let call = spawner.calls()[0].clone();
    assert!(call
        .env
        .iter()
        .any(|(key, value)| key == "USERPROFILE" && value.contains("quick-tunnel")));
    assert!(call.display().contains("http://127.0.0.1:18766"));
    assert!(!call.display().contains(".cloudflared"));
    assert_eq!(fs.bytes(&paths.user_config_yml()).unwrap(), before);
    child.kill().unwrap();

    spawner.push_run(&["https://second-name.trycloudflare.com\n"]);
    let (second, _) = start_quick(&context, Some("hub-1"), Some(&first.addresses[0].url)).unwrap();
    match &second.events[0] {
        agentlink_reach::ReachEvent::AddressChanged {
            previous,
            current,
            push,
        } => {
            assert_eq!(previous.as_deref(), Some(first.addresses[0].url.as_str()));
            assert!(current.contains("second-name"));
            assert!(!push.includes_pairing_code);
            assert_eq!(push.hub_id.as_deref(), Some("hub-1"));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn signup_resumes_and_nameservers_are_noticed_on_the_two_minute_poll() {
    let guide = signup_guide();
    assert_eq!(guide.signup_url, "https://dash.cloudflare.com/sign-up");
    assert!(guide.summary.contains("nameservers"));
    assert!(guide.buy_note.contains("10.50"));
    let fs = MemoryFs::new();
    let paths = paths();
    let now = clock().now_utc();
    let mut state = WizardState::explain(now);
    state.step = WizardStep::WaitNameservers;
    state.domain = Some("example.com".into());
    save_wizard(&fs, &paths, &state).unwrap();
    let loaded = load_wizard(&fs, &paths).unwrap().unwrap();
    assert_eq!(loaded.step, WizardStep::WaitNameservers);
    assert_eq!(loaded.domain.as_deref(), Some("example.com"));

    let mut polling = loaded;
    assert_eq!(
        observe_nameservers(&mut polling, &["ns1.example.net.".into()], now),
        NsPoll::Waiting
    );
    let soon = advance_clock(now, 30);
    assert_eq!(
        observe_nameservers(&mut polling, &["ada.ns.cloudflare.com.".into()], soon),
        NsPoll::NotDue
    );
    let due = advance_clock(now, 120);
    assert_eq!(
        observe_nameservers(&mut polling, &["ada.ns.cloudflare.com.".into()], due),
        NsPoll::Ready
    );
    assert_eq!(polling.step, WizardStep::FlowALogin);
    let names = parse_doh_ns(r#"{"Answer":[{"data":"ada.ns.cloudflare.com."}]}"#).unwrap();
    assert!(agentlink_reach::nameservers_are_cloudflare(&names));
}

#[test]
fn removing_the_agentlink_route_keeps_opencode_verbatim() {
    let with_both = upsert_ingress(
        OPENCODE_CONFIG,
        &[DesiredRoute {
            hostname: "agentlink.example.com".into(),
            service: "http://127.0.0.1:18766".into(),
        }],
    )
    .unwrap();
    let removed = remove_owned_routes(&with_both);
    assert!(
        removed.contains("hostname: opencode.example.com\n    service: http://127.0.0.1:39999\n")
    );
    assert!(!removed.contains("agentlink.example.com"));
    let err = upsert_ingress(
        OPENCODE_CONFIG,
        &[DesiredRoute {
            hostname: "opencode.example.com".into(),
            service: "http://127.0.0.1:1".into(),
        }],
    )
    .unwrap_err();
    assert!(err.to_string().contains("OpenCode"));
}

#[test]
fn crlf_config_round_trips_through_backup() {
    let original = b"tunnel: aaaa\r\ningress:\r\n  - hostname: opencode.example.com\r\n    service: http://127.0.0.1:28894\r\n  - service: http_status:404\r\n";
    let fs = MemoryFs::new();
    let paths = paths();
    let config = paths.user_config_yml();
    fs.insert(&config, original);
    let record = backup_file(&fs, &paths, &clock(), &config, "before edit").unwrap();
    let manifest = fs.read_string(&record.manifest_path).unwrap();
    assert!(manifest.contains("\"sha256\""));
    assert!(manifest.contains("before edit"));
    fs.write(&config, b"changed").unwrap();
    restore_file(&fs, &record).unwrap();
    assert_eq!(fs.bytes(&config).unwrap(), original);
    let _ = PathBuf::from(&record.source);
}

