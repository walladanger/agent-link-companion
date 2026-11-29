use std::path::{Path, PathBuf};

use agentlink_deps::{
    append_log, build_console, parse_image_path, parse_sc_qc_image_path, CommandRequest,
    CommandRunner, Elevator, Fs, HostPaths, HttpGet, ProcessSpawner, UrlOpener,
};

use crate::backup::{stamp_nonce, write_if_changed, BackupRecord};
use crate::error::ReachError;
use crate::ingress::{
    find_trycloudflare_url, hub_host_from_opencode, hub_host_from_zone, is_opencode_hostname,
    render_named_config, tunnel_name, upsert_ingress, DesiredRoute,
};
use crate::protocol_shim::{AddressRole, Ports, PublicAddress, ReachPath};
use crate::report::{
    save_state, DashboardEntry, HumanKind, HumanStep, ReachEvent, SetupPhase, SetupReport,
    StoredReach,
};
use crate::tailscale::OPENCODE_SSE_VERIFIED;

pub struct CfCtx<'a> {
    pub runner: &'a dyn CommandRunner,
    pub spawner: &'a dyn ProcessSpawner,
    pub fs: &'a dyn Fs,
    pub paths: &'a HostPaths,
    pub clock: &'a dyn agentlink_deps::Clock,
    pub elevator: &'a dyn Elevator,
    pub opener: &'a dyn UrlOpener,
    pub http: &'a dyn HttpGet,
    pub ports: Ports,
}

pub struct NamedOptions<'a> {
    pub confirmed: bool,
    pub domain: Option<&'a str>,
    pub computer_name: &'a str,
    pub hub_id: Option<&'a str>,
    pub accept_cert_hygiene: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Strategy {
    EditLocal { path: PathBuf },
    DashboardManaged,
    CreateNew,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CfDetect {
    pub cert_pem: bool,
    pub config_text: Option<String>,
    pub user_config: PathBuf,
    pub service_installed: bool,
    pub dashboard_managed: bool,
    pub config_arg: Option<String>,
    pub opencode_hosts: Vec<String>,
    pub strategy: Strategy,
}

pub fn detect(ctx: &CfCtx<'_>) -> Result<CfDetect, ReachError> {
    let service = ctx
        .runner
        .run(&CommandRequest::new("sc.exe").args(["qc", "cloudflared"]))
        .ok()
        .filter(|output| output.success());
    let image = service
        .as_ref()
        .and_then(|output| parse_sc_qc_image_path(&output.combined()));
    if let Some(image) = &image {
        let _ = append_log(
            ctx.fs,
            ctx.paths,
            ctx.clock,
            "reach",
            &format!("cloudflared service image: {image}"),
        );
    }
    let parsed = image.as_deref().map(parse_image_path).unwrap_or_default();
    let user_config = ctx.paths.user_config_yml();
    let config_text = if ctx.fs.exists(&user_config) {
        Some(ctx.fs.read_string(&user_config)?)
    } else {
        None
    };
    let opencode_hosts = config_text
        .as_deref()
        .map(opencode_hosts_in)
        .unwrap_or_default();
    let system_config = ctx.paths.system_cloudflared_dir().join("config.yml");
    let strategy = if parsed.dashboard_managed {
        Strategy::DashboardManaged
    } else if config_text.is_some()
        || (parsed.config_arg.is_some()
            && ctx
                .fs
                .exists(Path::new(parsed.config_arg.as_deref().unwrap_or(""))))
    {
        let path = if let Some(arg) = &parsed.config_arg {
            PathBuf::from(arg)
        } else if image.is_some() && ctx.fs.exists(&system_config) {
            system_config
        } else {
            user_config.clone()
        };
        Strategy::EditLocal { path }
    } else if image.is_some() && ctx.fs.exists(&system_config) {
        Strategy::EditLocal {
            path: system_config,
        }
    } else {
        Strategy::CreateNew
    };
    Ok(CfDetect {
        cert_pem: ctx.fs.exists(&ctx.paths.cert_pem()),
        config_text,
        user_config,
        service_installed: image.is_some(),
        dashboard_managed: parsed.dashboard_managed,
        config_arg: parsed.config_arg,
        opencode_hosts,
        strategy,
    })
}

fn opencode_hosts_in(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim().trim_start_matches("- ").trim();
        if let Some(rest) = trimmed.strip_prefix("hostname:") {
            let host = rest.trim().trim_matches('"').to_string();
            if is_opencode_hostname(&host) {
                hosts.push(host);
            }
        }
    }
    hosts
}

pub fn setup_named(ctx: &CfCtx<'_>, opts: &NamedOptions<'_>) -> Result<SetupReport, ReachError> {
    let detected = detect(ctx)?;
    if !detected.cert_pem {
        let console = login_console(ctx);
        return Ok(SetupReport::waiting(
            ReachPath::CloudflareNamed,
            vec![HumanStep {
                kind: HumanKind::CloudflareLogin,
                url: Some("https://dash.cloudflare.com/argotunnel".into()),
                console: Some(console),
                instructions:
                    "Sign in and choose the domain. The companion continues when cert.pem appears."
                        .into(),
            }],
            "cloudflared tunnel login".into(),
        ));
    }
    let hub_host = match resolve_hub_host(&detected, opts.domain) {
        Some(host) => host,
        None => {
            return Ok(SetupReport::waiting(
                ReachPath::CloudflareNamed,
                vec![HumanStep {
                    kind: HumanKind::CloudflareDomain,
                    url: None,
                    console: None,
                    instructions: "Choose the domain that should host agentlink.<domain>.".into(),
                }],
                String::new(),
            ));
        }
    };
    match &detected.strategy {
        Strategy::DashboardManaged => setup_separate(ctx, opts, &detected, &hub_host),
        Strategy::EditLocal { path } => setup_edit(ctx, opts, &detected, path, &hub_host),
        Strategy::CreateNew => setup_create(ctx, opts, &detected, &hub_host),
    }
}

fn resolve_hub_host(detected: &CfDetect, domain: Option<&str>) -> Option<String> {
    if let Some(host) = detected
        .opencode_hosts
        .iter()
        .find_map(|host| hub_host_from_opencode(host))
    {
        return Some(host);
    }
    domain.and_then(|zone| hub_host_from_zone(zone).ok())
}

fn setup_edit(
    ctx: &CfCtx<'_>,
    opts: &NamedOptions<'_>,
    detected: &CfDetect,
    path: &Path,
    hub_host: &str,
) -> Result<SetupReport, ReachError> {
    let original = if ctx.fs.exists(path) {
        ctx.fs.read_string(path)?
    } else {
        String::new()
    };
    let updated = upsert_ingress(
        &original,
        &[DesiredRoute {
            hostname: hub_host.to_string(),
            service: ctx.ports.hub_origin(),
        }],
    )?;
    let changed = updated != original;
    let install_service = !detected.service_installed;
    let admin = if !changed && detected.service_installed {
        None
    } else if install_service {
        Some(service_install_plan(ctx, path))
    } else {
        Some(restart_plan())
    };
    let preview = preview_edit(hub_host, &updated, admin.as_ref());
    if !opts.confirmed {
        let mut report = SetupReport::waiting(ReachPath::CloudflareNamed, Vec::new(), preview);
        report.phase = SetupPhase::NeedsConfirmation;
        report.admin = admin;
        report.cert_hygiene_offered = detected.cert_pem;
        return Ok(report);
    }
    let backup = write_if_changed(
        ctx.fs,
        ctx.paths,
        ctx.clock,
        path,
        &updated,
        "add Agent Link hostname; existing OpenCode route preserved",
    )?;
    if changed {
        let validate = cf_command(Some(path), &["tunnel", "ingress", "validate"]);
        let output = ctx.runner.run(&validate)?;
        if !output.success() {
            if let Some(record) = &backup {
                crate::backup::restore_file(ctx.fs, record)?;
            } else if !original.is_empty() {
                ctx.fs.write(path, original.as_bytes())?;
            } else {
                let _ = ctx.fs.remove_file(path);
            }
            return Err(ReachError::ValidationRestored);
        }
        let tunnel = tunnel_field(&updated).unwrap_or_else(|| tunnel_name(opts.computer_name));
        let dns = cf_command(Some(path), &["tunnel", "route", "dns", &tunnel, hub_host]);
        let dns_out = ctx.runner.run(&dns)?;
        if !dns_out.success() {
            if let Some(record) = &backup {
                crate::backup::restore_file(ctx.fs, record)?;
            }
            return Err(ReachError::message(dns_out.combined()));
        }
    }
    let mut executed = false;
    if let Some(plan) = &admin {
        ctx.elevator.run_elevated(plan)?;
        executed = true;
    }
    let url = format!("https://{hub_host}");
    probe_public(ctx.http, ctx.clock, &url)?;
    maybe_move_cert(ctx, opts)?;
    let _ = save_state(
        ctx.fs,
        ctx.paths,
        &StoredReach {
            path: Some(ReachPath::CloudflareNamed),
            hub_url: Some(url.clone()),
            opencode_url: detected
                .opencode_hosts
                .first()
                .map(|host| format!("https://{host}")),
            quick_url: None,
        },
    );
    Ok(finish(
        url,
        detected,
        backup.into_iter().collect(),
        admin,
        executed,
        hub_host,
        Vec::new(),
    ))
}

fn setup_create(
    ctx: &CfCtx<'_>,
    opts: &NamedOptions<'_>,
    detected: &CfDetect,
    hub_host: &str,
) -> Result<SetupReport, ReachError> {
    let name = tunnel_name(opts.computer_name);
    let preview =
        format!("cloudflared tunnel create {name}\ncloudflared tunnel route dns {name} {hub_host}");
    if !opts.confirmed {
        let mut report = SetupReport::waiting(ReachPath::CloudflareNamed, Vec::new(), preview);
        report.phase = SetupPhase::NeedsConfirmation;
        report.admin = Some(service_install_plan(ctx, &ctx.paths.user_config_yml()));
        return Ok(report);
    }
    let created = ctx
        .runner
        .run(&CommandRequest::new("cloudflared").args(["tunnel", "create", &name]))?;
    if !created.success() {
        return Err(ReachError::message(created.combined()));
    }
    let id = parse_created_id(&created.combined()).unwrap_or_else(|| name.clone());
    let credentials = ctx.paths.cloudflared_dir().join(format!("{id}.json"));
    let mut routes = vec![DesiredRoute {
        hostname: hub_host.to_string(),
        service: ctx.ports.hub_origin(),
    }];
    if detected.opencode_hosts.is_empty() {
        if let Some(zone) = hub_host.strip_prefix("agentlink.") {
            routes.insert(
                0,
                DesiredRoute {
                    hostname: format!("opencode.{zone}"),
                    service: ctx.ports.opencode_origin(),
                },
            );
        }
    }
    let contents = render_named_config(&name, &credentials.display().to_string(), &routes);
    let path = ctx.paths.user_config_yml();
    let backup = write_if_changed(
        ctx.fs,
        ctx.paths,
        ctx.clock,
        &path,
        &contents,
        "create Agent Link tunnel config",
    )?;
    let validate = cf_command(Some(&path), &["tunnel", "ingress", "validate"]);
    let output = ctx.runner.run(&validate)?;
    if !output.success() {
        if let Some(record) = &backup {
            crate::backup::restore_file(ctx.fs, record)?;
        } else {
            let _ = ctx.fs.remove_file(&path);
        }
        return Err(ReachError::ValidationRestored);
    }
    let dns = cf_command(Some(&path), &["tunnel", "route", "dns", &name, hub_host]);
    ctx.runner.run(&dns)?;
    let admin = service_install_plan(ctx, &path);
    ctx.elevator.run_elevated(&admin)?;
    let url = format!("https://{hub_host}");
    probe_public(ctx.http, ctx.clock, &url)?;
    let _ = save_state(
        ctx.fs,
        ctx.paths,
        &StoredReach {
            path: Some(ReachPath::CloudflareNamed),
            hub_url: Some(url.clone()),
            opencode_url: None,
            quick_url: None,
        },
    );
    Ok(finish(
        url,
        detected,
        backup.into_iter().collect(),
        Some(admin),
        true,
        hub_host,
        Vec::new(),
    ))
}

fn setup_separate(
    ctx: &CfCtx<'_>,
    opts: &NamedOptions<'_>,
    detected: &CfDetect,
    hub_host: &str,
) -> Result<SetupReport, ReachError> {
    let before = detected.config_text.clone();
    let entry = dashboard_entry(hub_host, &ctx.ports);
    let name = tunnel_name(opts.computer_name);
    let separate = ctx.paths.separate_tunnel_dir().join("config.yml");
    let preview = format!(
        "Leave the existing cloudflared service untouched.\n{}\ncloudflared tunnel create {name}",
        entry.instructions
    );
    if !opts.confirmed {
        let mut report = SetupReport::waiting(ReachPath::CloudflareNamed, Vec::new(), preview);
        report.phase = SetupPhase::NeedsConfirmation;
        report.dashboard = Some(entry);
        report.warnings.push(
            "The existing tunnel is dashboard-managed. Agent Link will not run service install over it.".into(),
        );
        return Ok(report);
    }
    let created = ctx
        .runner
        .run(&CommandRequest::new("cloudflared").args(["tunnel", "create", &name]))?;
    if !created.success() {
        return Err(ReachError::message(created.combined()));
    }
    let id = parse_created_id(&created.combined()).unwrap_or_else(|| name.clone());
    let credentials = ctx.paths.cloudflared_dir().join(format!("{id}.json"));
    let contents = render_named_config(
        &name,
        &credentials.display().to_string(),
        &[DesiredRoute {
            hostname: hub_host.to_string(),
            service: ctx.ports.hub_origin(),
        }],
    );
    ctx.fs.write(&separate, contents.as_bytes())?;
    let validate = cf_command(Some(&separate), &["tunnel", "ingress", "validate"]);
    let output = ctx.runner.run(&validate)?;
    if !output.success() {
        let _ = ctx.fs.remove_file(&separate);
        return Err(ReachError::ValidationRestored);
    }
    let dns = cf_command(
        Some(&separate),
        &["tunnel", "route", "dns", &name, hub_host],
    );
    let dns_out = ctx.runner.run(&dns)?;
    if !dns_out.success() {
        return Err(ReachError::message(dns_out.combined()));
    }
    let run = cf_command(Some(&separate), &["tunnel", "run", &name]);
    assert_user_config_unchanged(ctx, &detected.user_config, before.as_deref())?;
    let url = format!("https://{hub_host}");
    probe_public(ctx.http, ctx.clock, &url)?;
    let mut report = finish(url, detected, Vec::new(), None, false, hub_host, Vec::new());
    report.dashboard = Some(entry);
    report.child_command = Some(run);
    report.warnings.push(
        "Existing OpenCode service was not modified. The Agent Link tunnel runs in the user session."
            .into(),
    );
    Ok(report)
}

fn assert_user_config_unchanged(
    ctx: &CfCtx<'_>,
    path: &Path,
    before: Option<&str>,
) -> Result<(), ReachError> {
    let after = if ctx.fs.exists(path) {
        Some(ctx.fs.read_string(path)?)
    } else {
        None
    };
    if before != after.as_deref() {
        return Err(ReachError::message(
            "user cloudflared config changed during separate-tunnel setup",
        ));
    }
    Ok(())
}

pub fn start_quick(
    ctx: &CfCtx<'_>,
    hub_id: Option<&str>,
    previous: Option<&str>,
) -> Result<(SetupReport, Box<dyn agentlink_deps::ChildProcess>), ReachError> {
    let dir = ctx.paths.quick_tunnel_dir();
    if dir == ctx.paths.cloudflared_dir() {
        return Err(ReachError::QuickTunnelDirCollides);
    }
    ctx.fs.create_dir_all(&dir)?;
    let stray = dir.join("config.yml");
    if ctx.fs.exists(&stray) {
        ctx.fs.remove_file(&stray)?;
    }
    let origin = ctx.ports.hub_origin();
    let command = CommandRequest::new("cloudflared")
        .args(["tunnel", "--no-autoupdate", "--url", &origin])
        .env("USERPROFILE", &dir.display().to_string())
        .env("HOME", &dir.display().to_string());
    let mut child = ctx.spawner.spawn(&command)?;
    let mut collected = String::new();
    for _ in 0..32 {
        match child.try_line()? {
            Some(line) => {
                collected.push_str(&line);
                if let Some(url) = find_trycloudflare_url(&collected) {
                    let previous = previous.map(str::to_string);
                    let mut events = Vec::new();
                    if previous.as_deref() != Some(url.as_str()) {
                        events.push(ReachEvent::AddressChanged {
                            previous: previous.clone(),
                            current: url.clone(),
                            push: crate::protocol_shim::AddressPush::new(
                                hub_id.map(str::to_string),
                                vec![url.clone()],
                            ),
                        });
                    }
                    let _ = save_state(
                        ctx.fs,
                        ctx.paths,
                        &StoredReach {
                            path: Some(ReachPath::CloudflareQuick),
                            hub_url: Some(url.clone()),
                            opencode_url: None,
                            quick_url: Some(url.clone()),
                        },
                    );
                    let mut report = SetupReport::waiting(
                        ReachPath::CloudflareQuick,
                        Vec::new(),
                        command.display(),
                    );
                    report.phase = SetupPhase::Complete;
                    report.addresses = vec![PublicAddress {
                        path: ReachPath::CloudflareQuick,
                        role: AddressRole::Hub,
                        url: url.clone(),
                    }];
                    report.warnings.push(
                        "Quick tunnels do not carry Server-Sent Events, so OpenCode is not published on this path."
                            .into(),
                    );
                    report.opencode_sse_verified = false;
                    report.events = events;
                    report.child_command = Some(command);
                    return Ok((report, child));
                }
            }
            None => break,
        }
    }
    let _ = child.kill();
    Err(ReachError::message(format!(
        "quick tunnel did not print a trycloudflare.com address: {collected}"
    )))
}

fn finish(
    url: String,
    detected: &CfDetect,
    backups: Vec<BackupRecord>,
    admin: Option<agentlink_deps::ElevationPlan>,
    executed: bool,
    hub_host: &str,
    events: Vec<ReachEvent>,
) -> SetupReport {
    let mut addresses = vec![PublicAddress {
        path: ReachPath::CloudflareNamed,
        role: AddressRole::Hub,
        url,
    }];
    if let Some(opencode) = detected.opencode_hosts.first() {
        addresses.push(PublicAddress {
            path: ReachPath::CloudflareNamed,
            role: AddressRole::OpenCode,
            url: format!("https://{opencode}"),
        });
    }
    SetupReport {
        path: ReachPath::CloudflareNamed,
        phase: SetupPhase::Complete,
        addresses,
        human: Vec::new(),
        admin,
        admin_executed: executed,
        backups,
        dashboard: None,
        warnings: Vec::new(),
        opencode_sse_verified: OPENCODE_SSE_VERIFIED,
        events,
        preview: format!("https://{hub_host}"),
        cert_hygiene_offered: detected.cert_pem,
        child_command: None,
        serve_qr_svg: None,
    }
}

fn preview_edit(
    hub_host: &str,
    contents: &str,
    admin: Option<&agentlink_deps::ElevationPlan>,
) -> String {
    let mut text = format!("Write hostname {hub_host}\n{contents}");
    if let Some(plan) = admin {
        text.push_str("\n");
        text.push_str(&plan.script);
    }
    text
}

fn service_install_plan(ctx: &CfCtx<'_>, source_config: &Path) -> agentlink_deps::ElevationPlan {
    let system = ctx.paths.system_cloudflared_dir().join("config.yml");
    let exe = "cloudflared";
    let script = format!(
        "$ErrorActionPreference = 'Stop'\nNew-Item -ItemType Directory -Force -Path '{dir}' | Out-Null\nCopy-Item -Force '{source}' '{system}'\n& '{exe}' --config '{system}' service install\n$sid = ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)\n$sddl = (sc.exe sdshow cloudflared | Out-String).Trim()\nif ($sddl -notlike \"*$sid*\") {{\n  $ace = \"(A;;LCRPWP;;;$sid)\"\n  if ($sddl -match 'S:') {{ $sddl = $sddl -replace 'S:', ($ace + 'S:') }} else {{ $sddl += $ace }}\n  sc.exe sdset cloudflared $sddl | Out-Null\n}}\nsc.exe start cloudflared | Out-Null\n",
        dir = ctx.paths.system_cloudflared_dir().display(),
        source = source_config.display(),
        system = system.display(),
    );
    agentlink_deps::build_elevation(&[agentlink_deps::AdminCommand {
        id: agentlink_deps::DependencyId::Cloudflared,
        display: format!("{exe} --config {} service install", system.display()),
        script,
    }])
}

fn restart_plan() -> agentlink_deps::ElevationPlan {
    agentlink_deps::build_elevation(&[agentlink_deps::AdminCommand {
        id: agentlink_deps::DependencyId::Cloudflared,
        display: "Restart-Service -Name cloudflared -Force".into(),
        script: "Restart-Service -Name cloudflared -Force\n".into(),
    }])
}

fn cf_command(config: Option<&Path>, args: &[&str]) -> CommandRequest {
    let mut all = Vec::new();
    if let Some(config) = config {
        all.push("--config".into());
        all.push(config.display().to_string());
    }
    all.extend(args.iter().map(|arg| (*arg).to_string()));
    CommandRequest::new("cloudflared").args(all)
}

fn login_console(ctx: &CfCtx<'_>) -> agentlink_deps::ConsoleLaunch {
    let bot = if ctx.fs.exists(&ctx.paths.botconsole_script) {
        Some(ctx.paths.botconsole_script.as_path())
    } else {
        None
    };
    build_console("Cloudflare login", "cloudflared tunnel login", bot)
}

fn tunnel_field(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("tunnel:") {
            let value = rest.trim().trim_matches('"').to_string();
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

pub fn parse_created_id(text: &str) -> Option<String> {
    let rest = text.split("with id ").nth(1)?;
    let id: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_hexdigit() || *ch == '-')
        .collect();
    if id.len() >= 32 {
        Some(id)
    } else {
        None
    }
}

pub fn dashboard_entry(hub_host: &str, ports: &Ports) -> DashboardEntry {
    let service_url = ports.hub_origin();
    DashboardEntry {
        hostname: hub_host.to_string(),
        service_url: service_url.clone(),
        instructions: format!(
            "Add a public hostname on the existing tunnel. Do not change the OpenCode hostname.\nHostname: {hub_host}\nService: HTTP {service_url}"
        ),
    }
}

pub fn probe_public(
    http: &dyn HttpGet,
    clock: &dyn agentlink_deps::Clock,
    url: &str,
) -> Result<(), ReachError> {
    let nonce = stamp_nonce(clock.now_utc());
    let full = format!("{url}/v1/health?nonce={nonce}");
    let response = http.get(&full, &[("x-agentlink-nonce", &nonce)])?;
    let header_ok = response
        .headers
        .iter()
        .any(|(key, value)| key.eq_ignore_ascii_case("x-agentlink-nonce") && value == &nonce);
    if response.status == 200 && (response.text().contains(&nonce) || header_ok) {
        Ok(())
    } else {
        Err(ReachError::NonceNotEchoed { url: full })
    }
}

fn maybe_move_cert(ctx: &CfCtx<'_>, opts: &NamedOptions<'_>) -> Result<(), ReachError> {
    if !opts.accept_cert_hygiene || !ctx.fs.exists(&ctx.paths.cert_pem()) {
        return Ok(());
    }
    let _record = crate::backup::backup_file(
        ctx.fs,
        ctx.paths,
        ctx.clock,
        &ctx.paths.cert_pem(),
        "move account cert.pem out of the profile after the tunnel credentials were saved",
    )?;
    ctx.fs.remove_file(&ctx.paths.cert_pem())?;
    Ok(())
}
