use agentlink_deps::{
    execute_fix_all, plan_fix_ids, scan, BytesDownloader, Clock, CloudflaredPin, CommandRunner,
    DependencyId, Downloader, Elevator, ExecEnv, Fs, HostPaths, HttpGet, InstallLedger,
    NoopSleeper, ProcessSpawner, ScanInput, Sleeper, UrlOpener,
};

use crate::backup::write_if_changed;
use crate::cloudflare::{self, CfCtx, NamedOptions};
use crate::error::ReachError;
use crate::ingress::remove_owned_routes;
use crate::protocol_shim::{Ports, ReachPath};
use crate::recommend::{self, ReachSignals, Recommendation};
use crate::report::{load_state, save_state, HumanStep, SetupPhase, SetupReport, StoredReach};
use crate::tailscale::{
    self, play_store_qr_svg, LoginOptions, TailscaleMode, TailscalePhase, OPENCODE_SSE_VERIFIED,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathChoice {
    TailscaleFunnel,
    TailscaleServe,
    CloudflareNamed,
    CloudflareQuick,
    LanOnly,
}

/// Hub-facing API. The hub binary wires a concrete engine; it does not need to edit this crate.
pub trait ReachabilityProvider {
    fn recommend(&self) -> Result<Recommendation, ReachError>;
    fn setup(&mut self, choice: PathChoice, confirmed: bool) -> Result<SetupReport, ReachError>;
    fn status(&self) -> Result<StoredReach, ReachError>;
    fn teardown(&mut self, path: ReachPath) -> Result<Vec<String>, ReachError>;
    fn check_now(&self) -> Result<String, ReachError>;
    fn repair(&mut self, choice: PathChoice) -> Result<SetupReport, ReachError>;
}

pub struct ReachEngine {
    pub runner: Box<dyn CommandRunner>,
    pub spawner: Box<dyn ProcessSpawner>,
    pub fs: Box<dyn Fs>,
    pub paths: HostPaths,
    pub clock: Box<dyn Clock>,
    pub elevator: Box<dyn Elevator>,
    pub opener: Box<dyn UrlOpener>,
    pub http: Box<dyn HttpGet>,
    pub downloader: Box<dyn Downloader>,
    pub ports: Ports,
    pub computer_name: String,
    pub hub_id: Option<String>,
    pub domain: Option<String>,
    pub pin: CloudflaredPin,
    pub sleeper: Box<dyn Sleeper>,
    pub login: LoginOptions,
    quick: Option<Box<dyn agentlink_deps::ChildProcess>>,
}

impl ReachEngine {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        runner: Box<dyn CommandRunner>,
        spawner: Box<dyn ProcessSpawner>,
        fs: Box<dyn Fs>,
        paths: HostPaths,
        clock: Box<dyn Clock>,
        elevator: Box<dyn Elevator>,
        opener: Box<dyn UrlOpener>,
        http: Box<dyn HttpGet>,
    ) -> Self {
        Self {
            runner,
            spawner,
            fs,
            paths,
            clock,
            elevator,
            opener,
            http,
            downloader: Box::new(BytesDownloader::default()),
            ports: Ports::default(),
            computer_name: "pc".into(),
            hub_id: None,
            domain: None,
            pin: CloudflaredPin::bundled(),
            sleeper: Box::new(NoopSleeper),
            login: LoginOptions {
                attempts: 3,
                interval: std::time::Duration::from_millis(0),
            },
            quick: None,
        }
    }

    fn ctx(&self) -> CfCtx<'_> {
        CfCtx {
            runner: self.runner.as_ref(),
            spawner: self.spawner.as_ref(),
            fs: self.fs.as_ref(),
            paths: &self.paths,
            clock: self.clock.as_ref(),
            elevator: self.elevator.as_ref(),
            opener: self.opener.as_ref(),
            http: self.http.as_ref(),
            ports: self.ports,
        }
    }

    fn install_if_missing(
        &self,
        id: DependencyId,
        confirmed: bool,
    ) -> Result<Option<String>, ReachError> {
        let scanned = scan(&ScanInput {
            runner: self.runner.as_ref(),
            fs: self.fs.as_ref(),
            paths: &self.paths,
        });
        let plan = plan_fix_ids(&scanned, &[id]);
        if plan.steps.is_empty() {
            return Ok(None);
        }
        if !confirmed {
            return Ok(Some(plan.preview()));
        }
        let mut ledger = InstallLedger::load(self.fs.as_ref(), &self.paths)?;
        let env = ExecEnv {
            runner: self.runner.as_ref(),
            fs: self.fs.as_ref(),
            elevator: self.elevator.as_ref(),
            downloader: self.downloader.as_ref(),
            clock: self.clock.as_ref(),
            paths: &self.paths,
            pin: &self.pin,
            bundled_bytes: None,
        };
        execute_fix_all(&plan, true, &env, &mut ledger)?;
        Ok(None)
    }
}

impl ReachabilityProvider for ReachEngine {
    fn recommend(&self) -> Result<Recommendation, ReachError> {
        let detected = cloudflare::detect(&self.ctx())?;
        let tailscale = scan(&ScanInput {
            runner: self.runner.as_ref(),
            fs: self.fs.as_ref(),
            paths: &self.paths,
        });
        Ok(recommend::recommend(&ReachSignals {
            cert_pem: detected.cert_pem,
            named_tunnel_config: detected.config_text.is_some(),
            tailscale_running: tailscale.tailscale.backend_state.as_deref() == Some("Running"),
        }))
    }

    fn setup(&mut self, choice: PathChoice, confirmed: bool) -> Result<SetupReport, ReachError> {
        match choice {
            PathChoice::TailscaleFunnel => self.setup_tailscale(TailscaleMode::Funnel, confirmed),
            PathChoice::TailscaleServe => self.setup_tailscale(TailscaleMode::Serve, confirmed),
            PathChoice::CloudflareNamed => {
                if let Some(preview) =
                    self.install_if_missing(DependencyId::Cloudflared, confirmed)?
                {
                    let mut report =
                        SetupReport::waiting(ReachPath::CloudflareNamed, Vec::new(), preview);
                    report.phase = SetupPhase::NeedsConfirmation;
                    return Ok(report);
                }
                let ctx = self.ctx();
                cloudflare::setup_named(
                    &ctx,
                    &NamedOptions {
                        confirmed,
                        domain: self.domain.as_deref(),
                        computer_name: &self.computer_name,
                        hub_id: self.hub_id.as_deref(),
                        accept_cert_hygiene: false,
                    },
                )
            }
            PathChoice::CloudflareQuick => {
                let previous = load_state(self.fs.as_ref(), &self.paths)?.quick_url;
                if let Some(child) = self.quick.as_mut() {
                    let _ = child.kill();
                }
                let ctx = self.ctx();
                let (report, child) =
                    cloudflare::start_quick(&ctx, self.hub_id.as_deref(), previous.as_deref())?;
                self.quick = Some(child);
                Ok(report)
            }
            PathChoice::LanOnly => {
                let mut report = SetupReport::waiting(
                    ReachPath::Lan,
                    Vec::new(),
                    "LAN bind and the firewall rule are applied by the Windows package when the user opts in."
                        .into(),
                );
                report.phase = SetupPhase::Deferred;
                Ok(report)
            }
        }
    }

    fn status(&self) -> Result<StoredReach, ReachError> {
        load_state(self.fs.as_ref(), &self.paths)
    }

    fn teardown(&mut self, path: ReachPath) -> Result<Vec<String>, ReachError> {
        let mut ran = Vec::new();
        match path {
            ReachPath::TailscaleFunnel => {
                ran = tailscale::teardown(self.runner.as_ref(), TailscaleMode::Funnel)?;
            }
            ReachPath::TailscaleServe => {
                ran = tailscale::teardown(self.runner.as_ref(), TailscaleMode::Serve)?;
            }
            ReachPath::CloudflareQuick => {
                if let Some(child) = self.quick.as_mut() {
                    child.kill()?;
                    ran.push("stopped quick tunnel".into());
                }
            }
            ReachPath::CloudflareNamed => {
                let path = self.paths.user_config_yml();
                if self.fs.exists(&path) {
                    let original = self.fs.read_string(&path)?;
                    let updated = remove_owned_routes(&original);
                    if updated != original {
                        write_if_changed(
                            self.fs.as_ref(),
                            &self.paths,
                            self.clock.as_ref(),
                            &path,
                            &updated,
                            "remove Agent Link hostname; OpenCode route kept",
                        )?;
                        ran.push("removed agentlink hostname".into());
                    }
                }
            }
            ReachPath::Lan | ReachPath::None => {}
        }
        let _ = save_state(self.fs.as_ref(), &self.paths, &StoredReach::default());
        Ok(ran)
    }

    fn check_now(&self) -> Result<String, ReachError> {
        let state = load_state(self.fs.as_ref(), &self.paths)?;
        let Some(url) = state.hub_url else {
            return Ok("no public hub url".into());
        };
        cloudflare::probe_public(self.http.as_ref(), self.clock.as_ref(), &url)?;
        Ok(url)
    }

    fn repair(&mut self, choice: PathChoice) -> Result<SetupReport, ReachError> {
        self.setup(choice, true)
    }
}

impl ReachEngine {
    fn setup_tailscale(
        &mut self,
        mode: TailscaleMode,
        confirmed: bool,
    ) -> Result<SetupReport, ReachError> {
        if let Some(preview) = self.install_if_missing(DependencyId::Tailscale, confirmed)? {
            let path = match mode {
                TailscaleMode::Funnel => ReachPath::TailscaleFunnel,
                TailscaleMode::Serve => ReachPath::TailscaleServe,
            };
            let mut report = SetupReport::waiting(path, Vec::new(), preview);
            report.phase = SetupPhase::NeedsConfirmation;
            return Ok(report);
        }
        let phase = tailscale::drive_login(
            self.runner.as_ref(),
            self.opener.as_ref(),
            self.sleeper.as_ref(),
            &self.login,
        )?;
        let path = match mode {
            TailscaleMode::Funnel => ReachPath::TailscaleFunnel,
            TailscaleMode::Serve => ReachPath::TailscaleServe,
        };
        let TailscalePhase::Ready { status } = phase else {
            if let TailscalePhase::Waiting { link } = phase {
                return Ok(SetupReport::waiting(
                    path,
                    vec![HumanStep::from_tailscale(&link)],
                    link.url,
                ));
            }
            return Err(ReachError::message("tailscale login did not finish"));
        };
        let dns = status
            .dns_name
            .clone()
            .unwrap_or_else(|| "unknown.ts.net".into());
        if !confirmed {
            let commands = match mode {
                TailscaleMode::Funnel => tailscale::funnel_commands(&self.ports),
                TailscaleMode::Serve => tailscale::serve_commands(&self.ports),
            };
            let preview = commands
                .iter()
                .map(|command| command.display())
                .collect::<Vec<_>>()
                .join("\n");
            let mut report = SetupReport::waiting(path, Vec::new(), preview);
            report.phase = SetupPhase::NeedsConfirmation;
            return Ok(report);
        }
        let applied = tailscale::apply_mode(
            self.runner.as_ref(),
            self.opener.as_ref(),
            mode,
            &self.ports,
            &dns,
        )?;
        if let tailscale::ApplyPhase::Waiting(link) = &applied.phase {
            return Ok(SetupReport::waiting(
                path,
                vec![HumanStep::from_tailscale(link)],
                link.url.clone(),
            ));
        }
        let hub = applied
            .addresses
            .iter()
            .find(|address| address.role == crate::protocol_shim::AddressRole::Hub)
            .map(|address| address.url.clone());
        let opencode = applied
            .addresses
            .iter()
            .find(|address| address.role == crate::protocol_shim::AddressRole::OpenCode)
            .map(|address| address.url.clone());
        let _ = save_state(
            self.fs.as_ref(),
            &self.paths,
            &StoredReach {
                path: Some(path),
                hub_url: hub,
                opencode_url: opencode,
                quick_url: None,
            },
        );
        let mut report = SetupReport::waiting(path, Vec::new(), applied.commands.join("\n"));
        report.phase = SetupPhase::Complete;
        report.addresses = applied.addresses;
        report.opencode_sse_verified = OPENCODE_SSE_VERIFIED;
        if matches!(mode, TailscaleMode::Serve) {
            report.serve_qr_svg = play_store_qr_svg().ok();
        }
        if tailscale::expiry_within_14_days(status.key_expiry.as_deref(), self.clock.now_utc()) {
            report
                .warnings
                .push("Tailscale node key expires within 14 days.".into());
        }
        Ok(report)
    }
}
