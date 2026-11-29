use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agentlink_pairing::{DevicePairing, PairingNotice, PairingService};
use async_trait::async_trait;
use tokio::sync::broadcast;

use crate::detect::OpenCodeService;
use crate::error::AddDeviceError;
use crate::link::{build_link, normalize_all, LinkParts};
use crate::protocol_shim::{
    resolve_mode, LinkMode, PairProgress, PairStage, PairStartParams, PairStartResult,
};
use crate::qr::render_qr_svg;

struct Session {
    expires_at_ms: i64,
    stage: PairStage,
    device_id: Option<String>,
    device_name: Option<String>,
    hub_backed: bool,
}

struct Inner {
    pairing: PairingService,
    opencode: OpenCodeService,
    sessions: Mutex<HashMap<String, Session>>,
    progress: broadcast::Sender<PairProgress>,
    notices: Mutex<broadcast::Receiver<PairingNotice>>,
    local_ids: AtomicU64,
}

/// The single Add device flow: hub code, optional `opencode pair`, combined QR.
#[derive(Clone)]
pub struct AddDeviceService {
    inner: Arc<Inner>,
}

impl AddDeviceService {
    pub fn new(pairing: PairingService, opencode: OpenCodeService) -> Self {
        let notices = pairing.subscribe();
        let (progress, _) = broadcast::channel(64);
        Self {
            inner: Arc::new(Inner {
                pairing,
                opencode,
                sessions: Mutex::new(HashMap::new()),
                progress,
                notices: Mutex::new(notices),
                local_ids: AtomicU64::new(1),
            }),
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PairProgress> {
        self.inner.progress.subscribe()
    }

    /// Poll pairing notices and code expiry. The hub should also call [`Self::spawn_background`].
    pub fn poll(&self) {
        self.drain_notices();
        self.expire_due();
    }

    pub fn spawn_background(&self) -> tokio::task::JoinHandle<()> {
        let service = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(1));
            loop {
                tick.tick().await;
                service.poll();
            }
        })
    }

    pub async fn start(&self, params: PairStartParams) -> Result<PairStartResult, AddDeviceError> {
        let mode = resolve_mode(params.include_open_code, params.link_mode);
        let hubs = if mode == LinkMode::Opencode {
            Vec::new()
        } else {
            normalize_all(&params.addresses)?
        };
        if mode != LinkMode::Opencode && hubs.is_empty() {
            return Err(AddDeviceError::NoHubAddress);
        }
        let opencode_url = if mode == LinkMode::Hub {
            None
        } else {
            Some(
                self.inner
                    .opencode
                    .external_url()
                    .ok_or(crate::error::OpenCodeError::MissingExternalUrl)?,
            )
        };
        let opencode_code = if let Some(url) = &opencode_url {
            Some(self.inner.opencode.pair(url).await?)
        } else {
            None
        };

        let (pairing_id, hcode, expires_at_ms, expires_at) = if mode == LinkMode::Opencode {
            let expires_at_ms = self.inner.pairing.now_ms() + 5 * 60 * 1000;
            (self.local_id(), None, expires_at_ms, rfc3339(expires_at_ms))
        } else {
            let issued = self.inner.pairing.issue_code()?;
            (
                issued.pairing_id,
                Some(issued.code),
                issued.expires_at_ms,
                issued.expires_at,
            )
        };

        let exp = expires_at_ms / 1000;
        let link = match build_link(&LinkParts {
            mode,
            opencode_url: opencode_url.as_deref(),
            opencode_code: opencode_code.as_deref(),
            hub_urls: &hubs,
            hcode: hcode.as_deref(),
            hub_id: &self.inner.pairing.hub_id(),
            pc_name: &self.inner.pairing.pc_name(),
            exp,
        }) {
            Ok(link) => link,
            Err(err) => {
                self.cancel_unused(&pairing_id, mode);
                return Err(err);
            }
        };
        let svg = match render_qr_svg(&link) {
            Ok(svg) => svg,
            Err(err) => {
                self.cancel_unused(&pairing_id, mode);
                return Err(err.into());
            }
        };
        drop(link);
        drop(hcode);
        drop(opencode_code);

        self.inner.sessions.lock().expect("sessions").insert(
            pairing_id.clone(),
            Session {
                expires_at_ms,
                stage: PairStage::Waiting,
                device_id: None,
                device_name: None,
                hub_backed: mode != LinkMode::Opencode,
            },
        );
        self.emit(PairProgress {
            pairing_id: pairing_id.clone(),
            stage: PairStage::Waiting,
            device_name: None,
            device_id: None,
            reason: None,
        });
        self.inner.opencode.log(&format!(
            "pair.start mode={mode:?} pairingId={pairing_id} expiresAt={expires_at} link=[redacted]"
        ));
        Ok(PairStartResult {
            pairing_id,
            qr_svg: svg,
            expires_at,
        })
    }

    pub fn cancel(&self, pairing_id: &str) -> Result<(), AddDeviceError> {
        let known = {
            let sessions = self.inner.sessions.lock().expect("sessions");
            sessions.get(pairing_id).map(|session| session.hub_backed)
        };
        let Some(hub_backed) = known else {
            return Err(AddDeviceError::Pairing(format!(
                "pairing {pairing_id} was not found"
            )));
        };
        if hub_backed {
            let _ = self.inner.pairing.cancel_code(pairing_id);
        }
        if let Some(session) = self
            .inner
            .sessions
            .lock()
            .expect("sessions")
            .get_mut(pairing_id)
        {
            session.stage = PairStage::Expired;
        }
        self.emit(PairProgress {
            pairing_id: pairing_id.to_owned(),
            stage: PairStage::Expired,
            device_name: None,
            device_id: None,
            reason: Some("cancelled".into()),
        });
        Ok(())
    }

    pub fn undo(&self, device_id: &str) -> Result<(), AddDeviceError> {
        self.inner.pairing.revoke(device_id, "pair.undo")?;
        Ok(())
    }

    fn cancel_unused(&self, pairing_id: &str, mode: LinkMode) {
        if mode != LinkMode::Opencode {
            let _ = self.inner.pairing.cancel_code(pairing_id);
        }
    }

    fn local_id(&self) -> String {
        let n = self.inner.local_ids.fetch_add(1, Ordering::Relaxed);
        format!("oc_{n:016x}")
    }

    fn drain_notices(&self) {
        let mut notices = self.inner.notices.lock().expect("notices");
        loop {
            match notices.try_recv() {
                Ok(PairingNotice::Redeemed {
                    pairing_id,
                    device_id,
                    device_name,
                }) => {
                    drop(notices);
                    self.mark_redeemed(&pairing_id, &device_id, &device_name);
                    notices = self.inner.notices.lock().expect("notices");
                }
                Ok(PairingNotice::Revoked { .. }) => {}
                Err(broadcast::error::TryRecvError::Lagged(_)) => continue,
                Err(broadcast::error::TryRecvError::Empty)
                | Err(broadcast::error::TryRecvError::Closed) => break,
            }
        }
    }

    fn mark_redeemed(&self, pairing_id: &str, device_id: &str, device_name: &str) {
        let mut sessions = self.inner.sessions.lock().expect("sessions");
        let Some(session) = sessions.get_mut(pairing_id) else {
            return;
        };
        if session.stage == PairStage::Done {
            return;
        }
        session.stage = PairStage::Done;
        session.device_id = Some(device_id.to_owned());
        session.device_name = Some(device_name.to_owned());
        drop(sessions);
        let progress = |stage| PairProgress {
            pairing_id: pairing_id.to_owned(),
            stage,
            device_name: Some(device_name.to_owned()),
            device_id: Some(device_id.to_owned()),
            reason: None,
        };
        // Redeem moves the Add device view to the success state. `done` follows
        // immediately so a tray waiting on either stage can show Undo.
        self.emit(progress(PairStage::HubRedeemed));
        self.emit(progress(PairStage::Done));
    }

    fn expire_due(&self) {
        let now = self.inner.pairing.now_ms();
        let due: Vec<String> = self
            .inner
            .sessions
            .lock()
            .expect("sessions")
            .iter()
            .filter(|(_, session)| {
                session.stage == PairStage::Waiting && session.expires_at_ms <= now
            })
            .map(|(id, _)| id.clone())
            .collect();
        for pairing_id in due {
            let hub_backed = self
                .inner
                .sessions
                .lock()
                .expect("sessions")
                .get(&pairing_id)
                .map(|session| session.hub_backed)
                .unwrap_or(false);
            if hub_backed {
                let _ = self.inner.pairing.cancel_code(&pairing_id);
            }
            if let Some(session) = self
                .inner
                .sessions
                .lock()
                .expect("sessions")
                .get_mut(&pairing_id)
            {
                session.stage = PairStage::Expired;
            }
            self.emit(PairProgress {
                pairing_id,
                stage: PairStage::Expired,
                device_name: None,
                device_id: None,
                reason: None,
            });
        }
    }

    fn emit(&self, event: PairProgress) {
        let _ = self.inner.progress.send(event);
    }
}

#[async_trait]
pub trait AddDeviceApi: Send + Sync {
    async fn start(&self, params: PairStartParams) -> Result<PairStartResult, AddDeviceError>;
    async fn cancel(&self, pairing_id: &str) -> Result<(), AddDeviceError>;
    async fn undo(&self, device_id: &str) -> Result<(), AddDeviceError>;
}

#[async_trait]
impl AddDeviceApi for AddDeviceService {
    async fn start(&self, params: PairStartParams) -> Result<PairStartResult, AddDeviceError> {
        AddDeviceService::start(self, params).await
    }

    async fn cancel(&self, pairing_id: &str) -> Result<(), AddDeviceError> {
        AddDeviceService::cancel(self, pairing_id)
    }

    async fn undo(&self, device_id: &str) -> Result<(), AddDeviceError> {
        AddDeviceService::undo(self, device_id)
    }
}

fn rfc3339(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|time| time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".into())
}
