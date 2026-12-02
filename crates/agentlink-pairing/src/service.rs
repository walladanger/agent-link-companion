use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, watch};

use crate::audit::{
    AuditEvent, AuditKind, AuditSink, BufferAudit, FileAudit, FileLog, LogSink, NullAudit, NullLog,
};
use crate::clock::{self, Clock, SystemClock};
use crate::entropy::{Entropy, SystemEntropy};
use crate::error::{AuthError, PairingError, RedeemError};
use crate::pepper::{self, MemoryPepper, PepperStore};
use crate::protocol_shim::{RedeemRequest, RedeemResponse};
use crate::store::{
    CodeStatus, MemoryStore, NewCode, RedeemArgs, RedeemOutcome, SqliteStore, Store,
};

/// Defaults from the security table: 5 minute codes, 90 day rolling tokens,
/// 5 failures in a minute then a 10 minute lockout, 5 second WebSocket auth.
#[derive(Debug, Clone)]
pub struct PairingConfig {
    pub pc_name: String,
    /// Sticky hub id. `None` generates a UUID the first time the store is created.
    pub hub_id: Option<String>,
    pub code_ttl: Duration,
    pub token_ttl: Duration,
    /// How many failed redeems are allowed inside [`Self::failure_window`] before the next one locks the address.
    ///
    /// The spec's acceptance test is "six bad codes trigger a lockout", and the
    /// security table says "5 failed redeems per IP per minute, then 10 min lockout".
    /// The 6th failure (count > 5) starts the lockout.
    pub failure_limit: u32,
    pub failure_window: Duration,
    pub lockout: Duration,
    pub ws_auth_timeout: Duration,
}

impl Default for PairingConfig {
    fn default() -> Self {
        Self {
            pc_name: default_pc_name(),
            hub_id: None,
            code_ttl: Duration::from_secs(5 * 60),
            token_ttl: Duration::from_secs(90 * 24 * 60 * 60),
            failure_limit: 5,
            failure_window: Duration::from_secs(60),
            lockout: Duration::from_secs(10 * 60),
            ws_auth_timeout: Duration::from_secs(5),
        }
    }
}

fn default_pc_name() -> String {
    if let Ok(name) = std::env::var("COMPUTERNAME") {
        if !name.trim().is_empty() {
            return name;
        }
    }
    hostname::get()
        .ok()
        .and_then(|name| name.into_string().ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "pc".into())
}

/// A one-time pairing code. `Debug` redacts the code.
pub struct IssuedCode {
    pub pairing_id: String,
    pub code: String,
    pub expires_at_ms: i64,
    pub expires_at: String,
    pub hub_id: String,
}

impl std::fmt::Debug for IssuedCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedCode")
            .field("pairing_id", &self.pairing_id)
            .field("code", &"[redacted]")
            .field("expires_at", &self.expires_at)
            .field("hub_id", &self.hub_id)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct AuthenticatedDevice {
    pub device_id: String,
    pub name: String,
    pub hub_id: String,
}

#[derive(Debug, Clone)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub platform: Option<String>,
    pub app_version: Option<String>,
    pub install_id: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub last_seen_at: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone)]
pub enum PairingNotice {
    Redeemed {
        pairing_id: String,
        device_id: String,
        device_name: String,
    },
    Revoked {
        device_id: String,
    },
}

/// Hub-facing API. The hub binary can depend on this trait instead of the HTTP router.
pub trait DevicePairing: Send + Sync {
    fn issue_code(&self) -> Result<IssuedCode, PairingError>;
    fn cancel_code(&self, pairing_id: &str) -> Result<(), PairingError>;
    fn redeem(
        &self,
        client_ip: IpAddr,
        request: RedeemRequest,
    ) -> Result<RedeemResponse, RedeemError>;
    fn authenticate(&self, token: &str) -> Result<AuthenticatedDevice, AuthError>;
    fn revoke(&self, device_id: &str, actor: &str) -> Result<(), PairingError>;
    fn list_devices(&self, include_revoked: bool) -> Result<Vec<DeviceView>, PairingError>;
}

struct Slot {
    id: u64,
    tx: watch::Sender<bool>,
}

struct Live {
    sockets: HashMap<String, Vec<Slot>>,
    revoked: HashSet<String>,
}

struct Inner {
    store: Arc<dyn Store>,
    pepper: Arc<dyn PepperStore>,
    clock: Arc<dyn Clock>,
    entropy: Arc<dyn Entropy>,
    audit: Arc<dyn AuditSink>,
    log: Arc<dyn LogSink>,
    config: PairingConfig,
    notices: broadcast::Sender<PairingNotice>,
    live: Mutex<Live>,
    next_slot: AtomicU64,
}

/// Pairing codes, device tokens, revocation, and the per-address lockout.
#[derive(Clone)]
pub struct PairingService {
    inner: Arc<Inner>,
}

enum StoreKind {
    Memory,
    Sqlite(PathBuf),
}

struct Wired {
    store: Arc<dyn Store>,
    pepper: Arc<dyn PepperStore>,
    audit: Arc<dyn AuditSink>,
    log: Arc<dyn LogSink>,
}

/// Builds a [`PairingService`]. Memory mode never writes a pepper file.
pub struct PairingBuilder {
    kind: StoreKind,
    pepper: Option<Arc<dyn PepperStore>>,
    clock: Option<Arc<dyn Clock>>,
    entropy: Option<Arc<dyn Entropy>>,
    audit: Option<Arc<dyn AuditSink>>,
    log: Option<Arc<dyn LogSink>>,
    config: PairingConfig,
}

impl PairingBuilder {
    pub fn memory() -> Self {
        Self {
            kind: StoreKind::Memory,
            pepper: None,
            clock: None,
            entropy: None,
            audit: None,
            log: None,
            config: PairingConfig::default(),
        }
    }

    pub fn sqlite(path: impl Into<PathBuf>) -> Self {
        Self {
            kind: StoreKind::Sqlite(path.into()),
            pepper: None,
            clock: None,
            entropy: None,
            audit: None,
            log: None,
            config: PairingConfig::default(),
        }
    }

    pub fn pepper<T: PepperStore + 'static>(mut self, pepper: Arc<T>) -> Self {
        let pepper: Arc<dyn PepperStore> = pepper;
        self.pepper = Some(pepper);
        self
    }

    pub fn clock<T: Clock + 'static>(mut self, clock: Arc<T>) -> Self {
        let clock: Arc<dyn Clock> = clock;
        self.clock = Some(clock);
        self
    }

    pub fn entropy<T: Entropy + 'static>(mut self, entropy: Arc<T>) -> Self {
        let entropy: Arc<dyn Entropy> = entropy;
        self.entropy = Some(entropy);
        self
    }

    pub fn audit<T: AuditSink + 'static>(mut self, audit: Arc<T>) -> Self {
        let audit: Arc<dyn AuditSink> = audit;
        self.audit = Some(audit);
        self
    }

    pub fn log<T: LogSink + 'static>(mut self, log: Arc<T>) -> Self {
        let log: Arc<dyn LogSink> = log;
        self.log = Some(log);
        self
    }

    pub fn config(mut self, config: PairingConfig) -> Self {
        self.config = config;
        self
    }

    pub fn build(self) -> Result<PairingService, PairingError> {
        let entropy = self
            .entropy
            .unwrap_or_else(|| Arc::new(SystemEntropy) as Arc<dyn Entropy>);
        let hub_id = self
            .config
            .hub_id
            .clone()
            .unwrap_or_else(|| entropy.hub_id());
        let pc_name = if self.config.pc_name.trim().is_empty() {
            default_pc_name()
        } else {
            self.config.pc_name.clone()
        };
        let wired = match self.kind {
            StoreKind::Memory => Wired {
                store: Arc::new(MemoryStore::new(hub_id, pc_name)),
                pepper: self
                    .pepper
                    .unwrap_or_else(|| Arc::new(MemoryPepper::random())),
                audit: self.audit.unwrap_or_else(|| Arc::new(NullAudit)),
                log: self.log.unwrap_or_else(|| Arc::new(NullLog)),
            },
            StoreKind::Sqlite(path) => {
                let parent = path
                    .parent()
                    .map(|dir| dir.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."));
                let pepper = self
                    .pepper
                    .unwrap_or_else(|| pepper::system_pepper(&parent));
                let audit = self
                    .audit
                    .unwrap_or_else(|| Arc::new(FileAudit::house_default()));
                let log = self
                    .log
                    .unwrap_or_else(|| Arc::new(FileLog::house_default()));
                let store = SqliteStore::open(&path, hub_id, pc_name)
                    .map_err(|err| PairingError::Store(err.0))?;
                Wired {
                    store: Arc::new(store),
                    pepper,
                    audit,
                    log,
                }
            }
        };
        let Wired {
            store,
            pepper,
            audit,
            log,
        } = wired;
        let (notices, _) = broadcast::channel(64);
        Ok(PairingService {
            inner: Arc::new(Inner {
                store,
                pepper,
                clock: self.clock.unwrap_or_else(|| Arc::new(SystemClock)),
                entropy,
                audit,
                log,
                config: self.config,
                notices,
                live: Mutex::new(Live {
                    sockets: HashMap::new(),
                    revoked: HashSet::new(),
                }),
                next_slot: AtomicU64::new(1),
            }),
        })
    }
}

impl PairingService {
    pub fn memory() -> Self {
        PairingBuilder::memory()
            .audit(Arc::new(BufferAudit::new()))
            .build()
            .expect("memory pairing service")
    }

    pub fn hub_id(&self) -> String {
        self.inner.store.hub_id()
    }

    pub fn pc_name(&self) -> String {
        self.inner.store.pc_name()
    }

    pub fn set_pc_name(&self, name: &str) -> Result<(), PairingError> {
        let name = clean_name(name);
        self.inner.store.set_pc_name(&name).map_err(store_err)
    }

    pub fn config(&self) -> &PairingConfig {
        &self.inner.config
    }

    pub fn now_ms(&self) -> i64 {
        self.inner.clock.now_ms()
    }

    pub fn ws_auth_timeout(&self) -> Duration {
        self.inner.config.ws_auth_timeout
    }

    pub fn subscribe(&self) -> broadcast::Receiver<PairingNotice> {
        self.inner.notices.subscribe()
    }

    pub fn code_status(&self, pairing_id: &str) -> Result<Option<CodeStatus>, PairingError> {
        self.inner
            .store
            .code_status(pairing_id, self.now_ms())
            .map_err(store_err)
    }

    pub fn register_socket(&self, device_id: &str) -> Result<SocketLease, AuthError> {
        if self
            .inner
            .store
            .is_revoked(device_id)
            .map_err(|err| AuthError::Store(err.0))?
        {
            return Err(AuthError::Revoked);
        }
        let mut live = self.inner.live.lock().expect("sockets");
        if live.revoked.contains(device_id)
            || self
                .inner
                .store
                .is_revoked(device_id)
                .map_err(|err| AuthError::Store(err.0))?
        {
            return Err(AuthError::Revoked);
        }
        let (tx, rx) = watch::channel(false);
        let slot_id = self.inner.next_slot.fetch_add(1, Ordering::Relaxed);
        live.sockets
            .entry(device_id.to_owned())
            .or_default()
            .push(Slot { id: slot_id, tx });
        drop(live);
        Ok(SocketLease {
            device_id: device_id.to_owned(),
            slot_id,
            rx,
            service: self.clone(),
        })
    }

    fn remove_socket(&self, device_id: &str, slot_id: u64) {
        let mut live = self.inner.live.lock().expect("sockets");
        if let Some(slots) = live.sockets.get_mut(device_id) {
            slots.retain(|slot| slot.id != slot_id);
            if slots.is_empty() {
                live.sockets.remove(device_id);
            }
        }
    }

    fn close_sockets(&self, device_id: &str) {
        let mut live = self.inner.live.lock().expect("sockets");
        live.revoked.insert(device_id.to_owned());
        if let Some(slots) = live.sockets.get(device_id) {
            for slot in slots {
                let _ = slot.tx.send(true);
            }
        }
    }

    fn allow_socket(&self, device_id: &str) {
        self.inner
            .live
            .lock()
            .expect("sockets")
            .revoked
            .remove(device_id);
    }

    fn audit(
        &self,
        kind: AuditKind,
        device_id: Option<String>,
        pairing_id: Option<String>,
        ip: Option<String>,
        reason: Option<String>,
        actor: Option<String>,
    ) {
        self.inner.audit.record(&AuditEvent {
            kind,
            at_ms: self.now_ms(),
            device_id,
            pairing_id,
            ip,
            reason,
            actor,
        });
    }

    fn note_failure(&self, ip: &str) -> Result<Option<u64>, RedeemError> {
        let now = self.now_ms();
        let window = self.inner.config.failure_window.as_millis() as i64;
        let count = self
            .inner
            .store
            .record_failure(ip, now, window)
            .map_err(|err| RedeemError::Store(err.0))?;
        self.audit(
            AuditKind::RedeemFailure,
            None,
            None,
            Some(ip.to_owned()),
            Some("rejected".into()),
            None,
        );
        if count > self.inner.config.failure_limit {
            let until = now + self.inner.config.lockout.as_millis() as i64;
            self.inner
                .store
                .set_lockout(ip, until)
                .map_err(|err| RedeemError::Store(err.0))?;
            let retry = self.inner.config.lockout.as_secs().max(1);
            self.audit(
                AuditKind::Lockout,
                None,
                None,
                Some(ip.to_owned()),
                Some(format!("retry_after_secs={retry}")),
                None,
            );
            self.inner
                .log
                .record(&format!("pairing lockout for {ip} after {count} failures"));
            return Ok(Some(retry));
        }
        Ok(None)
    }
}

impl DevicePairing for PairingService {
    fn issue_code(&self) -> Result<IssuedCode, PairingError> {
        let now = self.now_ms();
        let code = self.inner.entropy.pairing_code();
        let pairing_id = self.inner.entropy.pairing_id();
        let expires = now + self.inner.config.code_ttl.as_millis() as i64;
        self.inner
            .store
            .insert_code(NewCode {
                pairing_id: pairing_id.clone(),
                code_hash: hash_code(&code),
                created_at: now,
                expires_at: expires,
            })
            .map_err(store_err)?;
        self.inner
            .log
            .record(&format!("issued pairing {pairing_id}"));
        Ok(IssuedCode {
            pairing_id,
            code,
            expires_at_ms: expires,
            expires_at: clock::format_rfc3339(expires),
            hub_id: self.hub_id(),
        })
    }

    fn cancel_code(&self, pairing_id: &str) -> Result<(), PairingError> {
        match self.code_status(pairing_id)? {
            None => Err(PairingError::NotFound(pairing_id.to_owned())),
            Some(CodeStatus::Redeemed { .. }) => Ok(()),
            Some(_) => {
                self.inner
                    .store
                    .cancel_code(pairing_id)
                    .map_err(store_err)?;
                self.inner
                    .log
                    .record(&format!("cancelled pairing {pairing_id}"));
                Ok(())
            }
        }
    }

    fn redeem(
        &self,
        client_ip: IpAddr,
        request: RedeemRequest,
    ) -> Result<RedeemResponse, RedeemError> {
        let ip = client_key(client_ip);
        let now = self.now_ms();
        if let Some(until) = self
            .inner
            .store
            .lockout_until(&ip)
            .map_err(|err| RedeemError::Store(err.0))?
        {
            if until > now {
                let retry = (((until - now) + 999) / 1000).max(1) as u64;
                return Err(RedeemError::Locked {
                    retry_after_secs: retry,
                });
            }
        }

        let rejected = request.hcode.len() > 512
            || request.hcode.is_empty()
            || request
                .hcode
                .chars()
                .any(|c| c.is_control() || c.is_whitespace());
        let outcome = if rejected {
            RedeemOutcome::Invalid
        } else {
            let pepper = self
                .inner
                .pepper
                .pepper()
                .map_err(|err| RedeemError::Store(err.to_string()))?;
            let token = self.inner.entropy.device_token();
            let args = RedeemArgs {
                code_hash: hash_code(&request.hcode),
                now,
                new_device_id: self.inner.entropy.device_id(),
                existing_device_id: clean_id(request.device.device_id.as_deref()),
                install_id: clean_id(request.device.install_id.as_deref()),
                name: clean_name(&request.device.name),
                platform: clean_optional(request.device.platform.as_deref(), 40),
                app_version: clean_optional(request.device.app_version.as_deref(), 40),
                token_hash: hmac_token(&pepper, &token),
                token_expires_at: now + self.inner.config.token_ttl.as_millis() as i64,
            };
            // The token has to be returned on success. Keep it beside the store call.
            let outcome = self
                .inner
                .store
                .redeem(args)
                .map_err(|err| RedeemError::Store(err.0))?;
            if let RedeemOutcome::Issued {
                pairing_id,
                device_id,
                device_name,
                replaced,
            } = outcome
            {
                if replaced {
                    self.allow_socket(&device_id);
                }
                self.inner
                    .store
                    .clear_failures(&ip)
                    .map_err(|err| RedeemError::Store(err.0))?;
                let expires_at =
                    clock::format_rfc3339(now + self.inner.config.token_ttl.as_millis() as i64);
                self.audit(
                    AuditKind::Pair,
                    Some(device_id.clone()),
                    Some(pairing_id.clone()),
                    Some(ip),
                    None,
                    None,
                );
                self.inner.log.record(&format!(
                    "paired device {device_id} from pairing {pairing_id}"
                ));
                let _ = self.inner.notices.send(PairingNotice::Redeemed {
                    pairing_id,
                    device_id: device_id.clone(),
                    device_name,
                });
                return Ok(RedeemResponse {
                    device_id,
                    token,
                    expires_at,
                    hub_id: self.hub_id(),
                });
            }
            outcome
        };

        let reason = match outcome {
            RedeemOutcome::Expired => RedeemError::Expired,
            RedeemOutcome::Invalid => RedeemError::Invalid,
            RedeemOutcome::Issued { .. } => unreachable!("issued returns above"),
        };
        if let Some(retry) = self.note_failure(&ip)? {
            return Err(RedeemError::Locked {
                retry_after_secs: retry,
            });
        }
        Err(reason)
    }

    fn authenticate(&self, token: &str) -> Result<AuthenticatedDevice, AuthError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::Missing);
        }
        let pepper = self
            .inner
            .pepper
            .pepper()
            .map_err(|err| AuthError::Store(err.to_string()))?;
        let hash = hmac_token(&pepper, token);
        let Some(device) = self
            .inner
            .store
            .device_by_token_hash(&hash)
            .map_err(|err| AuthError::Store(err.0))?
        else {
            self.audit(
                AuditKind::AuthFailure,
                None,
                None,
                None,
                Some("invalid".into()),
                None,
            );
            return Err(AuthError::Invalid);
        };
        if device.revoked_at.is_some() {
            self.audit(
                AuditKind::AuthFailure,
                Some(device.id),
                None,
                None,
                Some("revoked".into()),
                None,
            );
            return Err(AuthError::Revoked);
        }
        let now = self.now_ms();
        if device.expires_at <= now {
            self.audit(
                AuditKind::AuthFailure,
                Some(device.id),
                None,
                None,
                Some("expired".into()),
                None,
            );
            return Err(AuthError::Expired);
        }
        let expires = now + self.inner.config.token_ttl.as_millis() as i64;
        self.inner
            .store
            .touch(&device.id, now, expires)
            .map_err(|err| AuthError::Store(err.0))?;
        Ok(AuthenticatedDevice {
            device_id: device.id,
            name: device.name,
            hub_id: self.hub_id(),
        })
    }

    fn revoke(&self, device_id: &str, actor: &str) -> Result<(), PairingError> {
        let now = self.now_ms();
        let found = self.inner.store.revoke(device_id, now).map_err(store_err)?;
        if !found {
            return Err(PairingError::NotFound(device_id.to_owned()));
        }
        self.close_sockets(device_id);
        self.audit(
            AuditKind::Revoke,
            Some(device_id.to_owned()),
            None,
            None,
            None,
            Some(actor.to_owned()),
        );
        self.inner
            .log
            .record(&format!("revoked device {device_id} by {actor}"));
        let _ = self.inner.notices.send(PairingNotice::Revoked {
            device_id: device_id.to_owned(),
        });
        Ok(())
    }

    fn list_devices(&self, include_revoked: bool) -> Result<Vec<DeviceView>, PairingError> {
        let rows = self.inner.store.list_devices().map_err(store_err)?;
        Ok(rows
            .into_iter()
            .filter(|row| include_revoked || row.revoked_at.is_none())
            .map(|row| DeviceView {
                id: row.id,
                name: row.name,
                platform: row.platform,
                app_version: row.app_version,
                install_id: row.install_id,
                created_at: clock::format_rfc3339(row.created_at),
                expires_at: clock::format_rfc3339(row.expires_at),
                last_seen_at: row.last_seen_at.map(clock::format_rfc3339),
                revoked: row.revoked_at.is_some(),
            })
            .collect())
    }
}

impl PairingService {
    pub fn rename(&self, device_id: &str, name: &str) -> Result<(), PairingError> {
        let name = clean_name(name);
        if !self
            .inner
            .store
            .rename(device_id, &name)
            .map_err(store_err)?
        {
            return Err(PairingError::NotFound(device_id.to_owned()));
        }
        Ok(())
    }
}

/// Live socket held by a WebSocket task. Dropping it unregisters the socket.
/// [`SocketLease::revoked`] resolves when `revoke` runs, without waiting out the second.
pub struct SocketLease {
    device_id: String,
    slot_id: u64,
    rx: watch::Receiver<bool>,
    service: PairingService,
}

impl SocketLease {
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn is_revoked(&self) -> bool {
        *self.rx.borrow()
    }

    pub async fn revoked(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
    }
}

impl Drop for SocketLease {
    fn drop(&mut self) {
        self.service.remove_socket(&self.device_id, self.slot_id);
    }
}

pub fn client_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(|v4| v4.to_string())
            .unwrap_or_else(|| v6.to_string()),
    }
}

fn store_err(err: crate::store::StoreError) -> PairingError {
    PairingError::Store(err.0)
}

fn hash_code(code: &str) -> [u8; 32] {
    let digest = Sha256::digest(code.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn hmac_token(pepper: &[u8], token: &str) -> [u8; 32] {
    hmac_sha256(pepper, token.as_bytes())
}

/// HMAC-SHA256. The pepper is the key; the device token is the message.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut key_block = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = Sha256::digest(key);
        key_block[..digest.len()].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn clean_name(name: &str) -> String {
    let collapsed = name
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if collapsed.is_empty() {
        "Phone".into()
    } else {
        collapsed.chars().take(80).collect()
    }
}

fn clean_id(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    if value.is_empty() || value.chars().count() > 128 || value.chars().any(|c| c.is_control()) {
        None
    } else {
        Some(value.to_owned())
    }
}

fn clean_optional(value: Option<&str>, max: usize) -> Option<String> {
    let value = value?.trim();
    if value.is_empty() || value.chars().any(|c| c.is_control()) {
        None
    } else {
        Some(value.chars().take(max).collect())
    }
}

/// Re-export so callers can match pairing progress without using the store module.
pub use crate::store::CodeStatus as PairingCodeStatus;
