use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug)]
pub struct StoreError(pub String);

impl StoreError {
    fn new(err: impl ToString) -> Self {
        Self(err.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct DeviceRow {
    pub id: String,
    pub install_id: Option<String>,
    pub name: String,
    pub platform: Option<String>,
    pub app_version: Option<String>,
    pub token_hash: Vec<u8>,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_seen_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub pairing_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct NewCode {
    pub pairing_id: String,
    pub code_hash: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct RedeemArgs {
    pub code_hash: [u8; 32],
    pub now: i64,
    pub new_device_id: String,
    pub existing_device_id: Option<String>,
    pub install_id: Option<String>,
    pub name: String,
    pub platform: Option<String>,
    pub app_version: Option<String>,
    pub token_hash: [u8; 32],
    pub token_expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedeemOutcome {
    Invalid,
    Expired,
    Issued {
        pairing_id: String,
        device_id: String,
        device_name: String,
        replaced: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodeStatus {
    Pending {
        expires_at: i64,
    },
    Redeemed {
        device_id: String,
        device_name: String,
    },
    Expired,
    Cancelled,
}

pub trait Store: Send + Sync {
    fn hub_id(&self) -> String;
    fn pc_name(&self) -> String;
    fn set_pc_name(&self, name: &str) -> Result<(), StoreError>;
    fn insert_code(&self, code: NewCode) -> Result<(), StoreError>;
    fn redeem(&self, args: RedeemArgs) -> Result<RedeemOutcome, StoreError>;
    fn cancel_code(&self, pairing_id: &str) -> Result<bool, StoreError>;
    fn code_status(&self, pairing_id: &str, now: i64) -> Result<Option<CodeStatus>, StoreError>;
    fn device_by_token_hash(&self, hash: &[u8]) -> Result<Option<DeviceRow>, StoreError>;
    fn touch(&self, device_id: &str, now: i64, expires_at: i64) -> Result<(), StoreError>;
    fn list_devices(&self) -> Result<Vec<DeviceRow>, StoreError>;
    fn revoke(&self, device_id: &str, now: i64) -> Result<bool, StoreError>;
    fn rename(&self, device_id: &str, name: &str) -> Result<bool, StoreError>;
    fn is_revoked(&self, device_id: &str) -> Result<bool, StoreError>;
    fn record_failure(&self, ip: &str, now: i64, window_ms: i64) -> Result<u32, StoreError>;
    fn clear_failures(&self, ip: &str) -> Result<(), StoreError>;
    fn lockout_until(&self, ip: &str) -> Result<Option<i64>, StoreError>;
    fn set_lockout(&self, ip: &str, until: i64) -> Result<(), StoreError>;
}

struct CodeMem {
    pairing_id: String,
    code_hash: Vec<u8>,
    #[allow(dead_code)]
    created_at: i64,
    expires_at: i64,
    redeemed_at: Option<i64>,
    cancelled: bool,
    device_id: Option<String>,
}

struct Mem {
    hub_id: String,
    pc_name: String,
    codes: Vec<CodeMem>,
    devices: Vec<DeviceRow>,
    failures: Vec<(String, i64)>,
    lockouts: Vec<(String, i64)>,
}

pub struct MemoryStore {
    inner: Mutex<Mem>,
}

impl MemoryStore {
    pub fn new(hub_id: String, pc_name: String) -> Self {
        Self {
            inner: Mutex::new(Mem {
                hub_id,
                pc_name,
                codes: Vec::new(),
                devices: Vec::new(),
                failures: Vec::new(),
                lockouts: Vec::new(),
            }),
        }
    }
}

fn hashes_eq(left: &[u8], right: &[u8]) -> bool {
    constant_time_eq::constant_time_eq(left, right)
}

impl Store for MemoryStore {
    fn hub_id(&self) -> String {
        self.inner.lock().expect("store").hub_id.clone()
    }

    fn pc_name(&self) -> String {
        self.inner.lock().expect("store").pc_name.clone()
    }

    fn set_pc_name(&self, name: &str) -> Result<(), StoreError> {
        self.inner.lock().expect("store").pc_name = name.to_owned();
        Ok(())
    }

    fn insert_code(&self, code: NewCode) -> Result<(), StoreError> {
        let mut mem = self.inner.lock().expect("store");
        if mem
            .codes
            .iter()
            .any(|row| hashes_eq(&row.code_hash, &code.code_hash))
        {
            return Err(StoreError::new("pairing code hash collision"));
        }
        mem.codes.push(CodeMem {
            pairing_id: code.pairing_id,
            code_hash: code.code_hash.to_vec(),
            created_at: code.created_at,
            expires_at: code.expires_at,
            redeemed_at: None,
            cancelled: false,
            device_id: None,
        });
        Ok(())
    }

    fn redeem(&self, args: RedeemArgs) -> Result<RedeemOutcome, StoreError> {
        let mut mem = self.inner.lock().expect("store");
        let Some(index) = mem
            .codes
            .iter()
            .position(|row| hashes_eq(&row.code_hash, &args.code_hash))
        else {
            return Ok(RedeemOutcome::Invalid);
        };
        if mem.codes[index].cancelled
            || mem.codes[index].redeemed_at.is_some()
            || mem.codes[index].expires_at <= args.now
        {
            return Ok(RedeemOutcome::Expired);
        }
        if mem
            .devices
            .iter()
            .any(|device| hashes_eq(&device.token_hash, &args.token_hash))
        {
            return Err(StoreError::new("device token hash collision"));
        }
        let pairing_id = mem.codes[index].pairing_id.clone();
        let replaced_index = find_device_to_replace(&mem.devices, &args);
        let (device_id, replaced) = if let Some(idx) = replaced_index {
            let device = &mut mem.devices[idx];
            device.token_hash = args.token_hash.to_vec();
            device.revoked_at = None;
            device.expires_at = args.token_expires_at;
            device.name = args.name.clone();
            device.platform = args.platform.clone();
            device.app_version = args.app_version.clone();
            if device.install_id.is_none() {
                device.install_id = args.install_id.clone();
            }
            device.last_seen_at = Some(args.now);
            device.pairing_id = Some(pairing_id.clone());
            (device.id.clone(), true)
        } else {
            mem.devices.push(DeviceRow {
                id: args.new_device_id.clone(),
                install_id: args.install_id.clone(),
                name: args.name.clone(),
                platform: args.platform.clone(),
                app_version: args.app_version.clone(),
                token_hash: args.token_hash.to_vec(),
                created_at: args.now,
                expires_at: args.token_expires_at,
                last_seen_at: Some(args.now),
                revoked_at: None,
                pairing_id: Some(pairing_id.clone()),
            });
            (args.new_device_id.clone(), false)
        };
        mem.codes[index].redeemed_at = Some(args.now);
        mem.codes[index].device_id = Some(device_id.clone());
        Ok(RedeemOutcome::Issued {
            pairing_id,
            device_id,
            device_name: args.name,
            replaced,
        })
    }

    fn cancel_code(&self, pairing_id: &str) -> Result<bool, StoreError> {
        let mut mem = self.inner.lock().expect("store");
        let Some(code) = mem
            .codes
            .iter_mut()
            .find(|row| row.pairing_id == pairing_id)
        else {
            return Ok(false);
        };
        if code.redeemed_at.is_some() {
            return Ok(false);
        }
        code.cancelled = true;
        Ok(true)
    }

    fn code_status(&self, pairing_id: &str, now: i64) -> Result<Option<CodeStatus>, StoreError> {
        let mem = self.inner.lock().expect("store");
        let Some(code) = mem.codes.iter().find(|row| row.pairing_id == pairing_id) else {
            return Ok(None);
        };
        if code.cancelled {
            return Ok(Some(CodeStatus::Cancelled));
        }
        if let Some(device_id) = &code.device_id {
            let name = mem
                .devices
                .iter()
                .find(|device| &device.id == device_id)
                .map(|device| device.name.clone())
                .unwrap_or_else(|| "Phone".into());
            return Ok(Some(CodeStatus::Redeemed {
                device_id: device_id.clone(),
                device_name: name,
            }));
        }
        if code.expires_at <= now {
            return Ok(Some(CodeStatus::Expired));
        }
        Ok(Some(CodeStatus::Pending {
            expires_at: code.expires_at,
        }))
    }

    fn device_by_token_hash(&self, hash: &[u8]) -> Result<Option<DeviceRow>, StoreError> {
        let mem = self.inner.lock().expect("store");
        Ok(mem
            .devices
            .iter()
            .find(|device| hashes_eq(&device.token_hash, hash))
            .cloned())
    }

    fn touch(&self, device_id: &str, now: i64, expires_at: i64) -> Result<(), StoreError> {
        let mut mem = self.inner.lock().expect("store");
        if let Some(device) = mem.devices.iter_mut().find(|device| device.id == device_id) {
            device.last_seen_at = Some(now);
            device.expires_at = expires_at;
        }
        Ok(())
    }

    fn list_devices(&self) -> Result<Vec<DeviceRow>, StoreError> {
        Ok(self.inner.lock().expect("store").devices.clone())
    }

    fn revoke(&self, device_id: &str, now: i64) -> Result<bool, StoreError> {
        let mut mem = self.inner.lock().expect("store");
        let Some(device) = mem.devices.iter_mut().find(|device| device.id == device_id) else {
            return Ok(false);
        };
        if device.revoked_at.is_none() {
            device.revoked_at = Some(now);
        }
        Ok(true)
    }

    fn rename(&self, device_id: &str, name: &str) -> Result<bool, StoreError> {
        let mut mem = self.inner.lock().expect("store");
        let Some(device) = mem.devices.iter_mut().find(|device| device.id == device_id) else {
            return Ok(false);
        };
        device.name = name.to_owned();
        Ok(true)
    }

    fn is_revoked(&self, device_id: &str) -> Result<bool, StoreError> {
        let mem = self.inner.lock().expect("store");
        Ok(mem
            .devices
            .iter()
            .find(|device| device.id == device_id)
            .map(|device| device.revoked_at.is_some())
            .unwrap_or(true))
    }

    fn record_failure(&self, ip: &str, now: i64, window_ms: i64) -> Result<u32, StoreError> {
        let mut mem = self.inner.lock().expect("store");
        let cutoff = now - window_ms;
        mem.failures
            .retain(|(seen, at)| seen != ip || *at >= cutoff);
        mem.failures.push((ip.to_owned(), now));
        let count = mem.failures.iter().filter(|(seen, _)| seen == ip).count();
        Ok(count as u32)
    }

    fn clear_failures(&self, ip: &str) -> Result<(), StoreError> {
        let mut mem = self.inner.lock().expect("store");
        mem.failures.retain(|(seen, _)| seen != ip);
        mem.lockouts.retain(|(seen, _)| seen != ip);
        Ok(())
    }

    fn lockout_until(&self, ip: &str) -> Result<Option<i64>, StoreError> {
        Ok(self
            .inner
            .lock()
            .expect("store")
            .lockouts
            .iter()
            .find(|(seen, _)| seen == ip)
            .map(|(_, until)| *until))
    }

    fn set_lockout(&self, ip: &str, until: i64) -> Result<(), StoreError> {
        let mut mem = self.inner.lock().expect("store");
        if let Some(row) = mem.lockouts.iter_mut().find(|(seen, _)| seen == ip) {
            row.1 = until;
        } else {
            mem.lockouts.push((ip.to_owned(), until));
        }
        Ok(())
    }
}

fn find_device_to_replace(devices: &[DeviceRow], args: &RedeemArgs) -> Option<usize> {
    if let Some(id) = &args.existing_device_id {
        if let Some(idx) = devices.iter().position(|device| &device.id == id) {
            return Some(idx);
        }
    }
    if let Some(install_id) = &args.install_id {
        return devices
            .iter()
            .position(|device| device.install_id.as_ref() == Some(install_id));
    }
    None
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS pairing_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    hub_id TEXT NOT NULL,
    pc_name TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pairing_codes (
    pairing_id TEXT PRIMARY KEY,
    code_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    redeemed_at INTEGER,
    cancelled INTEGER NOT NULL DEFAULT 0,
    device_id TEXT
);
CREATE TABLE IF NOT EXISTS pairing_devices (
    id TEXT PRIMARY KEY,
    install_id TEXT,
    name TEXT NOT NULL,
    platform TEXT,
    app_version TEXT,
    token_hash BLOB NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_seen_at INTEGER,
    revoked_at INTEGER,
    pairing_id TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pairing_devices_install
    ON pairing_devices(install_id) WHERE install_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS pairing_failures (
    ip TEXT NOT NULL,
    at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pairing_failures_ip ON pairing_failures(ip, at_ms);
CREATE TABLE IF NOT EXISTS pairing_lockouts (
    ip TEXT PRIMARY KEY,
    until_ms INTEGER NOT NULL
);
"#;

pub struct SqliteStore {
    conn: Mutex<Connection>,
}

impl SqliteStore {
    pub fn open(path: &Path, hub_id: String, pc_name: String) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(StoreError::new)?;
        }
        let conn = Connection::open(path).map_err(StoreError::new)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(StoreError::new)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;")
            .map_err(StoreError::new)?;
        conn.execute_batch(SCHEMA).map_err(StoreError::new)?;
        let existing: Option<String> = conn
            .query_row("SELECT hub_id FROM pairing_meta WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(StoreError::new)?;
        if existing.is_none() {
            conn.execute(
                "INSERT INTO pairing_meta (id, hub_id, pc_name) VALUES (1, ?1, ?2)",
                params![hub_id, pc_name],
            )
            .map_err(StoreError::new)?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

fn map_device(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRow> {
    Ok(DeviceRow {
        id: row.get(0)?,
        install_id: row.get(1)?,
        name: row.get(2)?,
        platform: row.get(3)?,
        app_version: row.get(4)?,
        token_hash: row.get(5)?,
        created_at: row.get(6)?,
        expires_at: row.get(7)?,
        last_seen_at: row.get(8)?,
        revoked_at: row.get(9)?,
        pairing_id: row.get(10)?,
    })
}

const DEVICE_COLS: &str = "id, install_id, name, platform, app_version, token_hash, created_at, expires_at, last_seen_at, revoked_at, pairing_id";

impl Store for SqliteStore {
    fn hub_id(&self) -> String {
        self.conn
            .lock()
            .expect("store")
            .query_row("SELECT hub_id FROM pairing_meta WHERE id = 1", [], |row| {
                row.get(0)
            })
            .unwrap_or_else(|_| String::new())
    }

    fn pc_name(&self) -> String {
        self.conn
            .lock()
            .expect("store")
            .query_row("SELECT pc_name FROM pairing_meta WHERE id = 1", [], |row| {
                row.get(0)
            })
            .unwrap_or_else(|_| String::new())
    }

    fn set_pc_name(&self, name: &str) -> Result<(), StoreError> {
        self.conn
            .lock()
            .expect("store")
            .execute(
                "UPDATE pairing_meta SET pc_name = ?1 WHERE id = 1",
                params![name],
            )
            .map_err(StoreError::new)?;
        Ok(())
    }

    fn insert_code(&self, code: NewCode) -> Result<(), StoreError> {
        self.conn
            .lock()
            .expect("store")
            .execute(
                "INSERT INTO pairing_codes (pairing_id, code_hash, created_at, expires_at, cancelled)
                 VALUES (?1, ?2, ?3, ?4, 0)",
                params![code.pairing_id, code.code_hash.to_vec(), code.created_at, code.expires_at],
            )
            .map_err(StoreError::new)?;
        Ok(())
    }

    fn redeem(&self, args: RedeemArgs) -> Result<RedeemOutcome, StoreError> {
        let mut conn = self.conn.lock().expect("store");
        let tx = conn.transaction().map_err(StoreError::new)?;
        let found = tx
            .query_row(
                "SELECT pairing_id, expires_at, redeemed_at, cancelled FROM pairing_codes WHERE code_hash = ?1",
                params![args.code_hash.to_vec()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<i64>>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(StoreError::new)?;
        let Some((pairing_id, expires_at, redeemed_at, cancelled)) = found else {
            return Ok(RedeemOutcome::Invalid);
        };
        if cancelled != 0 || redeemed_at.is_some() || expires_at <= args.now {
            return Ok(RedeemOutcome::Expired);
        }
        let replace_id = resolve_replace_id(&tx, &args)?;
        let (device_id, replaced) = if let Some(id) = replace_id {
            tx.execute(
                "UPDATE pairing_devices
                 SET token_hash = ?1, revoked_at = NULL, expires_at = ?2, name = ?3,
                     platform = ?4, app_version = ?5, last_seen_at = ?6, pairing_id = ?7,
                     install_id = COALESCE(install_id, ?8)
                 WHERE id = ?9",
                params![
                    args.token_hash.to_vec(),
                    args.token_expires_at,
                    args.name,
                    args.platform,
                    args.app_version,
                    args.now,
                    pairing_id,
                    args.install_id,
                    id,
                ],
            )
            .map_err(StoreError::new)?;
            (id, true)
        } else {
            tx.execute(
                "INSERT INTO pairing_devices
                 (id, install_id, name, platform, app_version, token_hash, created_at, expires_at, last_seen_at, pairing_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                params![
                    args.new_device_id,
                    args.install_id,
                    args.name,
                    args.platform,
                    args.app_version,
                    args.token_hash.to_vec(),
                    args.now,
                    args.token_expires_at,
                    args.now,
                    pairing_id,
                ],
            )
            .map_err(StoreError::new)?;
            (args.new_device_id.clone(), false)
        };
        tx.execute(
            "UPDATE pairing_codes SET redeemed_at = ?1, device_id = ?2 WHERE pairing_id = ?3",
            params![args.now, device_id, pairing_id],
        )
        .map_err(StoreError::new)?;
        tx.commit().map_err(StoreError::new)?;
        Ok(RedeemOutcome::Issued {
            pairing_id,
            device_id,
            device_name: args.name,
            replaced,
        })
    }

    fn cancel_code(&self, pairing_id: &str) -> Result<bool, StoreError> {
        let changed = self
            .conn
            .lock()
            .expect("store")
            .execute(
                "UPDATE pairing_codes SET cancelled = 1
                 WHERE pairing_id = ?1 AND redeemed_at IS NULL AND cancelled = 0",
                params![pairing_id],
            )
            .map_err(StoreError::new)?;
        Ok(changed > 0)
    }

    fn code_status(&self, pairing_id: &str, now: i64) -> Result<Option<CodeStatus>, StoreError> {
        let conn = self.conn.lock().expect("store");
        let row = conn
            .query_row(
                "SELECT cancelled, redeemed_at, expires_at, device_id FROM pairing_codes WHERE pairing_id = ?1",
                params![pairing_id],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .optional()
            .map_err(StoreError::new)?;
        let Some((cancelled, _redeemed, expires_at, device_id)) = row else {
            return Ok(None);
        };
        if cancelled != 0 {
            return Ok(Some(CodeStatus::Cancelled));
        }
        if let Some(device_id) = device_id {
            let name: String = conn
                .query_row(
                    "SELECT name FROM pairing_devices WHERE id = ?1",
                    params![device_id],
                    |row| row.get(0),
                )
                .optional()
                .map_err(StoreError::new)?
                .unwrap_or_else(|| "Phone".into());
            return Ok(Some(CodeStatus::Redeemed {
                device_id,
                device_name: name,
            }));
        }
        if expires_at <= now {
            return Ok(Some(CodeStatus::Expired));
        }
        Ok(Some(CodeStatus::Pending { expires_at }))
    }

    fn device_by_token_hash(&self, hash: &[u8]) -> Result<Option<DeviceRow>, StoreError> {
        self.conn
            .lock()
            .expect("store")
            .query_row(
                &format!("SELECT {DEVICE_COLS} FROM pairing_devices WHERE token_hash = ?1"),
                params![hash.to_vec()],
                map_device,
            )
            .optional()
            .map_err(StoreError::new)
    }

    fn touch(&self, device_id: &str, now: i64, expires_at: i64) -> Result<(), StoreError> {
        self.conn
            .lock()
            .expect("store")
            .execute(
                "UPDATE pairing_devices SET last_seen_at = ?1, expires_at = ?2 WHERE id = ?3",
                params![now, expires_at, device_id],
            )
            .map_err(StoreError::new)?;
        Ok(())
    }

    fn list_devices(&self) -> Result<Vec<DeviceRow>, StoreError> {
        let conn = self.conn.lock().expect("store");
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {DEVICE_COLS} FROM pairing_devices ORDER BY created_at"
            ))
            .map_err(StoreError::new)?;
        let rows = stmt
            .query_map([], map_device)
            .map_err(StoreError::new)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::new)?;
        Ok(rows)
    }

    fn revoke(&self, device_id: &str, now: i64) -> Result<bool, StoreError> {
        let conn = self.conn.lock().expect("store");
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM pairing_devices WHERE id = ?1",
                params![device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::new)?;
        if exists.is_none() {
            return Ok(false);
        }
        conn.execute(
            "UPDATE pairing_devices SET revoked_at = COALESCE(revoked_at, ?1) WHERE id = ?2",
            params![now, device_id],
        )
        .map_err(StoreError::new)?;
        Ok(true)
    }

    fn rename(&self, device_id: &str, name: &str) -> Result<bool, StoreError> {
        let changed = self
            .conn
            .lock()
            .expect("store")
            .execute(
                "UPDATE pairing_devices SET name = ?1 WHERE id = ?2",
                params![name, device_id],
            )
            .map_err(StoreError::new)?;
        Ok(changed > 0)
    }

    fn is_revoked(&self, device_id: &str) -> Result<bool, StoreError> {
        let revoked: Option<Option<i64>> = self
            .conn
            .lock()
            .expect("store")
            .query_row(
                "SELECT revoked_at FROM pairing_devices WHERE id = ?1",
                params![device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::new)?;
        Ok(match revoked {
            Some(Some(_)) => true,
            Some(None) => false,
            None => true,
        })
    }

    fn record_failure(&self, ip: &str, now: i64, window_ms: i64) -> Result<u32, StoreError> {
        let conn = self.conn.lock().expect("store");
        let cutoff = now - window_ms;
        conn.execute(
            "DELETE FROM pairing_failures WHERE ip = ?1 AND at_ms < ?2",
            params![ip, cutoff],
        )
        .map_err(StoreError::new)?;
        conn.execute(
            "INSERT INTO pairing_failures (ip, at_ms) VALUES (?1, ?2)",
            params![ip, now],
        )
        .map_err(StoreError::new)?;
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pairing_failures WHERE ip = ?1",
                params![ip],
                |row| row.get(0),
            )
            .map_err(StoreError::new)?;
        Ok(count as u32)
    }

    fn clear_failures(&self, ip: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().expect("store");
        conn.execute("DELETE FROM pairing_failures WHERE ip = ?1", params![ip])
            .map_err(StoreError::new)?;
        conn.execute("DELETE FROM pairing_lockouts WHERE ip = ?1", params![ip])
            .map_err(StoreError::new)?;
        Ok(())
    }

    fn lockout_until(&self, ip: &str) -> Result<Option<i64>, StoreError> {
        self.conn
            .lock()
            .expect("store")
            .query_row(
                "SELECT until_ms FROM pairing_lockouts WHERE ip = ?1",
                params![ip],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::new)
    }

    fn set_lockout(&self, ip: &str, until: i64) -> Result<(), StoreError> {
        self.conn
            .lock()
            .expect("store")
            .execute(
                "INSERT INTO pairing_lockouts (ip, until_ms) VALUES (?1, ?2)
                 ON CONFLICT(ip) DO UPDATE SET until_ms = excluded.until_ms",
                params![ip, until],
            )
            .map_err(StoreError::new)?;
        Ok(())
    }
}

fn resolve_replace_id(
    tx: &rusqlite::Transaction<'_>,
    args: &RedeemArgs,
) -> Result<Option<String>, StoreError> {
    if let Some(id) = &args.existing_device_id {
        let found: Option<String> = tx
            .query_row(
                "SELECT id FROM pairing_devices WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::new)?;
        if found.is_some() {
            return Ok(found);
        }
    }
    if let Some(install_id) = &args.install_id {
        return tx
            .query_row(
                "SELECT id FROM pairing_devices WHERE install_id = ?1",
                params![install_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(StoreError::new);
    }
    Ok(None)
}
