use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::DepsError;

pub trait Fs: Send {
    fn exists(&self, path: &Path) -> bool;
    fn read(&self, path: &Path) -> Result<Vec<u8>, DepsError>;
    fn write(&self, path: &Path, data: &[u8]) -> Result<(), DepsError>;
    fn create_dir_all(&self, path: &Path) -> Result<(), DepsError>;
    fn remove_file(&self, path: &Path) -> Result<(), DepsError>;
    fn copy(&self, from: &Path, to: &Path) -> Result<(), DepsError>;
    fn list(&self, path: &Path) -> Result<Vec<PathBuf>, DepsError>;

    fn read_string(&self, path: &Path) -> Result<String, DepsError> {
        let bytes = self.read(path)?;
        String::from_utf8(bytes).map_err(|err| DepsError::io(path, err))
    }

    fn write_string(&self, path: &Path, data: &str) -> Result<(), DepsError> {
        self.write(path, data.as_bytes())
    }
}

pub struct StdFs;

impl Fs for StdFs {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>, DepsError> {
        std::fs::read(path).map_err(|err| DepsError::io(path, err))
    }

    fn write(&self, path: &Path, data: &[u8]) -> Result<(), DepsError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| DepsError::io(parent, err))?;
        }
        std::fs::write(path, data).map_err(|err| DepsError::io(path, err))
    }

    fn create_dir_all(&self, path: &Path) -> Result<(), DepsError> {
        std::fs::create_dir_all(path).map_err(|err| DepsError::io(path, err))
    }

    fn remove_file(&self, path: &Path) -> Result<(), DepsError> {
        std::fs::remove_file(path).map_err(|err| DepsError::io(path, err))
    }

    fn copy(&self, from: &Path, to: &Path) -> Result<(), DepsError> {
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(|err| DepsError::io(parent, err))?;
        }
        std::fs::copy(from, to).map_err(|err| DepsError::io(to, err))?;
        Ok(())
    }

    fn list(&self, path: &Path) -> Result<Vec<PathBuf>, DepsError> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(path).map_err(|err| DepsError::io(path, err))? {
            let entry = entry.map_err(|err| DepsError::io(path, err))?;
            names.push(entry.path());
        }
        names.sort();
        Ok(names)
    }
}

#[derive(Default)]
struct MemoryInner {
    files: BTreeMap<PathBuf, Vec<u8>>,
    dirs: BTreeSet<PathBuf>,
}

/// In-memory filesystem for tests and for the hub's dry runs.
#[derive(Default)]
pub struct MemoryFs {
    inner: Mutex<MemoryInner>,
}

impl MemoryFs {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, path: impl AsRef<Path>, data: impl AsRef<[u8]>) {
        let path = path.as_ref().to_path_buf();
        let mut guard = self.lock();
        if let Some(parent) = path.parent() {
            add_dirs(&mut guard.dirs, parent);
        }
        guard.files.insert(path, data.as_ref().to_vec());
    }

    pub fn bytes(&self, path: &Path) -> Option<Vec<u8>> {
        self.lock().files.get(path).cloned()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryInner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }
}

fn add_dirs(dirs: &mut BTreeSet<PathBuf>, path: &Path) {
    let mut acc = PathBuf::new();
    for component in path.components() {
        acc.push(component);
        dirs.insert(acc.clone());
    }
}

impl Fs for MemoryFs {
    fn exists(&self, path: &Path) -> bool {
        let guard = self.lock();
        if guard.files.contains_key(path) || guard.dirs.contains(path) {
            return true;
        }
        guard.files.keys().any(|p| p.starts_with(path))
            || guard.dirs.iter().any(|p| p.starts_with(path))
    }

    fn read(&self, path: &Path) -> Result<Vec<u8>, DepsError> {
        self.lock()
            .files
            .get(path)
            .cloned()
            .ok_or_else(|| DepsError::io(path, "not found"))
    }

    fn write(&self, path: &Path, data: &[u8]) -> Result<(), DepsError> {
        let mut guard = self.lock();
        if let Some(parent) = path.parent() {
            add_dirs(&mut guard.dirs, parent);
        }
        guard.files.insert(path.to_path_buf(), data.to_vec());
        Ok(())
    }

    fn create_dir_all(&self, path: &Path) -> Result<(), DepsError> {
        let mut guard = self.lock();
        add_dirs(&mut guard.dirs, path);
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> Result<(), DepsError> {
        if self.lock().files.remove(path).is_some() {
            Ok(())
        } else {
            Err(DepsError::io(path, "not found"))
        }
    }

    fn copy(&self, from: &Path, to: &Path) -> Result<(), DepsError> {
        let data = self.read(from)?;
        self.write(to, &data)
    }

    fn list(&self, path: &Path) -> Result<Vec<PathBuf>, DepsError> {
        if !self.exists(path) {
            return Err(DepsError::io(path, "not found"));
        }
        let guard = self.lock();
        let mut kids = BTreeSet::new();
        for key in guard.files.keys().chain(guard.dirs.iter()) {
            if let Ok(rel) = key.strip_prefix(path) {
                if let Some(first) = rel.components().next() {
                    kids.insert(path.join(first));
                }
            }
        }
        Ok(kids.into_iter().collect())
    }
}

/// UTC timestamp with no extra time crate. Backup folder names and ledger stamps use it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtcStamp {
    pub year: i32,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub min: u8,
    pub sec: u8,
}

impl UtcStamp {
    pub fn format_compact(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}_{:02}{:02}{:02}",
            self.year, self.month, self.day, self.hour, self.min, self.sec
        )
    }

    pub fn format_rfc3339(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.min, self.sec
        )
    }

    pub fn to_unix(&self) -> i64 {
        let days = days_from_civil(self.year, self.month as i32, self.day as i32);
        let secs = days * 86_400
            + i64::from(self.hour) * 3600
            + i64::from(self.min) * 60
            + i64::from(self.sec);
        secs
    }

    pub fn parse_rfc3339(text: &str) -> Option<Self> {
        let text = text.trim().trim_matches('"');
        let text = text.split('.').next().unwrap_or(text);
        let text = text.trim_end_matches('Z');
        let (date, time) = text.split_once('T')?;
        let mut date_parts = date.split('-');
        let year: i32 = date_parts.next()?.parse().ok()?;
        let month: u8 = date_parts.next()?.parse().ok()?;
        let day: u8 = date_parts.next()?.parse().ok()?;
        let mut time_parts = time.split(':');
        let hour: u8 = time_parts.next()?.parse().ok()?;
        let min: u8 = time_parts.next()?.parse().ok()?;
        let sec: u8 = time_parts.next().unwrap_or("0").parse().ok()?;
        Some(Self {
            year,
            month,
            day,
            hour,
            min,
            sec,
        })
    }
}

pub trait Clock: Send {
    fn now_utc(&self) -> UtcStamp;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc(&self) -> UtcStamp {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        unix_to_stamp(secs)
    }
}

#[derive(Debug)]
pub struct FixedClock {
    stamp: Mutex<UtcStamp>,
}

impl FixedClock {
    pub fn new(stamp: UtcStamp) -> Self {
        Self {
            stamp: Mutex::new(stamp),
        }
    }
}

impl Clock for FixedClock {
    fn now_utc(&self) -> UtcStamp {
        *self.stamp.lock().unwrap_or_else(|err| err.into_inner())
    }
}

pub fn unix_to_stamp(secs: i64) -> UtcStamp {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    UtcStamp {
        year,
        month: month as u8,
        day: day as u8,
        hour: (rem / 3600) as u8,
        min: ((rem % 3600) / 60) as u8,
        sec: (rem % 60) as u8,
    }
}

fn days_from_civil(year: i32, month: i32, day: i32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy as u64;
    era as i64 * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(days: i64) -> (i32, i32, i32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i32 + era as i32 * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as i32, d as i32)
}

/// Paths the companion reads. Tests inject them; production fills them from the environment.
#[derive(Debug, Clone)]
pub struct HostPaths {
    pub user_profile: PathBuf,
    pub local_app_data: PathBuf,
    pub app_data: PathBuf,
    pub debug_logs_root: PathBuf,
    pub botconsole_script: PathBuf,
    pub system_profile: PathBuf,
}

impl HostPaths {
    pub fn from_env() -> Self {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let local = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local").join("share"));
        let roaming = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"));
        let debug = std::env::var_os("AGENTLINK_DEBUG_LOGS_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"D:\DEBUGGING LOGS"));
        Self {
            user_profile: home,
            local_app_data: local,
            app_data: roaming,
            debug_logs_root: debug,
            botconsole_script: PathBuf::from(r"C:\Tools\BotConsole\BotConsole.ps1"),
            system_profile: PathBuf::from(r"C:\Windows\System32\config\systemprofile"),
        }
    }

    pub fn cloudflared_dir(&self) -> PathBuf {
        self.user_profile.join(".cloudflared")
    }

    pub fn user_config_yml(&self) -> PathBuf {
        self.cloudflared_dir().join("config.yml")
    }

    pub fn cert_pem(&self) -> PathBuf {
        self.cloudflared_dir().join("cert.pem")
    }

    pub fn system_cloudflared_dir(&self) -> PathBuf {
        self.system_profile.join(".cloudflared")
    }

    pub fn agentlink_dir(&self) -> PathBuf {
        self.local_app_data.join("AgentLink")
    }

    pub fn ledger_path(&self) -> PathBuf {
        self.agentlink_dir().join("installed-by-companion.json")
    }

    pub fn bin_dir(&self) -> PathBuf {
        self.agentlink_dir().join("bin")
    }

    pub fn quick_tunnel_dir(&self) -> PathBuf {
        self.agentlink_dir().join("quick-tunnel")
    }

    pub fn separate_tunnel_dir(&self) -> PathBuf {
        self.agentlink_dir().join("cloudflared")
    }

    pub fn wizard_state_path(&self) -> PathBuf {
        self.agentlink_dir().join("reachability-wizard.json")
    }

    pub fn reach_state_path(&self) -> PathBuf {
        self.agentlink_dir().join("reachability-state.json")
    }
}

pub trait UrlOpener: Send {
    fn open(&self, url: &str) -> Result<(), DepsError>;
}

pub struct OsUrlOpener;

impl UrlOpener for OsUrlOpener {
    fn open(&self, url: &str) -> Result<(), DepsError> {
        let request = if cfg!(windows) {
            CommandRequest::new("cmd").args(["/c", "start", "", url])
        } else {
            CommandRequest::new("xdg-open").args([url])
        };
        crate::runner::StdCommandRunner.run(&request)?;
        Ok(())
    }
}

use crate::runner::{CommandRequest, CommandRunner};

pub trait Downloader: Send {
    fn get(&self, url: &str) -> Result<Vec<u8>, DepsError>;
}

#[cfg(feature = "network")]
pub struct UreqDownloader;

#[cfg(feature = "network")]
impl Downloader for UreqDownloader {
    fn get(&self, url: &str) -> Result<Vec<u8>, DepsError> {
        let response = ureq::get(url)
            .timeout(std::time::Duration::from_secs(120))
            .call()
            .map_err(|err| DepsError::message(format!("download {url}: {err}")))?;
        let mut buf = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut buf)
            .map_err(|err| DepsError::message(err.to_string()))?;
        Ok(buf)
    }
}

pub trait HttpGet: Send {
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, DepsError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

impl HttpResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

#[cfg(feature = "network")]
pub struct UreqHttp;

#[cfg(feature = "network")]
impl HttpGet for UreqHttp {
    fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, DepsError> {
        let mut req = ureq::get(url);
        for (key, value) in headers {
            req = req.set(key, value);
        }
        match req.timeout(std::time::Duration::from_secs(20)).call() {
            Ok(response) => {
                let status = response.status();
                let headers = response
                    .headers_names()
                    .into_iter()
                    .filter_map(|name| {
                        response
                            .header(&name)
                            .map(|value| (name, value.to_string()))
                    })
                    .collect();
                let mut body = Vec::new();
                response
                    .into_reader()
                    .read_to_end(&mut body)
                    .map_err(|err| DepsError::message(err.to_string()))?;
                Ok(HttpResponse {
                    status,
                    body,
                    headers,
                })
            }
            Err(ureq::Error::Status(status, response)) => {
                let mut body = Vec::new();
                let _ = response.into_reader().read_to_end(&mut body);
                Ok(HttpResponse {
                    status,
                    body,
                    headers: Vec::new(),
                })
            }
            Err(err) => Err(DepsError::message(err.to_string())),
        }
    }
}

pub trait Sleeper: Send {
    fn sleep(&self, duration: std::time::Duration);
}

pub struct ThreadSleeper;

impl Sleeper for ThreadSleeper {
    fn sleep(&self, duration: std::time::Duration) {
        std::thread::sleep(duration);
    }
}

pub struct NoopSleeper;

impl Sleeper for NoopSleeper {
    fn sleep(&self, _duration: std::time::Duration) {}
}
