use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch. Injected so tests can expire codes without sleeping.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> i64;
}

#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

/// Test clock. Share one `Arc` with the service and with the test.
#[derive(Debug)]
pub struct ManualClock {
    ms: Mutex<i64>,
}

impl ManualClock {
    pub fn new(ms: i64) -> Self {
        Self { ms: Mutex::new(ms) }
    }

    pub fn advance(&self, by: Duration) {
        let mut ms = self.ms.lock().expect("clock lock");
        *ms += by.as_millis() as i64;
    }

    pub fn set(&self, ms: i64) {
        *self.ms.lock().expect("clock lock") = ms;
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> i64 {
        *self.ms.lock().expect("clock lock")
    }
}

pub fn format_rfc3339(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_owned())
}
