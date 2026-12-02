//! Environment the detector reads. Tests use [`MapEnvironment`]; a real PC uses
//! [`SystemEnvironment`]. Version probes time out after 5 seconds and, on
//! Windows, are started with `CREATE_NO_WINDOW`.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use thiserror::Error;

pub const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
pub const BOT_CONSOLE_SCRIPT: &str = r"C:\Tools\BotConsole\BotConsole.ps1";

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("command timed out after {0:?}")]
    Timeout(Duration),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("command failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

pub trait Environment: Send + Sync {
    fn home_dir(&self) -> PathBuf;
    fn local_app_data(&self) -> PathBuf;
    fn roaming_app_data(&self) -> PathBuf;
    fn which(&self, name: &str) -> Option<PathBuf>;
    fn output(&self, program: &Path, args: &[String]) -> Result<ProbeOutput, ProbeError>;
    fn is_file(&self, path: &Path) -> bool;
    fn is_dir(&self, path: &Path) -> bool;
    /// `D:\DEBUGGING LOGS` exists.
    fn debugging_logs_drive_ready(&self) -> bool;
    fn bot_console_script(&self) -> Option<PathBuf>;
}

#[derive(Debug, Clone)]
pub struct MapEnvironment {
    pub home: PathBuf,
    pub local_app_data: PathBuf,
    pub roaming_app_data: PathBuf,
    pub commands: HashMap<String, PathBuf>,
    pub outputs: HashMap<String, ProbeOutput>,
    pub files: HashSet<PathBuf>,
    pub dirs: HashSet<PathBuf>,
    pub debugging_logs_ready: bool,
    pub bot_console: Option<PathBuf>,
}

impl Default for MapEnvironment {
    fn default() -> Self {
        Self {
            home: PathBuf::from("/home/user"),
            local_app_data: PathBuf::from("/home/user/AppData/Local"),
            roaming_app_data: PathBuf::from("/home/user/AppData/Roaming"),
            commands: HashMap::new(),
            outputs: HashMap::new(),
            files: HashSet::new(),
            dirs: HashSet::new(),
            debugging_logs_ready: false,
            bot_console: None,
        }
    }
}

impl MapEnvironment {
    pub fn output_key(program: &Path, args: &[String]) -> String {
        let mut key = program.to_string_lossy().into_owned();
        for arg in args {
            key.push('\0');
            key.push_str(arg);
        }
        key
    }
}

impl Environment for MapEnvironment {
    fn home_dir(&self) -> PathBuf {
        self.home.clone()
    }
    fn local_app_data(&self) -> PathBuf {
        self.local_app_data.clone()
    }
    fn roaming_app_data(&self) -> PathBuf {
        self.roaming_app_data.clone()
    }
    fn which(&self, name: &str) -> Option<PathBuf> {
        self.commands.get(name).cloned()
    }
    fn output(&self, program: &Path, args: &[String]) -> Result<ProbeOutput, ProbeError> {
        self.outputs
            .get(&Self::output_key(program, args))
            .cloned()
            .ok_or_else(|| {
                ProbeError::Failed(format!("no canned output for {}", program.display()))
            })
    }
    fn is_file(&self, path: &Path) -> bool {
        self.files.contains(path)
    }
    fn is_dir(&self, path: &Path) -> bool {
        self.dirs.contains(path)
    }
    fn debugging_logs_drive_ready(&self) -> bool {
        self.debugging_logs_ready
    }
    fn bot_console_script(&self) -> Option<PathBuf> {
        self.bot_console.clone()
    }
}

#[derive(Debug, Default)]
pub struct SystemEnvironment;

impl Environment for SystemEnvironment {
    fn home_dir(&self) -> PathBuf {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }

    fn local_app_data(&self) -> PathBuf {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.home_dir().join(".local").join("share"))
    }

    fn roaming_app_data(&self) -> PathBuf {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| self.home_dir().join(".config"))
    }

    fn which(&self, name: &str) -> Option<PathBuf> {
        which_on_path(name)
    }

    fn output(&self, program: &Path, args: &[String]) -> Result<ProbeOutput, ProbeError> {
        run_with_timeout(program, args, VERSION_TIMEOUT)
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn debugging_logs_drive_ready(&self) -> bool {
        Path::new(r"D:\DEBUGGING LOGS").is_dir()
    }

    fn bot_console_script(&self) -> Option<PathBuf> {
        let path = PathBuf::from(BOT_CONSOLE_SCRIPT);
        if path.is_file() {
            Some(path)
        } else {
            None
        }
    }
}

pub fn which_on_path(name: &str) -> Option<PathBuf> {
    let finder = if cfg!(windows) { "where.exe" } else { "which" };
    let out = Command::new(finder)
        .arg(name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| !l.trim().is_empty())?;
    let path = PathBuf::from(line.trim());
    if path.as_os_str().is_empty() {
        None
    } else {
        Some(path)
    }
}

fn run_with_timeout(
    program: &Path,
    args: &[String],
    timeout: Duration,
) -> Result<ProbeOutput, ProbeError> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_no_window(&mut cmd);
    let mut child = cmd.spawn()?;
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let reader = thread::spawn(move || {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let _ = stdout.read_to_end(&mut out);
        let _ = stderr.read_to_end(&mut err);
        (out, err)
    });
    let start = std::time::Instant::now();
    loop {
        if start.elapsed() > timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ProbeError::Timeout(timeout));
        }
        if let Some(status) = child.try_wait()? {
            let (out, err) = reader.join().unwrap_or_default();
            return Ok(ProbeOutput {
                exit_code: status.code(),
                stdout: String::from_utf8_lossy(&out).into_owned(),
                stderr: String::from_utf8_lossy(&err).into_owned(),
            });
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// `CREATE_NO_WINDOW` (0x08000000) on Windows so a version probe does not flash a console.
pub fn no_window_flag() -> u32 {
    if cfg!(windows) {
        0x0800_0000
    } else {
        0
    }
}

fn apply_no_window(cmd: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(no_window_flag());
    }
    let _ = cmd;
}
