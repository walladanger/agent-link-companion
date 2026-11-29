use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::DepsError;

/// One process invocation. Windows-only programs are still representable on Linux
/// so plans and tests can inspect them without running them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRequest {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub current_dir: Option<PathBuf>,
    pub timeout: Duration,
}

impl CommandRequest {
    pub fn new(program: impl Into<String>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: Vec::new(),
            current_dir: None,
            timeout: Duration::from_secs(120),
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn current_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.current_dir = Some(dir.into());
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn display(&self) -> String {
        let mut parts = Vec::with_capacity(1 + self.args.len());
        parts.push(self.program.clone());
        parts.extend(self.args.iter().cloned());
        parts.join(" ")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn ok(stdout: impl Into<String>) -> Self {
        Self {
            status: 0,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn fail(status: i32, stdout: impl Into<String>, stderr: impl Into<String>) -> Self {
        Self {
            status,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    pub fn success(&self) -> bool {
        self.status == 0
    }

    pub fn combined(&self) -> String {
        match (self.stdout.is_empty(), self.stderr.is_empty()) {
            (true, true) => String::new(),
            (false, true) => self.stdout.clone(),
            (true, false) => self.stderr.clone(),
            (false, false) => format!("{}\n{}", self.stdout, self.stderr),
        }
    }
}

pub trait CommandRunner: Send {
    fn run(&self, command: &CommandRequest) -> Result<CommandOutput, DepsError>;
}

/// Runs a process and drains both pipes so a chatty installer cannot fill a buffer and stall.
pub struct StdCommandRunner;

impl CommandRunner for StdCommandRunner {
    fn run(&self, command: &CommandRequest) -> Result<CommandOutput, DepsError> {
        let mut child_cmd = Command::new(&command.program);
        child_cmd
            .args(&command.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in &command.env {
            child_cmd.env(key, value);
        }
        if let Some(dir) = &command.current_dir {
            child_cmd.current_dir(dir);
        }
        let mut child = child_cmd.spawn().map_err(|err| DepsError::Command {
            program: command.program.clone(),
            status: -1,
            message: err.to_string(),
        })?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let out_handle = thread::spawn(move || read_pipe(stdout));
        let err_handle = thread::spawn(move || read_pipe(stderr));
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() > command.timeout => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_handle.join();
                    let _ = err_handle.join();
                    return Err(DepsError::Timeout {
                        program: command.program.clone(),
                    });
                }
                Ok(None) => thread::sleep(Duration::from_millis(20)),
                Err(err) => {
                    return Err(DepsError::io(std::path::Path::new(&command.program), err));
                }
            }
        };
        let stdout = out_handle.join().unwrap_or_default();
        let stderr = err_handle.join().unwrap_or_default();
        Ok(CommandOutput {
            status: status.code().unwrap_or(-1),
            stdout,
            stderr,
        })
    }
}

fn read_pipe(pipe: Option<impl std::io::Read>) -> String {
    let mut buf = Vec::new();
    if let Some(mut pipe) = pipe {
        let _ = std::io::Read::read_to_end(&mut pipe, &mut buf);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// A running child whose output is consumed as lines. Used for Tailscale login and quick tunnels.
pub trait ChildProcess: Send {
    fn try_line(&mut self) -> Result<Option<String>, DepsError>;
    fn running(&mut self) -> bool;
    fn kill(&mut self) -> Result<(), DepsError>;
}

pub trait ProcessSpawner: Send {
    fn spawn(&self, command: &CommandRequest) -> Result<Box<dyn ChildProcess>, DepsError>;
}

pub struct StdProcessSpawner;

impl ProcessSpawner for StdProcessSpawner {
    fn spawn(&self, command: &CommandRequest) -> Result<Box<dyn ChildProcess>, DepsError> {
        let mut child_cmd = Command::new(&command.program);
        child_cmd
            .args(&command.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in &command.env {
            child_cmd.env(key, value);
        }
        if let Some(dir) = &command.current_dir {
            child_cmd.current_dir(dir);
        }
        let mut child = child_cmd.spawn().map_err(|err| DepsError::Command {
            program: command.program.clone(),
            status: -1,
            message: err.to_string(),
        })?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let (tx, rx) = mpsc::channel();
        if let Some(pipe) = stdout {
            let tx = tx.clone();
            thread::spawn(move || push_lines(BufReader::new(pipe), &tx));
        }
        if let Some(pipe) = stderr {
            thread::spawn(move || push_lines(BufReader::new(pipe), &tx));
        }
        Ok(Box::new(StdChild { child, rx }))
    }
}

fn push_lines<R: std::io::Read>(mut pipe: BufReader<R>, tx: &mpsc::Sender<String>) {
    loop {
        let mut line = String::new();
        match pipe.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                if tx.send(line).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

struct StdChild {
    child: std::process::Child,
    rx: Receiver<String>,
}

impl ChildProcess for StdChild {
    fn try_line(&mut self) -> Result<Option<String>, DepsError> {
        match self.rx.try_recv() {
            Ok(line) => Ok(Some(line)),
            Err(TryRecvError::Empty | TryRecvError::Disconnected) => Ok(None),
        }
    }

    fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn kill(&mut self) -> Result<(), DepsError> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        Ok(())
    }
}
