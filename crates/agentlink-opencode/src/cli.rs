use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;

use crate::error::OpenCodeError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Runs the OpenCode CLI. Production uses [`ProcessCli`]. Tests use [`ScriptedCli`].
#[async_trait]
pub trait OpenCodeCli: Send + Sync {
    async fn run(&self, args: &[&str], timeout: Duration) -> Result<CommandOutput, OpenCodeError>;
}

pub struct ProcessCli {
    program: PathBuf,
}

impl ProcessCli {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }

    pub fn program(&self) -> &Path {
        &self.program
    }
}

#[async_trait]
impl OpenCodeCli for ProcessCli {
    async fn run(&self, args: &[&str], limit: Duration) -> Result<CommandOutput, OpenCodeError> {
        let mut command = tokio::process::Command::new(&self.program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        hide_console(&mut command);
        let child = command.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                OpenCodeError::NotInstalled
            } else {
                OpenCodeError::Command(err.to_string())
            }
        })?;
        match tokio::time::timeout(limit, child.wait_with_output()).await {
            Err(_) => Err(OpenCodeError::Command(format!(
                "opencode {} timed out",
                args.first().copied().unwrap_or("command")
            ))),
            Ok(Err(err)) => Err(OpenCodeError::Command(err.to_string())),
            Ok(Ok(output)) => Ok(CommandOutput {
                status: output.status.code().unwrap_or(-1),
                stdout: truncate_lossy(&output.stdout),
                stderr: truncate_lossy(&output.stderr),
            }),
        }
    }
}

fn truncate_lossy(bytes: &[u8]) -> String {
    const MAX: usize = 256 * 1024;
    let slice = if bytes.len() > MAX {
        &bytes[..MAX]
    } else {
        bytes
    };
    String::from_utf8_lossy(slice).into_owned()
}

/// No window. The one-time code stays in the captured pipe.
fn hide_console(command: &mut tokio::process::Command) {
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW
        command.creation_flags(0x0800_0000);
    }
    #[cfg(not(windows))]
    {
        let _ = command;
    }
}

type ScriptHandler = dyn Fn(&[String]) -> CommandOutput + Send + Sync;

/// Records every invocation and answers from a closure.
pub struct ScriptedCli {
    handler: Arc<ScriptHandler>,
    calls: Arc<Mutex<Vec<Vec<String>>>>,
}

impl ScriptedCli {
    pub fn new<F>(handler: F) -> Self
    where
        F: Fn(&[String]) -> CommandOutput + Send + Sync + 'static,
    {
        Self {
            handler: Arc::new(handler),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().expect("cli calls").clone()
    }

    pub fn calls_handle(&self) -> Arc<Mutex<Vec<Vec<String>>>> {
        self.calls.clone()
    }
}

#[async_trait]
impl OpenCodeCli for ScriptedCli {
    async fn run(&self, args: &[&str], _timeout: Duration) -> Result<CommandOutput, OpenCodeError> {
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_owned()).collect();
        self.calls.lock().expect("cli calls").push(owned.clone());
        Ok((self.handler)(&owned))
    }
}
