//! Run a version command with a timeout and no console window.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::redact::redact;
use crate::CREATE_NO_WINDOW;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionOutput {
    pub version: Option<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
}

pub(crate) fn capture_version(program: &Path, args: &[String], timeout: Duration) -> VersionOutput {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_console(&mut command);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(err) => {
            tracing::info!(
                program = %program.display(),
                error = %err,
                "version command could not start"
            );
            return VersionOutput {
                version: None,
                exit_code: None,
                timed_out: false,
            };
        }
    };
    let stdout = child
        .stdout
        .take()
        .map(|pipe| thread::spawn(move || read_pipe(pipe)));
    let stderr = child
        .stderr
        .take()
        .map(|pipe| thread::spawn(move || read_pipe(pipe)));
    let started = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let out = join_pipe(stdout);
                let err = join_pipe(stderr);
                let text = if out.trim().is_empty() { err } else { out };
                return VersionOutput {
                    version: first_line(&text),
                    exit_code: status.code(),
                    timed_out: false,
                };
            }
            Ok(None) if started.elapsed() >= timeout => {
                tracing::info!(
                    program = %program.display(),
                    timeout_ms = timeout.as_millis() as u64,
                    "version command timed out"
                );
                let _ = child.kill();
                let _ = child.wait();
                let _ = join_pipe(stdout);
                let _ = join_pipe(stderr);
                return VersionOutput {
                    version: None,
                    exit_code: None,
                    timed_out: true,
                };
            }
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(err) => {
                tracing::info!(error = %err, "version command wait failed");
                let _ = child.kill();
                return VersionOutput {
                    version: None,
                    exit_code: None,
                    timed_out: false,
                };
            }
        }
    }
}

fn join_pipe(handle: Option<thread::JoinHandle<String>>) -> String {
    handle
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default()
}

fn first_line(text: &str) -> Option<String> {
    let line = text.lines().find(|line| !line.trim().is_empty())?;
    let redacted = redact(line.trim());
    let clipped: String = redacted.chars().take(200).collect();
    if clipped.is_empty() {
        None
    } else {
        Some(clipped)
    }
}

fn read_pipe(mut pipe: impl Read) -> String {
    let mut buf = String::new();
    let _ = pipe.read_to_string(&mut buf);
    buf
}

fn hide_console(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(version_probe_creation_flags());
    }
    #[cfg(not(windows))]
    {
        let _ = (command, version_probe_creation_flags());
    }
}

/// Flags applied to a version probe. A console must not flash.
pub fn version_probe_creation_flags() -> u32 {
    CREATE_NO_WINDOW
}

#[cfg(test)]
mod tests {
    use super::version_probe_creation_flags;

    #[test]
    fn version_probe_does_not_create_a_window() {
        assert_eq!(version_probe_creation_flags(), 0x0800_0000);
    }
}
