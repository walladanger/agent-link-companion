use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::sync::Arc;

use tokio::process::Command;

use crate::error::SupervisorError;
use crate::kill::{adopt, KillHandle};

pub struct Spawned {
    pub child: tokio::process::Child,
    pub stdin: tokio::process::ChildStdin,
    pub stdout: tokio::process::ChildStdout,
    pub stderr: tokio::process::ChildStderr,
    pub kill: Arc<KillHandle>,
}

pub async fn spawn_child(
    program: &OsStr,
    args: &[impl AsRef<OsStr>],
    cwd: &Path,
    env: &BTreeMap<String, String>,
) -> Result<Spawned, SupervisorError> {
    let mut command = Command::new(program);
    command
        .args(args.iter().map(AsRef::as_ref))
        .current_dir(cwd)
        .envs(env)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(false);
    hide_window_and_group(&mut command);
    let mut child = command.spawn().map_err(|err| {
        SupervisorError::Spawn(format!(
            "could not start {}: {err}",
            program.to_string_lossy()
        ))
    })?;
    let pid = child.id().unwrap_or(0);
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| SupervisorError::Spawn("stdin was not piped".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SupervisorError::Spawn("stdout was not piped".into()))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| SupervisorError::Spawn("stderr was not piped".into()))?;
    let kill = match adopt(pid) {
        Ok(kill) => kill,
        Err(err) => {
            let _ = child.kill().await;
            return Err(SupervisorError::Spawn(format!(
                "could not attach the process tree for pid {pid}: {err}"
            )));
        }
    };
    Ok(Spawned {
        child,
        stdin,
        stdout,
        stderr,
        kill,
    })
}

fn hide_window_and_group(command: &mut Command) {
    #[cfg(windows)]
    {
        command.creation_flags(crate::CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    unsafe {
        command.pre_exec(crate::kill::prepare_process_group);
    }
}
