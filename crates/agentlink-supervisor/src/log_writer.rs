use std::path::PathBuf;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::ChildStderr;

use agentlink_agents::redact;

pub fn spawn_stderr_log(
    stderr: ChildStderr,
    path: PathBuf,
    header: String,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Err(err) = copy_stderr(stderr, &path, &header).await {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "runtime stderr log stopped"
            );
        }
    })
}

async fn copy_stderr(stderr: ChildStderr, path: &PathBuf, header: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut file = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    let len = file.metadata().await?.len();
    if len == 0 {
        file.write_all(header.as_bytes()).await?;
    } else {
        file.write_all(b"\n--- restart ---\n").await?;
    }
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).await?;
        if read == 0 {
            break;
        }
        if line.len() > 64 * 1024 {
            line.truncate(64 * 1024);
            line.push('\n');
        }
        let redacted = redact(&line);
        file.write_all(redacted.as_bytes()).await?;
        file.flush().await?;
    }
    Ok(())
}

pub fn log_path(log_dir: &std::path::Path, agent_id: &str, runtime_id: &str) -> PathBuf {
    log_dir.join("runtimes").join(format!(
        "{}-{}.log",
        sanitize(agent_id),
        sanitize(runtime_id)
    ))
}

fn sanitize(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "runtime".to_string()
    } else {
        cleaned
    }
}
