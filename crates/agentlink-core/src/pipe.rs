//! Admin transport. One JSON-RPC message per line.
//!
//! Windows: `\\.\pipe\agentlink-hub-<SID>` with an ACL for that user.
//! Other systems: a Unix socket mode `0600`, same frames, for tests and a
//! future non-Windows tray.

use std::io;
use std::sync::Arc;

use agentlink_protocol::{
    decode_request, error_line, DecodedLine, IpcRequest, JsonRpcError, TrayCall, MAX_IPC_LINE_BYTES,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch};

use crate::admin::{respond, subscribe_result, AdminApi};
use crate::endpoint::AdminEndpoint;
use crate::error::Error;

pub async fn serve_admin(
    endpoint: AdminEndpoint,
    api: Arc<AdminApi>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), Error> {
    #[cfg(unix)]
    {
        serve_unix(endpoint, api, shutdown).await
    }
    #[cfg(windows)]
    {
        serve_windows(endpoint, api, shutdown).await
    }
}

#[cfg(unix)]
async fn serve_unix(
    endpoint: AdminEndpoint,
    api: Arc<AdminApi>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Error> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let path = endpoint.unix_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    if path.exists() {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    tracing::info!(endpoint = endpoint.display_name(), "admin socket listening");
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                spawn_client(stream, Arc::clone(&api), shutdown.clone());
            }
        }
    }
    let _ = fs::remove_file(path);
    Ok(())
}

#[cfg(windows)]
async fn serve_windows(
    endpoint: AdminEndpoint,
    api: Arc<AdminApi>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Error> {
    let name = endpoint.pipe_name().to_string();
    let mut server = create_server(&name, true)?;
    tracing::info!(endpoint = endpoint.display_name(), "admin pipe listening");
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            connected = server.connect() => {
                connected?;
                let client = server;
                server = create_server(&name, false)?;
                spawn_client(client, Arc::clone(&api), shutdown.clone());
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
fn create_server(
    name: &str,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, Error> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut security = crate::win_identity::user_only_security()?;
    let server = unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .access_inbound(true)
            .create_with_security_attributes_raw(name, security.as_mut_ptr())
    }
    .map_err(Error::Io)?;
    security.free();
    Ok(server)
}

fn spawn_client<S>(stream: S, api: Arc<AdminApi>, shutdown: watch::Receiver<bool>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        if let Err(err) = handle_client(stream, api, shutdown).await {
            tracing::debug!(error = %err, "admin client closed");
        }
    });
}

async fn handle_client<S>(
    stream: S,
    api: Arc<AdminApi>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let (tx, mut rx) = mpsc::channel::<io::Result<String>>(16);
    let reader_task = tokio::spawn(async move {
        let mut reader = BufReader::new(reader);
        loop {
            let mut buf = Vec::new();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) => break,
                Ok(_) => {
                    if buf.len() > MAX_IPC_LINE_BYTES {
                        let _ = tx
                            .send(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "admin line too long",
                            )))
                            .await;
                        break;
                    }
                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                        buf.pop();
                    }
                    match String::from_utf8(buf) {
                        Ok(line) => {
                            if tx.send(Ok(line)).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => {
                            let _ = tx
                                .send(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "admin line is not utf-8",
                                )))
                                .await;
                            break;
                        }
                    }
                }
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
    });

    tracing::info!("admin client connected");
    let mut events = api.subscribe_events();
    let mut subscribed = false;
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }
            incoming = rx.recv() => {
                let Some(incoming) = incoming else { break };
                let line = match incoming {
                    Ok(line) => line,
                    Err(err) => {
                        let _ = write_line(&mut writer, &error_line(None, &JsonRpcError::invalid_request(err.to_string()))).await;
                        break;
                    }
                };
                if line.is_empty() {
                    continue;
                }
                let response = match decode_request(&line) {
                    Ok(DecodedLine::IgnoredNotification) => None,
                    Ok(DecodedLine::Request(IpcRequest::Call { id, call: TrayCall::UiSubscribe })) => {
                        subscribed = true;
                        tracing::debug!(method = "ui.subscribe", "admin request");
                        Some(subscribe_result(&id))
                    }
                    Ok(DecodedLine::Request(request)) => {
                        if let IpcRequest::Call { call, .. } = &request {
                            tracing::debug!(method = call.method(), "admin request");
                        }
                        Some(respond(&api, &request))
                    }
                    Err(err) => Some(error_line(err.id.as_ref(), &JsonRpcError::invalid_request(err.message))),
                };
                if let Some(response) = response {
                    if write_line(&mut writer, &response).await.is_err() {
                        break;
                    }
                }
            }
            event = events.recv() => {
                match event {
                    Ok(line) if subscribed => {
                        if write_line(&mut writer, &line).await.is_err() {
                            break;
                        }
                    }
                    Ok(_) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        events = api.subscribe_events();
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
    reader_task.abort();
    tracing::info!("admin client disconnected");
    Ok(())
}

async fn write_line<W>(writer: &mut W, line: &str) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}
