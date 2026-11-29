use std::time::Duration;

use axum::extract::ws::{CloseFrame, Message, Utf8Bytes, WebSocket};
use serde_json::json;
use tokio::time::{timeout, MissedTickBehavior};

use crate::error::AuthError;
use crate::protocol_shim::WsAuthFrame;
use crate::service::{AuthenticatedDevice, DevicePairing, PairingService};

/// Authorize a socket from the `Authorization` header or from a first text frame
/// `{"t":"auth","token":"..."}` inside the configured timeout (5 seconds by default).
///
/// Binary frames are ignored, matching the hub protocol. Any other text frame
/// before auth closes the socket. The gateway can call this and then
/// [`PairingService::register_socket`] for its own `/v1/runtimes/.../stream` route.
pub async fn authenticate_websocket(
    service: &PairingService,
    header_token: Option<&str>,
    socket: &mut WebSocket,
) -> Result<AuthenticatedDevice, AuthError> {
    if let Some(token) = header_token {
        return match service.authenticate(token) {
            Ok(device) => Ok(device),
            Err(err) => {
                close_auth(socket).await;
                Err(err)
            }
        };
    }
    let deadline = tokio::time::Instant::now() + service.ws_auth_timeout();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            close_auth(socket).await;
            return Err(AuthError::Missing);
        }
        let message = match timeout(remaining, socket.recv()).await {
            Err(_) => {
                close_auth(socket).await;
                return Err(AuthError::Missing);
            }
            Ok(None) | Ok(Some(Err(_))) => return Err(AuthError::Missing),
            Ok(Some(Ok(message))) => message,
        };
        match message {
            Message::Binary(_) | Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => return Err(AuthError::Missing),
            Message::Text(text) => {
                let frame: WsAuthFrame = match serde_json::from_str(text.as_str()) {
                    Ok(frame) => frame,
                    Err(_) => {
                        close_auth(socket).await;
                        return Err(AuthError::Invalid);
                    }
                };
                if frame.t != "auth" {
                    close_auth(socket).await;
                    return Err(AuthError::Invalid);
                }
                let Some(token) = frame.token.filter(|token| !token.is_empty()) else {
                    close_auth(socket).await;
                    return Err(AuthError::Missing);
                };
                return match service.authenticate(&token) {
                    Ok(device) => Ok(device),
                    Err(err) => {
                        close_auth(socket).await;
                        Err(err)
                    }
                };
            }
        }
    }
}

pub async fn handle_events(
    service: PairingService,
    header_token: Option<String>,
    mut socket: WebSocket,
) {
    let device = match authenticate_websocket(&service, header_token.as_deref(), &mut socket).await
    {
        Ok(device) => device,
        Err(_) => return,
    };
    let mut lease = match service.register_socket(&device.device_id) {
        Ok(lease) => lease,
        Err(_) => {
            close_auth(&mut socket).await;
            return;
        }
    };
    let ready = json!({ "t": "ready", "deviceId": device.device_id }).to_string();
    if socket.send(Message::text(ready)).await.is_err() {
        return;
    }
    let mut ping = tokio::time::interval(Duration::from_secs(25));
    ping.set_missed_tick_behavior(MissedTickBehavior::Delay);
    ping.tick().await;
    loop {
        tokio::select! {
            _ = lease.revoked() => {
                let _ = socket.send(Message::text(r#"{"t":"revoked"}"#)).await;
                let _ = socket
                    .send(Message::Close(Some(CloseFrame {
                        code: 4401,
                        reason: Utf8Bytes::from("revoked"),
                    })))
                    .await;
                break;
            }
            _ = ping.tick() => {
                if socket.send(Message::Ping(Vec::<u8>::new().into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_)) => break,
                    Some(Ok(Message::Close(_))) => break,
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Text(text))) => {
                        if text.as_str().contains("\"ping\"") {
                            let _ = socket.send(Message::text(r#"{"t":"pong"}"#)).await;
                        }
                    }
                }
            }
        }
    }
}

async fn close_auth(socket: &mut WebSocket) {
    let _ = socket
        .send(Message::Close(Some(CloseFrame {
            code: 4401,
            reason: Utf8Bytes::from("unauthorized"),
        })))
        .await;
}
