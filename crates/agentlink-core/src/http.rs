//! Loopback HTTP listener. Foundation serves `GET /v1/health` only.
//!
//! `agentlink-gateway` replaces this with the rest of `/v1` and the remote
//! ingress on `hub.remote_port` (default 18766).

use std::net::SocketAddr;

use agentlink_protocol::HealthResponse;
use axum::extract::State;
use axum::routing::get;
use axum::{Json, Router};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::error::Error;

pub async fn serve_health(
    addr: SocketAddr,
    health: HealthResponse,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), Error> {
    let app = Router::new()
        .route("/v1/health", get(health_handler))
        .with_state(health);
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|err| Error::message(format!("failed to bind {addr}: {err}")))?;
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = shutdown.wait_for(|stop| *stop).await;
        })
        .await
        .map_err(|err| Error::message(format!("http server: {err}")))?;
    Ok(())
}

async fn health_handler(State(health): State<HealthResponse>) -> Json<HealthResponse> {
    Json(health)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agentlink_protocol::PROTOCOL;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    #[tokio::test]
    async fn health_returns_only_ok_version_and_protocol() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let (tx, rx) = watch::channel(false);
        let health = HealthResponse {
            ok: true,
            hub_version: "0.1.0".into(),
            protocol: PROTOCOL.into(),
        };
        let server = tokio::spawn(async move {
            serve_health(addr, health, rx).await.unwrap();
        });
        let body = tokio::task::spawn_blocking(move || get_body(addr))
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["ok"], true);
        assert_eq!(json["hubVersion"], "0.1.0");
        assert_eq!(json["protocol"], PROTOCOL);
        assert!(json.get("pc").is_none());
        assert!(json.get("agents").is_none());
        tx.send(true).unwrap();
        server.await.unwrap();
    }

    fn get_body(addr: SocketAddr) -> String {
        for _ in 0..50 {
            if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .write_all(
                        b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .unwrap();
                let mut buf = String::new();
                stream.read_to_string(&mut buf).unwrap();
                if let Some(body) = buf.split("\r\n\r\n").nth(1) {
                    return body.trim().to_string();
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("health endpoint did not respond");
    }
}
