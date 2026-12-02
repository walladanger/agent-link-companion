//! Settings over the admin pipe: backup, validation, and settings.changed.

use std::time::Duration;

use agentlink_core::{AdminApi, AdminEndpoint, ConfigStore, PathRoots, Paths};
use agentlink_protocol::ipc::methods;
use agentlink_protocol::{JsonRpcId, TrayCall};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

#[tokio::test]
async fn settings_round_trip_on_the_admin_endpoint() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::resolve_with(
        PathRoots {
            app_data: dir.path().join("app"),
            local_app_data: dir.path().join("local"),
            debug_logs_root: None,
        },
        AdminEndpoint::for_test(&dir.path().join("admin.sock")),
    );
    paths.ensure().unwrap();
    let store = std::sync::Arc::new(ConfigStore::load(&paths).unwrap());
    let api = AdminApi::new(std::sync::Arc::clone(&store));
    let endpoint = paths.endpoint.clone();
    let display = endpoint.display_name().to_string();
    let (tx, rx) = watch::channel(false);
    let server = tokio::spawn(async move {
        agentlink_core::serve_admin(endpoint, api, rx)
            .await
            .unwrap();
    });

    let mut client = Client::connect(&display).await;
    let get = TrayCall::SettingsGet(agentlink_protocol::SettingsGetParams {
        key: Some(agentlink_protocol::settings::UI_POPUP_LAYOUT.into()),
    })
    .to_line(&JsonRpcId::Number(1));
    client.send(&get).await;
    let line = client.line().await;
    assert!(line.contains("\"B\""), "{line}");

    let mut client = Client::connect(&display).await;
    client
        .send(&TrayCall::UiSubscribe.to_line(&JsonRpcId::Number(2)))
        .await;
    let subscribed = client.line().await;
    assert!(subscribed.contains("\"subscribed\":true"), "{subscribed}");
    let set = TrayCall::SettingsSet(agentlink_protocol::SettingsSetParams {
        key: agentlink_protocol::settings::UI_POPUP_LAYOUT.into(),
        value: json!("C"),
    });
    client.send(&set.to_line(&JsonRpcId::Number(3))).await;
    let response = client.line().await;
    assert!(response.contains("\"C\""), "{response}");
    assert!(response.contains("\"restartRequired\":false"), "{response}");
    let event = client.line().await;
    assert!(event.contains(methods::SETTINGS_CHANGED), "{event}");
    assert!(event.contains("\"C\""), "{event}");

    let bad = TrayCall::SettingsSet(agentlink_protocol::SettingsSetParams {
        key: agentlink_protocol::settings::UI_POPUP_LAYOUT.into(),
        value: json!("nope"),
    });
    client.send(&bad.to_line(&JsonRpcId::Number(4))).await;
    let rejected = client.line().await;
    assert!(rejected.contains("\"error\""), "{rejected}");

    let text = std::fs::read_to_string(&paths.config_file).unwrap();
    assert!(text.contains("popup_layout = \"C\"") || text.contains("popup_layout = 'C'"));
    assert!(std::fs::read_dir(&paths.backup_dir).unwrap().count() >= 1);

    tx.send(true).unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

enum Client {
    #[cfg(unix)]
    Unix(BufReader<tokio::net::UnixStream>),
    #[cfg(windows)]
    Pipe(BufReader<tokio::net::windows::named_pipe::NamedPipeClient>),
}

impl Client {
    async fn connect(display: &str) -> Self {
        for _ in 0..50 {
            if let Some(client) = Self::try_connect(display).await {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("admin endpoint {display} did not accept a connection");
    }

    #[cfg(unix)]
    async fn try_connect(display: &str) -> Option<Self> {
        tokio::net::UnixStream::connect(display)
            .await
            .ok()
            .map(|stream| Self::Unix(BufReader::new(stream)))
    }

    #[cfg(windows)]
    async fn try_connect(display: &str) -> Option<Self> {
        tokio::net::windows::named_pipe::ClientOptions::new()
            .open(display)
            .ok()
            .map(|client| Self::Pipe(BufReader::new(client)))
    }

    async fn send(&mut self, line: &str) {
        let writer = match self {
            #[cfg(unix)]
            Self::Unix(reader) => reader.get_mut() as &mut (dyn AsyncWrite + Unpin),
            #[cfg(windows)]
            Self::Pipe(reader) => reader.get_mut() as &mut (dyn AsyncWrite + Unpin),
        };
        writer.write_all(line.as_bytes()).await.unwrap();
        writer.flush().await.unwrap();
    }

    async fn line(&mut self) -> String {
        let mut line = String::new();
        let read = async {
            match self {
                #[cfg(unix)]
                Self::Unix(reader) => reader.read_line(&mut line).await,
                #[cfg(windows)]
                Self::Pipe(reader) => reader.read_line(&mut line).await,
            }
        };
        let n = tokio::time::timeout(Duration::from_secs(3), read)
            .await
            .expect("timed out waiting for the admin pipe")
            .unwrap();
        assert!(n > 0, "admin pipe closed");
        line
    }
}
