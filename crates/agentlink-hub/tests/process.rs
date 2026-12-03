//! Process-level checks: version, single instance, excluded port, health, pipe.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Hub {
    child: Child,
    app_data: tempfile::TempDir,
    local_data: tempfile::TempDir,
    stderr_path: PathBuf,
}

impl Hub {
    fn start(port: u16, excluded: Option<&str>) -> Self {
        let app_data = tempfile::tempdir().unwrap();
        let local_data = tempfile::tempdir().unwrap();
        let config_dir = app_data.path().join("AgentLink");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("config.toml"),
            format!("[hub]\nid = \"test-hub\"\n\n[network]\nport = {port}\n"),
        )
        .unwrap();
        let stderr_path = local_data.path().join("stderr.txt");
        let stderr = File::create(&stderr_path).unwrap();
        // Point the house-rule override at a path that does not exist so the
        // resolver falls back to `%LOCALAPPDATA%\AgentLink\logs` even on a
        // machine that really has `D:\DEBUGGING LOGS`.
        let missing_debug_root = local_data.path().join("no-debug-logs");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentlink-hub"));
        cmd.env("AGENTLINK_APPDATA", app_data.path())
            .env("AGENTLINK_LOCALAPPDATA", local_data.path())
            .env("AGENTLINK_DEBUG_LOGS_ROOT", &missing_debug_root)
            .env_remove("AGENTLINK_CONFIG")
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr));
        if let Some(excluded) = excluded {
            cmd.env("AGENTLINK_EXCLUDED_PORTS", excluded);
        } else {
            cmd.env_remove("AGENTLINK_EXCLUDED_PORTS");
        }
        let child = cmd.spawn().unwrap();
        Self {
            child,
            app_data,
            local_data,
            stderr_path,
        }
    }

    fn stderr_so_far(&self) -> String {
        std::fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn prints_its_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_agentlink-hub"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("agentlink-hub 0.1.0"), "{text}");
}

#[test]
fn health_and_second_instance() {
    let port = free_port();
    let mut hub = Hub::start(port, None);
    let body = wait_health(port, &mut hub);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["hubVersion"], "0.1.0");
    assert_eq!(json["protocol"], "1");
    assert!(json.get("pc").is_none());

    let endpoint = std::fs::read_to_string(
        hub.local_data
            .path()
            .join("AgentLink")
            .join("admin.endpoint"),
    )
    .unwrap();
    let reply = pipe_request(endpoint.trim(), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"settings.get\",\"params\":{\"key\":\"ui.popup_layout\"}}\n");
    assert!(reply.contains("\"B\""), "{reply}");

    let second = Command::new(env!("CARGO_BIN_EXE_agentlink-hub"))
        .env("AGENTLINK_APPDATA", hub.app_data.path())
        .env("AGENTLINK_LOCALAPPDATA", hub.local_data.path())
        .env_remove("AGENTLINK_EXCLUDED_PORTS")
        .env_remove("AGENTLINK_DEBUG_LOGS_ROOT")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(3), "{second:?}");
    let err = String::from_utf8_lossy(&second.stderr);
    assert!(err.contains("already running"), "{err}");

    let log_dir = hub.local_data.path().join("AgentLink").join("logs");
    let mut saw_version = false;
    if let Ok(entries) = std::fs::read_dir(&log_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("hub-") {
                let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
                if text.contains("0.1.0") {
                    saw_version = true;
                }
            }
        }
    }
    assert!(saw_version, "startup log should contain the hub version");
}

#[test]
fn excluded_port_is_refused_with_the_range() {
    let port = free_port();
    let mut hub = Hub::start(port, Some(&format!("{port}-{port}")));
    let status = wait_exit(&mut hub);
    let err = hub.stderr_so_far();
    assert_eq!(status, Some(1), "{err}");
    assert!(
        err.contains(&format!(
            "port {port} is inside Windows excluded port range {port}-{port}"
        )),
        "{err}"
    );
}

fn wait_health(port: u16, hub: &mut Hub) -> String {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = hub.child.try_wait().unwrap() {
            panic!("hub exited early ({status}): {}", hub.stderr_so_far());
        }
        if let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
            stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let _ = stream.write_all(
                b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            let mut buf = String::new();
            let _ = stream.read_to_string(&mut buf);
            if let Some(body) = buf.split("\r\n\r\n").nth(1) {
                if !body.trim().is_empty() {
                    return body.trim().to_string();
                }
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("health did not respond: {}", hub.stderr_so_far());
}

fn wait_exit(hub: &mut Hub) -> Option<i32> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(status) = hub.child.try_wait().unwrap() {
            return status.code();
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    None
}

fn pipe_request(endpoint: &str, line: &str) -> String {
    #[cfg(unix)]
    let mut stream = {
        use std::os::unix::net::UnixStream;
        let stream = UnixStream::connect(endpoint).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
    };
    #[cfg(windows)]
    let mut stream = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(endpoint)
        .unwrap();
    stream.write_all(line.as_bytes()).unwrap();
    let mut byte = [0u8; 1];
    let mut out = Vec::new();
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                out.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
