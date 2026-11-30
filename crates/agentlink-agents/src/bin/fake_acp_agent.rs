//! Fixture ACP agent for registry probe tests.
//!
//! `--version` prints a version and exits. `--hang` sleeps until killed.
//! Otherwise it reads NDJSON on stdin and answers `initialize`.

use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if let Some(index) = args.iter().position(|arg| arg == "--pid-file") {
        if let Some(path) = args.get(index + 1) {
            let _ = fs::write(path, process::id().to_string());
        }
    }
    if args.iter().any(|arg| arg == "--version") {
        println!("fake-acp 0.0.1");
        return;
    }
    if args.iter().any(|arg| arg == "--hang") {
        thread::sleep(Duration::from_secs(30));
        return;
    }

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let value: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if value.get("method").and_then(|method| method.as_str()) != Some("initialize") {
            continue;
        }
        let id = value.get("id").cloned().unwrap_or(serde_json::json!(1));
        let response = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": 1,
                "agentCapabilities": {
                    "loadSession": true,
                    "promptCapabilities": { "image": false, "audio": false, "embeddedContext": true }
                },
                "authMethods": [{
                    "id": "test-auth",
                    "name": "Test Login",
                    "description": "Fixture auth method"
                }],
                "agentInfo": { "name": "fake-acp", "version": "0.0.1" }
            }
        });
        let _ = writeln!(stdout, "{response}");
        let _ = stdout.flush();
    }
    thread::sleep(Duration::from_secs(30));
}
