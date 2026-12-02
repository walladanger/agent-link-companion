# Agent Link Companion

Free, open-source Windows companion for the Agent Link phone app. A per-user Rust hub (`agentlink-hub`) listens on loopback, and a tray app (added separately) talks to it over a named pipe.

This branch is the foundation: the Cargo workspace, the shared protocol types, configuration, paths, logging, and the admin pipe. Later components plug in through the wiring points in `crates/agentlink-hub`.

## License

[MIT](LICENSE). Dependencies must stay MIT or Apache-2.0 compatible. The hub does not send telemetry.

## Workspace

```text
crates/agentlink-protocol   Hub protocol and Tray IPC types
crates/agentlink-core       Config, paths, logging, lock, admin pipe, /v1/health
crates/agentlink-hub        Hub binary
apps/tray                   Tray app (separate package; optional until it lands)
```

The workspace `members` list is `crates/*` plus `apps/tray/src-tauri`. New Rust components belong in their own crate under `crates/` and are picked up by the glob.

## Build

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

`cargo check --target x86_64-pc-windows-gnu` typechecks the Windows-only pipe code. CI runs fmt, clippy, and tests on `ubuntu-latest` and `windows-latest`. The node job runs only when `apps/tray/package.json` exists.

The hub binary:

```bash
cargo run -p agentlink-hub -- --version
cargo run -p agentlink-hub
```

A second copy exits with `already running` and status 3.

## Config and files

| Item | Location |
|---|---|
| Config | `%APPDATA%\AgentLink\config.toml` (no secrets) |
| Agent manifests | `%APPDATA%\AgentLink\agents\` |
| State | `%LOCALAPPDATA%\AgentLink\hub.db` |
| Logs | `D:\DEBUGGING LOGS\Agent Link\` when `D:\DEBUGGING LOGS` exists, otherwise `%LOCALAPPDATA%\AgentLink\logs` |
| Backups | `D:\DEBUGGING LOGS\_Backups and Restore Points\Config Backups\Agent Link\<yyyy-MM-dd_HHmmss>\`, otherwise `%LOCALAPPDATA%\AgentLink\backups` |
| Admin pipe | `\\.\pipe\agentlink-hub-<Windows user SID>` |

On non-Windows builds the same layout is rooted at the config and data directories, and the admin API is a user-only Unix socket with the same JSON-RPC framing. `AGENTLINK_APPDATA`, `AGENTLINK_LOCALAPPDATA`, and `AGENTLINK_DEBUG_LOGS_ROOT` override those roots.

The hub writes a backup of `config.toml`, with `manifest.json` (source path, sha256, reason), before it changes the file. Popup layout defaults to **B**. A brand-new config selects Tailscale Funnel as the reachability path. `GET /v1/health` on `127.0.0.1:18765` returns `ok`, `hubVersion`, and `protocol` only.

Log files are `hub-YYYY-MM-DD.jsonl` plus `audit.jsonl`. A redaction layer runs before either file is written.
