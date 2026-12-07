# Remote Gateway Tracker (`feat/remote-gateway-local-providers`)

Scope: `walladanger/agent-link-companion#8`. Base: `origin/main` `fd89399`.
Status date: 2026-12-07. Worktree: `D:\GitHub-Triage\agent-link-companion-wt-gateway`.

All work is local on this feature branch. Nothing is pushed, no PR is opened, and no
GitHub comment is posted from this worktree.

## Implemented

| Area | Module | Notes |
| --- | --- | --- |
| Scoped authorization | `crates/agentlink-gateway/src/scope.rs` | `local_ai:read`, `local_ai:manage`, `agents:read`, `agents:run`, `mcp:invoke`; constant-time token compare; revocation |
| Bounded loopback HTTP | `http_client.rs` | Only `http://127.0.0.1:<port>`; timeout; byte cap; chunked decode |
| Provider adapters | `providers.rs` | Ollama, LM Studio, Unsloth, llama.cpp with explicit capability flags; no Ollama parity faking |
| Telemetry | `telemetry.rs` | `nvidia-smi` CSV parser, host RAM/CPU probe, VRAM fit plan |
| Agent adapters | `agents.rs` | OpenCode sessions/tasks/cancel with workspace confinement; OpenBot bridge with opt-in and approval boundary |
| MCP Streamable HTTP | `mcp.rs` | `initialize`, `tools/list`, `tools/call`, SSE or JSON; scope-filtered allowlist |
| v1 HTTP API | `remote.rs` | Auth middleware, per-device rate limit, idempotency, audit, timeouts, bounded output |

## Routes

Read (`local_ai:read` / `agents:read`, bearer token):

- `GET /v1/local-ai/status`
- `GET /v1/local-ai/providers`
- `GET /v1/local-ai/telemetry`
- `GET /v1/local-ai/models/unsloth`
- `GET /v1/agents/opencode/sessions`
- `GET /v1/agents/openbot/status`
- `GET /v1/agents/openbot/tasks/:task_id`

Writes (`local_ai:manage` / `agents:run`, bearer token **and** `Idempotency-Key`):

- `POST /v1/local-ai/providers/:provider/models/load|unload|pull`
- `POST /v1/local-ai/operations/:op_id/cancel`
- `POST /v1/local-ai/agents/:agent_id/model`
- `POST /v1/agents/opencode/tasks`, `POST /v1/agents/opencode/tasks/:task_id/cancel`
- `POST /v1/agents/openbot/tasks`

MCP (`mcp:invoke` plus the tool's own scope): `POST /v1/mcp`.

Load, unload and pull additionally require `"confirm": true`; a missing flag is
`400 confirmation_required`. Model load also runs the VRAM pre-check and returns
`409 vram_oversubscription` with the plan when the model cannot fit.

## Security controls

- `401` for a missing, unknown, malformed or revoked bearer token; `403` with
  `requiredScope` for a live token without the route scope.
- Per-device fixed-window rate limiting, separate read and write budgets, `429`
  with `Retry-After`.
- Idempotency: same key and payload replays the stored response, same key with a
  different payload is `409 idempotency_conflict`, and an in-flight duplicate is
  refused. The key is required on every write.
- Upstream traffic is loopback-only; arbitrary URLs, `localhost`, LAN and HTTPS
  targets are refused before a socket is opened.
- OpenCode workspaces are canonicalized and must live under configured roots;
  `..` traversal and non-existent paths are rejected before any request.
- OpenBot keeps Local-scripts opt-in and local approval: `requires_approval`
  without local confirmation is `403`, and the gateway never answers a prompt.
- Bounded output: provider model lists, tool payloads, prompts, text and log
  bodies are capped and marked `truncated`.
- Every request writes a redacted audit line (device, token id, method, path,
  status, duration, idempotency key); bearer values never reach the audit file.
- `#![forbid(unsafe_code)]` stays in force for the crate.

## Verification (this host, 2026-12-07)

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | pass |
| `cargo clippy --workspace --all-targets` | pass, 0 warnings |
| `cargo test --workspace` | pass — all suites, including 26 new `tests/remote_gateway.rs` cases |
| Live adapters (read-only GETs) | Ollama `:11434` reachable (models listed); LM Studio `:1234` reachable; OpenCode `:4096/session` returns 200; llama.cpp `:8080` and Unsloth `:8888` not running on this host at check time |

Deterministic tests cover: unauthenticated/invalid/revoked tokens, scope
separation, path traversal denial, duplicate idempotency and task IDs, upstream
timeout, bounded model lists, secret redaction in errors and audit, VRAM
oversubscription (`409`), unavailable providers, cancellation, rate limiting,
and MCP `initialize` / `tools/list` / `tools/call` over JSON and SSE.

## Not verified / open

- Remote access over cellular or external Wi-Fi. That needs a tunnel in front of
  the loopback listener and a paired phone; nothing in this branch opens a
  non-loopback port.
- Real model load/unload/pull against Ollama and LM Studio: the code paths are
  covered with fakes, but a live load was intentionally not run to avoid
  disturbing running inference on this host.
- Unsloth endpoint and native Python probe: Unsloth is not running here, so the
  adapter reports unavailable with `unsupported` for load/unload/pull.
- `apps/tray/src-tauri` is referenced by the workspace `Cargo.toml` at the base
  commit but is not tracked. A minimal placeholder crate was created locally so
  `cargo test --workspace` can build; it is left uncommitted for the packaging
  work package to own.
- Formatting the workspace also normalized a few pre-existing lines in
  `agentlink-deps`, `agentlink-reach` and `agentlink-security` tests so that the
  required `cargo fmt --all -- --check` passes on this rustfmt version.
