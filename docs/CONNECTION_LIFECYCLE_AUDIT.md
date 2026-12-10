# Connection lifecycle audit

Scope: every path by which a connection between the hub and a client
(WS phone stream, HTTP v1 API, MCP tunnel, admin pipe) is opened, tracked,
reused, torn down, and reaped.

Method: read the lifecycle code end to end, then pin each finding with a test
or a live command. Findings are ordered by how much user-visible damage they
cause. "Fixed" means the fix is in this tree and the named test passes.

## Summary

| # | Finding | Severity | State |
| --- | --- | --- | --- |
| F1 | A newer socket closing first can mark a runtime detached/idle under a live older client | High | Fixed, regression test added |
| F2 | Reaped runtimes are never removed from the routing map | Medium | Open |
| F3 | `create_runtime` reports success before the agent is ready | Medium | Open |
| F4 | Phone frames are accepted with no per-connection rate limit | Medium | Open |
| F5 | Replay buffer spills to disk with no bound on total size | Low | Open |
| F6 | `session/new` silently reuses one session id per agent | Low | Open |
| F7 | Supervisor redaction test flaked under parallel load (shared scratch dir, see F8) | Low | Fixed, read made defensive |
| F8 | Supervisor tests could share one scratch dir and delete it out from under a sibling test | Low (test harness) | Fixed, dirs unique per call |

## F1. A newer socket closing first could mark a live runtime detached (fixed)

`Session::attached` was a single bool and `Cmd::Detach` only cleared it when
the generation matched the newest attach:

```rust
Cmd::Detach(gen) => {
    if self.attached_gen == gen {
        self.attached = false;
```

Two clients on one runtime is a supported shape (`permission_while_detached`
relies on a second reader), and a phone reconnect bumps the generation. When
the *newest* socket closed first, its detach matched the current generation
and cleared `attached` — even though the older socket was still live.

That is not a cosmetic state bug. `desired()` maps `!attached` to
`Detached`, and the reaper collects `Idle`:

```rust
snap.info.state == crate::protocol_shim::RuntimeState::Idle
```

So the runtime is marked detached while a client is still attached to it.
Once the runtime goes idle the reaper tears it down under that live
client: the agent process is killed and the phone gets a close frame for a
runtime it never asked to end. (The mirror-image order — the older socket
closing first — is harmless under the old bool: its detach is discarded
while the newer socket keeps `attached` set, which is the correct state.)

Fix: track live sockets per generation in a `HashSet<u64>` and derive
attachment from that set, so a detach only detaches the socket that ended.
`finish()` clears the set so an exited runtime cannot be revived.

Regression test: `closing_newest_socket_keeps_runtime_ready_while_older_socket_is_live`
opens two sockets, closes the newest one first, waits past a full idle-TTL
window (400 ms against the 250 ms test TTL, several reaper ticks) and asserts
the runtime stays `Ready` while the older socket remains attached — so the
reaper genuinely had a chance to collect it — then closes the older socket and
asserts it reaches `Idle` and then `Exited`.

Verified: `cargo test -p agentlink-gateway` — 63 unit, 15 gateway
integration (the renamed regression test included), and 33 remote_gateway
tests all pass; 1 pre-existing ignored `live_host` test; 0 doc-tests. The
renamed regression test also passed in a standalone focused run.

## F2. Reaped runtimes stay in the routing map (open)

`reap_once` sends `Cmd::Reap`, the session exits, but nothing removes the entry
from `GatewayInner.runtimes`. `GET /v1/runtimes` keeps listing exited
runtimes for the life of the hub, and `entry()` still resolves them, so a
client can attach to a dead runtime and get a close frame instead of 404.

This also means the hub's runtime count grows without bound across a long
session — a leak driven by churn rather than by a bug.

Fix direction: on the exit path, remove the id from the map once the exit frame
has been broadcast, and keep the replay file on disk so `afterSeq` still works
for a late reconnect within the TTL. Decide explicitly whether an exited
runtime should stay listable; the current behaviour is neither "gone" nor
"documented".

## F3. `create_runtime` returns before the agent is ready (open)

```rust
self.runtimes.lock().await.insert(id, started.entry.clone());
let _ = tokio::time::timeout(Duration::from_secs(2), started.ready).await;
Ok(started.entry.info())
```

The result of the readiness wait is discarded. If initialize times out or the
agent exits during handshake, the caller still gets 201 with a runtime id, and
the failure surfaces later as a close frame on the stream. The client cannot
distinguish "starting" from "dead".

Fix direction: propagate the timeout as an error, or return the state honestly
(`starting` / `exited`) and let the client retry. Do not silently swallow it.

## F4. No per-connection rate limit on phone frames (open)

The remote v1 API has a per-device limiter (`RateLimiter`, 429 + `Retry-After`),
but the WS stream accepts `{"t":"acp"}` frames as fast as the socket delivers
them. Every frame is sequenced, buffered, optionally spilled to disk, and
audited, so a single misbehaving client can grow the replay file without bound
and slow the hub for every other device.

The keepalive ping is answered, binary frames are ignored, and auth is checked
once at connect — none of which bounds the frame rate.

Fix direction: a per-connection token bucket on inbound frames, closing with
4429 when exceeded. Reuse the existing `RateLimiter` rather than adding a new
mechanism.

## F5. Replay spill is unbounded on disk (open)

`ReplayBuffer` caps frames in memory (`max_frames`, `max_bytes`) and spills the
overflow to `<replay_dir>/<id>.replay.jsonl`. `ack` trims the in-memory deque
and advances `spill_start`, and `maybe_compact` rewrites the file once at least
64 records are consumed — but nothing ever deletes the spill file, and a
reaped runtime's file is left behind (see F2).

Combined with F4, disk growth is unbounded. Fix direction: delete the replay
file when a runtime is reaped, and cap total spill bytes per runtime.

## F6. One session id per agent (open)

`FakeAcpAgent` always answers `session/new` with `sess_fake`, and the gateway
relays whatever the agent returns. Real agents will return distinct ids, but
the gateway has no notion of a session registry: it routes by runtime id only
and trusts the agent to disambiguate `sessionId`. That is fine for one session
per runtime and wrong for the multi-session case the ACP spec allows.

Fix direction: decide whether the gateway should key sessions at all, and record
the decision. Silent passthrough is acceptable only if documented.

## F7. The supervisor redaction test flaked under parallel load (fixed)

`stderr_is_redacted_into_the_runtime_log` failed intermittently when the full
suite ran in parallel and passed in isolation. It was originally attributed to
a race with the stderr log writer, but that explanation is wrong: `start()`
awaits the logger task (`supervisor.rs:401`) before publishing
`RuntimeEvent::Exited` (`:474`), so a read after exit cannot land before the
write. The real cause was F8's shared scratch dir: a sibling test that drew
the same temp dir deleted it mid-run, taking this test's log file with it.

Fix: `wait_for_log` polls for the expected content instead of reading once —
kept as defensive hardening even though no writer race exists (note: it now
silently tolerates a genuine writer-ordering regression rather than failing).

Verified: `cargo test -p agentlink-supervisor` — 3 unit and 9 integration tests passed; 0 doc-tests.

## F8. Supervisor tests could share a scratch dir (fixed)

`scratch()` named each test's temp dir by process id plus
`SystemTime::now().as_nanos()`. On Windows `SystemTime` ticks coarsely — a
probe of 5,000 consecutive reads in one tight loop returned the same value
3,607 times — so two tests that started in the same tick got the *same*
directory. The first to finish runs `remove_dir_all`, deleting the other
test's cwd and log dir mid-run; its next spawn or read then fails. Symptom:
random different test failing each parallel run (`start().unwrap()` panicking
with a vanished cwd), green in isolation, green with `--test-threads=1`.

Test-harness bug, not product code. Fix: append a per-process atomic sequence
to the dir name so every call is unique regardless of clock resolution.

Verified: full parallel suite green across repeated runs after the fix; the
same command failed intermittently before it (two different tests in three
runs).

## What is sound

- Auth fails closed everywhere: unknown, revoked and missing tokens are 401,
  and the WS stream authenticates the first frame with a deadline.
- The idempotency store is genuinely RAII-guarded; `IdempotencyGuard::drop`
  releases a pending reservation, and the tests prove a key is not stuck after
  a timeout.
- Replay ordering is correct: `after()` reads spilled records then memory, and
  seqs are monotonic. `reattach_replays_missed_frames_in_order` covers it.
- Permission prompts survive detachment and are answerable from the tray.
- The remote listener stays bound while paused and answers 503, so a tunnel
  probe reads "paused" rather than "refused".

## Reproducing

```
cargo test -p agentlink-gateway          # 15 integration tests, F1 regression included
cargo test --workspace                   # full suite, green
```

`live_host.rs` is `#[ignore]`d and needs the real GPU host services.
