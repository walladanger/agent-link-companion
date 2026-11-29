//! PTY runtimes for CLIs that have no ACP mode.
//!
//! On Windows the native backend is ConPTY (`portable-pty`'s `ConPtySystem`,
//! which calls `CreatePseudoConsole`). On Linux the same API uses a POSIX PTY
//! so the session logic can be tested here. Output is a hub envelope
//! `{"t":"pty","seq":N,"data":"<base64>"}`. The process keeps running when the
//! phone detaches; frames stay in the replay buffer until ack.

mod native;
mod session;

pub use session::{
    native_backend_name, windows_cmd_spec, ManualClock, MonoClock, PtyError, PtyFallback,
    PtySession, PtySpec, SystemClock, DETACHED_IDLE_TTL_MS,
};

pub use native::ConPtyFallback;
