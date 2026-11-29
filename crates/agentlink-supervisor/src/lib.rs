//! Process supervisor (WP-03).
//!
//! The hub (WP-04) starts runtimes through [`ProcessSupervisor`]. Agent
//! processes survive a phone disconnect: [`ProcessSupervisor::note_client_disconnected`]
//! does not signal the process. Stopping a runtime kills its process tree
//! (a Windows Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, or a
//! process group on Unix). Restart is off unless [`RestartPolicy::OnFailure`]
//! is set, in which case failures back off.
//!
//! ConPTY allocation for `mode: pty` belongs to `agentlink-pty` (WP-07). This
//! crate still supervises that process once it is spawned; today both modes
//! use piped stdio.
//!
//! # Windows verification still required
//!
//! Job-object assignment, `CREATE_NO_WINDOW`, Credential Manager, and the
//! Task Scheduler registration are implemented and type-checked for
//! `x86_64-pc-windows-gnu`. They were not executed on a Windows machine in
//! this environment. The Linux tests cover the same contracts with process
//! groups and an in-memory secret store.

mod error;
mod kill;
mod log_writer;
mod policy;
mod protocol_shim;
mod secrets;
mod spawn;
mod supervisor;
mod task;

pub use error::SupervisorError;
pub use policy::{backoff_delay, RestartPolicy};
pub use protocol_shim::{CreateRuntimeBody, RuntimeMode};
pub use secrets::{MemorySecretStore, SecretStore, CREDENTIAL_PREFIX};
pub use supervisor::{
    ensure_cwd_allowed, Attachment, ProcessPhase, ProcessSupervisor, RuntimeEvent, RuntimeInfo,
    StartRequest, StartedRuntime, Supervisor,
};
pub use task::{hub_logon_task_xml, schtasks_create_args, HubLogonTask, TASK_NAME};

#[cfg(windows)]
pub use task::register_hub_logon_task;

/// Win32 `CREATE_NO_WINDOW` (0x08000000). Agent spawns set this flag.
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Win32 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (0x00002000).
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[cfg(windows)]
pub use secrets::WindowsCredentialStore;
