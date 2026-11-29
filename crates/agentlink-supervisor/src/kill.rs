//! Kill a runtime and every process it started.
//!
//! Unix: the child calls `setpgid(0, 0)` before exec, so signalling the
//! negative pid kills the group, including grandchildren.
//! Windows: the child is assigned to a Job Object with
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Closing or terminating the job
//! kills the tree. Assignment happens immediately after `CreateProcess`
//! returns. A grandchild created in that short window is not in the job;
//! that race was not measured on Windows here.

use std::io;
use std::sync::Arc;

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
}

#[derive(Debug)]
pub struct KillHandle {
    pid: u32,
    #[cfg(windows)]
    job: Option<JobGuard>,
}

impl KillHandle {
    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn kill(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            kill_process_group(self.pid)
        }
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                job.terminate();
            }
            let _ = terminate_pid(self.pid);
            Ok(())
        }
    }
}

pub fn adopt(pid: u32) -> io::Result<Arc<KillHandle>> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to supervise pid <= 1",
        ));
    }
    #[cfg(unix)]
    {
        Ok(Arc::new(KillHandle { pid }))
    }
    #[cfg(windows)]
    {
        let job = JobGuard::assign(pid)?;
        Ok(Arc::new(KillHandle {
            pid,
            job: Some(job),
        }))
    }
}

#[cfg(unix)]
pub fn prepare_process_group() -> io::Result<()> {
    // Safety: called from `pre_exec` after fork and before exec.
    // `setpgid` is async-signal-safe.
    let rc = unsafe { setpgid(0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(unix)]
fn kill_process_group(pid: u32) -> io::Result<()> {
    if pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to signal pid <= 1",
        ));
    }
    let group = unsafe { kill(-(pid as i32), 9) };
    if group != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(3) && err.kind() != io::ErrorKind::NotFound {
            let _ = unsafe { kill(pid as i32, 9) };
            return Err(err);
        }
    }
    let direct = unsafe { kill(pid as i32, 9) };
    if direct != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(3) || err.kind() == io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
fn terminate_pid(pid: u32) -> io::Result<()> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid).map_err(io_from_windows)?;
        let terminated = TerminateProcess(handle, 1);
        let _ = CloseHandle(handle);
        terminated.map_err(io_from_windows)
    }
}

#[cfg(windows)]
struct JobGuard {
    handle: windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl std::fmt::Debug for JobGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JobGuard")
    }
}

// SAFETY: `handle` is an owned job-object HANDLE. `TerminateJobObject` may run
// from whichever task calls `kill`, and `CloseHandle` runs only in `Drop`.
#[cfg(windows)]
unsafe impl Send for JobGuard {}

// SAFETY: same as Send. The handle is not freed until this guard is dropped.
#[cfg(windows)]
unsafe impl Sync for JobGuard {}

#[cfg(windows)]
impl JobGuard {
    fn assign(pid: u32) -> io::Result<Self> {
        use std::mem::{size_of, zeroed};
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        use windows::Win32::System::Threading::{
            OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
        };

        unsafe {
            let job = CreateJobObjectW(None, None).map_err(io_from_windows)?;
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if let Err(err) = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) {
                let _ = CloseHandle(job);
                return Err(io_from_windows(err));
            }
            let process = match OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, false, pid) {
                Ok(process) => process,
                Err(err) => {
                    let _ = CloseHandle(job);
                    return Err(io_from_windows(err));
                }
            };
            if let Err(err) = AssignProcessToJobObject(job, process) {
                let _ = CloseHandle(process);
                let _ = TerminateJobObject(job, 1);
                let _ = CloseHandle(job);
                return Err(io_from_windows(err));
            }
            let _ = CloseHandle(process);
            Ok(Self { handle: job })
        }
    }

    fn terminate(&self) {
        use windows::Win32::System::JobObjects::TerminateJobObject;
        unsafe {
            let _ = TerminateJobObject(self.handle, 1);
        }
    }
}

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        self.terminate();
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

#[cfg(windows)]
fn io_from_windows(err: windows::core::Error) -> io::Error {
    io::Error::new(io::ErrorKind::Other, err.to_string())
}
