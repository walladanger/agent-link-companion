//! Single-instance lock.
//!
//! An exclusive flock on `hub.lock` is held for the life of the process.
//! The operating system releases it on exit, including a crash. A second
//! process gets [`Error::AlreadyRunning`].

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;

use fs4::fs_std::FileExt;

use crate::error::Error;

pub struct InstanceLock {
    file: File,
}

impl InstanceLock {
    pub fn try_acquire(path: &Path) -> Result<Self, Error> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        match file.try_lock_exclusive() {
            Ok(true) => {}
            Ok(false) => return Err(Error::AlreadyRunning),
            Err(err) => return Err(Error::Io(err)),
        }
        file.set_len(0)?;
        writeln!(file, "{}", std::process::id())?;
        Ok(Self { file })
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}
