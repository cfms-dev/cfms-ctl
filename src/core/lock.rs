//! Cross-platform runtime lock compatible with CFMS `src/.maintenance/server.lock`.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Seek, SeekFrom, Write};
use crate::core::error::{CfmsError, Result};
use crate::core::paths::WorkspacePaths;

/// Exclusive RAII guard over `src/.maintenance/server.lock`.
#[derive(Debug)]
pub struct ServerLockGuard {
    file: File,
}

impl Drop for ServerLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Manages acquisition and inspection of the server runtime lock.
pub struct RuntimeLock;

impl RuntimeLock {
    /// Acquire the non-blocking exclusive lock on `src/.maintenance/server.lock`.
    ///
    /// Also checks `src/.maintenance/transaction.json` unless `allow_unfinished_deployment` is true.
    pub fn acquire(
        paths: &WorkspacePaths,
        allow_unfinished_deployment: bool,
    ) -> Result<ServerLockGuard> {
        let tx_path = paths.transaction_path();
        if tx_path.exists() && !allow_unfinished_deployment {
            return Err(CfmsError::UnfinishedTransaction(tx_path));
        }

        std::fs::create_dir_all(&paths.maintenance_root)?;
        let lock_path = paths.server_lock_path();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(CfmsError::RuntimeLocked(paths.server_root.clone()));
            }
            Err(TryLockError::Error(err)) => return Err(CfmsError::Io(err)),
        }

        let metadata = serde_json::json!({ "pid": std::process::id() }).to_string();
        file.set_len(0)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(metadata.as_bytes())?;
        file.flush()?;

        Ok(ServerLockGuard { file })
    }

    /// Probe whether the server lock is currently held without modifying state.
    #[must_use]
    pub fn is_locked(paths: &WorkspacePaths) -> bool {
        let lock_path = paths.server_lock_path();
        if !lock_path.exists() {
            return false;
        }
        let file = match OpenOptions::new().read(true).write(true).open(&lock_path) {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return false,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => return true,
            Err(_) => return false,
        };
        match file.try_lock() {
            Ok(()) => {
                let _ = file.unlock();
                false
            }
            Err(TryLockError::WouldBlock) => true,
            Err(TryLockError::Error(_)) => false,
        }
    }

    /// Return the active holder PID recorded in `server.lock` when [`Self::is_locked`] is true.
    ///
    /// Note: on Windows, mandatory exclusive file locks prevent reading the locked byte range
    /// from another handle (`ERROR_LOCK_VIOLATION`), in which case `None` is returned.
    #[must_use]
    pub fn holder_pid(paths: &WorkspacePaths) -> Option<u32> {
        if !Self::is_locked(paths) {
            return None;
        }
        let raw = std::fs::read_to_string(paths.server_lock_path()).ok()?;
        let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
        val.get("pid")
            .and_then(serde_json::Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_runtime_lock_acquire_and_release() {
        let temp = tempfile::tempdir().expect("tempdir");
        let src = temp.path().join("src");
        std::fs::create_dir_all(&src).expect("create src");
        std::fs::write(src.join("main.py"), "# cfms").expect("write main.py");

        let paths = WorkspacePaths::discover(Some(temp.path()), None).expect("discover");
        assert!(!RuntimeLock::is_locked(&paths));

        {
            let _guard = RuntimeLock::acquire(&paths, false).expect("acquire lock");
            assert!(RuntimeLock::is_locked(&paths));
            let second = RuntimeLock::acquire(&paths, false);
            assert!(matches!(second, Err(CfmsError::RuntimeLocked(_))));
        }

        assert!(!RuntimeLock::is_locked(&paths));
    }
}
