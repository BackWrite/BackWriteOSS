// SPDX-License-Identifier: Apache-2.0
//! Process-owned read/write locks for a branch; different branches remain independent.
use crate::{CowError, CowResult};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    path::Path,
    sync::Arc,
};

#[derive(Clone)]
pub(crate) struct OperationLock {
    _file: Arc<OperationFile>,
    _maintenance: bw_engine::maintenance::AccessGuard,
}
struct OperationFile {
    file: File,
}

impl Drop for OperationFile {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: this is the last owning operation guard and `file` is still
            // valid. Explicit unlock prevents transient fork/dup descriptors from
            // retaining a completed operation's flock until they close or exec.
            // Auxiliary operations retain their own Arc guard until they finish.
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

impl OperationLock {
    pub(crate) fn keep_alive(&self) -> Self {
        self.clone()
    }
}
pub(crate) fn lock(home: &Path, instance: &str, branch: &str) -> CowResult<OperationLock> {
    acquire(home, instance, branch, false)
}
pub(crate) fn read_lock(home: &Path, instance: &str, branch: &str) -> CowResult<OperationLock> {
    acquire(home, instance, branch, true)
}
fn acquire(home: &Path, instance: &str, branch: &str, shared: bool) -> CowResult<OperationLock> {
    let access = bw_engine::maintenance::read_access(home, instance)?;
    bw_engine::supervisor::validate_instance_name(instance)?;
    crate::storage::validate_branch_name(branch)?;
    let root = home.join("state/operations");
    std::fs::create_dir_all(&root)
        .map_err(|e| CowError::io("create branch operation lock directory", e))?;
    let branch = branch.replace('/', "__");
    let name = hex::encode(Sha256::digest(format!("{instance}\0{branch}").as_bytes()));
    let path = root.join(name);
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        if shared {
            if !path.exists() {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .share_mode(7)
                    .open(&path)
                {
                    Ok(file) => drop(file),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(CowError::io("initialize branch operation lock", e)),
                }
            }
            options.write(false).create(false).share_mode(1);
        } else {
            options.share_mode(0);
        }
    }
    let file = options.open(path).map_err(|e| {
        #[cfg(windows)]
        if e.raw_os_error() == Some(32) {
            return CowError::BranchLocked {
                branch: branch.clone(),
                holder: "active operation".into(),
                expires_at: "operation completion".into(),
            };
        }
        CowError::io("open branch operation lock", e)
    })?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        let mode = if shared { libc::LOCK_SH } else { libc::LOCK_EX };
        // SAFETY: `file` owns a valid open descriptor for the duration of the flock call;
        // FD ownership determines the advisory lock lifetime on Unix.
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
            return Err(CowError::BranchLocked {
                branch: branch.clone(),
                holder: "active operation".into(),
                expires_at: "operation completion".into(),
            });
        }
    }
    #[cfg(not(any(unix, windows)))]
    return Err(CowError::InvalidConfig(
        "branch operation locking is unsupported on this target".into(),
    ));
    Ok(OperationLock {
        _file: Arc::new(OperationFile { file }),
        _maintenance: access,
    })
}

/// Persist a private file and its directory entry before reporting success.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> CowResult<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or_else(|| CowError::InvalidConfig("atomic file has no parent".into()))?;
    std::fs::create_dir_all(parent).map_err(|e| CowError::io("create atomic file directory", e))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| CowError::io("create atomic file", e))?;
    tmp.write_all(bytes)
        .map_err(|e| CowError::io("write atomic file", e))?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| CowError::io("sync atomic file", e))?;
    tmp.persist(path)
        .map_err(|e| CowError::io("publish atomic file", e.error))?;
    #[cfg(unix)]
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|e| CowError::io("sync atomic file directory", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn completed_operation_unlocks_even_with_an_inherited_descriptor() {
        let home = tempfile::tempdir().unwrap();
        let guard = lock(home.path(), "db", "work").unwrap();
        // dup(), like fork(), retains the same open file description. This
        // descriptor is not an operation guard and must not extend ownership.
        let inherited = guard._file.file.try_clone().unwrap();
        drop(guard);
        assert!(lock(home.path(), "db", "work").is_ok());
        drop(inherited);
    }

    #[test]
    fn operation_lock_is_exclusive_and_owned_until_last_guard_drops() {
        let home = tempfile::tempdir().unwrap();
        let first = lock(home.path(), "db", "work").unwrap();
        let held = first.keep_alive();
        assert!(lock(home.path(), "db", "work").is_err());
        assert!(lock(home.path(), "db", "other").is_ok());
        drop(first);
        assert!(lock(home.path(), "db", "work").is_err());
        drop(held);
        assert!(lock(home.path(), "db", "work").is_ok());
    }
    #[test]
    fn concurrent_clone_readers_exclude_mutators_without_serializing_each_other() {
        let home = tempfile::tempdir().unwrap();
        let first = read_lock(home.path(), "db", "main").unwrap();
        let second = read_lock(home.path(), "db", "main").unwrap();
        assert!(lock(home.path(), "db", "main").is_err());
        drop((first, second));
        assert!(lock(home.path(), "db", "main").is_ok());
    }
}
