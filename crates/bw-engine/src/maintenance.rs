// SPDX-License-Identifier: Apache-2.0
//! Engine-independent local maintenance barrier. This is not a distributed DB fence.
use crate::error::{EngineError, EngineResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};
fn denied(message: &str) -> EngineError {
    EngineError::PolicyDenied {
        action: "instance_maintenance".into(),
        reason: message.into(),
    }
}
fn paths(home: &Path, instance: &str) -> EngineResult<(PathBuf, PathBuf)> {
    crate::supervisor::validate_instance_name(instance)?;
    let root = home.join("state/maintenance");
    fs::create_dir_all(&root).map_err(|e| EngineError::io("create maintenance directory", e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|e| EngineError::io("protect maintenance directory", e))?;
    }
    let key = hex::encode(Sha256::digest(instance.as_bytes()));
    Ok((
        root.join(format!("{key}.lock")),
        root.join(format!("{key}.json")),
    ))
}
/// Held for an entire managed operation, including its async work.
#[derive(Clone)]
pub struct AccessGuard {
    file: Arc<LockedFile>,
}
struct LockedFile {
    file: File,
}
impl Drop for LockedFile {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: explicit unlock on the last Rust holder avoids accidental
            // fork-before-exec descriptor inheritance extending a finished lock.
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}
fn lock(home: &Path, instance: &str, shared: bool) -> EngineResult<AccessGuard> {
    let (path, _) = paths(home, instance)?;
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
                    Ok(f) => drop(f),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(EngineError::io("create maintenance lock", e)),
                }
            }
            options.write(false).create(false).share_mode(1);
        } else {
            options.share_mode(0);
        }
    }
    let file = options
        .open(path)
        .map_err(|e| EngineError::io("open maintenance lock", e))?;
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: this owns a live descriptor; flock is released with the last clone.
        if unsafe {
            libc::flock(
                file.as_raw_fd(),
                (if shared { libc::LOCK_SH } else { libc::LOCK_EX }) | libc::LOCK_NB,
            )
        } != 0
        {
            return Err(denied(
                "another operation holds the instance maintenance barrier",
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        return Err(denied(
            "maintenance locking is unavailable on this platform",
        ));
    }
    Ok(AccessGuard {
        file: Arc::new(LockedFile { file }),
    })
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fence {
    schema: u32,
    instance: String,
    owner: String,
}
fn read_fence(home: &Path, instance: &str) -> EngineResult<Option<Fence>> {
    let (_, path) = paths(home, instance)?;
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(EngineError::io("inspect maintenance fence", e)),
    };
    if !meta.file_type().is_file() {
        return Err(denied("maintenance fence is not a regular file; retained"));
    }
    let mut bytes = Vec::new();
    File::open(&path)
        .and_then(|f| f.take(8193).read_to_end(&mut bytes))
        .map_err(|e| EngineError::io("read maintenance fence", e))?;
    if bytes.len() > 8192 {
        return Err(denied("maintenance fence is oversized; retained"));
    }
    let fence: Fence = serde_json::from_slice(&bytes)
        .map_err(|_| denied("maintenance fence is corrupt; retained"))?;
    if fence.schema != 1 || fence.instance != instance || !valid_owner(&fence.owner) {
        return Err(denied("maintenance fence identity is invalid; retained"));
    }
    Ok(Some(fence))
}
fn valid_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner.len() <= 128
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn ensure_available(home: &Path, instance: &str) -> EngineResult<()> {
    if read_fence(home, instance)?.is_some() {
        return Err(denied(
            "instance has unfinished maintenance; resume or recover its owner before mutation",
        ));
    }
    Ok(())
}
/// Shared barrier: independent COW branches can operate concurrently, but no
/// maintenance claim/native instance replacement can race their work.
pub fn read_access(home: &Path, instance: &str) -> EngineResult<AccessGuard> {
    let guard = lock(home, instance, true)?;
    ensure_available(home, instance)?;
    Ok(guard)
}
/// Exclusive barrier for native instance startup, shutdown, removal and config changes.
pub fn write_access(home: &Path, instance: &str) -> EngineResult<AccessGuard> {
    let guard = lock(home, instance, false)?;
    ensure_available(home, instance)?;
    Ok(guard)
}
/// Reports persistent maintenance without deleting an abandoned/corrupt record.
pub fn is_fenced(home: &Path, instance: &str) -> EngineResult<bool> {
    Ok(read_fence(home, instance)?.is_some())
}
/// Persistent maintenance ownership. Dropping this releases the OS lock but
/// deliberately retains the fence, so cancellation/process death cannot unfreeze writes.
pub struct MaintenanceGuard {
    access: AccessGuard,
    home: PathBuf,
    instance: String,
    owner: String,
}
impl MaintenanceGuard {
    /// Claims a new owner or resumes that exact existing owner under an exclusive lock.
    pub fn claim(home: &Path, instance: &str, owner: &str) -> EngineResult<Self> {
        if !valid_owner(owner) {
            return Err(denied("invalid maintenance owner"));
        }
        let access = lock(home, instance, false)?;
        match read_fence(home, instance)? {
            Some(f) if f.owner != owner => {
                return Err(denied("maintenance belongs to a different owner"))
            }
            Some(_) => {}
            None => {
                let (_, path) = paths(home, instance)?;
                let parent = path
                    .parent()
                    .ok_or_else(|| denied("maintenance fence path has no parent directory"))?;
                let fence = Fence {
                    schema: 1,
                    instance: instance.into(),
                    owner: owner.into(),
                };
                let bytes = serde_json::to_vec(&fence)
                    .map_err(|e| EngineError::json("encode maintenance owner", e))?;
                let mut file = tempfile::NamedTempFile::new_in(parent)
                    .map_err(|e| EngineError::io("create maintenance fence", e))?;
                file.write_all(&bytes)
                    .and_then(|_| file.as_file().sync_all())
                    .map_err(|e| EngineError::io("sync maintenance fence", e))?;
                file.persist_noclobber(&path)
                    .map_err(|e| EngineError::io("publish maintenance fence", e.error))?;
                sync_directory(parent)?;
            }
        }
        Ok(Self {
            access,
            home: home.into(),
            instance: instance.into(),
            owner: owner.into(),
        })
    }
    /// Checks that a privileged internal operation still owns this exact fence.
    pub fn check(&self, home: &Path, instance: &str) -> EngineResult<()> {
        if self.home != home || self.instance != instance {
            return Err(denied("maintenance permit belongs to another instance"));
        }
        match read_fence(home, instance)? {
            Some(f) if f.owner == self.owner => Ok(()),
            _ => Err(denied(
                "maintenance ownership changed; all recovery data retained",
            )),
        }
    }
    /// Clears a fence only after its owner has restored or verified the data.
    /// Outstanding background holders prevent premature release.
    pub fn release(self) -> EngineResult<()> {
        self.check(&self.home, &self.instance)?;
        if Arc::strong_count(&self.access.file) != 1 {
            return Err(denied("maintenance still has background operations"));
        }
        let (_, path) = paths(&self.home, &self.instance)?;
        fs::remove_file(&path).map_err(|e| EngineError::io("release maintenance fence", e))?;
        let parent = path
            .parent()
            .ok_or_else(|| denied("maintenance fence path has no parent directory"))?;
        sync_directory(parent)
    }
}
fn sync_directory(path: &Path) -> EngineResult<()> {
    #[cfg(unix)]
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| EngineError::io("sync maintenance directory", e))?;
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn readers_remain_parallel_but_block_native_replacement_and_maintenance() {
        let home = tempfile::tempdir().unwrap();
        let one = read_access(home.path(), "db").unwrap();
        let two = read_access(home.path(), "db").unwrap();
        assert!(write_access(home.path(), "db").is_err());
        assert!(MaintenanceGuard::claim(home.path(), "db", "job-one").is_err());
        assert!(write_access(home.path(), "other").is_ok());
        drop(one);
        drop(two);
        let writer = write_access(home.path(), "db").unwrap();
        assert!(read_access(home.path(), "db").is_err());
        drop(writer);
        assert!(read_access(home.path(), "db").is_ok());
    }
    #[test]
    fn dropping_an_owner_keeps_the_persistent_fence_until_exact_owner_resumes() {
        let home = tempfile::tempdir().unwrap();
        let owner = MaintenanceGuard::claim(home.path(), "db", "job-one").unwrap();
        assert!(owner.check(home.path(), "other").is_err());
        drop(owner);
        assert!(is_fenced(home.path(), "db").unwrap());
        assert!(read_access(home.path(), "db").is_err());
        assert!(MaintenanceGuard::claim(home.path(), "db", "job-two").is_err());
        MaintenanceGuard::claim(home.path(), "db", "job-one")
            .unwrap()
            .release()
            .unwrap();
        assert!(!is_fenced(home.path(), "db").unwrap());
        assert!(write_access(home.path(), "db").is_ok());
    }
    #[test]
    fn corrupt_or_replaced_ownership_never_unfreezes_an_instance() {
        let home = tempfile::tempdir().unwrap();
        let owner = MaintenanceGuard::claim(home.path(), "db", "job-one").unwrap();
        let (_, path) = paths(home.path(), "db").unwrap();
        fs::write(&path, b"corrupt").unwrap();
        assert!(owner.release().is_err());
        assert_eq!(fs::read(&path).unwrap(), b"corrupt");
        assert!(read_access(home.path(), "db").is_err());
        assert!(MaintenanceGuard::claim(home.path(), "db", "job-one").is_err());
    }
    // A separate process intentionally exits without running a Rust destructor.
    #[test]
    fn maintenance_crash_worker() {
        let Ok(home) = std::env::var("BW_MAINTENANCE_CRASH_HOME") else {
            // Standalone runs have no worker environment.
            return;
        };
        let _owner = MaintenanceGuard::claim(Path::new(&home), "db", "job-crash").unwrap();
        std::process::exit(73);
    }
    #[test]
    fn process_death_releases_os_lock_but_does_not_release_maintenance() {
        let home = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "maintenance::tests::maintenance_crash_worker"])
            .env("BW_MAINTENANCE_CRASH_HOME", home.path())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        assert!(is_fenced(home.path(), "db").unwrap());
        assert!(write_access(home.path(), "db").is_err());
        MaintenanceGuard::claim(home.path(), "db", "job-crash")
            .unwrap()
            .release()
            .unwrap();
        assert!(write_access(home.path(), "db").is_ok());
    }
}
