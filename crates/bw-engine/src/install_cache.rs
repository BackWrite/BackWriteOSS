// SPDX-License-Identifier: Apache-2.0
//! Publication of already-verified engine staging directories. No download or trust bypass.
use crate::error::{EngineError, EngineResult};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};

fn sibling(target: &Path, suffix: &str) -> EngineResult<PathBuf> {
    let name = target
        .file_name()
        .ok_or_else(|| EngineError::ProcessFailure {
            context: "engine cache publication".into(),
            detail: "cache target has no release directory name".into(),
        })?;
    let mut reserved = std::ffi::OsString::from(".");
    reserved.push(name);
    reserved.push(suffix);
    Ok(target.with_file_name(reserved))
}

fn directory_exists(path: &Path) -> EngineResult<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(true),
        Ok(_) => Err(EngineError::PolicyDenied {
            action: "engine_cache_publication".into(),
            reason: format!(
                "refusing non-directory or symlink cache path {}",
                path.display()
            ),
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(EngineError::io("inspect engine cache directory", error)),
    }
}

// Keep the lock file's inode: unlinking it lets concurrent installers acquire different locks.
#[cfg(unix)]
fn lock(target: &Path) -> EngineResult<File> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = target.parent().ok_or_else(|| EngineError::ProcessFailure {
        context: "engine cache publication".into(),
        detail: "cache target has no parent".into(),
    })?;
    fs::create_dir_all(parent)
        .map_err(|error| EngineError::io("create engine cache parent", error))?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(sibling(target, ".install.lock")?)
        .map_err(|error| EngineError::io("open engine cache publication lock", error))?;
    // SAFETY: this valid descriptor stays open in the returned guard; flock releases on close/crash.
    // Brief bounded retry absorbs transient EWOULDBLOCK when a sibling thread forks before exec.
    for attempt in 0..5 {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(file);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::WouldBlock {
            if attempt < 4 {
                std::thread::sleep(std::time::Duration::from_millis(25));
                continue;
            }
            return Err(EngineError::PolicyDenied {
                action: "engine_cache_publication".into(),
                reason:
                    "another process is publishing this engine release; retry after it finishes"
                        .into(),
            });
        }
        return Err(EngineError::io("lock engine cache publication", error));
    }
    Ok(file)
}

#[cfg(windows)]
fn lock(target: &Path) -> EngineResult<File> {
    use std::os::windows::fs::OpenOptionsExt;
    let parent = target.parent().ok_or_else(|| EngineError::ProcessFailure {
        context: "engine cache publication".into(),
        detail: "cache target has no parent".into(),
    })?;
    fs::create_dir_all(parent)
        .map_err(|error| EngineError::io("create engine cache parent", error))?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .open(sibling(target, ".install.lock")?)
        .map_err(|error| {
            if error.raw_os_error() == Some(32) {
                return EngineError::PolicyDenied {
                    action: "engine_cache_publication".into(),
                    reason:
                        "another process is publishing this engine release; retry after it finishes"
                            .into(),
                };
            }
            EngineError::io("lock engine cache publication", error)
        })
}

#[cfg(not(any(unix, windows)))]
fn lock(_target: &Path) -> EngineResult<File> {
    Err(EngineError::PolicyDenied {
        action: "engine_cache_publication".into(),
        reason: "safe cache publication is not implemented on this operating system".into(),
    })
}

fn sync_parent(target: &Path) -> EngineResult<()> {
    let parent = target.parent().ok_or_else(|| EngineError::ProcessFailure {
        context: "engine cache publication".into(),
        detail: "cache target has no parent".into(),
    })?;
    #[cfg(unix)]
    {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| EngineError::io("sync engine cache publication directory", error))?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

fn sweep_stale_staging(target: &Path) {
    let Some(parent) = target.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_string_lossy().starts_with(".engine-staging-") {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn recover_locked(target: &Path, previous: &Path) -> EngineResult<()> {
    let target_exists = directory_exists(target)?;
    if directory_exists(previous)? {
        if target_exists {
            fs::remove_dir_all(previous).map_err(|error| {
                EngineError::io("remove previous engine cache after publication", error)
            })?;
        } else {
            fs::rename(previous, target).map_err(|error| {
                EngineError::io("restore interrupted engine cache replacement", error)
            })?;
        }
        sync_parent(target)?;
    }
    Ok(())
}

pub(crate) fn recover(target: &Path) -> EngineResult<()> {
    let _guard = lock(target)?;
    sweep_stale_staging(target);
    recover_locked(target, &sibling(target, ".previous")?)
}

pub(crate) fn publish(stage: &Path, target: &Path) -> EngineResult<()> {
    let _guard = lock(target)?;
    let previous = sibling(target, ".previous")?;
    recover_locked(target, &previous)?;
    if !directory_exists(stage)? {
        return Err(EngineError::io(
            "engine staging directory is missing",
            std::io::ErrorKind::NotFound.into(),
        ));
    }
    if directory_exists(target)? {
        fs::rename(target, &previous)
            .map_err(|error| EngineError::io("retain previous engine cache", error))?;
        sync_parent(target)?;
    }
    if let Err(error) = fs::rename(stage, target) {
        if directory_exists(&previous)? {
            fs::rename(&previous, target).map_err(|rollback| EngineError::ProcessFailure {
                context: "engine cache replacement and rollback failed".into(),
                detail: format!(
                    "publish: {error}; rollback: {rollback}; previous cache retained at {}",
                    previous.display()
                ),
            })?;
            sync_parent(target)?;
        }
        return Err(EngineError::io("publish verified engine cache", error));
    }
    sync_parent(target)?;
    if directory_exists(&previous)? {
        fs::remove_dir_all(&previous).map_err(|error| {
            EngineError::io("remove previous engine cache after publication", error)
        })?;
        sync_parent(target)?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn directory(path: &Path, data: &str) {
        fs::create_dir(path).unwrap();
        fs::write(path.join("payload"), data).unwrap();
    }

    #[test]
    fn publishes_complete_directory_and_preserves_other_releases() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        let stage = home.path().join("stage");
        directory(&target, "previous");
        directory(&stage, "replacement");
        directory(&home.path().join("18"), "unrelated");
        publish(&stage, &target).unwrap();
        assert_eq!(
            fs::read_to_string(target.join("payload")).unwrap(),
            "replacement"
        );
        assert_eq!(
            fs::read_to_string(home.path().join("18/payload")).unwrap(),
            "unrelated"
        );
        assert!(!stage.exists());
        assert!(!sibling(&target, ".previous").unwrap().exists());
    }

    #[test]
    fn invalid_staging_never_removes_working_cache() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        directory(&target, "working");
        assert!(publish(&home.path().join("missing"), &target).is_err());
        assert_eq!(
            fs::read_to_string(target.join("payload")).unwrap(),
            "working"
        );
    }

    #[test]
    fn failed_rename_rolls_back_the_previous_cache() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        directory(&target, "working");
        // Moving the target also moves this stage, so the subsequent OS rename really fails.
        let stage = target.join("stage");
        directory(&stage, "replacement");
        assert!(publish(&stage, &target).is_err());
        assert_eq!(
            fs::read_to_string(target.join("payload")).unwrap(),
            "working"
        );
        assert_eq!(
            fs::read_to_string(stage.join("payload")).unwrap(),
            "replacement"
        );
        assert!(!sibling(&target, ".previous").unwrap().exists());
    }

    #[test]
    fn recovers_interrupted_rename_before_cache_lookup() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        let previous = sibling(&target, ".previous").unwrap();
        directory(&previous, "working");
        recover(&target).unwrap();
        assert_eq!(
            fs::read_to_string(target.join("payload")).unwrap(),
            "working"
        );
        assert!(!previous.exists());
        recover(&target).unwrap();
    }

    #[test]
    fn finishes_interrupted_cleanup_without_overwriting_published_cache() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        directory(&target, "published");
        let previous = sibling(&target, ".previous").unwrap();
        directory(&previous, "old");
        recover(&target).unwrap();
        assert_eq!(
            fs::read_to_string(target.join("payload")).unwrap(),
            "published"
        );
        assert!(!previous.exists());
    }

    #[test]
    fn publication_lock_excludes_other_handles_and_releases_on_close() {
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        let guard = lock(&target).unwrap();
        assert!(lock(&target).is_err());
        drop(guard);
        assert!(lock(&target).is_ok());
    }

    #[test]
    fn refuses_symlinks_without_touching_their_destination() {
        use std::os::unix::fs::symlink;
        let home = tempfile::tempdir().unwrap();
        let target = home.path().join("19");
        let stage = home.path().join("stage");
        let external = home.path().join("external");
        directory(&external, "untouched");
        directory(&stage, "replacement");
        symlink(&external, &target).unwrap();
        assert!(publish(&stage, &target).is_err());
        assert_eq!(
            fs::read_to_string(external.join("payload")).unwrap(),
            "untouched"
        );
    }
}
