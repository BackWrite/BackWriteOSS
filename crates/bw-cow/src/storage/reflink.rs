// SPDX-License-Identifier: Apache-2.0

//! Linux Btrfs/XFS `ioctl(FICLONE)` Copy-on-Write reflink backend.

use crate::error::CowResult;
use crate::storage::fallback::clone_tree_with_fn;
use crate::storage::{CloneStats, CowBackend, CowStorageBackend};
use std::path::Path;

/// Linux `FICLONE` Copy-on-Write storage backend for Btrfs and XFS volumes.
pub struct ReflinkBackend;

/// Attempts Linux `ioctl(dest_fd, FICLONE, src_fd)` (`0x4004_9409`) for one file.
///
/// Returns `Ok(true)` on zero-copy reflink success, or `Ok(false)` when the
/// underlying filesystem does not support reflinks (e.g., `ext4`, `tmpfs`, `EXDEV`).
///
/// # Errors
/// Returns [`crate::error::CowError::Io`] on unexpected file-open or I/O failures.
#[cfg(target_os = "linux")]
pub fn try_ficlone(src: &Path, dst: &Path) -> CowResult<bool> {
    use crate::error::CowError;
    use std::fs::{self, File};
    use std::os::unix::io::AsRawFd;

    // `_IOW(0x94, 9, int)` from `<linux/fs.h>`.
    const FICLONE: libc::c_ulong = 0x4004_9409;

    let meta = fs::metadata(src).map_err(|e| CowError::io(format!("stat {}", src.display()), e))?;
    let src_file = File::open(src)
        .map_err(|e| CowError::io(format!("open {} for FICLONE", src.display()), e))?;
    let dst_file = File::create(dst)
        .map_err(|e| CowError::io(format!("create {} for FICLONE", dst.display()), e))?;

    // SAFETY: Both descriptors are open and owned by `src_file` and `dst_file` for this call,
    // and `FICLONE` takes a single `c_int` source file descriptor.
    let rc = unsafe { libc::ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
    if rc == 0 {
        let _ = fs::set_permissions(dst, meta.permissions());
        return Ok(true);
    }
    let err = std::io::Error::last_os_error();
    let code = err.raw_os_error().unwrap_or(0);
    if matches!(
        code,
        libc::EOPNOTSUPP | libc::EXDEV | libc::EINVAL | libc::EPERM | libc::EBADF | libc::EISDIR
    ) {
        let _ = fs::remove_file(dst);
        return Ok(false);
    }
    let _ = fs::remove_file(dst);
    Err(CowError::io(
        format!("FICLONE {} -> {}", src.display(), dst.display()),
        err,
    ))
}

/// Non-Linux stub that always signals fallback to another backend.
///
/// # Errors
/// Never returns an error on non-Linux hosts.
#[cfg(not(target_os = "linux"))]
pub fn try_ficlone(_src: &Path, _dst: &Path) -> CowResult<bool> {
    Ok(false)
}

impl CowStorageBackend for ReflinkBackend {
    fn backend(&self) -> CowBackend {
        CowBackend::LinuxFiclone
    }

    fn clone_file_native(&self, src: &Path, dst: &Path) -> CowResult<bool> {
        try_ficlone(src, dst)
    }

    fn clone_dir(
        &self,
        src_dir: &Path,
        dst_dir: &Path,
        excluded_files: &[&str],
        hardlink_extensions: &[&str],
    ) -> CowResult<CloneStats> {
        clone_tree_with_fn(
            src_dir,
            dst_dir,
            excluded_files,
            hardlink_extensions,
            CowBackend::LinuxFiclone,
            try_ficlone,
        )
    }
}
