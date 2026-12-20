// SPDX-License-Identifier: Apache-2.0

//! macOS APFS `clonefile(2)` Copy-on-Write backend.

use crate::error::{CowError, CowResult};
use crate::storage::fallback::clone_tree_with_fn;
use crate::storage::{CloneStats, CowBackend, CowStorageBackend};
use std::path::Path;

/// APFS Copy-on-Write storage backend using `clonefile(2)`.
pub struct ApfsBackend;

/// Attempts a zero-copy macOS APFS `clonefile(2)` clone for one file.
///
/// Returns `Ok(true)` on zero-copy success, or `Ok(false)` on non-macOS hosts
/// or filesystems that do not support `clonefile`.
///
/// # Errors
/// Returns [`CowError::UnsafePath`] if a path contains embedded NUL bytes.
#[cfg(target_os = "macos")]
pub fn try_clonefile(src: &Path, dst: &Path) -> CowResult<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32)
            -> libc::c_int;
    }

    let c_src = CString::new(src.as_os_str().as_bytes()).map_err(|_| CowError::UnsafePath {
        path: src.to_path_buf(),
    })?;
    let c_dst = CString::new(dst.as_os_str().as_bytes()).map_err(|_| CowError::UnsafePath {
        path: dst.to_path_buf(),
    })?;
    // SAFETY: `c_src` and `c_dst` are valid NUL-terminated C strings.
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
    Ok(rc == 0)
}

/// Non-macOS stub that always signals fallback to another backend.
///
/// # Errors
/// Never returns an error on non-macOS hosts.
#[cfg(not(target_os = "macos"))]
pub fn try_clonefile(_src: &Path, _dst: &Path) -> CowResult<bool> {
    let _ = CowError::ProtectedBranch;
    Ok(false)
}

impl CowStorageBackend for ApfsBackend {
    fn backend(&self) -> CowBackend {
        CowBackend::ApfsClonefile
    }

    fn clone_file_native(&self, src: &Path, dst: &Path) -> CowResult<bool> {
        try_clonefile(src, dst)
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
            CowBackend::ApfsClonefile,
            try_clonefile,
        )
    }
}
