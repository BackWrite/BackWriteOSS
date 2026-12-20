// SPDX-License-Identifier: Apache-2.0

//! OS-native Copy-on-Write storage backend trait, backend selector (`apfs`,
//! `reflink`, `zfs`, `fallback`), thin sparse-file disk accounting, SHA-256 tree
//! hashing, structural diffing, and branch-name traversal validation.

pub mod apfs;
pub mod fallback;
pub mod reflink;
pub mod zfs;

pub use fallback::CloneProgress;

use crate::error::{CowError, CowResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Copy-on-Write storage backend detected or configured via `backwrite.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CowBackend {
    /// macOS APFS `clonefile(2)` zero-copy clone.
    ApfsClonefile,
    /// Linux `ioctl(FICLONE)` reflink on Btrfs or XFS.
    LinuxFiclone,
    /// Local ZFS dataset `zfs snapshot` + `zfs clone`.
    ZfsClone,
    /// Parallel multi-threaded block copy fallback (`ext4`, `tmpfs`, `NTFS`).
    CopyFallback,
}

impl std::fmt::Display for CowBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            CowBackend::ApfsClonefile => "apfs-clonefile",
            CowBackend::LinuxFiclone => "linux-ficlone",
            CowBackend::ZfsClone => "zfs-clone",
            CowBackend::CopyFallback => "copy-fallback",
        };
        f.pad(s)
    }
}

/// Storage backend selection mode configured in `[cow].backend` (`backwrite.toml`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum CowBackendPreference {
    /// Automatically detect the fastest native backend for the target filesystem.
    #[default]
    Auto,
    /// Prefer macOS APFS `clonefile`.
    Apfs,
    /// Prefer Linux `FICLONE` reflinks.
    Reflink,
    /// Prefer ZFS dataset clones.
    Zfs,
    /// Force parallel copy fallback.
    Fallback,
}

/// Uniform trait implemented by all 4 CoW storage backends (`apfs`, `reflink`, `zfs`, `fallback`).
pub trait CowStorageBackend: Send + Sync {
    /// Returns the backend identifier.
    fn backend(&self) -> CowBackend;

    /// Attempts a native zero-copy file clone; returns `Ok(false)` to signal fallback.
    ///
    /// # Errors
    /// Returns [`CowError`] on fatal I/O or unsafe path errors.
    fn clone_file_native(&self, src: &Path, dst: &Path) -> CowResult<bool>;

    /// Atomically clones a directory tree while skipping `excluded_files` and
    /// hardlinking immutable `hardlink_extensions` where supported.
    ///
    /// # Errors
    /// Returns [`CowError::UnsafePath`] or [`CowError::Io`] on failure.
    fn clone_dir(
        &self,
        src_dir: &Path,
        dst_dir: &Path,
        excluded_files: &[&str],
        hardlink_extensions: &[&str],
    ) -> CowResult<CloneStats>;
}

/// Telemetry returned after cloning a database directory tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneStats {
    /// Effective backend used for the cloned tree.
    pub backend: CowBackend,
    /// Total regular files cloned, hardlinked, or copied.
    pub files_total: u64,
    /// Number of files cloned via zero-copy OS reflink/clonefile.
    pub files_reflinked: u64,
    /// Number of immutable analytical files (e.g., `.parquet`) shared via zero-copy hardlinks.
    #[serde(default)]
    pub files_hardlinked: u64,
    /// Number of files copied via parallel fallback byte copy.
    pub files_copied: u64,
    /// Number of volatile engine lock/PID files skipped during clone.
    pub files_skipped: u64,
    /// Total logical bytes represented by cloned files.
    pub logical_bytes: u64,
    /// Wall-clock duration in milliseconds.
    pub duration_ms: u64,
}

/// Apparent vs. actual allocated disk usage for thin/sparse CoW tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskUsage {
    /// Logical (apparent) byte size across all files.
    pub apparent_bytes: u64,
    /// Physical allocated bytes on disk (`st_blocks * 512` on Unix).
    pub allocated_bytes: u64,
    /// Regular file count.
    pub file_count: u64,
}

/// Structural file-level diff between two branch directories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeDiff {
    /// Relative paths present only in the target branch.
    pub added: Vec<String>,
    /// Relative paths present only in the base branch.
    pub removed: Vec<String>,
    /// Relative paths present in both branches whose SHA-256 content differs.
    pub modified: Vec<String>,
    /// Count of identical files shared between both branches.
    pub unchanged_count: usize,
}

/// Detects the native Copy-on-Write capability of the filesystem hosting `dir`.
pub fn detect_cow_backend(dir: &Path) -> CowBackend {
    #[cfg(target_os = "macos")]
    {
        let _ = dir;
        return CowBackend::ApfsClonefile;
    }

    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) {
            // SAFETY: `libc::statfs` is a plain C struct where zero-initialization is valid
            // before passing it to `libc::statfs(2)`.
            let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
            // SAFETY: `c_path` is a valid NUL-terminated C string and `stat` is writable.
            let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
            if rc == 0 {
                // Magic numbers from Linux `statfs(2)`: BTRFS, XFS, ZFS.
                const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
                const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
                const ZFS_SUPER_MAGIC: i64 = 0x2fc1_2fc1;
                let fs_type = stat.f_type;
                if fs_type == BTRFS_SUPER_MAGIC || fs_type == XFS_SUPER_MAGIC {
                    return CowBackend::LinuxFiclone;
                }
                if fs_type == ZFS_SUPER_MAGIC {
                    return CowBackend::ZfsClone;
                }
            }
        }
        CowBackend::CopyFallback
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = dir;
        CowBackend::CopyFallback
    }
}

/// Resolves the concrete [`CowStorageBackend`] implementation for `preference` and `dir`.
pub fn select_backend(preference: CowBackendPreference, dir: &Path) -> Box<dyn CowStorageBackend> {
    let resolved = match preference {
        CowBackendPreference::Auto => detect_cow_backend(dir),
        CowBackendPreference::Apfs => CowBackend::ApfsClonefile,
        CowBackendPreference::Reflink => CowBackend::LinuxFiclone,
        CowBackendPreference::Zfs => CowBackend::ZfsClone,
        CowBackendPreference::Fallback => CowBackend::CopyFallback,
    };
    match resolved {
        CowBackend::ApfsClonefile => Box::new(apfs::ApfsBackend),
        CowBackend::LinuxFiclone => Box::new(reflink::ReflinkBackend),
        CowBackend::ZfsClone => Box::new(zfs::ZfsBackend),
        CowBackend::CopyFallback => Box::new(fallback::FallbackCopyBackend),
    }
}

/// Convenience helper cloning `src_dir` -> `dst_dir` using auto-detected OS-native CoW.
///
/// # Errors
/// Returns [`CowError::UnsafePath`] or [`CowError::Io`] on failure.
pub fn clone_directory_cow(
    src_dir: &Path,
    dst_dir: &Path,
    excluded_files: &[&str],
) -> CowResult<CloneStats> {
    clone_directory_cow_with_options(
        CowBackendPreference::Auto,
        src_dir,
        dst_dir,
        excluded_files,
        &[],
    )
}

/// Clones `src_dir` -> `dst_dir` using the selected backend preference, excluding
/// volatile lock files and zero-copy hardlinking `hardlink_extensions`.
///
/// # Errors
/// Returns [`CowError::UnsafePath`] or [`CowError::Io`] on failure.
pub fn clone_directory_cow_with_options(
    preference: CowBackendPreference,
    src_dir: &Path,
    dst_dir: &Path,
    excluded_files: &[&str],
    hardlink_extensions: &[&str],
) -> CowResult<CloneStats> {
    let driver = select_backend(preference, src_dir);
    driver.clone_dir(src_dir, dst_dir, excluded_files, hardlink_extensions)
}

/// Computes apparent vs. physically allocated bytes (`du` thin/sparse tracking) for `dir`.
///
/// # Errors
/// Returns [`CowError::Io`] if directory traversal fails.
pub fn disk_usage_bytes(dir: &Path) -> CowResult<DiskUsage> {
    let mut apparent = 0u64;
    let mut allocated = 0u64;
    let mut file_count = 0u64;
    if !dir.exists() {
        return Ok(DiskUsage {
            apparent_bytes: 0,
            allocated_bytes: 0,
            file_count: 0,
        });
    }
    for entry in WalkDir::new(dir).follow_links(false) {
        let entry = entry.map_err(|e| {
            CowError::io(
                "walk directory for disk usage",
                e.into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("walkdir error")),
            )
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let meta = entry.metadata().map_err(|e| {
            CowError::io(
                "stat file",
                e.into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("stat")),
            )
        })?;
        apparent = apparent.saturating_add(meta.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            allocated = allocated.saturating_add(meta.blocks().saturating_mul(512));
        }
        #[cfg(not(unix))]
        {
            allocated = allocated.saturating_add(meta.len());
        }
        file_count = file_count.saturating_add(1);
    }
    Ok(DiskUsage {
        apparent_bytes: apparent,
        allocated_bytes: allocated,
        file_count,
    })
}

/// Computes a deterministic SHA-256 content hash over all regular files in `dir`
/// (excluding `excluded_files`) sorted lexicographically by relative path.
///
/// # Errors
/// Returns [`CowError::Io`] if any file cannot be read.
pub fn compute_tree_sha256(dir: &Path, excluded_files: &[&str]) -> CowResult<String> {
    let map = hash_tree_files(dir, excluded_files)?;
    let mut entries: Vec<(&String, &String)> = map.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));

    let mut hasher = Sha256::new();
    for (rel, digest) in entries {
        hasher.update(rel.as_bytes());
        hasher.update(b":");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Computes a structural file-level diff between `base_dir` and `branch_dir`.
///
/// # Errors
/// Returns [`CowError::Io`] if either directory cannot be read.
pub fn diff_directories(
    base_dir: &Path,
    branch_dir: &Path,
    excluded_files: &[&str],
) -> CowResult<TreeDiff> {
    let base_files = hash_tree_files(base_dir, excluded_files)?;
    let branch_files = hash_tree_files(branch_dir, excluded_files)?;

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut modified = Vec::new();
    let mut unchanged_count = 0usize;

    for (rel, branch_hash) in &branch_files {
        match base_files.get(rel) {
            None => added.push(rel.clone()),
            Some(base_hash) if base_hash != branch_hash => modified.push(rel.clone()),
            Some(_) => unchanged_count += 1,
        }
    }
    for rel in base_files.keys() {
        if !branch_files.contains_key(rel) {
            removed.push(rel.clone());
        }
    }

    added.sort();
    removed.sort();
    modified.sort();

    Ok(TreeDiff {
        added,
        removed,
        modified,
        unchanged_count,
    })
}

fn hash_tree_files(dir: &Path, excluded_files: &[&str]) -> CowResult<HashMap<String, String>> {
    let excluded: HashSet<&str> = excluded_files.iter().copied().collect();
    let mut out = HashMap::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in WalkDir::new(dir).follow_links(false) {
        let entry = entry.map_err(|e| {
            CowError::io(
                "walk directory for hashing",
                e.into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("walkdir error")),
            )
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy();
        if excluded.contains(name.as_ref()) {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)
            .map_err(|_| CowError::UnsafePath {
                path: entry.path().to_path_buf(),
            })?
            .to_string_lossy()
            .replace('\\', "/");
        let digest = sha256_file(entry.path())?;
        out.insert(rel, digest);
    }
    Ok(out)
}

/// Computes the lowercase hex SHA-256 digest of one file using 64 KiB streaming reads.
///
/// # Errors
/// Returns [`CowError::Io`] if the file cannot be opened or read.
pub fn sha256_file(path: &Path) -> CowResult<String> {
    let mut reader = BufReader::new(
        File::open(path).map_err(|e| CowError::io(format!("open {}", path.display()), e))?,
    );
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| CowError::io(format!("read {}", path.display()), e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Validates a safe branch slug (`^[a-zA-Z0-9][a-zA-Z0-9/_-]{0,62}$`) without `..`,
/// leading/trailing `/`, or repeated `//`.
///
/// # Errors
/// Returns [`CowError::InvalidBranchName`] on any unsafe or malformed branch name.
pub fn validate_branch_name(name: &str) -> CowResult<String> {
    if name.is_empty()
        || name.len() > 63
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("..")
        || name.contains("//")
        || !name.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_'))
    {
        return Err(CowError::InvalidBranchName(name.to_string()));
    }
    Ok(name.to_string())
}

/// Converts a validated logical branch name (e.g., `"claude/auth"`) into a single
/// atomic sibling directory strictly beneath `branches_dir`.
///
/// # Errors
/// Returns [`CowError::InvalidBranchName`] if `branch` is invalid.
pub fn branch_data_dir(branches_dir: &Path, branch: &str) -> CowResult<PathBuf> {
    validate_branch_name(branch)?;
    if branch == "main" {
        return Ok(branches_dir.join("main"));
    }
    let safe_dir = branch.replace('/', "__");
    Ok(branches_dir.join(safe_dir))
}

/// Returns available free bytes on the filesystem containing `dir` (Unix `statvfs`).
pub fn available_disk_bytes(dir: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let probe = if dir.exists() {
            dir
        } else {
            dir.parent().unwrap_or(Path::new("/"))
        };
        let c_path = CString::new(probe.as_os_str().as_bytes()).ok()?;
        // SAFETY: `libc::statvfs` is a plain C struct safe to zero-initialize before `statvfs(2)`.
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c_path` is NUL-terminated and `stat` points to valid writable storage.
        let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
        if rc != 0 {
            return None;
        }
        #[cfg(target_os = "macos")]
        let (avail, frsize) = (u64::from(stat.f_bavail), stat.f_frsize);
        #[cfg(not(target_os = "macos"))]
        let (avail, frsize) = (stat.f_bavail, stat.f_frsize);
        Some(avail.saturating_mul(frsize))
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "kernel32")]
        extern "system" {
            fn GetDiskFreeSpaceExW(
                lp_directory_name: *const u16,
                lp_free_bytes_available_to_caller: *mut u64,
                lp_total_number_of_bytes: *mut u64,
                lp_total_number_of_free_bytes: *mut u64,
            ) -> i32;
        }
        let probe = if dir.exists() {
            dir
        } else {
            dir.parent().unwrap_or(dir)
        };
        let wide: Vec<u16> = probe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        // SAFETY: `wide` is NUL-terminated UTF-16 and output pointers reference valid stack u64s.
        let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut avail, &mut total, &mut free) };
        if ok != 0 {
            Some(avail)
        } else {
            None
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        None
    }
}

/// Guards against disk exhaustion by ensuring at least `min_free_bytes` remain
/// available on the filesystem hosting `dir` before starting a clone or import.
///
/// # Errors
/// Returns [`CowError::QuotaExceeded`] when available space falls below `min_free_bytes`.
pub fn ensure_sufficient_disk_space(dir: &Path, min_free_bytes: u64) -> CowResult<()> {
    if min_free_bytes == 0 {
        return Ok(());
    }
    if let Some(avail) = available_disk_bytes(dir) {
        if avail < min_free_bytes {
            return Err(CowError::QuotaExceeded(format!(
                "insufficient disk space on {}: {} bytes free, minimum {} bytes required",
                dir.display(),
                avail,
                min_free_bytes
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn storage_backends_detect_and_guard_disk_exhaustion() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let detected = select_backend(CowBackendPreference::Auto, tmp.path());
        assert!(matches!(
            detected.backend(),
            CowBackend::ApfsClonefile
                | CowBackend::LinuxFiclone
                | CowBackend::ZfsClone
                | CowBackend::CopyFallback
        ));
        assert_eq!(
            select_backend(CowBackendPreference::Apfs, tmp.path()).backend(),
            CowBackend::ApfsClonefile
        );
        assert_eq!(
            select_backend(CowBackendPreference::Reflink, tmp.path()).backend(),
            CowBackend::LinuxFiclone
        );
        assert_eq!(
            select_backend(CowBackendPreference::Zfs, tmp.path()).backend(),
            CowBackend::ZfsClone
        );
        assert!(available_disk_bytes(tmp.path()).is_some_and(|b| b > 0));
        assert!(ensure_sufficient_disk_space(tmp.path(), 1024).is_ok());
        assert!(matches!(
            ensure_sufficient_disk_space(tmp.path(), u64::MAX),
            Err(CowError::QuotaExceeded(_))
        ));
    }

    #[test]
    fn validates_branch_names_and_rejects_traversal() {
        assert!(validate_branch_name("main").is_ok());
        assert!(validate_branch_name("claude/auth-fix_1").is_ok());
        for bad in [
            "",
            "/leading",
            "trailing/",
            "a//b",
            "../escape",
            "branch/../main",
            "bad space",
            "bad;rm",
        ] {
            assert!(
                matches!(
                    validate_branch_name(bad),
                    Err(CowError::InvalidBranchName(_))
                ),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn cow_clone_skips_volatile_files_tracks_disk_usage_and_diffs_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("main");
        let dst = tmp.path().join("branch_a");
        fs::create_dir_all(src.join("base")).unwrap();
        fs::write(src.join("PG_VERSION"), "19\n").unwrap();
        fs::write(src.join("postmaster.pid"), "99999\n").unwrap();
        fs::write(src.join("base/table.dat"), b"hello-postgres-cow").unwrap();

        let stats = clone_directory_cow(&src, &dst, &["postmaster.pid"]).unwrap();
        assert_eq!(stats.files_total, 2);
        assert_eq!(stats.files_skipped, 1);
        assert!(!dst.join("postmaster.pid").exists());
        assert_eq!(
            fs::read(dst.join("base/table.dat")).unwrap(),
            b"hello-postgres-cow"
        );

        let usage = disk_usage_bytes(&dst).unwrap();
        assert_eq!(usage.file_count, 2);
        assert!(usage.apparent_bytes >= 21);

        let diff0 = diff_directories(&src, &dst, &["postmaster.pid"]).unwrap();
        assert!(diff0.added.is_empty());
        assert!(diff0.removed.is_empty());
        assert!(diff0.modified.is_empty());
        assert_eq!(diff0.unchanged_count, 2);

        fs::write(dst.join("base/table.dat"), b"mutated-on-branch").unwrap();
        fs::write(dst.join("base/new_index.dat"), b"idx").unwrap();
        let diff1 = diff_directories(&src, &dst, &["postmaster.pid"]).unwrap();
        assert_eq!(diff1.added, vec!["base/new_index.dat"]);
        assert_eq!(diff1.modified, vec!["base/table.dat"]);
        assert_eq!(
            fs::read(src.join("base/table.dat")).unwrap(),
            b"hello-postgres-cow"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cow_clone_rejects_escaping_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("secret.txt");
        fs::write(&outside, "secret").unwrap();
        let src = tmp.path().join("main");
        fs::create_dir_all(&src).unwrap();
        std::os::unix::fs::symlink(&outside, src.join("escape_link")).unwrap();

        let dst = tmp.path().join("cloned");
        let err = clone_directory_cow(&src, &dst, &[]).unwrap_err();
        assert!(matches!(err, CowError::UnsafePath { .. }));
        assert!(
            !dst.exists(),
            "failed clone must clean up staging directory"
        );
    }
}
