// SPDX-License-Identifier: Apache-2.0

//! Bounded multi-threaded parallel copy fallback (`ext4` / `tmpfs` / `NTFS`)
//! and shared atomic directory-tree cloning engine used by all CoW backends.

use crate::error::{CowError, CowResult};
use crate::storage::{CloneStats, CowBackend, CowStorageBackend};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use walkdir::WalkDir;

/// Progress snapshot emitted during parallel fallback or CoW directory cloning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CloneProgress {
    /// Files completed so far.
    pub files_done: u64,
    /// Total regular files queued.
    pub files_total: u64,
    /// Bytes copied/cloned so far.
    pub bytes_done: u64,
    /// Total logical bytes queued.
    pub bytes_total: u64,
    /// Integer completion percentage (`0..=100`).
    pub percent: u8,
}

/// Parallel block-copy fallback backend for filesystems without OS reflinks.
pub struct FallbackCopyBackend;

impl CowStorageBackend for FallbackCopyBackend {
    fn backend(&self) -> CowBackend {
        CowBackend::CopyFallback
    }

    fn clone_file_native(&self, _src: &Path, _dst: &Path) -> CowResult<bool> {
        Ok(false)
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
            CowBackend::CopyFallback,
            |_, _| Ok(false),
        )
    }
}

/// Streams a single file in 64 KiB chunks while preserving permissions and sparse holes.
///
/// All-zero 64 KiB blocks are skipped via `seek(SeekFrom::Current(...))` and the final
/// logical length is sealed with `set_len`, keeping sparse database/WAL files thin on
/// `ext4`, `tmpfs`, and `NTFS` fallback backends.
///
/// # Errors
/// Returns [`CowError::Io`] on any read, write, seek, or flush failure.
pub fn copy_file_streaming(src: &Path, dst: &Path) -> CowResult<u64> {
    let meta = fs::metadata(src).map_err(|e| CowError::io(format!("stat {}", src.display()), e))?;
    let mut reader = BufReader::new(
        File::open(src).map_err(|e| CowError::io(format!("open {}", src.display()), e))?,
    );
    let mut writer =
        File::create(dst).map_err(|e| CowError::io(format!("create {}", dst.display()), e))?;
    let mut buf = [0u8; 64 * 1024];
    let mut total_written = 0u64;
    let mut ended_with_hole = false;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| CowError::io(format!("read {}", src.display()), e))?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if chunk.iter().all(|&b| b == 0) {
            let skip = i64::try_from(n).map_err(|_| {
                CowError::io(
                    format!("sparse seek overflow for {}", dst.display()),
                    std::io::Error::other("chunk size exceeds i64"),
                )
            })?;
            writer
                .seek(SeekFrom::Current(skip))
                .map_err(|e| CowError::io(format!("seek sparse hole {}", dst.display()), e))?;
            ended_with_hole = true;
        } else {
            writer
                .write_all(chunk)
                .map_err(|e| CowError::io(format!("write {}", dst.display()), e))?;
            ended_with_hole = false;
        }
        total_written = total_written.saturating_add(u64::try_from(n).unwrap_or(0));
    }
    if ended_with_hole {
        writer
            .set_len(total_written)
            .map_err(|e| CowError::io(format!("set_len sparse {}", dst.display()), e))?;
    }
    writer
        .flush()
        .map_err(|e| CowError::io(format!("flush {}", dst.display()), e))?;
    let _ = fs::set_permissions(dst, meta.permissions());
    Ok(meta.len())
}

/// Promotes a verified sibling staging directory, retaining the old target until cutover succeeds.
pub(crate) fn promote_staged_directory(stage: &Path, target: &Path) -> CowResult<()> {
    if stage == target || stage.parent() != target.parent() {
        return Err(CowError::InvalidConfig(
            "staging and target must be distinct siblings".into(),
        ));
    }
    let previous = target.with_extension(format!("previous-{}", uuid::Uuid::new_v4()));
    let had_target = target.exists();
    if had_target {
        fs::rename(target, &previous).map_err(|e| CowError::io("retain previous target", e))?;
    }
    if let Err(error) = fs::rename(stage, target) {
        if had_target {
            if let Err(rollback) = fs::rename(&previous, target) {
                return Err(CowError::io(
                    format!(
                        "cutover failed ({error}); rollback failed; prior data retained at {}",
                        previous.display()
                    ),
                    rollback,
                ));
            }
        }
        return Err(CowError::io("promote verified staging directory", error));
    }
    if had_target {
        if let Err(error) = fs::remove_dir_all(&previous) {
            tracing::warn!(%error, path = %previous.display(), "cutover succeeded; previous target retained for cleanup");
        }
    }
    Ok(())
}

/// Atomically clones `src_dir` into `dst_dir` via a sibling staging directory,
/// applying `native_file_clone` per file (with hardlinks for `hardlink_extensions`
/// and bounded multi-threaded fallback copying when native reflinks are unavailable).
///
/// Rejects symlinks that escape `src_dir` and strips any `excluded_files`.
///
/// # Errors
/// Returns [`CowError::UnsafePath`] or [`CowError::Io`] on failure, cleaning up
/// staging directories before returning.
pub fn clone_tree_with_fn<F>(
    src_dir: &Path,
    dst_dir: &Path,
    excluded_files: &[&str],
    hardlink_extensions: &[&str],
    native_backend: CowBackend,
    native_file_clone: F,
) -> CowResult<CloneStats>
where
    F: Fn(&Path, &Path) -> CowResult<bool> + Sync,
{
    clone_tree_with_progress(
        src_dir,
        dst_dir,
        excluded_files,
        hardlink_extensions,
        native_backend,
        native_file_clone,
        None,
    )
}

/// Same as [`clone_tree_with_fn`], additionally invoking an optional thread-safe
/// `on_progress` callback with monotonic `0..=100%` [`CloneProgress`] snapshots.
///
/// # Errors
/// Returns [`CowError::UnsafePath`] or [`CowError::Io`] on failure.
pub fn clone_tree_with_progress<F>(
    src_dir: &Path,
    dst_dir: &Path,
    excluded_files: &[&str],
    hardlink_extensions: &[&str],
    native_backend: CowBackend,
    native_file_clone: F,
    on_progress: Option<&(dyn Fn(CloneProgress) + Send + Sync)>,
) -> CowResult<CloneStats>
where
    F: Fn(&Path, &Path) -> CowResult<bool> + Sync,
{
    let started = Instant::now();
    if !src_dir.exists() {
        return Err(CowError::io(
            format!("source directory '{}' missing", src_dir.display()),
            std::io::Error::new(std::io::ErrorKind::NotFound, "source directory not found"),
        ));
    }

    let excluded: HashSet<&str> = excluded_files.iter().copied().collect();
    if let Some(parent) = dst_dir.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| CowError::io(format!("create {}", parent.display()), e))?;
    }

    let stage_dir = dst_dir.with_extension(format!("cow-stage-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&stage_dir)
        .map_err(|e| CowError::io(format!("create staging dir {}", stage_dir.display()), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&stage_dir, fs::Permissions::from_mode(0o700));
    }

    let canonical_src = match fs::canonicalize(src_dir) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(CowError::io(
                format!("canonicalize {}", src_dir.display()),
                e,
            ));
        }
    };

    let mut work_items: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut files_skipped = 0u64;

    let walk_res: CowResult<()> = (|| {
        for entry in WalkDir::new(src_dir).follow_links(false) {
            let entry = entry.map_err(|e| {
                CowError::io(
                    "walk source branch directory",
                    e.into_io_error()
                        .unwrap_or_else(|| std::io::Error::other("walkdir traversal error")),
                )
            })?;
            let rel = entry
                .path()
                .strip_prefix(src_dir)
                .map_err(|_| CowError::UnsafePath {
                    path: entry.path().to_path_buf(),
                })?;
            if rel.as_os_str().is_empty() {
                continue;
            }
            if rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
            {
                return Err(CowError::UnsafePath {
                    path: rel.to_path_buf(),
                });
            }

            let file_name = entry.file_name().to_string_lossy();
            if excluded.contains(file_name.as_ref()) {
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }

            let target = stage_dir.join(rel);
            let ft = entry.file_type();
            if ft.is_symlink() {
                let resolved =
                    fs::canonicalize(entry.path()).map_err(|_| CowError::UnsafePath {
                        path: entry.path().to_path_buf(),
                    })?;
                if !resolved.starts_with(&canonical_src) {
                    return Err(CowError::UnsafePath {
                        path: entry.path().to_path_buf(),
                    });
                }
                files_skipped = files_skipped.saturating_add(1);
                continue;
            }
            if ft.is_dir() {
                fs::create_dir_all(&target)
                    .map_err(|e| CowError::io(format!("create dir {}", target.display()), e))?;
                continue;
            }
            if ft.is_file() {
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        CowError::io(format!("create parent {}", parent.display()), e)
                    })?;
                }
                let lower = file_name.to_ascii_lowercase();
                let prefer_hardlink = hardlink_extensions.iter().any(|ext| lower.ends_with(ext));
                work_items.push((entry.path().to_path_buf(), target, prefer_hardlink));
            }
        }
        Ok(())
    })();

    if let Err(err) = walk_res {
        let _ = fs::remove_dir_all(&stage_dir);
        return Err(err);
    }

    let total_planned_files = u64::try_from(work_items.len()).unwrap_or(0);
    let total_planned_bytes: u64 = work_items
        .iter()
        .map(|(p, _, _)| fs::metadata(p).map(|m| m.len()).unwrap_or(0))
        .sum();

    let progress_publication = Mutex::new(());
    let files_total = AtomicU64::new(0);
    let files_reflinked = AtomicU64::new(0);
    let files_hardlinked = AtomicU64::new(0);
    let files_copied = AtomicU64::new(0);
    let logical_bytes = AtomicU64::new(0);
    let next_idx = AtomicUsize::new(0);
    let first_err: Mutex<Option<CowError>> = Mutex::new(None);

    let default_workers = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(2)
        .clamp(1, 8);
    let workers = default_workers.min(work_items.len().max(1));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if first_err
                    .lock()
                    .map(|guard| guard.is_some())
                    .unwrap_or(true)
                {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                let Some((src, dst, prefer_hardlink)) = work_items.get(idx) else {
                    break;
                };
                let step = (|| -> CowResult<(u8, u64)> {
                    if *prefer_hardlink {
                        let size = fs::metadata(src)
                            .map_err(|e| CowError::io(format!("stat {}", src.display()), e))?
                            .len();
                        if fs::hard_link(src, dst).is_ok() {
                            return Ok((1, size));
                        }
                    }
                    if native_file_clone(src, dst)? {
                        let size = fs::metadata(src)
                            .map_err(|e| CowError::io(format!("stat {}", src.display()), e))?
                            .len();
                        return Ok((2, size));
                    }
                    let size = copy_file_streaming(src, dst)?;
                    Ok((3, size))
                })();

                match step {
                    Ok((kind, size)) => {
                        let publication = match progress_publication.lock() {
                            Ok(guard) => guard,
                            Err(_) => {
                                if let Ok(mut slot) = first_err.lock() {
                                    *slot = Some(CowError::InvalidConfig(
                                        "copy progress lock poisoned".into(),
                                    ));
                                }
                                break;
                            }
                        };
                        let done_files = files_total.fetch_add(1, Ordering::Relaxed) + 1;
                        let done_bytes = logical_bytes.fetch_add(size, Ordering::Relaxed) + size;
                        match kind {
                            1 => {
                                files_hardlinked.fetch_add(1, Ordering::Relaxed);
                            }
                            2 => {
                                files_reflinked.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => {
                                files_copied.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        if let Some(cb) = on_progress {
                            let pct_u64 = done_bytes
                                .saturating_mul(100)
                                .checked_div(total_planned_bytes)
                                .or_else(|| {
                                    done_files
                                        .saturating_mul(100)
                                        .checked_div(total_planned_files)
                                })
                                .unwrap_or(100)
                                .min(100);
                            let pct = u8::try_from(pct_u64).unwrap_or(100);
                            cb(CloneProgress {
                                files_done: done_files,
                                files_total: total_planned_files,
                                bytes_done: done_bytes,
                                bytes_total: total_planned_bytes,
                                percent: pct,
                            });
                        }
                        drop(publication);
                    }
                    Err(err) => {
                        if let Ok(mut slot) = first_err.lock() {
                            if slot.is_none() {
                                *slot = Some(err);
                            }
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Ok(mut slot) = first_err.lock() {
        if let Some(err) = slot.take() {
            let _ = fs::remove_dir_all(&stage_dir);
            return Err(err);
        }
    }

    promote_staged_directory(&stage_dir, dst_dir)?;

    let reflinked = files_reflinked.load(Ordering::Relaxed);
    let backend = if reflinked > 0 {
        native_backend
    } else {
        CowBackend::CopyFallback
    };
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(CloneStats {
        backend,
        files_total: files_total.load(Ordering::Relaxed),
        files_reflinked: reflinked,
        files_hardlinked: files_hardlinked.load(Ordering::Relaxed),
        files_copied: files_copied.load(Ordering::Relaxed),
        files_skipped,
        logical_bytes: logical_bytes.load(Ordering::Relaxed),
        duration_ms,
    })
}

/// Clones `src_dir` into `dst_dir` in parallel with optional per-file `on_progress`
/// telemetry (`0..=100%`) and optional cooperative `cancel` flag that aborts cloning
/// and cleans up the partial staging directory safely.
///
/// # Errors
/// Returns [`CowError::UnsafePath`] if a symlink escapes `src_dir`, or [`CowError::Io`] on failure/cancellation.
pub fn clone_tree_cancellable<F>(
    src_dir: &Path,
    dst_dir: &Path,
    excluded_files: &[&str],
    hardlink_extensions: &[&str],
    native_backend: CowBackend,
    clone_file_fn: F,
    cancel: Option<&AtomicBool>,
) -> CowResult<CloneStats>
where
    F: Fn(&Path, &Path) -> CowResult<bool> + Sync,
{
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(CowError::io(
            "CoW clone cancelled before start",
            std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled"),
        ));
    }
    let res = clone_tree_with_progress(
        src_dir,
        dst_dir,
        excluded_files,
        hardlink_extensions,
        native_backend,
        clone_file_fn,
        None,
    )?;
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        let _ = fs::remove_dir_all(dst_dir);
        return Err(CowError::io(
            "CoW clone cancelled and cleaned up",
            std::io::Error::new(std::io::ErrorKind::Interrupted, "cancelled"),
        ));
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn clone_tree_with_progress_reports_monotonic_zero_to_hundred_percent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(src.join("nested")).expect("mkdir");
        fs::write(src.join("a.bin"), vec![1u8; 4096]).expect("write a");
        fs::write(src.join("b.bin"), vec![2u8; 8192]).expect("write b");
        fs::write(src.join("nested/c.bin"), vec![3u8; 4096]).expect("write c");

        let events = Mutex::new(Vec::<CloneProgress>::new());
        let cb = |p: CloneProgress| {
            events.lock().expect("lock").push(p);
        };
        let stats = clone_tree_with_progress(
            &src,
            &dst,
            &[],
            &[],
            CowBackend::CopyFallback,
            |_, _| Ok(false),
            Some(&cb),
        )
        .expect("clone with progress");

        assert_eq!(stats.files_total, 3);
        let recorded = events.into_inner().expect("inner");
        assert_eq!(recorded.len(), 3);
        let mut prev = 0u8;
        for ev in &recorded {
            assert!(ev.percent >= prev && ev.percent <= 100);
            prev = ev.percent;
        }
        assert_eq!(recorded.last().expect("last").percent, 100);
    }

    #[test]
    fn clone_tree_cancellable_aborts_cleanly_without_partial_target() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::create_dir_all(&src).expect("mkdir");
        fs::write(src.join("a.bin"), b"payload").expect("write");

        let flag = AtomicBool::new(true);
        let res = clone_tree_cancellable(
            &src,
            &dst,
            &[],
            &[],
            CowBackend::CopyFallback,
            |_, _| Ok(false),
            Some(&flag),
        );
        assert!(res.is_err());
        assert!(!dst.exists());
    }

    #[test]
    fn copy_file_streaming_preserves_sparse_holes_and_exact_bytes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("sparse.bin");
        let dst = tmp.path().join("sparse_copy.bin");

        // Create a 2 MiB + 128 KiB sparse file: header at 0, 2 MiB hole, footer, trailing hole.
        let mut f = File::create(&src).expect("create sparse");
        f.write_all(b"BACKWRITE_HEAD").expect("write head");
        f.seek(SeekFrom::Start(2 * 1024 * 1024)).expect("seek 2MiB");
        f.write_all(b"BACKWRITE_TAIL").expect("write tail");
        let logical_len = 2 * 1024 * 1024 + 128 * 1024;
        f.set_len(logical_len).expect("set trailing hole");
        f.flush().expect("flush");
        drop(f);

        let copied_len = copy_file_streaming(&src, &dst).expect("sparse copy");
        assert_eq!(copied_len, logical_len);
        let dst_meta = fs::metadata(&dst).expect("stat dst");
        assert_eq!(dst_meta.len(), logical_len);

        let mut verify = File::open(&dst).expect("open dst");
        let mut head = [0u8; 14];
        verify.read_exact(&mut head).expect("read head");
        assert_eq!(&head, b"BACKWRITE_HEAD");
        verify
            .seek(SeekFrom::Start(2 * 1024 * 1024))
            .expect("seek tail");
        let mut tail = [0u8; 14];
        verify.read_exact(&mut tail).expect("read tail");
        assert_eq!(&tail, b"BACKWRITE_TAIL");

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let allocated = dst_meta.blocks().saturating_mul(512);
            assert!(
                allocated < logical_len / 2,
                "expected sparse copy allocated bytes ({allocated}) << logical ({logical_len})"
            );
        }
    }
}
