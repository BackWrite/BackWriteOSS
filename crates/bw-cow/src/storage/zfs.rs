// SPDX-License-Identifier: Apache-2.0

//! ZFS dataset Copy-on-Write backend (`zfs snapshot` + `zfs clone`).
//!
//! When the source directory is a ZFS dataset mountpoint and the local host has
//! delegated `zfs` permissions, executes `zfs snapshot <dataset>@bw-<id>` followed
//! by `zfs clone -o mountpoint=<dst> <dataset>@bw-<id> <child_dataset>`.
//! Falls back transparently to parallel file copy when ZFS CLI delegation is
//! unavailable or the source is a subdirectory inside a shared dataset.

use crate::error::CowResult;
use crate::storage::fallback::clone_tree_with_fn;
use crate::storage::{CloneStats, CowBackend, CowStorageBackend};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// Local ZFS dataset Copy-on-Write backend.
pub struct ZfsBackend;

impl ZfsBackend {
    /// Resolves the ZFS dataset name mounted directly at `dir`, if any.
    pub fn resolve_dataset_for_mountpoint(dir: &Path) -> Option<String> {
        let out = Command::new("zfs")
            .args(["list", "-H", "-o", "name,mountpoint"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let target = std::fs::canonicalize(dir).ok()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            let mut parts = line.split('\t');
            let (Some(dataset), Some(mount)) = (parts.next(), parts.next()) else {
                continue;
            };
            if Path::new(mount.trim()) == target {
                return Some(dataset.trim().to_string());
            }
        }
        None
    }

    /// Attempts a native `zfs snapshot` + `zfs clone` when `src_dir` is a ZFS
    /// dataset mountpoint. Returns `Some(CloneStats)` on success or `None` to fall back.
    fn try_zfs_dataset_clone(
        src_dir: &Path,
        dst_dir: &Path,
        excluded_files: &[&str],
    ) -> Option<CloneStats> {
        let started = Instant::now();
        let dataset = Self::resolve_dataset_for_mountpoint(src_dir)?;
        let parent_ds = dataset.rsplit_once('/').map(|(p, _)| p).unwrap_or(&dataset);
        let slug = dst_dir.file_name()?.to_string_lossy();
        let snap_tag = format!(
            "{dataset}@bw-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..10]
        );
        let child_ds = format!("{parent_ds}/{slug}");

        let snap_status = Command::new("zfs")
            .args(["snapshot", &snap_tag])
            .status()
            .ok()?;
        if !snap_status.success() {
            return None;
        }

        let mount_arg = format!("mountpoint={}", dst_dir.display());
        let clone_status = Command::new("zfs")
            .args(["clone", "-o", &mount_arg, &snap_tag, &child_ds])
            .status()
            .ok()?;
        if !clone_status.success() {
            let _ = Command::new("zfs").args(["destroy", &snap_tag]).status();
            return None;
        }

        // Strip volatile lock/PID files inside the newly mounted ZFS clone.
        let mut skipped = 0u64;
        for name in excluded_files {
            let p = dst_dir.join(name);
            if p.exists() && std::fs::remove_file(&p).is_ok() {
                skipped = skipped.saturating_add(1);
            }
        }

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Some(CloneStats {
            backend: CowBackend::ZfsClone,
            files_total: 0,
            files_reflinked: 0,
            files_hardlinked: 0,
            files_copied: 0,
            files_skipped: skipped,
            logical_bytes: 0,
            duration_ms,
        })
    }

    /// Destroys a ZFS clone dataset mounted at `mount_dir` and reaps its origin
    /// `@bw-*` snapshot if no other clones depend on it.
    pub fn destroy_dataset_and_origin_snapshot(mount_dir: &Path) -> bool {
        let Some(dataset) = Self::resolve_dataset_for_mountpoint(mount_dir) else {
            return false;
        };
        let origin = Command::new("zfs")
            .args(["get", "-H", "-o", "value", "origin", &dataset])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|s| s != "-" && s.contains("@bw-"));

        let destroyed = Command::new("zfs")
            .args(["destroy", "-r", &dataset])
            .status()
            .is_ok_and(|s| s.success());
        if destroyed {
            if let Some(snap) = origin {
                let _ = Command::new("zfs").args(["destroy", &snap]).status();
            }
        }
        destroyed
    }
}

impl CowStorageBackend for ZfsBackend {
    fn backend(&self) -> CowBackend {
        CowBackend::ZfsClone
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
        if let Some(stats) = Self::try_zfs_dataset_clone(src_dir, dst_dir, excluded_files) {
            return Ok(stats);
        }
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
