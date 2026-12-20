// SPDX-License-Identifier: Apache-2.0

//! Idle auto-sleep and TTL expiration reaper (`prune`) for Copy-on-Write branches.

use crate::error::{CowError, CowResult};
use crate::lineage::{BranchState, LineageStore};
use crate::runtime::stop_branch_locked;
use crate::storage::disk_usage_bytes;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Options controlling which branches [`prune_branches`] deletes.
#[derive(Debug, Clone, Copy, Default)]
pub struct PruneOptions {
    /// Remove branches currently in [`BranchState::Sleeping`].
    pub idle_only: bool,
    /// Remove branches whose age (`now - created_at`) exceeds `ttl_minutes`.
    pub expired_only: bool,
}

/// Summary returned by [`prune_branches`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneReport {
    /// Branch names that were stopped and deleted.
    pub removed: Vec<String>,
    /// Branch names skipped because they still have active child branches.
    pub skipped_with_children: Vec<String>,
    /// Branch names skipped because they hold an active multiplayer write lock or connection.
    pub skipped_active: Vec<String>,
    /// Apparent storage bytes reclaimed across pruned branches.
    pub reclaimed_bytes: u64,
}

/// Stops running non-`main` branches whose idle duration exceeds `idle_sleep_minutes`
/// and transitions them into [`BranchState::Sleeping`], skipping branches holding an
/// active multiplayer write lock.
///
/// # Errors
/// Returns [`CowError::Metadata`] on SQLite query failures.
pub async fn sweep_idle_branches(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    now: DateTime<Utc>,
) -> CowResult<Vec<String>> {
    let mut slept = Vec::new();
    for b in store.list_branches(instance)? {
        let _operation = match crate::operation::lock(bw_home, instance, &b.name) {
            Ok(lock) => lock,
            Err(CowError::BranchLocked { .. }) => continue,
            Err(e) => return Err(e),
        };
        if crate::reset::pending(bw_home, instance, &b.name) {
            continue;
        }
        let Some(b) = store.get_branch(instance, &b.name)? else {
            continue;
        };
        if b.name == "main" || b.state != BranchState::Running || b.idle_sleep_minutes == 0 {
            continue;
        }
        // Protect branches actively claimed by an agent until the lease expires.
        if store.get_active_lock(instance, &b.name, now)?.is_some() {
            continue;
        }
        let idle_limit = Duration::minutes(i64::from(b.idle_sleep_minutes));
        if now.signed_duration_since(b.last_active_at) >= idle_limit {
            stop_branch_locked(bw_home, store, instance, &b.name).await?;
            slept.push(b.name);
        }
    }
    Ok(slept)
}

/// Reaps idle and/or TTL-expired non-`main`, non-`FROZEN` branches cleanly,
/// skipping any branch that still has child branches or an active write lock,
/// and reports reclaimed storage bytes.
///
/// # Errors
/// Returns [`CowError::Metadata`] or [`CowError::Io`] on failure.
pub async fn prune_branches(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    opts: PruneOptions,
    now: DateTime<Utc>,
) -> CowResult<PruneReport> {
    let mut removed = Vec::new();
    let mut skipped_with_children = Vec::new();
    let mut skipped_active = Vec::new();
    let mut reclaimed_bytes = 0u64;

    // First auto-sleep any newly idle branches so `--idle` catches them immediately.
    let _ = sweep_idle_branches(bw_home, store, instance, now).await?;

    let match_idle = opts.idle_only || !opts.expired_only;
    let match_expired = opts.expired_only || !opts.idle_only;

    for b in store.list_branches(instance)? {
        let _operation = match crate::operation::lock(bw_home, instance, &b.name) {
            Ok(lock) => lock,
            Err(CowError::BranchLocked { .. }) => {
                skipped_active.push(b.name);
                continue;
            }
            Err(e) => return Err(e),
        };
        if crate::reset::pending(bw_home, instance, &b.name) {
            skipped_active.push(b.name);
            continue;
        }
        let Some(b) = store.get_branch(instance, &b.name)? else {
            continue;
        };
        if matches!(
            b.state,
            BranchState::Creating | BranchState::Error | BranchState::Deleting
        ) {
            skipped_active.push(b.name);
            continue;
        }
        if b.name == "main"
            || b.state == BranchState::Frozen
            || store.branch_pinned(instance, &b.name)?
        {
            continue;
        }
        let is_idle = b.state == BranchState::Sleeping;
        let is_expired = b.ttl_minutes > 0
            && now.signed_duration_since(b.created_at)
                >= Duration::minutes(i64::from(b.ttl_minutes));

        let should_prune = (match_idle && is_idle) || (match_expired && is_expired);
        if !should_prune {
            continue;
        }

        if store.get_active_lock(instance, &b.name, now)?.is_some() {
            skipped_active.push(b.name);
            continue;
        }

        let children = store.child_branches(instance, &b.name)?;
        if !children.is_empty() {
            skipped_with_children.push(b.name);
            continue;
        }

        let bytes = disk_usage_bytes(Path::new(&b.data_dir))
            .map(|d| d.apparent_bytes)
            .unwrap_or(0);
        crate::branch::delete_branch_locked(bw_home, store, instance, &b.name, false).await?;
        reclaimed_bytes = reclaimed_bytes.saturating_add(bytes);
        removed.push(b.name);
    }

    Ok(PruneReport {
        removed,
        skipped_with_children,
        skipped_active,
        reclaimed_bytes,
    })
}
