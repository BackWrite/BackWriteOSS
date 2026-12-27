// SPDX-License-Identifier: Apache-2.0

//! Branch lifecycle operations: `create`, `ls` (`--tree`), `inspect`, `diff`,
//! `reset`, `snapshot` (`--tag`), `sleep`, `wake`, `prune`, `rm`, and
//! multiplayer `claim` / `release` / `handoff`.

use crate::branch_policy::BranchSafetyPolicy;
use crate::config::BackwriteCowConfig;
use crate::error::{CowError, CowResult};
use crate::lineage::{BranchLockRecord, BranchRecord, BranchState, LineageStore, SnapshotRecord};
use crate::quiesce::{
    abort_quiesce, acquire_quiesce_journaled, cow_profile_for, release_quiesce,
    sanitize_and_rebind_branch,
};
use crate::runtime::{inspect_branch_runtime, start_branch, BranchRuntimeStatus};
use crate::storage::{
    branch_data_dir, clone_directory_cow_with_options, compute_tree_sha256, diff_directories,
    disk_usage_bytes, validate_branch_name, DiskUsage, TreeDiff,
};
use crate::ttl::{prune_branches, sweep_idle_branches, PruneOptions, PruneReport};
use bw_engine::catalog::{resolve_spec, RuntimeMode};
use bw_engine::drivers::{driver_for, InstancePaths};
use bw_engine::supervisor::{is_port_available, load_instance_config};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

struct BranchCreationGuard {
    store: LineageStore,
    record: BranchRecord,
    armed: bool,
}
impl Drop for BranchCreationGuard {
    fn drop(&mut self) {
        if self.armed && self.store.fail_branch_creation(&self.record).is_err() {
            tracing::error!("cannot persist interrupted branch creation");
        }
    }
}

/// Options for creating a new Copy-on-Write branch.
#[derive(Debug, Clone)]
pub struct CreateBranchOptions {
    /// Target instance name (`~/.backwrite/instances/<instance>`).
    pub instance: String,
    /// New branch name (e.g., `"claude/auth"`).
    pub name: String,
    /// Parent branch name (defaults to `"main"`).
    pub parent: String,
    /// Optional immutable snapshot ID or tag to branch from instead of a live branch.
    pub from_snapshot: Option<String>,
    /// Optional target same-engine release for cross-version CoW upgrade testing.
    pub upgrade_to: Option<String>,
    /// Optional explicit localhost TCP port (allocated in `cow.port_range` when `None`).
    pub port: Option<u16>,
    /// Optional idle auto-sleep timeout in minutes (defaults to `cow.idle_sleep_after`).
    pub idle_sleep_minutes: Option<u32>,
    /// Optional branch expiration TTL in minutes (defaults to `cow.default_ttl`).
    pub ttl_minutes: Option<u32>,
    /// Optional agent ID to immediately acquire a multiplayer write lock on creation.
    pub claim_agent: Option<String>,
    /// Branch data-scope, PII-masking, AST, and role policy applied on creation.
    pub safety: BranchSafetyPolicy,
}

impl CreateBranchOptions {
    /// Builds default options branching off `"main"`.
    pub fn from_main(instance: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            name: name.into(),
            parent: "main".to_string(),
            from_snapshot: None,
            upgrade_to: None,
            port: None,
            idle_sleep_minutes: None,
            ttl_minutes: None,
            claim_agent: None,
            safety: BranchSafetyPolicy::default(),
        }
    }
}

/// Rich inspection payload returned by `backwrite branch inspect <name>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchInspect {
    /// Stored branch lineage record.
    pub branch: BranchRecord,
    /// Local connection DSN / URI targeting this branch.
    pub dsn: String,
    /// Apparent vs. physically allocated disk usage (`du` thin tracking).
    pub disk_usage: DiskUsage,
    /// Active multiplayer lock owner, if claimed.
    pub active_lock: Option<BranchLockRecord>,
    /// Direct child branches descending from this branch.
    pub children: Vec<String>,
}

/// Ensures the root `"main"` branch is registered in SQLite for `instance`.
///
/// # Errors
/// Returns [`CowError::Engine`] if `instance` does not exist.
pub fn ensure_main_registered(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
) -> CowResult<BranchRecord> {
    let cfg = load_instance_config(bw_home, instance)?;
    let paths = InstancePaths::for_instance(bw_home, instance);
    let unix_socket = paths
        .unix_socket_path(cfg.engine, cfg.port)
        .map(|path| path.display().to_string());
    let full_version = cfg.expected_exact_version().to_string();
    let data_dir = paths.main_data_dir.display().to_string();
    if let Some(mut existing) = store.get_branch(instance, "main")? {
        let stale = existing.engine != cfg.engine
            || existing.version != cfg.version
            || existing.full_version != full_version
            || existing.port != cfg.port
            || existing.unix_socket != unix_socket
            || existing.data_dir != data_dir
            || existing.config_path.is_some();
        if stale {
            existing.engine = cfg.engine;
            existing.version = cfg.version.clone();
            existing.full_version = full_version;
            existing.port = cfg.port;
            existing.unix_socket = unix_socket;
            existing.data_dir = data_dir;
            existing.config_path = None;
            store.upsert_branch(&existing)?;
        }
        return Ok(existing);
    }
    let _maintenance = bw_engine::maintenance::read_access(bw_home, instance)?;
    let now = Utc::now();
    let main_rec = BranchRecord {
        branch_id: format!("br-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
        instance: instance.to_string(),
        name: "main".to_string(),
        parent_branch: None,
        base_snapshot_id: None,
        engine: cfg.engine,
        version: cfg.version.clone(),
        full_version,
        port: cfg.port,
        unix_socket,
        data_dir,
        config_path: None,
        state: BranchState::Running,
        idle_sleep_minutes: 0,
        ttl_minutes: 0,
        last_active_at: now,
        created_at: now,
        clone_stats: None,
    };
    store.upsert_branch(&main_rec)?;
    Ok(main_rec)
}

/// Creates a new Copy-on-Write branch with quota enforcement, port-range allocation,
/// live pre-clone quiesce, per-engine sanitization, and optional multiplayer lock claim.
///
/// # Errors
/// Returns typed [`CowError`] on validation, quota, quiesce, or I/O failures.
pub async fn create_branch(
    bw_home: &Path,
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    opts: &CreateBranchOptions,
) -> CowResult<BranchRecord> {
    if opts.name.replace('/', "__").starts_with("bw-internal__") {
        return Err(CowError::ProtectedBranch(opts.name.clone()));
    }
    create_internal_branch(bw_home, store, cow_cfg, opts).await
}

pub(crate) async fn create_internal_branch(
    bw_home: &Path,
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    opts: &CreateBranchOptions,
) -> CowResult<BranchRecord> {
    let _snapshot_guard = if opts.from_snapshot.is_some() {
        Some(crate::operation::read_lock(
            bw_home,
            &opts.instance,
            "snapshot-catalog",
        )?)
    } else {
        None
    };
    validate_branch_name(&opts.name)?;
    let operation = crate::operation::lock(bw_home, &opts.instance, &opts.name)?;
    validate_branch_name(&opts.parent)?;
    if opts.parent == opts.name {
        return Err(CowError::InvalidConfig(
            "a branch cannot clone itself".into(),
        ));
    }
    let _source_operation = if opts.from_snapshot.is_none() {
        Some(crate::operation::read_lock(
            bw_home,
            &opts.instance,
            &opts.parent,
        )?)
    } else {
        None
    };
    if opts.name == "main" {
        return Err(CowError::ProtectedBranch("main".to_string()));
    }

    let mut cfg = load_instance_config(bw_home, &opts.instance)?;
    crate::branch_policy::validate_branch_safety(cfg.engine, &opts.safety)?;
    if opts
        .claim_agent
        .as_deref()
        .is_some_and(|agent| agent.trim().is_empty())
    {
        return Err(CowError::InvalidConfig(
            "claim_agent must not be empty when provided".into(),
        ));
    }
    let paths = InstancePaths::for_instance(bw_home, &opts.instance);
    ensure_main_registered(bw_home, store, &opts.instance)?;

    if store.get_branch(&opts.instance, &opts.name)?.is_some() {
        return Err(CowError::BranchAlreadyExists {
            instance: opts.instance.clone(),
            branch: opts.name.clone(),
        });
    }

    // Enforce `cow.max_branches` and `cow.max_storage_gb` guard caps (excluding `main`).
    let existing = store.list_branches(&opts.instance)?;
    let non_main_count = existing.iter().filter(|b| b.name != "main").count();
    if non_main_count >= cow_cfg.cow.max_branches {
        return Err(CowError::QuotaExceeded(format!(
            "instance '{}' reached max_branches limit ({}); run `backwrite branch prune` or raise `cow.max_branches`",
            opts.instance, cow_cfg.cow.max_branches
        )));
    }
    if cow_cfg.cow.max_storage_gb > 0 {
        let mut total_alloc = 0u64;
        for b in existing.iter().filter(|b| b.name != "main") {
            let du = disk_usage_bytes(Path::new(&b.data_dir))?;
            total_alloc = total_alloc.saturating_add(du.allocated_bytes);
        }
        let max_bytes = cow_cfg
            .cow
            .max_storage_gb
            .saturating_mul(1024 * 1024 * 1024);
        if total_alloc >= max_bytes {
            return Err(CowError::QuotaExceeded(format!(
                "instance '{}' branch storage ({total_alloc} B) reached max_storage_gb ({} GiB)",
                opts.instance, cow_cfg.cow.max_storage_gb
            )));
        }
    }

    let (src_dir, snap_id, source_port, source_runtime, source_parent): (
        PathBuf,
        Option<String>,
        u16,
        crate::snapshot_runtime::SnapshotRuntime,
        String,
    ) = if let Some(sid) = &opts.from_snapshot {
        let snap =
            store
                .get_snapshot(&opts.instance, sid)?
                .ok_or_else(|| CowError::SnapshotNotFound {
                    instance: opts.instance.clone(),
                    snapshot_id: sid.clone(),
                })?;
        (
            PathBuf::from(&snap.data_dir),
            Some(snap.snapshot_id.clone()),
            0,
            crate::snapshot_runtime::SnapshotRuntime::read(&snap)?,
            snap.source_branch.clone(),
        )
    } else {
        let parent_rec = store
            .get_branch(&opts.instance, &opts.parent)?
            .ok_or_else(|| CowError::BranchNotFound {
                instance: opts.instance.clone(),
                branch: opts.parent.clone(),
            })?;
        if crate::reset::pending(bw_home, &opts.instance, &opts.parent) {
            return Err(CowError::InvalidConfig("source has a pending reset".into()));
        }
        if matches!(
            parent_rec.state,
            BranchState::Creating | BranchState::Error | BranchState::Deleting
        ) {
            return Err(CowError::InvalidConfig(
                "source branch is not ready for cloning".into(),
            ));
        }
        (
            PathBuf::from(&parent_rec.data_dir),
            parent_rec.base_snapshot_id.clone(),
            parent_rec.port,
            crate::snapshot_runtime::SnapshotRuntime::from_branch(&parent_rec),
            parent_rec.name.clone(),
        )
    };

    if source_parent == opts.name {
        return Err(CowError::InvalidConfig(
            "snapshot source and fork must have distinct branch names to preserve lineage".into(),
        ));
    }
    if source_runtime.engine != cfg.engine {
        return Err(CowError::InvalidConfig(
            "source runtime engine differs from the owning instance".into(),
        ));
    }
    cfg.version = source_runtime.version;
    cfg.full_version = source_runtime.full_version;

    let profile = cow_profile_for(cfg.engine)?;
    let (target_version, target_full_version) = if let Some(ref up_spec) = opts.upgrade_to {
        if !profile.supports_version_upgrade_branch {
            return Err(CowError::InvalidImportSpec(format!(
                "engine '{}' does not support cross-version CoW upgrade branches",
                cfg.engine
            )));
        }
        let target_rel = resolve_spec(up_spec)?;
        if target_rel.engine != cfg.engine {
            return Err(CowError::InvalidImportSpec(format!(
                "cross-engine upgrade branch forbidden: cannot upgrade '{}' to '{}'",
                cfg.engine, target_rel.engine
            )));
        }
        (
            target_rel.version.to_string(),
            target_rel.full_version.to_string(),
        )
    } else {
        (
            cfg.version.clone(),
            cfg.expected_exact_version().to_string(),
        )
    };

    let cross_build = target_full_version != cfg.full_version;
    if cross_build && cfg.engine != bw_engine::catalog::EngineKind::Postgres {
        return Err(CowError::Engine(bw_engine::error::EngineError::PolicyDenied {
            action: "cow_upgrade_execution".into(),
            reason: format!(
                "{} cross-build branches require a native migration executor; copying and relabeling data is not an upgrade",
                cfg.engine.as_str()
            ),
        }));
    }
    let pg_upgrade_bins = if cfg.engine == bw_engine::catalog::EngineKind::Postgres && cross_build {
        Some(
            crate::quiesce::postgres::cached_upgrade_tools(
                bw_home,
                &cfg.version,
                &cfg.full_version,
                &target_version,
                &target_full_version,
            )
            .await?,
        )
    } else {
        None
    };

    let target_dir = branch_data_dir(&paths.branches_dir, &opts.name)?;
    match fs::symlink_metadata(&target_dir) {
        Ok(_) => {
            return Err(CowError::InvalidConfig(
                "branch destination already exists; retained for explicit recovery".into(),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(CowError::io("inspect branch destination", e)),
    }
    let branch_port = allocate_branch_port(store, cow_cfg, cfg.engine.runtime_mode(), opts.port)?;
    let excluded = if cow_cfg.cow.strip_lockfiles {
        profile.volatile_excluded_files
    } else {
        &[]
    };

    let idle_sleep_minutes = match opts.idle_sleep_minutes {
        Some(m) => m,
        None => cow_cfg.idle_sleep_minutes()?,
    };
    let ttl_minutes = match opts.ttl_minutes {
        Some(m) => m,
        None => cow_cfg.default_ttl_minutes()?,
    };
    let now = Utc::now();
    let unix_socket = None;
    let mut rec = BranchRecord {
        branch_id: format!("br-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
        instance: opts.instance.clone(),
        name: opts.name.clone(),
        parent_branch: Some(source_parent),
        base_snapshot_id: snap_id,
        engine: cfg.engine,
        version: target_version.clone(),
        full_version: target_full_version.clone(),
        port: branch_port,
        unix_socket,
        data_dir: target_dir.display().to_string(),
        config_path: None,
        state: BranchState::Creating,
        idle_sleep_minutes,
        ttl_minutes,
        last_active_at: now,
        created_at: now,
        clone_stats: None,
    };
    rec.unix_socket = crate::runtime::branch_runtime_paths(bw_home, &rec)
        .unix_socket_path(cfg.engine, branch_port)
        .map(|path| path.display().to_string());
    store.reserve_branch(&rec, cow_cfg.cow.max_branches)?;
    let mut creation = BranchCreationGuard {
        store: store.clone(),
        record: rec.clone(),
        armed: true,
    };

    let session = acquire_quiesce_journaled(
        bw_home,
        &format!("branch-create:{}:{}", opts.instance, opts.name),
        &opts.instance,
        cfg.engine,
        &src_dir,
        source_port,
        cow_cfg.cow.quiesce_timeout_ms,
    )
    .await?;
    let stats = match clone_directory_cow_with_options(
        cow_cfg.cow.backend,
        &src_dir,
        &target_dir,
        excluded,
        profile.hardlink_extensions,
    ) {
        Ok(s) => s,
        Err(err) => {
            abort_quiesce(session, cow_cfg.cow.quiesce_timeout_ms).await;
            return Err(err);
        }
    };
    if let Err(err) = release_quiesce(session, &target_dir, cow_cfg.cow.quiesce_timeout_ms).await {
        let _ = fs::remove_dir_all(&target_dir);
        return Err(err);
    }

    if let Some((old_bin, new_bin)) = pg_upgrade_bins {
        let old_stage = target_dir.with_extension(format!("pre-upg-{}", uuid::Uuid::new_v4()));
        fs::rename(&target_dir, &old_stage)
            .map_err(|e| CowError::io("stage pre-upgrade PGDATA", e))?;
        fs::create_dir_all(&target_dir).map_err(|e| CowError::io("create upgraded PGDATA", e))?;
        let upgraded = async {
            let mut old_cfg = cfg.clone();
            old_cfg.port = branch_port;
            sanitize_and_rebind_branch(&paths, &opts.name, &old_stage, &old_cfg)?;
            crate::quiesce::postgres::upgrade_link_locked(
                &old_bin,
                &new_bin,
                &old_stage,
                &target_dir,
                operation.keep_alive(),
            )
            .await
        }
        .await;
        if old_stage.join("postmaster.pid").exists() || target_dir.join("postmaster.pid").exists() {
            return Err(CowError::QuiesceFailed {
                engine: "postgres",
                detail: "upgrade auxiliary process cleanup incomplete; data retained".into(),
            });
        }
        if !matches!(upgraded, Ok(true)) {
            // Keep the unmodified clone recoverable; never claim a metadata-only upgrade.
            fs::remove_dir_all(&target_dir)
                .map_err(|e| CowError::io("remove failed upgrade output", e))?;
            fs::rename(&old_stage, &target_dir)
                .map_err(|e| CowError::io("restore pre-upgrade clone", e))?;
            return match upgraded {
                Err(error) => Err(error),
                _ => Err(CowError::QuiesceFailed {
                    engine: "postgres",
                    detail: "cached PostgreSQL upgrade tools disappeared".into(),
                }),
            };
        }
        fs::remove_dir_all(&old_stage)
            .map_err(|e| CowError::io("remove completed upgrade staging", e))?;
    }

    let mut branch_cfg = cfg.clone();
    branch_cfg.version = target_version.clone();
    branch_cfg.full_version = target_full_version.clone();
    branch_cfg.port = branch_port;
    let rebound = match sanitize_and_rebind_branch(&paths, &opts.name, &target_dir, &branch_cfg) {
        Ok(r) => r,
        Err(err) => {
            let _ = fs::remove_dir_all(&target_dir);
            return Err(err);
        }
    };

    let mut applied_safety = opts.safety.clone();
    if let Err(err) =
        crate::branch_policy::apply_branch_safety(&target_dir, cfg.engine, &mut applied_safety)
    {
        let _ = fs::remove_dir_all(&target_dir);
        return Err(err);
    }
    if let Err(err) = store.set_branch_policy(&opts.instance, &opts.name, &applied_safety) {
        let _ = fs::remove_dir_all(&target_dir);
        return Err(err);
    }

    rec.config_path = Some(rebound.config_path.display().to_string());
    rec.state = BranchState::Running;
    rec.clone_stats = Some(stats);
    store.finish_branch_creation(&rec)?;
    creation.armed = false;

    if let Some(ref agent) = opts.claim_agent {
        store.claim_lock(
            &opts.instance,
            &opts.name,
            agent.trim(),
            &[],
            cow_cfg.multiplayer.default_lock_ttl_sec,
        )?;
    }

    Ok(rec)
}

/// Inspects a single branch returning its DSN, thin disk usage, parent, children, and lock owner.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
pub fn inspect_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_name: &str,
) -> CowResult<BranchInspect> {
    ensure_main_registered(bw_home, store, instance)?;
    let branch =
        store
            .get_branch(instance, branch_name)?
            .ok_or_else(|| CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: branch_name.to_string(),
            })?;
    let mut cfg = load_instance_config(bw_home, instance)?;
    cfg.port = branch.port;
    cfg.version = branch.version.clone();
    cfg.full_version = branch.full_version.clone();
    let paths = crate::runtime::branch_runtime_paths(bw_home, &branch);
    let dsn = driver_for(branch.engine).connection_uri(&paths, &cfg);
    let disk_usage = disk_usage_bytes(Path::new(&branch.data_dir))?;
    let active_lock = store.get_active_lock(instance, branch_name, Utc::now())?;
    let children = store.child_branches(instance, branch_name)?;
    Ok(BranchInspect {
        branch,
        dsn,
        disk_usage,
        active_lock,
        children,
    })
}

/// Formats an ASCII lineage tree (`main -> feat-a -> fix-b`) for `backwrite branch ls --tree`.
pub fn format_branch_tree(branches: &[BranchRecord]) -> String {
    let mut children_map: HashMap<Option<&str>, Vec<&BranchRecord>> = HashMap::new();
    for b in branches {
        children_map
            .entry(b.parent_branch.as_deref())
            .or_default()
            .push(b);
    }
    let mut out = String::new();
    fn render_node(
        node: &BranchRecord,
        prefix: &str,
        is_last: bool,
        is_root: bool,
        map: &HashMap<Option<&str>, Vec<&BranchRecord>>,
        out: &mut String,
    ) {
        let connector = if is_root {
            ""
        } else if is_last {
            "└── "
        } else {
            "├── "
        };
        let port_str = if node.port == 0 {
            "embedded".to_string()
        } else {
            format!(":{}", node.port)
        };
        out.push_str(&format!(
            "{prefix}{connector}{} ({}@{}, {}, {})\n",
            node.name, node.engine, node.version, node.state, port_str
        ));
        let next_prefix = if is_root {
            String::new()
        } else if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}│   ")
        };
        if let Some(kids) = map.get(&Some(node.name.as_str())) {
            for (idx, kid) in kids.iter().enumerate() {
                render_node(kid, &next_prefix, idx + 1 == kids.len(), false, map, out);
            }
        }
    }

    if let Some(roots) = children_map.get(&None) {
        for root in roots {
            render_node(root, "", true, true, &children_map, &mut out);
        }
    }
    out
}

/// Per-table row count delta between two database branches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableRowDelta {
    /// Table name.
    pub table: String,
    /// Row count in base branch (`branch_a`).
    pub rows_before: i64,
    /// Row count in target branch (`branch_b`).
    pub rows_after: i64,
    /// Signed change (`rows_after - rows_before`).
    pub delta: i64,
}

/// Real schema DDL and per-table row-count comparison between two branches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaRowDiff {
    /// Tables created on `branch_b`.
    pub added_tables: Vec<String>,
    /// Tables dropped on `branch_b`.
    pub removed_tables: Vec<String>,
    /// Tables whose `CREATE TABLE` DDL changed between branches.
    pub ddl_changed_tables: Vec<String>,
    /// Per-table row-count deltas across tables present in either branch.
    pub row_count_deltas: Vec<TableRowDelta>,
}

/// Combined storage file diff and database schema/row-count delta.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchDiff {
    /// Underlying filesystem SHA-256 delta.
    pub file_diff: TreeDiff,
    /// Introspected DDL + per-table row-count delta (populated for SQLite branches).
    pub schema_diff: Option<SchemaRowDiff>,
}

/// Computes a structural file-level diff AND (when introspectable) real DDL +
/// per-table row-count deltas between `branch_a` (base) and `branch_b` (target).
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
pub fn diff_branches(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_a: &str,
    branch_b: &str,
) -> CowResult<BranchDiff> {
    ensure_main_registered(bw_home, store, instance)?;
    let a = store
        .get_branch(instance, branch_a)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch_a.to_string(),
        })?;
    let b = store
        .get_branch(instance, branch_b)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch_b.to_string(),
        })?;
    let profile = cow_profile_for(b.engine)?;
    let file_diff = diff_directories(
        Path::new(&a.data_dir),
        Path::new(&b.data_dir),
        profile.volatile_excluded_files,
    )?;

    let schema_diff = if b.engine == bw_engine::catalog::EngineKind::Sqlite {
        let db_a = Path::new(&a.data_dir).join("main.sqlite");
        let db_b = Path::new(&b.data_dir).join("main.sqlite");
        if db_a.exists() && db_b.exists() {
            Some(diff_sqlite_schemas(&db_a, &db_b)?)
        } else {
            None
        }
    } else {
        None
    };

    Ok(BranchDiff {
        file_diff,
        schema_diff,
    })
}

fn diff_sqlite_schemas(db_a: &Path, db_b: &Path) -> CowResult<SchemaRowDiff> {
    let snap_a = inspect_sqlite_tables(db_a)?;
    let snap_b = inspect_sqlite_tables(db_b)?;

    let mut added_tables = Vec::new();
    let mut removed_tables = Vec::new();
    let mut ddl_changed_tables = Vec::new();
    let mut row_count_deltas = Vec::new();

    let mut all_tables: Vec<String> = snap_a
        .keys()
        .chain(snap_b.keys())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_tables.sort();

    for tbl in all_tables {
        match (snap_a.get(&tbl), snap_b.get(&tbl)) {
            (None, Some((_, rows_b))) => {
                added_tables.push(tbl.clone());
                row_count_deltas.push(TableRowDelta {
                    table: tbl,
                    rows_before: 0,
                    rows_after: *rows_b,
                    delta: *rows_b,
                });
            }
            (Some((_, rows_a)), None) => {
                removed_tables.push(tbl.clone());
                row_count_deltas.push(TableRowDelta {
                    table: tbl,
                    rows_before: *rows_a,
                    rows_after: 0,
                    delta: -*rows_a,
                });
            }
            (Some((ddl_a, rows_a)), Some((ddl_b, rows_b))) => {
                if ddl_a != ddl_b {
                    ddl_changed_tables.push(tbl.clone());
                }
                if rows_a != rows_b {
                    row_count_deltas.push(TableRowDelta {
                        table: tbl,
                        rows_before: *rows_a,
                        rows_after: *rows_b,
                        delta: rows_b - rows_a,
                    });
                }
            }
            (None, None) => {}
        }
    }

    Ok(SchemaRowDiff {
        added_tables,
        removed_tables,
        ddl_changed_tables,
        row_count_deltas,
    })
}

fn inspect_sqlite_tables(db_path: &Path) -> CowResult<HashMap<String, (String, i64)>> {
    let conn =
        rusqlite::Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| {
                CowError::metadata(format!("open {} for schema diff", db_path.display()), e)
            })?;

    let mut stmt = conn
        .prepare(
            "SELECT name, sql FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL",
        )
        .map_err(|e| CowError::metadata("query sqlite_master for diff", e))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| CowError::metadata("iterate sqlite_master for diff", e))?;

    let mut out = HashMap::new();
    for item in rows {
        let (name, ddl) = item.map_err(|e| CowError::metadata("read table ddl", e))?;
        let quoted = format!("\"{}\"", name.replace('"', "\"\""));
        let count: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {quoted}"), [], |r| r.get(0))
            .unwrap_or(0);
        out.insert(name, (ddl, count));
    }
    Ok(out)
}

/// Resets an existing non-`main`, non-`FROZEN` branch back to its parent or a tagged snapshot.
///
/// # Errors
/// Returns [`CowError::ProtectedBranch`], [`CowError::BranchNotFound`], or [`CowError::Io`].
pub async fn reset_branch(
    bw_home: &Path,
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    instance: &str,
    branch: &str,
    target_parent_or_snap: Option<&str>,
) -> CowResult<BranchRecord> {
    crate::reset::reset(
        bw_home,
        store,
        cow_cfg,
        instance,
        branch,
        target_parent_or_snap,
    )
    .await
}

/// Seals an immutable CoW snapshot with optional human `--tag` and WAL coordinate.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
pub async fn create_snapshot(
    bw_home: &Path,
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    instance: &str,
    source_branch: &str,
    tag: Option<String>,
    wal_coordinate: Option<String>,
) -> CowResult<SnapshotRecord> {
    let _source_operation = crate::operation::read_lock(bw_home, instance, source_branch)?;
    ensure_main_registered(bw_home, store, instance)?;
    let src =
        store
            .get_branch(instance, source_branch)?
            .ok_or_else(|| CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: source_branch.to_string(),
            })?;
    if crate::reset::pending(bw_home, instance, source_branch)
        || matches!(
            src.state,
            BranchState::Creating | BranchState::Error | BranchState::Deleting
        )
    {
        return Err(CowError::InvalidConfig(
            "snapshot source is not ready".into(),
        ));
    }
    let profile = cow_profile_for(src.engine)?;
    let paths = InstancePaths::for_instance(bw_home, instance);
    let snap_id = format!("snap-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let snap_dir = paths.root.join("snapshots").join(&snap_id);
    let src_dir = PathBuf::from(&src.data_dir);

    let session = acquire_quiesce_journaled(
        bw_home,
        &format!("snapshot:{instance}:{snap_id}"),
        instance,
        src.engine,
        &src_dir,
        src.port,
        cow_cfg.cow.quiesce_timeout_ms,
    )
    .await?;
    if let Err(err) = clone_directory_cow_with_options(
        cow_cfg.cow.backend,
        &src_dir,
        &snap_dir,
        profile.volatile_excluded_files,
        profile.hardlink_extensions,
    ) {
        abort_quiesce(session, cow_cfg.cow.quiesce_timeout_ms).await;
        return Err(err);
    }
    let q_receipt = release_quiesce(session, &snap_dir, cow_cfg.cow.quiesce_timeout_ms).await?;
    crate::snapshot_runtime::SnapshotRuntime::from_branch(&src).write(&snap_dir)?;
    crate::snapshot_ops::write_manifest(
        &snap_dir,
        src.engine,
        wal_coordinate
            .as_deref()
            .or(q_receipt.wal_coordinate.as_deref()),
    )?;
    let tree_sha256 = compute_tree_sha256(&snap_dir, profile.volatile_excluded_files)?;
    let rec = SnapshotRecord {
        snapshot_id: snap_id,
        tag,
        instance: instance.to_string(),
        source_branch: source_branch.to_string(),
        engine: src.engine,
        tree_sha256,
        wal_coordinate: wal_coordinate.or(q_receipt.wal_coordinate),
        data_dir: snap_dir.display().to_string(),
        created_at: Utc::now(),
        pinned: false,
        pinned_at: None,
    };
    store.insert_snapshot(&rec)?;
    Ok(rec)
}

/// Creates a new branch from a sealed snapshot by copying its files.
///
/// The branch records `base_snapshot_id`, so lineage shows where it came from.
///
/// # Errors
/// Returns [`CowError::InvalidConfig`] for an unknown snapshot or an existing
/// branch, and [`CowError::Io`] when the copy fails.
pub async fn clone_snapshot(
    bw_home: &Path,
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    instance: &str,
    id_or_tag: &str,
    new_branch: &str,
) -> CowResult<BranchRecord> {
    let snapshot =
        store
            .get_snapshot(instance, id_or_tag)?
            .ok_or_else(|| CowError::SnapshotNotFound {
                instance: instance.into(),
                snapshot_id: id_or_tag.into(),
            })?;
    let mut options = CreateBranchOptions::from_main(instance, new_branch);
    options.parent = snapshot.source_branch;
    options.from_snapshot = Some(snapshot.snapshot_id);
    create_branch(bw_home, store, cow_cfg, &options).await
}

/// Result of a real point-in-time restore.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PitrRestore {
    /// Branch created for a file engine, if any.
    pub branch: Option<BranchRecord>,
    /// Recovery artifacts written for a server engine, if any.
    pub artifacts: Vec<String>,
    /// Files copied into the restored branch.
    pub copied: Vec<String>,
    /// Files skipped because they are newer than the target.
    pub skipped: Vec<String>,
    /// Engine-reported result of a server-engine recovery run.
    #[serde(default)]
    pub execution: Option<crate::pitr_exec::PitrExecution>,
}

/// Restores a branch or snapshot to a point in time.
///
/// File engines (SQLite, DuckDB) produce a real branch directory that holds the
/// state from the target time. Server engines write the recovery settings the
/// engine reads: `postgresql.auto.conf` plus `recovery.signal` content, the
/// `mysqlbinlog` flags, or the MongoDB stop document.
///
/// # Errors
/// Returns [`CowError::InvalidConfig`] for an unknown source, an engine
/// mismatch, or a coordinate the engine cannot honour.
pub async fn restore_point_in_time(
    bw_home: &Path,
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    instance: &str,
    source: &str,
    target_branch: &str,
    target: &crate::pitr::PitrTarget,
) -> CowResult<PitrRestore> {
    let _snapshot_guard = crate::operation::read_lock(bw_home, instance, "snapshot-catalog")?;
    let _destination_guard = crate::operation::lock(bw_home, instance, target_branch)?;
    let identity = if let Some(snapshot) = store.get_snapshot(instance, source)? {
        crate::snapshot_runtime::SnapshotRuntime::read(&snapshot)?
    } else {
        let branch =
            store
                .get_branch(instance, source)?
                .ok_or_else(|| CowError::BranchNotFound {
                    instance: instance.into(),
                    branch: source.into(),
                })?;
        crate::snapshot_runtime::SnapshotRuntime::from_branch(&branch)
    };
    validate_branch_name(target_branch)?;
    ensure_main_registered(bw_home, store, instance)?;
    let (engine, src_dir, base_snapshot, source_branch) =
        match store.get_snapshot(instance, source)? {
            Some(snap) => (
                snap.engine,
                PathBuf::from(&snap.data_dir),
                Some(snap.snapshot_id.clone()),
                snap.source_branch.clone(),
            ),
            None => {
                let rec = store.get_branch(instance, source)?.ok_or_else(|| {
                    CowError::BranchNotFound {
                        instance: instance.to_string(),
                        branch: source.to_string(),
                    }
                })?;
                (
                    rec.engine,
                    PathBuf::from(&rec.data_dir),
                    None,
                    rec.name.clone(),
                )
            }
        };
    if engine != target.engine {
        return Err(CowError::InvalidConfig(format!(
            "source engine {} does not match target engine {}",
            engine.as_str(),
            target.engine.as_str()
        )));
    }
    if !src_dir.is_dir() {
        return Err(CowError::InvalidConfig(format!(
            "source directory {} is missing",
            src_dir.display()
        )));
    }

    if matches!(
        engine,
        bw_engine::catalog::EngineKind::Sqlite | bw_engine::catalog::EngineKind::Duckdb
    ) {
        let paths = InstancePaths::for_instance(bw_home, instance);
        let target_dir = branch_data_dir(&paths.branches_dir, target_branch)?;
        if target_dir.exists() {
            return Err(CowError::InvalidConfig(
                "restore destination already exists".into(),
            ));
        }
        if let Some(parent) = target_dir.parent() {
            fs::create_dir_all(parent).map_err(|e| CowError::io("create restore parent", e))?;
        }
        let copies = target.copy_files_at(&src_dir, &target_dir)?;
        let now = Utc::now();
        let port = allocate_branch_port(store, cow_cfg, engine.runtime_mode(), None)?;
        let rec = BranchRecord {
            branch_id: format!("br-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            instance: instance.to_string(),
            name: target_branch.to_string(),
            parent_branch: Some(source_branch),
            base_snapshot_id: base_snapshot,
            engine,
            version: identity.version.clone(),
            full_version: identity.version.clone(),
            port,
            unix_socket: None,
            data_dir: target_dir.display().to_string(),
            config_path: None,
            state: BranchState::Running,
            idle_sleep_minutes: 0,
            ttl_minutes: 0,
            last_active_at: now,
            created_at: now,
            clone_stats: None,
        };
        store.upsert_branch(&rec)?;
        return Ok(PitrRestore {
            branch: Some(rec),
            artifacts: Vec::new(),
            copied: copies.copied,
            skipped: copies.skipped,
            execution: None,
        });
    }

    let runtime = target.runtime.as_ref().ok_or_else(|| {
        CowError::InvalidConfig(format!(
            "{} restore needs a recovery runtime (binaries and archive or dump)",
            engine.as_str()
        ))
    })?;
    let paths = InstancePaths::for_instance(bw_home, instance);
    let target_dir = branch_data_dir(&paths.branches_dir, target_branch)?;
    if target_dir.exists() {
        return Err(CowError::InvalidConfig(
            "restore destination already exists".into(),
        ));
    }
    if let Some(parent) = target_dir.parent() {
        fs::create_dir_all(parent).map_err(|e| CowError::io("create restore parent", e))?;
    }
    let fresh_mongo =
        engine == bw_engine::catalog::EngineKind::Mongodb && runtime.dump_dir.is_some();
    if fresh_mongo {
        fs::create_dir_all(&target_dir).map_err(|e| CowError::io("create restore dir", e))?;
    } else {
        clone_directory_cow_with_options(cow_cfg.cow.backend, &src_dir, &target_dir, &[], &[])?;
    }
    let port = allocate_branch_port(store, cow_cfg, engine.runtime_mode(), None)?;
    let execution = crate::pitr_exec::execute(target, runtime, &target_dir, Some(port)).await?;
    let now = Utc::now();
    let rec = BranchRecord {
        branch_id: format!("br-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
        instance: instance.to_string(),
        name: target_branch.to_string(),
        parent_branch: Some(source_branch),
        base_snapshot_id: base_snapshot,
        engine,
        version: identity.version.clone(),
        full_version: identity.version.clone(),
        port,
        unix_socket: None,
        data_dir: target_dir.display().to_string(),
        config_path: None,
        state: BranchState::Sleeping,
        idle_sleep_minutes: 0,
        ttl_minutes: 0,
        last_active_at: now,
        created_at: now,
        clone_stats: None,
    };
    store.upsert_branch(&rec)?;
    Ok(PitrRestore {
        branch: Some(rec),
        artifacts: Vec::new(),
        copied: Vec::new(),
        skipped: Vec::new(),
        execution: Some(execution),
    })
}

/// Diffs a sealed snapshot against a live branch's files.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] for an unknown snapshot or branch.
pub fn diff_snapshot(
    store: &LineageStore,
    instance: &str,
    id_or_tag: &str,
    branch: &str,
) -> CowResult<crate::storage::TreeDiff> {
    let snap = store
        .get_snapshot(instance, id_or_tag)?
        .ok_or_else(|| CowError::InvalidConfig(format!("snapshot '{id_or_tag}' not found")))?;
    let rec = store
        .get_branch(instance, branch)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch.to_string(),
        })?;
    let profile = cow_profile_for(rec.engine)?;
    // Snapshot runtime metadata belongs to the snapshot, not the database.
    let mut excluded: Vec<&str> = profile.volatile_excluded_files.to_vec();
    excluded.push(".backwrite-snapshot-runtime.json");
    excluded.push(".backwrite-snapshot-manifest.json");
    crate::storage::diff_directories(
        Path::new(&snap.data_dir),
        Path::new(&rec.data_dir),
        &excluded,
    )
}

/// Puts a branch to sleep (stopping its process cleanly and marking `SLEEPING`).
///
/// # Errors
/// Returns [`CowError::ProtectedBranch`] for `main` or [`CowError::BranchNotFound`].
pub async fn sleep_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch: &str,
) -> CowResult<()> {
    if branch == "main" {
        return Err(CowError::ProtectedBranch("main".to_string()));
    }
    let _operation = crate::operation::lock(bw_home, instance, branch)?;
    crate::runtime::stop_branch_locked(bw_home, store, instance, branch).await
}

/// Wakes a sleeping branch back up and returns its live [`BranchRuntimeStatus`].
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`].
pub async fn wake_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch: &str,
) -> CowResult<BranchRuntimeStatus> {
    start_branch(bw_home, store, instance, branch, 15_000).await
}

/// Stops (if running) and deletes a non-`main`, non-`FROZEN` branch and its storage.
///
/// # Errors
/// Returns [`CowError::ProtectedBranch`], [`CowError::BranchNotFound`],
/// [`CowError::BranchHasChildren`], or [`CowError::Io`].
pub async fn delete_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch: &str,
    force: bool,
) -> CowResult<()> {
    let _operation = crate::operation::lock(bw_home, instance, branch)?;
    delete_branch_locked(bw_home, store, instance, branch, force).await
}

pub(crate) async fn delete_branch_locked(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch: &str,
    force: bool,
) -> CowResult<()> {
    if branch == "main" {
        return Err(CowError::ProtectedBranch("main".to_string()));
    }
    if crate::reset::pending(bw_home, instance, branch) {
        return Err(CowError::InvalidConfig(
            "pending reset must be recovered before deletion".into(),
        ));
    }
    let rec = store
        .get_branch(instance, branch)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch.to_string(),
        })?;
    if store.branch_pinned(instance, branch)? {
        return Err(CowError::ProtectedBranch(branch.into()));
    }
    if store
        .get_active_lock(instance, branch, Utc::now())?
        .is_some()
    {
        return Err(CowError::InvalidConfig(
            "release the active branch lock before deletion".into(),
        ));
    }
    if rec.state == BranchState::Frozen && !force {
        return Err(CowError::ProtectedBranch(branch.to_string()));
    }

    let children = store.child_branches(instance, branch)?;
    if !children.is_empty() && !force {
        return Err(CowError::BranchHasChildren {
            branch: branch.to_string(),
            children: children.join(", "),
        });
    }

    bw_engine::supervisor::validate_instance_name(instance)?;
    let paths = InstancePaths::for_instance(bw_home, instance);
    let expected = branch_data_dir(&paths.branches_dir, branch)?;
    let data_path = Path::new(&rec.data_dir);
    if data_path != expected {
        return Err(CowError::InvalidConfig(
            "refusing to delete branch data outside its managed path".into(),
        ));
    }
    if data_path.exists() {
        let root = fs::canonicalize(&paths.branches_dir)
            .map_err(|e| CowError::io("resolve branches root", e))?;
        let actual =
            fs::canonicalize(data_path).map_err(|e| CowError::io("resolve branch data", e))?;
        if !actual.starts_with(&root) || actual == root || actual.starts_with(root.join("main")) {
            return Err(CowError::InvalidConfig(
                "refusing to delete protected or escaping branch data".into(),
            ));
        }
    }
    if rec.config_path.as_ref().is_some_and(|p| {
        Path::new(p).parent()
            != Some(
                crate::runtime::branch_runtime_paths(bw_home, &rec)
                    .config_dir
                    .as_path(),
            )
    }) {
        return Err(CowError::InvalidConfig(
            "refusing to delete unmanaged branch configuration".into(),
        ));
    }
    crate::runtime::stop_branch_locked(bw_home, store, instance, branch).await?;
    store.set_branch_state(instance, branch, BranchState::Deleting, Utc::now())?;
    if data_path.exists()
        && !crate::storage::zfs::ZfsBackend::destroy_dataset_and_origin_snapshot(data_path)
    {
        fs::remove_dir_all(data_path)
            .map_err(|e| CowError::io(format!("remove branch dir {}", data_path.display()), e))?;
    }
    if let Some(cfg_file) = rec.config_path {
        if let Some(cfg_dir) = Path::new(&cfg_file).parent() {
            if cfg_dir.exists() {
                let _ = fs::remove_dir_all(cfg_dir);
            }
        }
    }
    store.delete_branch(instance, branch)?;
    Ok(())
}

/// Convenience wrapper re-exporting [`sweep_idle_branches`].
///
/// # Errors
/// Returns [`CowError::Metadata`] on SQLite failure.
pub async fn sweep_idle(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    now: DateTime<Utc>,
) -> CowResult<Vec<String>> {
    sweep_idle_branches(bw_home, store, instance, now).await
}

/// Convenience wrapper re-exporting [`prune_branches`].
///
/// # Errors
/// Returns [`CowError::Metadata`] or [`CowError::Io`] on failure.
pub async fn prune(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    opts: PruneOptions,
    now: DateTime<Utc>,
) -> CowResult<PruneReport> {
    prune_branches(bw_home, store, instance, opts, now).await
}

/// Allocates a collision-free localhost TCP port strictly within `cow.port_range`
/// (`5500..=5999` by default) unless an explicit `--port` was supplied.
///
/// # Errors
/// Returns [`CowError::Engine`] with [`bw_engine::error::EngineError::PortInUse`]
/// if no free port is available.
pub fn allocate_branch_port(
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    mode: RuntimeMode,
    requested: Option<u16>,
) -> CowResult<u16> {
    if mode == RuntimeMode::Embedded {
        return Ok(0);
    }
    let reserved: HashSet<u16> = store.reserved_branch_ports()?.into_iter().collect();
    if let Some(p) = requested {
        if !reserved.contains(&p) && is_port_available(p) {
            return Ok(p);
        }
        return Err(CowError::Engine(bw_engine::error::EngineError::PortInUse {
            port: p,
        }));
    }
    let (start_port, end_port) = cow_cfg.cow.effective_port_range()?;
    for candidate in start_port..=end_port {
        if !reserved.contains(&candidate) && is_port_available(candidate) {
            return Ok(candidate);
        }
    }
    Err(CowError::Engine(bw_engine::error::EngineError::PortInUse {
        port: start_port,
    }))
}

/// Inspects live runtime status for one branch.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`].
pub async fn status_branch(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_name: &str,
) -> CowResult<BranchRuntimeStatus> {
    ensure_main_registered(bw_home, store, instance)?;
    let rec = store
        .get_branch(instance, branch_name)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch_name.to_string(),
        })?;
    inspect_branch_runtime(bw_home, &rec).await
}

/// Result returned when executing a direct SQL query against an isolated branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqlExecResult {
    /// Column headers returned by the query (empty for DDL/DML).
    pub columns: Vec<String>,
    /// Stringified result rows.
    pub rows: Vec<Vec<String>>,
    /// Number of affected rows for non-query DML statements.
    pub rows_affected: u64,
}

/// Summary returned by [`reconcile_on_startup`] after recovering from an unclean shutdown.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReconcileReport {
    /// Branches whose stale `RUNNING` state was transitioned to `SLEEPING` due to dead PIDs.
    pub transitioned_to_sleeping: Vec<String>,
    /// Legacy cleanup report field; startup now retains incomplete clone data.
    pub cleaned_incomplete: Vec<String>,
    /// Incomplete clones retained for explicit recovery; startup never deletes user data.
    #[serde(default)]
    pub retained_incomplete: Vec<String>,
    /// Daemons with live PIDs that failed readiness; their state is retained.
    #[serde(default)]
    pub unready: Vec<String>,
}

/// Scans `cow.sqlite` for `instance`, checks live OS PIDs for daemon branches,
/// transitions dead `RUNNING` branches to `SLEEPING`, and reports incomplete
/// clones without deleting data that may belong to another live creator.
///
/// # Errors
/// Returns [`CowError::Metadata`] on failure.
pub async fn reconcile_on_startup(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
) -> CowResult<ReconcileReport> {
    let branches = store.list_branches(instance)?;
    let mut report = ReconcileReport::default();
    let now = Utc::now();
    for rec in branches {
        if rec.name == "main" {
            continue;
        }
        let _operation = match crate::operation::lock(bw_home, instance, &rec.name) {
            Ok(lock) => lock,
            Err(CowError::BranchLocked { .. }) => continue,
            Err(e) => return Err(e),
        };
        if crate::reset::pending(bw_home, instance, &rec.name) {
            continue;
        }
        let Some(rec) = store.get_branch(instance, &rec.name)? else {
            continue;
        };
        if rec.state == BranchState::Creating {
            report.retained_incomplete.push(rec.name);
            continue;
        }
        if rec.state == BranchState::Running && rec.engine.runtime_mode() == RuntimeMode::Daemon {
            let rt = inspect_branch_runtime(bw_home, &rec).await?;
            if !rt.running && rt.pid.is_none() {
                store.set_branch_state(instance, &rec.name, BranchState::Sleeping, now)?;
                report.transitioned_to_sleeping.push(rec.name);
            } else if !rt.running {
                report.unready.push(rec.name);
            }
        }
    }
    Ok(report)
}

/// Computes both file-level diffs and live multi-engine schema/row-count or
/// keyspace deltas across SQLite, PostgreSQL, ClickHouse, and Valkey branches.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
pub async fn diff_branches_live(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_a: &str,
    branch_b: &str,
) -> CowResult<BranchDiff> {
    let mut base_diff = diff_branches(bw_home, store, instance, branch_a, branch_b)?;
    if base_diff.schema_diff.is_some() {
        return Ok(base_diff);
    }
    let a = store
        .get_branch(instance, branch_a)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch_a.to_string(),
        })?;
    let b = store
        .get_branch(instance, branch_b)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch_b.to_string(),
        })?;
    if a.port == 0 || b.port == 0 {
        return Ok(base_diff);
    }
    base_diff.schema_diff = match a.engine {
        bw_engine::catalog::EngineKind::Postgres => diff_postgres_live(a.port, b.port).await.ok(),
        bw_engine::catalog::EngineKind::Clickhouse => {
            diff_clickhouse_live(a.port, b.port).await.ok()
        }
        bw_engine::catalog::EngineKind::Valkey => diff_valkey_live(a.port, b.port).await.ok(),
        _ => None,
    };
    Ok(base_diff)
}

fn build_schema_diff_from_maps(
    snap_a: &HashMap<String, (String, i64)>,
    snap_b: &HashMap<String, (String, i64)>,
) -> SchemaRowDiff {
    let mut added_tables = Vec::new();
    let mut removed_tables = Vec::new();
    let mut ddl_changed_tables = Vec::new();
    let mut row_count_deltas = Vec::new();

    let mut all_tables: Vec<String> = snap_a
        .keys()
        .chain(snap_b.keys())
        .cloned()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    all_tables.sort();

    for tbl in all_tables {
        match (snap_a.get(&tbl), snap_b.get(&tbl)) {
            (None, Some((_, rows_b))) => {
                added_tables.push(tbl.clone());
                row_count_deltas.push(TableRowDelta {
                    table: tbl,
                    rows_before: 0,
                    rows_after: *rows_b,
                    delta: *rows_b,
                });
            }
            (Some((_, rows_a)), None) => {
                removed_tables.push(tbl.clone());
                row_count_deltas.push(TableRowDelta {
                    table: tbl,
                    rows_before: *rows_a,
                    rows_after: 0,
                    delta: -*rows_a,
                });
            }
            (Some((ddl_a, rows_a)), Some((ddl_b, rows_b))) => {
                if ddl_a != ddl_b {
                    ddl_changed_tables.push(tbl.clone());
                }
                if rows_a != rows_b {
                    row_count_deltas.push(TableRowDelta {
                        table: tbl,
                        rows_before: *rows_a,
                        rows_after: *rows_b,
                        delta: rows_b - rows_a,
                    });
                }
            }
            (None, None) => {}
        }
    }

    SchemaRowDiff {
        added_tables,
        removed_tables,
        ddl_changed_tables,
        row_count_deltas,
    }
}

async fn inspect_postgres_live(port: u16) -> CowResult<HashMap<String, (String, i64)>> {
    let dsn = format!("host=127.0.0.1 port={port} user=postgres dbname=postgres connect_timeout=2");
    let (client, conn) = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio_postgres::connect(&dsn, tokio_postgres::NoTls),
    )
    .await
    .map_err(|_| CowError::io("pg live diff timeout", std::io::Error::other("timeout")))?
    .map_err(|e| CowError::io("pg live diff connect", std::io::Error::other(e.to_string())))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let rows = client
        .query(
            "SELECT t.table_schema, t.table_name,
                    string_agg(c.column_name || ':' || c.data_type, ',' ORDER BY c.ordinal_position)
             FROM information_schema.tables t
             JOIN information_schema.columns c
               ON c.table_schema = t.table_schema AND c.table_name = t.table_name
             WHERE t.table_type = 'BASE TABLE'
               AND t.table_schema NOT IN ('pg_catalog', 'information_schema')
             GROUP BY t.table_schema, t.table_name",
            &[],
        )
        .await
        .map_err(|e| CowError::io("pg live diff tables", std::io::Error::other(e.to_string())))?;
    let mut map = HashMap::new();
    for r in rows {
        let s: String = r.get(0);
        let t: String = r.get(1);
        let sig: String = r.get(2);
        let q = format!(
            "SELECT COUNT(*) FROM \"{}\".\"{}\"",
            s.replace('"', "\"\""),
            t.replace('"', "\"\"")
        );
        let cnt: i64 = client
            .query_one(&q, &[])
            .await
            .map(|row| row.get(0))
            .unwrap_or(0);
        map.insert(format!("{s}.{t}"), (sig, cnt));
    }
    Ok(map)
}

async fn diff_postgres_live(port_a: u16, port_b: u16) -> CowResult<SchemaRowDiff> {
    let snap_a = inspect_postgres_live(port_a).await?;
    let snap_b = inspect_postgres_live(port_b).await?;
    Ok(build_schema_diff_from_maps(&snap_a, &snap_b))
}

async fn inspect_clickhouse_live(port: u16) -> CowResult<HashMap<String, (String, i64)>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| CowError::io("clickhouse diff timeout", std::io::Error::other("timeout")))?
    .map_err(|e| CowError::io("clickhouse diff connect", e))?;
    let req = "GET /?query=SELECT+concat(database,'.',name),engine_full,coalesce(total_rows,0)+FROM+system.tables+WHERE+database+NOT+IN+('system','INFORMATION_SCHEMA','information_schema')+FORMAT+TabSeparated HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| CowError::io("write clickhouse diff query", e))?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_end(&mut buf),
    )
    .await;
    let text = String::from_utf8_lossy(&buf);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| CowError::io("bad clickhouse http reply", std::io::Error::other("eof")))?;
    let mut map = HashMap::new();
    for line in body.lines() {
        let mut parts = line.split('\t');
        if let (Some(tbl), Some(eng), Some(rows_s)) = (parts.next(), parts.next(), parts.next()) {
            let cnt = rows_s.trim().parse::<i64>().unwrap_or(0);
            map.insert(tbl.trim().to_string(), (eng.trim().to_string(), cnt));
        }
    }
    Ok(map)
}

async fn diff_clickhouse_live(port_a: u16, port_b: u16) -> CowResult<SchemaRowDiff> {
    let snap_a = inspect_clickhouse_live(port_a).await?;
    let snap_b = inspect_clickhouse_live(port_b).await?;
    Ok(build_schema_diff_from_maps(&snap_a, &snap_b))
}

async fn query_valkey_dbsize(port: u16) -> CowResult<i64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio::net::TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| CowError::io("valkey diff timeout", std::io::Error::other("timeout")))?
    .map_err(|e| CowError::io("valkey diff connect", e))?;
    stream
        .write_all(b"*1\r\n$6\r\nDBSIZE\r\n")
        .await
        .map_err(|e| CowError::io("write valkey DBSIZE", e))?;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf))
        .await
        .map_err(|_| CowError::io("read valkey DBSIZE", std::io::Error::other("timeout")))?
        .map_err(|e| CowError::io("read valkey DBSIZE", e))?;
    let txt = String::from_utf8_lossy(&buf[..n]);
    txt.trim()
        .strip_prefix(':')
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| CowError::io("parse valkey DBSIZE", std::io::Error::other("invalid resp")))
}

async fn diff_valkey_live(port_a: u16, port_b: u16) -> CowResult<SchemaRowDiff> {
    let keys_a = query_valkey_dbsize(port_a).await?;
    let keys_b = query_valkey_dbsize(port_b).await?;
    let mut deltas = Vec::new();
    if keys_a != keys_b {
        deltas.push(TableRowDelta {
            table: "valkey:keyspace".to_string(),
            rows_before: keys_a,
            rows_after: keys_b,
            delta: keys_b - keys_a,
        });
    }
    Ok(SchemaRowDiff {
        added_tables: Vec::new(),
        removed_tables: Vec::new(),
        ddl_changed_tables: Vec::new(),
        row_count_deltas: deltas,
    })
}

fn cached_client_binary(
    bw_home: &Path,
    engine: &str,
    version: &str,
    names: &[&str],
) -> CowResult<PathBuf> {
    let bin_dir = bw_home
        .join("engines")
        .join(engine)
        .join(version)
        .join("bin");
    names
        .iter()
        .map(|name| bin_dir.join(name))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            CowError::InvalidImportSpec(format!(
                "missing cached {engine} {version} client binary ({}) under {}",
                names.join("/"),
                bin_dir.display()
            ))
        })
}

fn decode_chunked_body(bytes: &[u8]) -> CowResult<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel = bytes
            .get(pos..)
            .and_then(|rest| rest.windows(2).position(|w| w == b"\r\n"))
            .ok_or_else(|| {
                CowError::io(
                    "decode clickhouse chunked response",
                    std::io::Error::other("missing chunk size line"),
                )
            })?;
        let line_end = pos + rel;
        let size_line = std::str::from_utf8(&bytes[pos..line_end]).map_err(|e| {
            CowError::io(
                "decode clickhouse chunked response",
                std::io::Error::other(e),
            )
        })?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|e| {
            CowError::io(
                "decode clickhouse chunked response",
                std::io::Error::other(e),
            )
        })?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        let end = pos.checked_add(size).ok_or_else(|| {
            CowError::io(
                "decode clickhouse chunked response",
                std::io::Error::other("chunk size overflow"),
            )
        })?;
        let chunk = bytes.get(pos..end).ok_or_else(|| {
            CowError::io(
                "decode clickhouse chunked response",
                std::io::Error::other("truncated chunk"),
            )
        })?;
        out.extend_from_slice(chunk);
        pos = end;
        if bytes.get(pos..pos + 2) != Some(b"\r\n".as_slice()) {
            return Err(CowError::io(
                "decode clickhouse chunked response",
                std::io::Error::other("missing chunk terminator"),
            ));
        }
        pos += 2;
    }
    Ok(out)
}

fn decode_clickhouse_http_response(raw: &[u8]) -> CowResult<Vec<u8>> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| {
            CowError::io(
                "decode clickhouse HTTP response",
                std::io::Error::other("missing HTTP header terminator"),
            )
        })?;
    let headers = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = headers.lines();
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            CowError::io(
                "decode clickhouse HTTP response",
                std::io::Error::other("invalid HTTP status line"),
            )
        })?;
    let chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &raw[header_end + 4..];
    let body = if chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    if !(200..300).contains(&status) {
        return Err(CowError::io(
            format!("clickhouse HTTP {status}"),
            std::io::Error::other(String::from_utf8_lossy(&body).trim().to_string()),
        ));
    }
    Ok(body)
}

fn sqlite_like_select(trimmed: &str) -> bool {
    let upper = trimmed.trim_start().to_ascii_uppercase();
    upper.starts_with("SELECT")
        || upper.starts_with("PRAGMA")
        || upper.starts_with("WITH")
        || upper.starts_with("EXPLAIN")
        || upper.starts_with("SHOW")
        || upper.starts_with("DESCRIBE")
        || upper.starts_with("DESC")
}

fn parse_sqlite_quote_output(output: &str) -> CowResult<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = output.chars().peekable();
    let decode = |value: &str| -> String {
        if value.starts_with('\'') && value.ends_with('\'') {
            value[1..value.len() - 1].replace("''", "'")
        } else if (value.starts_with("x'") || value.starts_with("X'")) && value.ends_with('\'') {
            format!("0x{}", value[2..value.len() - 1].to_ascii_lowercase())
        } else if value.contains(['.', 'e', 'E']) {
            value
                .parse::<f64>()
                .map(|number| number.to_string())
                .unwrap_or_else(|_| value.to_string())
        } else {
            value.to_string()
        }
    };
    while let Some(character) = chars.next() {
        if character == '\'' {
            field.push(character);
            if quoted && chars.peek() == Some(&'\'') {
                field.push(chars.next().unwrap());
            } else {
                quoted = !quoted;
            }
        } else if !quoted && (character == ',' || character == '\n') {
            row.push(decode(&field));
            field.clear();
            if character == '\n' {
                rows.push(std::mem::take(&mut row));
            }
        } else if !quoted && character == '\r' {
            continue;
        } else {
            field.push(character);
        }
    }
    if quoted {
        return Err(CowError::InvalidConfig(
            "invalid quoted SQLite result".into(),
        ));
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(decode(&field));
        rows.push(row);
    }
    Ok(rows)
}

async fn exec_sqlite_branch(
    bw_home: &Path,
    rec: &BranchRecord,
    sql: &str,
) -> CowResult<SqlExecResult> {
    if sql.starts_with('.') {
        return Err(CowError::InvalidConfig(
            "SQLite shell commands are not SQL".into(),
        ));
    }
    let binary = cached_client_binary(bw_home, "sqlite", &rec.version, &["sqlite3"])?;
    let database = Path::new(&rec.data_dir).join("main.sqlite");
    let statements = bw_gateway::split_sql_statements(sql)
        .map_err(|error| CowError::InvalidConfig(error.to_string()))?;
    if statements.len() != 1 {
        return Err(CowError::InvalidConfig(
            "execute one SQLite statement at a time".into(),
        ));
    }
    let sql = statements[0].trim().trim_end_matches(';').trim();
    let view = format!("__backwrite_result_{}", uuid::Uuid::new_v4().simple());
    // Prepare a native temporary view without evaluating the data query. Wrapping
    // it in parentheses prevents a second statement from entering this probe.
    let view_sql = format!("CREATE TEMP VIEW \"{view}\" AS SELECT * FROM (\n{sql}\n);");
    let metadata = tokio::process::Command::new(&binary)
        .args(["-batch", "-bail", "-safe", "-json", "-init"])
        .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
        .arg("--")
        .arg(&database)
        .arg(format!("{view_sql} PRAGMA table_info(\"{view}\");"))
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| CowError::io("prepare native SQLite query", error))?;
    if metadata.status.success() {
        let fields: Vec<serde_json::Value> =
            serde_json::from_slice(&metadata.stdout).map_err(|error| {
                CowError::InvalidConfig(format!("invalid native SQLite columns: {error}"))
            })?;
        let columns: Vec<String> = fields
            .iter()
            .map(|field| {
                field["name"].as_str().map(str::to_owned).ok_or_else(|| {
                    CowError::InvalidConfig("missing native SQLite column name".into())
                })
            })
            .collect::<CowResult<_>>()?;
        if columns.is_empty() {
            return Err(CowError::InvalidConfig(
                "native SQLite query has no columns".into(),
            ));
        }
        // Shell display modes truncate embedded NUL text. Transport every cell as
        // its native SQLite type plus hex bytes instead, including blobs and text.
        let cells = columns
            .iter()
            .map(|column| {
                let column = format!("\"{}\"", column.replace('"', "\"\""));
                format!("json_array(typeof({column}),CASE typeof({column}) WHEN 'real' THEN hex(printf('%!.17g',{column})) ELSE hex({column}) END)")
            })
            .collect::<Vec<_>>()
            .join(",");
        let output = tokio::process::Command::new(&binary)
            .args(["-batch", "-bail", "-safe", "-noheader", "-init"])
            .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
            .arg("--")
            .arg(&database)
            .arg(format!(
                "{view_sql} WITH \"{view}_values\" AS MATERIALIZED (SELECT * FROM \"{view}\") SELECT json_group_array(json_array({cells})) FROM \"{view}_values\";"
            ))
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|error| CowError::io("execute native SQLite query", error))?;
        if !output.status.success() {
            return Err(CowError::io(
                "execute native SQLite query",
                std::io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()),
            ));
        }
        let encoded: Vec<Vec<[String; 2]>> =
            serde_json::from_slice(&output.stdout).map_err(|error| {
                CowError::InvalidConfig(format!("invalid native SQLite rows: {error}"))
            })?;
        let rows = encoded
            .into_iter()
            .map(|row| {
                if row.len() != columns.len() {
                    return Err(CowError::InvalidConfig(
                        "inconsistent native SQLite columns".into(),
                    ));
                }
                row.into_iter()
                    .map(|[kind, value]| {
                        let bytes = hex::decode(&value).map_err(|_| {
                            CowError::InvalidConfig("invalid native SQLite cell encoding".into())
                        })?;
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        match kind.as_str() {
                            "null" => Ok("NULL".into()),
                            "blob" => Ok(format!("0x{}", value.to_ascii_lowercase())),
                            "text" | "integer" => Ok(text),
                            "real" => text
                                .parse::<f64>()
                                .map(|number| number.to_string())
                                .map_err(|_| {
                                    CowError::InvalidConfig(
                                        "invalid native SQLite real value".into(),
                                    )
                                }),
                            _ => Err(CowError::InvalidConfig(
                                "invalid native SQLite cell type".into(),
                            )),
                        }
                    })
                    .collect::<CowResult<Vec<_>>>()
            })
            .collect::<CowResult<Vec<_>>>()?;
        return Ok(SqlExecResult {
            columns,
            rows,
            rows_affected: 0,
        });
    }
    // Safe mode prevents the shell's extra file/extension functions from expanding
    // the SQL API's authority. Never execute a user's .sqliterc initialization file.
    let output = tokio::process::Command::new(binary)
        .args([
            "-batch", "-bail", "-safe", "-quote", "-header", "-escape", "off", "-init",
        ])
        .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
        .arg("--")
        .arg(&database)
        .arg(format!(
            "{sql}\n; SELECT changes() AS __backwrite_rows_changed;"
        ))
        .kill_on_drop(true)
        .output()
        .await
        .map_err(|error| CowError::io("execute pinned SQLite runtime", error))?;
    if !output.status.success() {
        return Err(CowError::io(
            "execute pinned SQLite statement",
            std::io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()),
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| CowError::InvalidConfig("SQLite output is not UTF-8".into()))?;
    let mut table = parse_sqlite_quote_output(&stdout)?;
    let changes = table
        .pop()
        .ok_or_else(|| CowError::InvalidConfig("missing SQLite change count".into()))?;
    let marker = table
        .pop()
        .ok_or_else(|| CowError::InvalidConfig("missing SQLite change marker".into()))?;
    if marker != ["__backwrite_rows_changed"] || changes.len() != 1 {
        return Err(CowError::InvalidConfig(
            "invalid SQLite change count".into(),
        ));
    }
    let rows_affected = changes[0]
        .parse::<u64>()
        .map_err(|_| CowError::InvalidConfig("invalid SQLite change count".into()))?;
    let columns = if table.is_empty() {
        // Empty results have no shell header. Reflection never executes the query;
        // actual statement execution above always uses the selected native runtime.
        rusqlite::Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()
            .and_then(|connection| {
                connection.prepare(sql).ok().map(|statement| {
                    statement
                        .column_names()
                        .iter()
                        .map(|name| name.to_string())
                        .collect()
                })
            })
            .unwrap_or_default()
    } else {
        table.remove(0)
    };
    if table.iter().any(|row| row.len() != columns.len()) {
        return Err(CowError::InvalidConfig(
            "inconsistent SQLite result columns".into(),
        ));
    }
    Ok(SqlExecResult {
        columns,
        rows: table,
        rows_affected,
    })
}

async fn exec_duckdb_branch(
    bw_home: &Path,
    rec: &BranchRecord,
    trimmed: &str,
) -> CowResult<SqlExecResult> {
    let bin = cached_client_binary(bw_home, "duckdb", &rec.version, &["duckdb"])?;
    let db_path = Path::new(&rec.data_dir).join("main.duckdb");
    let output = tokio::process::Command::new(bin)
        .arg(&db_path)
        .arg("-json")
        .arg("-c")
        .arg(trimmed)
        .output()
        .await
        .map_err(|e| CowError::io("execute duckdb query", e))?;
    if !output.status.success() {
        return Err(CowError::io(
            "execute duckdb statement",
            std::io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut columns = Vec::new();
    let mut rows = Vec::new();
    if let Ok(array) =
        serde_json::from_str::<Vec<serde_json::Map<String, serde_json::Value>>>(stdout.trim())
    {
        if let Some(first) = array.first() {
            columns = first.keys().cloned().collect();
        }
        for object in array {
            rows.push(
                columns
                    .iter()
                    .map(|column| match object.get(column) {
                        None | Some(serde_json::Value::Null) => "NULL".to_string(),
                        Some(serde_json::Value::String(value)) => value.clone(),
                        Some(other) => other.to_string(),
                    })
                    .collect(),
            );
        }
    }
    Ok(SqlExecResult {
        columns,
        rows,
        rows_affected: 0,
    })
}

async fn exec_mysql_branch(
    bw_home: &Path,
    rec: &BranchRecord,
    trimmed: &str,
) -> CowResult<SqlExecResult> {
    let (engine, names): (&str, &[&str]) = match rec.engine {
        bw_engine::catalog::EngineKind::Mariadb => ("mariadb", &["mariadb", "mysql"]),
        _ => ("mysql", &["mysql", "mariadb"]),
    };
    let bin = cached_client_binary(bw_home, engine, &rec.version, names)?;
    let output = tokio::process::Command::new(bin)
        .arg("--no-defaults")
        .arg("--protocol=TCP")
        .arg("--host=127.0.0.1")
        .arg(format!("--port={}", rec.port))
        .arg(format!("--database={}", rec.instance))
        .arg("--user=root")
        .arg("--batch")
        .arg("--raw")
        .arg("-e")
        .arg(trimmed)
        .output()
        .await
        .map_err(|e| CowError::io("execute mysql query", e))?;
    if !output.status.success() {
        return Err(CowError::io(
            "execute mysql statement",
            std::io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_string()),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut lines = stdout.lines();
    let mut columns = Vec::new();
    let mut rows = Vec::new();
    if sqlite_like_select(trimmed) {
        if let Some(header) = lines.next() {
            columns = header.split('\t').map(str::to_string).collect();
        }
        for line in lines {
            rows.push(line.split('\t').map(str::to_string).collect());
        }
    }
    Ok(SqlExecResult {
        columns,
        rows,
        rows_affected: 0,
    })
}

/// Executes a SQL statement directly against an isolated branch (`SQLite`, live
/// `PostgreSQL`, `DuckDB`, `MySQL`/`MariaDB`, or live `ClickHouse`) and returns
/// columns, rows, and affected count.
///
/// # Errors
/// Returns [`CowError::BranchNotFound`], [`CowError::Metadata`], or [`CowError::Io`].
pub async fn exec_branch_sql(
    bw_home: &Path,
    store: &LineageStore,
    instance: &str,
    branch_name: &str,
    sql: &str,
) -> CowResult<SqlExecResult> {
    let _operation = crate::operation::lock(bw_home, instance, branch_name)?;
    if crate::reset::pending(bw_home, instance, branch_name) {
        return Err(CowError::InvalidConfig(
            "pending reset must be recovered before SQL execution".into(),
        ));
    }
    ensure_main_registered(bw_home, store, instance)?;
    let rec = store
        .get_branch(instance, branch_name)?
        .ok_or_else(|| CowError::BranchNotFound {
            instance: instance.to_string(),
            branch: branch_name.to_string(),
        })?;
    if matches!(
        rec.state,
        BranchState::Creating | BranchState::Error | BranchState::Deleting
    ) {
        return Err(CowError::InvalidConfig(
            "branch is not ready for SQL execution".into(),
        ));
    }
    let trimmed = sql.trim();
    match rec.engine {
        bw_engine::catalog::EngineKind::Sqlite => exec_sqlite_branch(bw_home, &rec, trimmed).await,
        bw_engine::catalog::EngineKind::Postgres => {
            let dsn = format!(
                "host=127.0.0.1 port={} user=postgres dbname=postgres connect_timeout=3",
                rec.port
            );
            let (client, conn) = tokio_postgres::connect(&dsn, tokio_postgres::NoTls)
                .await
                .map_err(|e| {
                    CowError::io(
                        format!("connect postgres branch on port {}", rec.port),
                        std::io::Error::other(e.to_string()),
                    )
                })?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("SELECT")
                || upper.starts_with("SHOW")
                || upper.starts_with("WITH")
            {
                let pg_rows = client
                    .simple_query(trimmed)
                    .await
                    .map_err(|e| CowError::io("pg exec", std::io::Error::other(e.to_string())))?;
                let mut columns = Vec::new();
                let mut rows_out = Vec::new();
                for msg in pg_rows {
                    if let tokio_postgres::SimpleQueryMessage::Row(r) = msg {
                        if columns.is_empty() {
                            columns = r
                                .columns()
                                .iter()
                                .map(|c| c.name().to_string())
                                .collect();
                        }
                        let mut vals = Vec::with_capacity(columns.len());
                        for i in 0..columns.len() {
                            vals.push(r.get(i).unwrap_or("NULL").to_string());
                        }
                        rows_out.push(vals);
                    }
                }
                Ok(SqlExecResult {
                    columns,
                    rows: rows_out,
                    rows_affected: 0,
                })
            } else {
                let affected = client
                    .execute(trimmed, &[])
                    .await
                    .map_err(|e| CowError::io("pg exec", std::io::Error::other(e.to_string())))?;
                Ok(SqlExecResult {
                    columns: Vec::new(),
                    rows: Vec::new(),
                    rows_affected: affected,
                })
            }
        }
        bw_engine::catalog::EngineKind::Clickhouse => {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", rec.port))
                .await
                .map_err(|e| CowError::io("connect clickhouse branch", e))?;
            let query = trimmed.as_bytes();
            let target = if sqlite_like_select(trimmed) {
                "/?default_format=TabSeparatedWithNames"
            } else {
                "/"
            };
            let head = format!(
                "POST {target} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                query.len()
            );
            stream
                .write_all(head.as_bytes())
                .await
                .map_err(|e| CowError::io("write clickhouse exec headers", e))?;
            stream
                .write_all(query)
                .await
                .map_err(|e| CowError::io("write clickhouse exec query", e))?;
            let mut raw = Vec::new();
            stream
                .read_to_end(&mut raw)
                .await
                .map_err(|e| CowError::io("read clickhouse exec response", e))?;
            let body = decode_clickhouse_http_response(&raw)?;
            let text = String::from_utf8_lossy(&body);
            let mut lines = text.lines();
            let mut columns = Vec::new();
            if sqlite_like_select(trimmed) {
                if let Some(header) = lines.next() {
                    if !header.is_empty() {
                        columns = header.split('\t').map(str::to_string).collect();
                    }
                }
            }
            let rows: Vec<Vec<String>> = lines
                .filter(|l| !l.is_empty() || !columns.is_empty())
                .map(|l| l.split('\t').map(str::to_string).collect())
                .collect();
            Ok(SqlExecResult {
                columns,
                rows,
                rows_affected: 0,
            })
        }
        bw_engine::catalog::EngineKind::Duckdb => {
            exec_duckdb_branch(bw_home, &rec, trimmed).await
        }
        bw_engine::catalog::EngineKind::Mysql | bw_engine::catalog::EngineKind::Mariadb => {
            exec_mysql_branch(bw_home, &rec, trimmed).await
        }
        other => Err(CowError::InvalidImportSpec(format!(
            "direct SQL exec is supported on sqlite, postgres, duckdb, mysql, mariadb, and clickhouse branches (got '{other}')"
        ))),
    }
}

#[cfg(test)]
mod live_diff_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn clickhouse_and_valkey_live_diffs_detect_real_deltas() {
        // ClickHouse mock branch A (10 rows) vs branch B (15 rows + new table)
        let ch_a = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind a");
        let port_a = ch_a.local_addr().expect("addr a").port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ch_a.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let body = "default.events\tMergeTree()\t10\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        let ch_b = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind b");
        let port_b = ch_b.local_addr().expect("addr b").port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ch_b.accept().await {
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let body = "default.events\tMergeTree()\t15\ndefault.metrics\tMergeTree()\t4\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let ch_diff = diff_clickhouse_live(port_a, port_b)
            .await
            .expect("clickhouse live diff");
        assert_eq!(ch_diff.added_tables, vec!["default.metrics"]);
        assert!(ch_diff
            .row_count_deltas
            .iter()
            .any(|d| d.table == "default.events" && d.delta == 5));

        // Valkey mock branch A (4 keys) vs branch B (9 keys)
        let vk_a = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind va");
        let vport_a = vk_a.local_addr().expect("vaddr a").port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = vk_a.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b":4\r\n").await;
            }
        });
        let vk_b = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind vb");
        let vport_b = vk_b.local_addr().expect("vaddr b").port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = vk_b.accept().await {
                let mut b = [0u8; 64];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b":9\r\n").await;
            }
        });

        let vk_diff = diff_valkey_live(vport_a, vport_b)
            .await
            .expect("valkey live diff");
        assert_eq!(vk_diff.row_count_deltas.len(), 1);
        assert_eq!(vk_diff.row_count_deltas[0].delta, 5);
    }

    #[test]
    fn clickhouse_http_decodes_chunked_body_and_rejects_http_errors() {
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0b\r\nrw-value-ok\r\n0\r\n\r\n";
        let body = decode_clickhouse_http_response(chunked).expect("decode chunked response");
        assert_eq!(String::from_utf8(body).expect("utf8"), "rw-value-ok");

        let failed = b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nfail";
        let err = decode_clickhouse_http_response(failed).expect_err("HTTP error must fail");
        let msg = err.to_string();
        assert!(msg.contains("clickhouse HTTP 500"), "{msg}");
        assert!(msg.contains("fail"), "{msg}");
    }
}
