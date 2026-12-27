// SPDX-License-Identifier: Apache-2.0

//! Backwrite Copy-on-Write branching engine, 8-engine quiesce drivers,
//! SQLite branch lineage & multiplayer Valkey/NATS coordinator, CoW permissions
//! policy engine, 4-mode external database importer, idle/TTL reaper, and
//! 4-stage `Prod Reconstruct` orchestrator.

pub mod branch;
pub mod branch_policy;
pub mod config;
pub mod error;
pub mod importer;
pub mod legacy_snapshot;
pub mod lineage;
pub mod multiplayer;
pub mod mysql_pii;
mod operation;
pub mod pitr;
pub mod pitr_exec;
pub mod policy;
pub mod providers;
pub mod quiesce;
pub mod reconstruct;
mod reset;
pub mod runtime;
pub mod snapshot_ops;
mod snapshot_runtime;
pub mod storage;
pub mod ttl;

pub use branch::PitrRestore;
pub use branch::{
    BranchDiff, BranchInspect, CreateBranchOptions, ReconcileReport, SchemaRowDiff, SqlExecResult,
    TableRowDelta,
};
pub use branch_policy::{
    BranchAssignedRole, BranchAstMode, BranchPiiMode, BranchSafetyPolicy, BranchScopeMode,
};
pub use config::{parse_duration_minutes, BackwriteCowConfig};
pub use error::{CowError, CowResult};
pub use importer::{ImportMode, ImportPlan, ImportReceipt, ImportVendor, MaskRulesConfig};
pub use lineage::{
    AuditLogEntry, BranchLockRecord, BranchRecord, BranchState, ImportHistoryRecord, LineageStore,
    SnapshotRecord, StoredStageEvent,
};
pub use multiplayer::{BroadcastReceipt, LockReceipt, MultiplayerCoordinator};
pub use pitr::{FilePitrCopies, PitrTarget};
pub use pitr_exec::{PitrExecution, PitrRuntime};
pub use policy::{CowAction, CowPolicyEngine, PolicyContext, PolicyDecision, PolicyRole};
pub use reconstruct::{ReconstructReport, ReconstructRequest, StageEvent};
pub use runtime::BranchRuntimeStatus;
pub use storage::{
    CloneProgress, CloneStats, CowBackend, CowBackendPreference, DiskUsage, TreeDiff,
};
pub use ttl::{PruneOptions, PruneReport};

use bw_engine::catalog::RuntimeMode;
use bw_engine::drivers::InstancePaths;
use bw_engine::supervisor::load_instance_config;
use chrono::{DateTime, Utc};
use importer::{
    build_import_plan, execute_clickhouse_import, execute_duckdb_import,
    execute_local_directory_import, execute_mongodb_import, execute_mysql_import,
    execute_postgres_import, execute_sqlite_import, execute_valkey_import,
    validate_import_target_compatibility,
};
use lineage::StoredImportRecord;
use reconstruct::run_prod_reconstruct;
use std::path::{Path, PathBuf};
use tokio::sync::broadcast;
use url::Url;

/// High-level Copy-on-Write control plane backed by `~/.backwrite/state/cow.sqlite`
/// and optional `~/.backwrite/backwrite.toml` configuration.
#[derive(Debug, Clone)]
pub struct CowManager {
    bw_home: PathBuf,
    store: LineageStore,
    config: BackwriteCowConfig,
    multiplayer: MultiplayerCoordinator,
}

impl CowManager {
    /// Opens a [`CowManager`] rooted at `bw_home`, loading `backwrite.toml` if present.
    ///
    /// # Errors
    /// Returns [`CowError::Io`], [`CowError::Metadata`], or [`CowError::InvalidConfig`].
    pub fn open(bw_home: impl Into<PathBuf>) -> CowResult<Self> {
        let bw_home = bw_home.into();
        let config = BackwriteCowConfig::load_or_default(&bw_home)?;
        let store = LineageStore::open(&bw_home)?;
        let multiplayer = MultiplayerCoordinator::new(config.multiplayer.clone());
        Ok(Self {
            bw_home,
            store,
            config,
            multiplayer,
        })
    }

    /// Encrypts physical MySQL/MariaDB PII cells on an already-running managed
    /// non-main branch. The operation lock prevents reset/delete/SQL races and
    /// both process ownership and the server data-directory identity are checked.
    pub async fn scrub_mysql_branch(
        &self,
        instance: &str,
        branch: &str,
        database: &str,
        columns: &[String],
    ) -> CowResult<u64> {
        let _operation = crate::operation::lock(&self.bw_home, instance, branch)?;
        if branch == "main" || branch.replace('/', "__").starts_with("bw-internal__") {
            return Err(CowError::ProtectedBranch(branch.into()));
        }
        if crate::reset::pending(&self.bw_home, instance, branch) {
            return Err(CowError::InvalidConfig(
                "recover the pending reset before physical PII scrubbing".into(),
            ));
        }
        let record =
            self.store
                .get_branch(instance, branch)?
                .ok_or_else(|| CowError::BranchNotFound {
                    instance: instance.into(),
                    branch: branch.into(),
                })?;
        if record.state != BranchState::Running
            || !matches!(
                record.engine,
                bw_engine::catalog::EngineKind::Mysql | bw_engine::catalog::EngineKind::Mariadb
            )
        {
            return Err(CowError::InvalidConfig(
                "physical MySQL PII scrub requires a running MySQL/MariaDB branch".into(),
            ));
        }
        let paths = bw_engine::drivers::InstancePaths::for_instance(&self.bw_home, instance);
        let expected = crate::storage::branch_data_dir(&paths.branches_dir, branch)?;
        if std::path::Path::new(&record.data_dir) != expected {
            return Err(CowError::InvalidConfig(
                "refusing to scrub unmanaged branch data".into(),
            ));
        }
        let root = std::fs::canonicalize(&paths.branches_dir)
            .map_err(|e| CowError::io("resolve managed branch root", e))?;
        let actual = std::fs::canonicalize(&expected)
            .map_err(|e| CowError::io("resolve managed PII target", e))?;
        if actual != root.join(branch.replace('/', "__")) {
            return Err(CowError::InvalidConfig(
                "physical PII target contains a symlink or escapes its managed path".into(),
            ));
        }
        let runtime = crate::runtime::inspect_branch_runtime(&self.bw_home, &record).await?;
        if !runtime.running || runtime.pid.is_none() {
            return Err(CowError::InvalidConfig(
                "physical PII target has no verified owned ready process".into(),
            ));
        }
        let release = bw_engine::catalog::resolve_spec(&format!(
            "{}@{}",
            record.engine.as_str(),
            record.version
        ))?;
        if release.full_version != record.full_version {
            return Err(CowError::InvalidConfig(
                "branch build does not match the trusted cached release".into(),
            ));
        }
        let installed = bw_engine::installer::require_verified_cached(&self.bw_home, release)?;
        let client = installed.bin_dir.join(
            if record.engine == bw_engine::catalog::EngineKind::Mariadb {
                "mariadb"
            } else {
                "mysql"
            },
        );
        crate::mysql_pii::scrub_mysql_database(
            &self.bw_home,
            &client,
            &expected,
            record.port,
            database,
            columns,
        )
        .await
    }

    /// Returns the Backwrite home directory path.
    pub fn bw_home(&self) -> &Path {
        &self.bw_home
    }

    /// Returns a reference to the underlying SQLite lineage store.
    pub fn store(&self) -> &LineageStore {
        &self.store
    }

    /// Returns the loaded [`BackwriteCowConfig`].
    pub fn config(&self) -> &BackwriteCowConfig {
        &self.config
    }

    /// Returns the live Valkey/NATS multiplayer coordinator.
    pub fn multiplayer(&self) -> &MultiplayerCoordinator {
        &self.multiplayer
    }

    /// Evaluates a CoW permission check for `role` and `action` using live instance usage.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] if branch usage cannot be queried.
    pub fn evaluate_policy(
        &self,
        instance: &str,
        role: PolicyRole,
        action: &CowAction,
        enterprise_mode: bool,
    ) -> CowResult<PolicyDecision> {
        let branches = self.store.list_branches(instance)?;
        let non_main: Vec<&BranchRecord> = branches.iter().filter(|b| b.name != "main").collect();
        let mut storage_bytes = 0u64;
        for b in &non_main {
            let p = Path::new(&b.data_dir);
            if p.exists() {
                if let Ok(u) = storage::disk_usage_bytes(p) {
                    storage_bytes = storage_bytes.saturating_add(u.apparent_bytes);
                }
            }
        }
        let ctx = PolicyContext {
            active_branches: non_main.len(),
            branch_storage_bytes: storage_bytes,
            enterprise_mode,
        };
        Ok(CowPolicyEngine::evaluate(role, action, ctx, &self.config))
    }

    /// Enforces a CoW permission policy check, returning [`CowError::PolicyDenied`]
    /// or [`CowError::ApprovalRequired`] when the decision is not [`PolicyDecision::Allow`].
    ///
    /// # Errors
    /// Returns [`CowError::PolicyDenied`], [`CowError::ApprovalRequired`], or [`CowError::Metadata`].
    pub fn enforce_policy(
        &self,
        instance: &str,
        role: PolicyRole,
        action: &CowAction,
        enterprise_mode: bool,
    ) -> CowResult<()> {
        match self.evaluate_policy(instance, role, action, enterprise_mode)? {
            PolicyDecision::Allow => Ok(()),
            PolicyDecision::RequireApproval { reason } => Err(CowError::ApprovalRequired(reason)),
            PolicyDecision::Deny { control, reason } => {
                Err(CowError::PolicyDenied { control, reason })
            }
        }
    }

    /// Reconciles `cow.sqlite` after an unclean shutdown or daemon restart by
    /// transitioning dead `RUNNING` branches to `SLEEPING` and retaining incomplete clones.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub async fn reconcile_on_startup(&self, instance: &str) -> CowResult<ReconcileReport> {
        branch::reconcile_on_startup(&self.bw_home, &self.store, instance).await
    }

    /// Reconciles all persisted instances, including non-default ones.
    ///
    /// # Errors
    /// Propagates metadata, configuration and runtime verification failures.
    pub async fn reconcile_all_on_startup(
        &self,
    ) -> CowResult<std::collections::BTreeMap<String, ReconcileReport>> {
        crate::reset::recover_all(&self.bw_home, &self.store)?;
        let mut reports = std::collections::BTreeMap::new();
        for instance in self.store.instance_names()? {
            reports.insert(
                instance.clone(),
                self.reconcile_on_startup(&instance).await?,
            );
        }
        Ok(reports)
    }

    /// Executes a SQL statement directly against an isolated branch (`SQLite`,
    /// live `PostgreSQL`, or live `ClickHouse`).
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`], [`CowError::Metadata`], or [`CowError::Io`].
    pub async fn exec_branch_sql(
        &self,
        instance: &str,
        branch_name: &str,
        sql: &str,
    ) -> CowResult<SqlExecResult> {
        branch::exec_branch_sql(&self.bw_home, &self.store, instance, branch_name, sql).await
    }

    /// Ensures the root `"main"` branch is registered for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Engine`] or [`CowError::Metadata`].
    pub fn ensure_main_registered(&self, instance: &str) -> CowResult<BranchRecord> {
        branch::ensure_main_registered(&self.bw_home, &self.store, instance)
    }

    /// Creates an isolated Copy-on-Write branch with live quiesce, port-range allocation,
    /// storage-quota checks, per-engine sanitization, and optional multiplayer lock claim.
    ///
    /// # Errors
    /// Returns typed [`CowError`] on validation, quota, quiesce, or I/O failure.
    pub async fn create_branch(&self, opts: &CreateBranchOptions) -> CowResult<BranchRecord> {
        let rec = branch::create_branch(&self.bw_home, &self.store, &self.config, opts).await?;
        let _ = self
            .multiplayer
            .broadcast_event(
                &opts.instance,
                &rec.name,
                "branch.created",
                opts.claim_agent.as_deref().unwrap_or("local"),
                &format!("Created branch '{}' from '{}'", rec.name, opts.parent),
            )
            .await;
        Ok(rec)
    }

    /// Lists all tracked branches for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Engine`] or [`CowError::Metadata`].
    pub fn list_branches(&self, instance: &str) -> CowResult<Vec<BranchRecord>> {
        self.ensure_main_registered(instance)?;
        self.store.list_branches(instance)
    }

    /// Inspects one branch (DSN, thin disk usage, lock owner, children).
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
    pub fn inspect_branch(&self, instance: &str, name: &str) -> CowResult<BranchInspect> {
        branch::inspect_branch(&self.bw_home, &self.store, instance, name)
    }

    /// Computes both file-level and schema/row-count diffs between `branch_a` and `branch_b`
    /// (including live PostgreSQL, ClickHouse, Valkey, and SQLite introspection).
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
    pub async fn diff_branches_live(
        &self,
        instance: &str,
        branch_a: &str,
        branch_b: &str,
    ) -> CowResult<BranchDiff> {
        branch::diff_branches_live(&self.bw_home, &self.store, instance, branch_a, branch_b).await
    }

    /// Computes both file-level and SQLite schema/row-count diffs synchronously.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
    pub fn diff_branches(
        &self,
        instance: &str,
        branch_a: &str,
        branch_b: &str,
    ) -> CowResult<BranchDiff> {
        branch::diff_branches(&self.bw_home, &self.store, instance, branch_a, branch_b)
    }

    /// Resets a non-`main` branch back to its parent branch or a snapshot ID/tag.
    ///
    /// # Errors
    /// Returns [`CowError::ProtectedBranch`], [`CowError::BranchNotFound`], or [`CowError::Io`].
    pub async fn reset_branch(
        &self,
        instance: &str,
        branch_name: &str,
        to: Option<&str>,
    ) -> CowResult<BranchRecord> {
        branch::reset_branch(
            &self.bw_home,
            &self.store,
            &self.config,
            instance,
            branch_name,
            to,
        )
        .await
    }

    /// Seals an immutable Copy-on-Write snapshot with an optional human `--tag`.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
    pub async fn create_snapshot(
        &self,
        instance: &str,
        source_branch: &str,
        tag: Option<String>,
        wal_coordinate: Option<String>,
    ) -> CowResult<SnapshotRecord> {
        branch::create_snapshot(
            &self.bw_home,
            &self.store,
            &self.config,
            instance,
            source_branch,
            tag,
            wal_coordinate,
        )
        .await
    }

    /// Pins a snapshot so garbage collection never removes it.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] when the snapshot is unknown.
    pub fn pin_snapshot(&self, instance: &str, id_or_tag: &str) -> CowResult<SnapshotRecord> {
        let _guard = operation::lock(&self.bw_home, instance, "snapshot-catalog")?;
        self.store.set_snapshot_pinned(instance, id_or_tag, true)
    }

    /// Removes pin protection from a snapshot.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] when the snapshot is unknown.
    pub fn unpin_snapshot(&self, instance: &str, id_or_tag: &str) -> CowResult<SnapshotRecord> {
        let _guard = operation::lock(&self.bw_home, instance, "snapshot-catalog")?;
        self.store.set_snapshot_pinned(instance, id_or_tag, false)
    }

    /// Clones a sealed snapshot into a new branch with real files on disk.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] or [`CowError::Io`].
    pub async fn clone_snapshot(
        &self,
        instance: &str,
        id_or_tag: &str,
        new_branch: &str,
    ) -> CowResult<BranchRecord> {
        branch::clone_snapshot(
            &self.bw_home,
            &self.store,
            &self.config,
            instance,
            id_or_tag,
            new_branch,
        )
        .await
    }

    /// Diffs a sealed snapshot against a branch's real files.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Io`].
    pub fn diff_snapshot(
        &self,
        instance: &str,
        id_or_tag: &str,
        branch: &str,
    ) -> CowResult<crate::storage::TreeDiff> {
        branch::diff_snapshot(&self.store, instance, id_or_tag, branch)
    }

    /// Restores a branch or snapshot to a point in time.
    ///
    /// File engines create a real restored branch. Server engines write the
    /// recovery settings the engine reads.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] for a bad source or coordinate.
    pub async fn restore_point_in_time(
        &self,
        instance: &str,
        source: &str,
        target_branch: &str,
        target: &crate::pitr::PitrTarget,
    ) -> CowResult<branch::PitrRestore> {
        branch::restore_point_in_time(
            &self.bw_home,
            &self.store,
            &self.config,
            instance,
            source,
            target_branch,
            target,
        )
        .await
    }

    /// Lists all immutable snapshots for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`].
    pub fn list_snapshots(&self, instance: &str) -> CowResult<Vec<SnapshotRecord>> {
        self.store.list_snapshots(instance)
    }

    /// Updates retention under the same cross-process lock used by reset/delete/reaping.
    pub fn set_branch_retention(
        &self,
        instance: &str,
        name: &str,
        extend_minutes: u32,
        pinned: Option<bool>,
    ) -> CowResult<()> {
        if name == "main" {
            return Err(CowError::ProtectedBranch(name.into()));
        }
        let _operation = operation::lock(&self.bw_home, instance, name)?;
        if reset::pending(&self.bw_home, instance, name) {
            return Err(CowError::InvalidConfig(
                "recover pending reset before changing retention".into(),
            ));
        }
        let rec =
            self.store
                .get_branch(instance, name)?
                .ok_or_else(|| CowError::BranchNotFound {
                    instance: instance.into(),
                    branch: name.into(),
                })?;
        let ttl = if extend_minutes == 0 {
            rec.ttl_minutes
        } else {
            let age = chrono::Utc::now()
                .signed_duration_since(rec.created_at)
                .num_minutes()
                .max(0);
            let age = u32::try_from(age)
                .map_err(|_| CowError::InvalidConfig("branch age overflow".into()))?;
            if rec.ttl_minutes == 0 {
                return Err(CowError::InvalidConfig(
                    "branch has no expiration to extend".into(),
                ));
            }
            rec.ttl_minutes
                .max(age)
                .checked_add(extend_minutes)
                .ok_or_else(|| CowError::InvalidConfig("TTL overflow".into()))?
        };
        let pin = pinned.unwrap_or(self.store.branch_pinned(instance, name)?);
        self.store.set_branch_retention(&rec, ttl, pin)
    }

    /// Starts an isolated branch concurrently alongside `main`.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`].
    pub async fn start_branch(
        &self,
        instance: &str,
        branch_name: &str,
        readiness_timeout_ms: u64,
    ) -> CowResult<BranchRuntimeStatus> {
        self.ensure_main_registered(instance)?;
        runtime::start_branch(
            &self.bw_home,
            &self.store,
            instance,
            branch_name,
            readiness_timeout_ms,
        )
        .await
    }

    /// Gracefully stops a running branch process.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`].
    pub async fn stop_branch(&self, instance: &str, branch_name: &str) -> CowResult<()> {
        runtime::stop_branch(&self.bw_home, &self.store, instance, branch_name).await
    }

    /// Puts a branch to sleep (stopping its process and setting `SLEEPING`).
    ///
    /// # Errors
    /// Returns [`CowError::ProtectedBranch`] or [`CowError::BranchNotFound`].
    pub async fn sleep_branch(&self, instance: &str, branch_name: &str) -> CowResult<()> {
        branch::sleep_branch(&self.bw_home, &self.store, instance, branch_name).await
    }

    /// Wakes a sleeping branch back up.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`].
    pub async fn wake_branch(
        &self,
        instance: &str,
        branch_name: &str,
    ) -> CowResult<BranchRuntimeStatus> {
        branch::wake_branch(&self.bw_home, &self.store, instance, branch_name).await
    }

    /// Inspects live running state, PID, and connection URI for one branch.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Engine`].
    pub async fn branch_status(
        &self,
        instance: &str,
        branch_name: &str,
    ) -> CowResult<BranchRuntimeStatus> {
        branch::status_branch(&self.bw_home, &self.store, instance, branch_name).await
    }

    /// Auto-sleeps idle branches exceeding `idle_sleep_minutes`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`].
    pub async fn sweep_idle_branches(
        &self,
        instance: &str,
        now: DateTime<Utc>,
    ) -> CowResult<Vec<String>> {
        branch::sweep_idle(&self.bw_home, &self.store, instance, now).await
    }

    /// Reaps idle and/or expired branches cleanly.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] or [`CowError::Io`].
    pub async fn prune_branches(
        &self,
        instance: &str,
        opts: PruneOptions,
        now: DateTime<Utc>,
    ) -> CowResult<PruneReport> {
        branch::prune(&self.bw_home, &self.store, instance, opts, now).await
    }

    /// Stops (if running) and deletes a non-`main` branch.
    ///
    /// # Errors
    /// Returns [`CowError::ProtectedBranch`], [`CowError::BranchHasChildren`], or [`CowError::Io`].
    pub async fn delete_branch(
        &self,
        instance: &str,
        branch_name: &str,
        force: bool,
    ) -> CowResult<()> {
        branch::delete_branch(&self.bw_home, &self.store, instance, branch_name, force).await
    }

    /// Acquires an exclusive multiplayer write lock (Valkey RESP + SQLite mirror + NATS broadcast).
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::BranchLocked`].
    pub async fn claim_branch(
        &self,
        instance: &str,
        branch_name: &str,
        agent_id: &str,
        tables: &[String],
        ttl_sec: Option<u64>,
    ) -> CowResult<LockReceipt> {
        self.ensure_main_registered(instance)?;
        if self.store.get_branch(instance, branch_name)?.is_none() {
            return Err(CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: branch_name.to_string(),
            });
        }
        self.multiplayer
            .claim_branch(
                &self.store,
                instance,
                branch_name,
                agent_id,
                tables,
                ttl_sec,
            )
            .await
    }

    /// Renews (extends) an active multiplayer branch write lock lease.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::BranchLocked`].
    pub async fn renew_lock(
        &self,
        instance: &str,
        branch_name: &str,
        agent_id: &str,
        ttl_sec: Option<u64>,
    ) -> CowResult<LockReceipt> {
        self.ensure_main_registered(instance)?;
        if self.store.get_branch(instance, branch_name)?.is_none() {
            return Err(CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: branch_name.to_string(),
            });
        }
        self.multiplayer
            .renew_lock(&self.store, instance, branch_name, agent_id, ttl_sec)
            .await
    }

    /// Releases a multiplayer branch write lock in Valkey + SQLite and broadcasts `lock.released`.
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if another agent owns the lock.
    pub async fn release_lock(
        &self,
        instance: &str,
        branch_name: &str,
        agent_id: Option<&str>,
    ) -> CowResult<bool> {
        let (released, _) = self
            .multiplayer
            .release_lock(&self.store, instance, branch_name, agent_id)
            .await?;
        Ok(released)
    }

    /// Atomically transfers multiplayer branch ownership and lock lease to `to_agent`
    /// across Valkey + SQLite and broadcasts `handoff.ready` over NATS.
    ///
    /// # Errors
    /// Returns [`CowError::BranchNotFound`] or [`CowError::Metadata`].
    pub async fn handoff_branch(
        &self,
        instance: &str,
        branch_name: &str,
        to_agent: &str,
        note: Option<String>,
        ttl_sec: Option<u64>,
    ) -> CowResult<LockReceipt> {
        self.ensure_main_registered(instance)?;
        if self.store.get_branch(instance, branch_name)?.is_none() {
            return Err(CowError::BranchNotFound {
                instance: instance.to_string(),
                branch: branch_name.to_string(),
            });
        }
        self.multiplayer
            .handoff_branch(&self.store, instance, branch_name, to_agent, note, ttl_sec)
            .await
    }

    /// Lists all active unexpired multiplayer branch locks for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn list_locks(&self, instance: &str) -> CowResult<Vec<BranchLockRecord>> {
        self.store.list_active_locks(instance)
    }

    /// Broadcasts a structured multiplayer event (`branch.created`, `schema.conflict`,
    /// `handoff.ready`, etc.) over NATS (`bw.cow.<instance>.<branch>`) and records an audit entry.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] if recording the audit log fails.
    pub async fn broadcast_branch_event(
        &self,
        instance: &str,
        branch_name: &str,
        event_type: &str,
        actor: &str,
        summary: &str,
    ) -> CowResult<BroadcastReceipt> {
        let receipt = self
            .multiplayer
            .broadcast_event(instance, branch_name, event_type, actor, summary)
            .await;
        let _ = self.store.record_audit_log(&AuditLogEntry {
            instance: instance.to_string(),
            actor: actor.to_string(),
            action: format!("event:{event_type}"),
            target: branch_name.to_string(),
            outcome: if receipt.delivered_nats {
                "delivered_nats".to_string()
            } else {
                "local_only".to_string()
            },
            detail: summary.to_string(),
            timestamp: Utc::now(),
        });
        Ok(receipt)
    }

    /// Appends a redacted structured audit log entry to `cow.sqlite`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn record_audit(&self, entry: &AuditLogEntry) -> CowResult<()> {
        self.store.record_audit_log(entry)
    }

    /// Lists recent structured audit log entries for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn list_audit_logs(&self, instance: &str, limit: usize) -> CowResult<Vec<AuditLogEntry>> {
        self.store.list_audit_logs(instance, limit)
    }

    /// Backs up `cow.sqlite` atomically via `VACUUM INTO`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] or [`CowError::Io`] on failure.
    pub fn backup_metadata_to(&self, backup_path: &Path) -> CowResult<()> {
        self.store.backup_metadata_to(backup_path)
    }

    /// Restores `cow.sqlite` atomically from a verified metadata backup file.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] or [`CowError::Io`] on failure.
    pub fn restore_metadata_from(&self, backup_path: &Path) -> CowResult<()> {
        self.store.restore_metadata_from(backup_path)
    }

    /// Builds a credential-redacted 4-mode external database import plan.
    ///
    /// # Errors
    /// Returns [`CowError::Engine`], [`CowError::InvalidSourceUri`], or [`CowError::InvalidImportSpec`].
    pub fn plan_import(
        &self,
        instance: &str,
        source_uri: &str,
        mode: ImportMode,
    ) -> CowResult<ImportPlan> {
        let cfg = load_instance_config(&self.bw_home, instance)?;
        build_import_plan(instance, source_uri, cfg.engine, mode)
    }

    /// Executes a real 4-mode import from an external SQLite file, local directory,
    /// or live PostgreSQL URI into `instance`'s `main` branch.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidSourceUri`], [`CowError::ChecksumMismatch`], or [`CowError::Io`].
    pub async fn run_import(
        &self,
        instance: &str,
        source_uri: &str,
        mode: ImportMode,
        mask_rules: Option<&MaskRulesConfig>,
        expected_sha256: Option<&str>,
    ) -> CowResult<ImportReceipt> {
        let cfg = load_instance_config(&self.bw_home, instance)?;
        let paths = InstancePaths::for_instance(&self.bw_home, instance);
        let plan = build_import_plan(instance, source_uri, cfg.engine, mode)?;
        let parsed = Url::parse(source_uri.trim()).map_err(|_| CowError::InvalidSourceUri {
            redacted_uri: plan.redacted_uri.clone(),
            reason: "malformed database URI",
        })?;
        validate_import_target_compatibility(cfg.engine, parsed.scheme(), &plan.redacted_uri)?;

        let receipt = match parsed.scheme() {
            "file" => {
                let path = parsed
                    .to_file_path()
                    .map_err(|()| CowError::InvalidSourceUri {
                        redacted_uri: plan.redacted_uri.clone(),
                        reason: "invalid file:// path",
                    })?;
                if path.is_file() {
                    let is_duckdb = cfg.engine == bw_engine::catalog::EngineKind::Duckdb
                        || path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("duckdb"));
                    if is_duckdb {
                        execute_duckdb_import(&plan, &path, &paths.main_data_dir, expected_sha256)?
                    } else {
                        execute_sqlite_import(
                            &plan,
                            &path,
                            &paths.main_data_dir,
                            mask_rules,
                            expected_sha256,
                        )?
                    }
                } else {
                    execute_local_directory_import(
                        &plan,
                        &path,
                        &paths.main_data_dir,
                        expected_sha256,
                    )?
                }
            }
            "postgres" | "postgresql" => {
                execute_postgres_import(
                    &plan,
                    source_uri.trim(),
                    &paths.main_data_dir,
                    cfg.port,
                    mask_rules,
                    expected_sha256,
                )
                .await?
            }
            "mysql" | "mariadb" => {
                execute_mysql_import(
                    &plan,
                    source_uri.trim(),
                    &paths.main_data_dir,
                    cfg.port,
                    &self.bw_home,
                    expected_sha256,
                )
                .await?
            }
            "valkey" | "redis" => {
                execute_valkey_import(&plan, source_uri.trim(), cfg.port, &paths.main_data_dir)
                    .await?
            }
            "clickhouse" | "clickhouse+s" | "http" | "https" => {
                execute_clickhouse_import(&plan, source_uri.trim(), cfg.port, &paths.main_data_dir)
                    .await?
            }
            "mongodb" | "mongodb+srv" => {
                execute_mongodb_import(&plan, source_uri.trim(), cfg.port, &paths.main_data_dir)
                    .await?
            }
            _ => {
                return Err(CowError::InvalidSourceUri {
                    redacted_uri: plan.redacted_uri,
                    reason: "live import execution supports postgres, mysql, mariadb, mongodb, valkey, clickhouse, sqlite, duckdb, and file sources",
                });
            }
        };

        self.ensure_main_registered(instance)?;
        let mode_json = serde_json::to_string(&receipt.mode)
            .map_err(|e| CowError::json("serialize import mode", e))?;
        self.store.record_import(&StoredImportRecord {
            import_id: &receipt.import_id,
            instance,
            vendor: receipt.vendor.as_str(),
            redacted_uri: &receipt.redacted_uri,
            mode_json: &mode_json,
            files_imported: receipt.clone_stats.files_total,
            bytes_imported: receipt.clone_stats.logical_bytes,
            tree_sha256: &receipt.tree_sha256,
            created_at: receipt.completed_at,
        })?;
        Ok(receipt)
    }

    /// Looks up a previously recorded external import by `import_id`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn get_import(&self, import_id: &str) -> CowResult<Option<ImportHistoryRecord>> {
        self.store.get_import(import_id)
    }

    /// Runs the 4-stage `Prod Reconstruct` pipeline for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::ReconstructFailed`] or typed validation errors.
    pub async fn reconstruct_prod(
        &self,
        instance: &str,
        mut req: ReconstructRequest,
        event_tx: Option<&broadcast::Sender<StageEvent>>,
    ) -> CowResult<ReconstructReport> {
        let cfg = load_instance_config(&self.bw_home, instance)?;
        let paths = InstancePaths::for_instance(&self.bw_home, instance);
        self.ensure_main_registered(instance)?;
        if req.branch_port == 0 && cfg.engine.runtime_mode() == RuntimeMode::Daemon {
            req.branch_port = branch::allocate_branch_port(
                &self.store,
                &self.config,
                cfg.engine.runtime_mode(),
                None,
            )?;
        }
        run_prod_reconstruct(&self.store, &self.config, &paths, &cfg, &req, event_tx).await
    }

    /// Lists recorded 4-stage `Prod Reconstruct` trace events for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`].
    pub fn list_reconstruct_events(
        &self,
        instance: &str,
        run_id: Option<&str>,
    ) -> CowResult<Vec<StoredStageEvent>> {
        self.store.list_reconstruct_events(instance, run_id)
    }
}

#[cfg(test)]
mod branch_retention_tests {
    use super::*;
    #[tokio::test]
    async fn persisted_pin_blocks_delete_and_ttl_extension_does_not_overwrite_branch_state() {
        let temp = tempfile::tempdir().unwrap();
        let cow = CowManager::open(temp.path()).unwrap();
        let record = BranchRecord {
            branch_id: "br-retention-test".into(),
            instance: "retention_test".into(),
            name: "feat/a".into(),
            parent_branch: Some("main".into()),
            base_snapshot_id: None,
            engine: bw_engine::catalog::EngineKind::Sqlite,
            version: "3.55".into(),
            full_version: "3.55.0".into(),
            port: 0,
            unix_socket: None,
            data_dir: temp.path().join("data").to_string_lossy().into_owned(),
            config_path: None,
            state: BranchState::Sleeping,
            idle_sleep_minutes: 15,
            ttl_minutes: 60,
            last_active_at: Utc::now(),
            created_at: Utc::now() - chrono::Duration::hours(2),
            clone_stats: None,
        };
        cow.store().upsert_branch(&record).unwrap();
        cow.set_branch_retention(&record.instance, &record.name, 1440, Some(true))
            .unwrap();
        let reopened = CowManager::open(temp.path()).unwrap();
        assert!(reopened
            .store()
            .branch_pinned(&record.instance, &record.name)
            .unwrap());
        assert!(!reopened
            .store()
            .branch_pinned("another_test", &record.name)
            .unwrap());
        let updated = reopened
            .store()
            .get_branch(&record.instance, &record.name)
            .unwrap()
            .unwrap();
        assert!(updated.ttl_minutes >= 1560);
        assert_eq!(updated.state, BranchState::Sleeping);
        assert_eq!(updated.created_at, record.created_at);
        assert!(matches!(
            reopened
                .delete_branch(&record.instance, &record.name, true)
                .await,
            Err(CowError::ProtectedBranch(_))
        ));
        reopened
            .set_branch_retention(&record.instance, &record.name, 0, Some(false))
            .unwrap();
        assert!(!reopened
            .store()
            .branch_pinned(&record.instance, &record.name)
            .unwrap());
        assert!(reopened
            .set_branch_retention(&record.instance, "main", 0, Some(true))
            .is_err());
        let mut replacement = record.clone();
        replacement.branch_id = "br-another-id".into();
        reopened.store().upsert_branch(&replacement).unwrap();
        assert!(!reopened
            .store()
            .branch_pinned(&record.instance, &record.name)
            .unwrap());
    }
}
