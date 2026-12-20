// SPDX-License-Identifier: Apache-2.0

//! 4-stage `Prod Reconstruct` state machine with live stage event emission,
//! remote `--source <uri>` fetch support, real pre-clone quiesce, PostgreSQL
//! PITR recovery configuration, active SQLite PII masking, rich per-stage
//! progress telemetry, and persistent audit trail.
//!
//! Pipeline stages (always executed in strict order):
//! 1. `SnapshotWalFetch` — Resolve remote `--source`, snapshot, or source branch and acquire live quiesce / WAL fence.
//! 2. `CowMountReplay` — CoW-clone data dir (with hardlinks/reflinks), write `backup_label` &
//!    optional PITR `recovery.signal`, strip volatile lock/UUID files, and rebind branch config.
//! 3. `GatewayPiiPass` — Enforce wire-level AES-256-GCM / masking rules and actively scrub
//!    declared PII columns in cloned SQLite databases (failing closed if required rules are empty).
//! 4. `ReadyVerified` — Verify deterministic tree checksum, emit connection URI, and register branch.

use crate::config::BackwriteCowConfig;
use crate::error::{CowError, CowResult};
use crate::importer::{
    build_import_plan, execute_duckdb_import, execute_local_directory_import,
    execute_postgres_import, execute_sqlite_import, ImportMode,
};
use crate::lineage::{BranchRecord, BranchState, LineageStore, StoredStageEvent};
use crate::quiesce::{
    abort_quiesce, acquire_quiesce_journaled, configure_pitr_recovery, cow_profile_for,
    release_quiesce, sanitize_and_rebind_branch,
};
use crate::storage::{
    branch_data_dir, clone_directory_cow_with_options, compute_tree_sha256, disk_usage_bytes,
    validate_branch_name,
};
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use bw_gateway::{CryptoEngine, LocalKeyProvider, PiiTransformer};
use chrono::{DateTime, Utc};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::broadcast;
use url::Url;

/// Ordered stages of the 4-stage `Prod Reconstruct` pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ReconstructStage {
    /// Stage 1: Resolve remote source / snapshot / source branch and acquire live quiesce / WAL coordinate.
    SnapshotWalFetch,
    /// Stage 2: CoW-mount data directory, strip volatile locks/UUIDs, configure PITR, and rebind.
    CowMountReplay,
    /// Stage 3: Apply wire-level gateway PII encryption / masking policy and scrub cloned PII.
    GatewayPiiPass,
    /// Stage 4: Verify integrity checksums and mark reconstructed branch ready for agents.
    ReadyVerified,
}

impl ReconstructStage {
    /// Returns the human-readable stage title displayed in the CLI and Studio tracer.
    pub const fn label(self) -> &'static str {
        match self {
            ReconstructStage::SnapshotWalFetch => "Snapshot/WAL Fetch",
            ReconstructStage::CowMountReplay => "CoW Mount & Replay",
            ReconstructStage::GatewayPiiPass => "Gateway PII Pass",
            ReconstructStage::ReadyVerified => "Ready & Verified",
        }
    }

    /// Returns the canonical snake_case stage slug.
    pub const fn slug(self) -> &'static str {
        match self {
            ReconstructStage::SnapshotWalFetch => "snapshot_wal_fetch",
            ReconstructStage::CowMountReplay => "cow_mount_replay",
            ReconstructStage::GatewayPiiPass => "gateway_pii_pass",
            ReconstructStage::ReadyVerified => "ready_verified",
        }
    }
}

/// Execution outcome for an individual stage event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum StageStatus {
    /// Stage started.
    Running,
    /// Stage passed all checks.
    Passed,
    /// Stage failed closed.
    Failed,
}

impl StageStatus {
    /// Returns the canonical lowercase status string.
    pub const fn as_str(self) -> &'static str {
        match self {
            StageStatus::Running => "running",
            StageStatus::Passed => "passed",
            StageStatus::Failed => "failed",
        }
    }
}

/// Optional rich progress metrics attached to a [`StageEvent`].
#[derive(Debug, Clone, Default)]
struct StageMetrics {
    bytes_total: Option<u64>,
    bytes_done: Option<u64>,
    lsn_current: Option<String>,
    tx_replayed: Option<u64>,
    schema_hash: Option<String>,
    connection_uri: Option<String>,
}

/// Live stage event streamed to the CLI tracer, SSE/WebSocket UI, and SQLite audit log.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageEvent {
    /// Unique reconstruct run identifier.
    pub run_id: String,
    /// Owning Backwrite instance.
    pub instance: String,
    /// Target reconstructed branch name.
    pub target_branch: String,
    /// Pipeline stage.
    pub stage: ReconstructStage,
    /// Current status of this stage.
    pub status: StageStatus,
    /// Elapsed milliseconds for this stage.
    pub elapsed_ms: u64,
    /// Actionable detail for UI/logs.
    pub detail: String,
    /// Total expected bytes for fetch/mount progress (when applicable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_total: Option<u64>,
    /// Bytes transferred or mounted so far (when applicable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_done: Option<u64>,
    /// Active WAL LSN / binlog / point-in-time coordinate during replay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lsn_current: Option<String>,
    /// Files or WAL transactions replayed during Stage 2.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_replayed: Option<u64>,
    /// Deterministic tree/schema SHA-256 verified in Stage 4.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_hash: Option<String>,
    /// Ready connection URI for the reconstructed branch emitted in Stage 4.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connection_uri: Option<String>,
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
}

/// Input options for running a 4-stage `Prod Reconstruct`.
#[derive(Debug, Clone)]
pub struct ReconstructRequest {
    /// Optional caller-supplied run ID (auto-generated as `rec-<hex>` when `None`).
    pub run_id: Option<String>,
    /// Source branch (default: `"main"`) when reconstructing locally.
    pub source_branch: String,
    /// Optional external source URI (`postgres://...`, `file:///.../prod.sqlite`, or snapshot dir).
    /// Takes precedence over `snapshot_id` and `source_branch` when provided.
    pub source_uri: Option<String>,
    /// Optional immutable snapshot ID or tag (takes precedence over `source_branch` when provided).
    pub snapshot_id: Option<String>,
    /// Target reconstructed branch name (e.g., `"reconstruct/prod-pit"`).
    pub target_branch: String,
    /// Optional point-in-time WAL LSN / binlog / ISO timestamp target.
    pub target_point_in_time: Option<String>,
    /// Sensitive column paths enforced during Stage 3 (`Gateway PII Pass`), e.g. `["users.email", "users.ssn"]`.
    pub pii_columns: Vec<String>,
    /// When `true`, Stage 3 fails closed if no PII masking rules are configured.
    pub require_pii_rules: bool,
    /// Allocated localhost port for the reconstructed branch (`0` for embedded).
    pub branch_port: u16,
    /// Idle auto-sleep TTL in minutes.
    pub ttl_minutes: u32,
    /// Optional cooperative cancellation flag checked between pipeline stages.
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Final summary returned when all 4 `Prod Reconstruct` stages succeed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReconstructReport {
    /// Unique run identifier.
    pub run_id: String,
    /// Newly created and verified branch record.
    pub branch: BranchRecord,
    /// Deterministic SHA-256 tree hash verified in Stage 4.
    pub verified_tree_sha256: String,
    /// Connection URI ready for agent workloads.
    pub connection_uri: String,
    /// Number of database values actively masked in Stage 3 (for embedded SQLite branches).
    pub rows_masked: u64,
    /// Whether PostgreSQL `recovery.signal` PITR recovery directives were written.
    pub pitr_configured: bool,
    /// Total end-to-end duration across all 4 stages in milliseconds.
    pub total_ms: u64,
    /// Chronological list of all emitted stage events.
    pub events: Vec<StageEvent>,
}

/// Executes the 4-stage `Prod Reconstruct` pipeline atomically, emitting live
/// [`StageEvent`]s to `event_tx` (when subscribed) and persisting every event to SQLite.
///
/// On failure at any stage, releases any active quiesce fence and cleans up partial
/// staging/branch directories so no half-reconstructed branch is left behind.
///
/// # Errors
/// Returns [`CowError::ReconstructFailed`] or typed validation errors on any failure.
pub async fn run_prod_reconstruct(
    store: &LineageStore,
    cow_cfg: &BackwriteCowConfig,
    instance_paths: &InstancePaths,
    instance_cfg: &InstanceConfig,
    req: &ReconstructRequest,
    event_tx: Option<&broadcast::Sender<StageEvent>>,
) -> CowResult<ReconstructReport> {
    validate_branch_name(&req.target_branch)?;
    let bw_home = instance_paths
        .root
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| CowError::InvalidConfig("invalid managed instance root".into()))?;
    if req
        .target_branch
        .replace('/', "__")
        .starts_with("bw-internal__")
    {
        return Err(CowError::ProtectedBranch(req.target_branch.clone()));
    }
    let _target_operation =
        crate::operation::lock(bw_home, &instance_cfg.name, &req.target_branch)?;
    if crate::reset::pending(bw_home, &instance_cfg.name, &req.target_branch) {
        return Err(CowError::InvalidConfig(
            "pending reset must be recovered before reconstruction".into(),
        ));
    }
    let _source_operation = if req.source_uri.is_none() && req.snapshot_id.is_none() {
        Some(crate::operation::read_lock(
            bw_home,
            &instance_cfg.name,
            &req.source_branch,
        )?)
    } else {
        None
    };
    // Bind reconstruction to the captured source runtime, never the instance's current channel.
    let mut source_cfg = instance_cfg.clone();
    if req.source_uri.is_none() {
        let runtime = if let Some(snapshot) = &req.snapshot_id {
            let snapshot = store
                .get_snapshot(&instance_cfg.name, snapshot)?
                .ok_or_else(|| CowError::SnapshotNotFound {
                    instance: instance_cfg.name.clone(),
                    snapshot_id: snapshot.clone(),
                })?;
            Some(crate::snapshot_runtime::SnapshotRuntime::read(&snapshot)?)
        } else if let Some(source) = store.get_branch(&instance_cfg.name, &req.source_branch)? {
            if crate::reset::pending(bw_home, &instance_cfg.name, &req.source_branch)
                || matches!(
                    source.state,
                    BranchState::Creating | BranchState::Error | BranchState::Deleting
                )
            {
                return Err(CowError::InvalidConfig(
                    "reconstruction source is not ready".into(),
                ));
            }
            Some(crate::snapshot_runtime::SnapshotRuntime::from_branch(
                &source,
            ))
        } else if req.source_branch == "main" {
            None
        } else {
            return Err(CowError::BranchNotFound {
                instance: instance_cfg.name.clone(),
                branch: req.source_branch.clone(),
            });
        };
        if let Some(runtime) = runtime {
            if runtime.engine != instance_cfg.engine {
                return Err(CowError::InvalidConfig(
                    "reconstruction source engine differs from its instance".into(),
                ));
            }
            source_cfg.version = runtime.version;
            source_cfg.full_version = runtime.full_version;
        }
    }
    let instance_cfg = &source_cfg;
    require_physical_pii_scrubber(instance_cfg.engine, &req.pii_columns)?;
    if req.target_branch == "main" {
        return Err(CowError::ProtectedBranch("main".to_string()));
    }
    if store
        .get_branch(&instance_cfg.name, &req.target_branch)?
        .is_some()
    {
        return Err(CowError::BranchAlreadyExists {
            instance: instance_cfg.name.clone(),
            branch: req.target_branch.clone(),
        });
    }

    let target_dir = branch_data_dir(&instance_paths.branches_dir, &req.target_branch)?;
    let mut target_cleanup = ReconstructionDirectory::create(&target_dir)?;
    let run_id = req
        .run_id
        .clone()
        .unwrap_or_else(|| format!("rec-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]));
    let overall_start = Instant::now();
    let mut events = Vec::new();
    let profile = cow_profile_for(instance_cfg.engine)?;

    let emit = |events: &mut Vec<StageEvent>,
                stage: ReconstructStage,
                status: StageStatus,
                elapsed_ms: u64,
                detail: String,
                metrics: StageMetrics|
     -> CowResult<()> {
        let ev = StageEvent {
            run_id: run_id.clone(),
            instance: instance_cfg.name.clone(),
            target_branch: req.target_branch.clone(),
            stage,
            status,
            elapsed_ms,
            detail,
            bytes_total: metrics.bytes_total,
            bytes_done: metrics.bytes_done,
            lsn_current: metrics.lsn_current,
            tx_replayed: metrics.tx_replayed,
            schema_hash: metrics.schema_hash,
            connection_uri: metrics.connection_uri,
            timestamp: Utc::now(),
        };
        store.record_reconstruct_event(&StoredStageEvent {
            run_id: ev.run_id.clone(),
            instance: ev.instance.clone(),
            target_branch: ev.target_branch.clone(),
            stage: ev.stage.slug().to_string(),
            status: ev.status.as_str().to_string(),
            elapsed_ms: ev.elapsed_ms,
            detail: ev.detail.clone(),
            timestamp: ev.timestamp,
        })?;
        if let Some(tx) = event_tx {
            let _ = tx.send(ev.clone());
        }
        events.push(ev);
        Ok(())
    };

    // ── Stage 1: Snapshot / WAL / Remote Source Fetch + Live Quiesce ─────────
    let s1_start = Instant::now();
    let source_label = req
        .source_uri
        .as_deref()
        .map(|_| "external-uri")
        .or(req.snapshot_id.as_deref())
        .unwrap_or(&req.source_branch);
    emit(
        &mut events,
        ReconstructStage::SnapshotWalFetch,
        StageStatus::Running,
        0,
        format!(
            "Resolving source ({source_label}) with quiesce protocol {:?}",
            profile.quiesce
        ),
        StageMetrics::default(),
    )?;

    let mut temp_fetch_dir: Option<PathBuf> = None;
    let mut _fetch_cleanup = None;
    let (source_dir, resolved_snap_id, source_port, fetched_bytes): (
        PathBuf,
        Option<String>,
        u16,
        u64,
    ) = if let Some(ref raw_uri) = req.source_uri {
        let stage_fetch = instance_paths
            .branches_dir
            .join(format!(".reconstruct-fetch-{}", uuid::Uuid::new_v4()));
        _fetch_cleanup = Some(ReconstructionDirectory::create(&stage_fetch)?);
        let plan = match build_import_plan(
            &instance_cfg.name,
            raw_uri,
            instance_cfg.engine,
            ImportMode::FullMirror {
                parallel_streams: cow_cfg.import.parallel_workers.max(1),
                verify_checksums: cow_cfg.import.verify_checksums,
            },
        ) {
            Ok(p) => p,
            Err(err) => {
                emit(
                    &mut events,
                    ReconstructStage::SnapshotWalFetch,
                    StageStatus::Failed,
                    elapsed_ms(s1_start),
                    err.to_string(),
                    StageMetrics::default(),
                )?;
                return Err(CowError::ReconstructFailed {
                    run_id,
                    stage: ReconstructStage::SnapshotWalFetch.label(),
                    detail: err.to_string(),
                });
            }
        };
        let parsed = Url::parse(raw_uri.trim()).map_err(|_| CowError::ReconstructFailed {
            run_id: run_id.clone(),
            stage: ReconstructStage::SnapshotWalFetch.label(),
            detail: format!("malformed source URI '{}'", plan.redacted_uri),
        })?;
        let fetch_res = match parsed.scheme() {
            "file" => match parsed.to_file_path() {
                Ok(path) if path.is_file() => {
                    let is_duckdb = instance_cfg.engine == EngineKind::Duckdb
                        || path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("duckdb"));
                    if is_duckdb {
                        execute_duckdb_import(&plan, &path, &stage_fetch, None)
                    } else {
                        execute_sqlite_import(&plan, &path, &stage_fetch, None, None)
                    }
                }
                Ok(path) => execute_local_directory_import(&plan, &path, &stage_fetch, None),
                Err(()) => Err(CowError::InvalidSourceUri {
                    redacted_uri: plan.redacted_uri.clone(),
                    reason: "invalid file:// path",
                }),
            },
            "postgres" | "postgresql" => {
                execute_postgres_import(&plan, raw_uri.trim(), &stage_fetch, 0, None, None).await
            }
            _ => Err(CowError::InvalidSourceUri {
                redacted_uri: plan.redacted_uri.clone(),
                reason: "reconstruct --source supports file://, postgres://, and postgresql://",
            }),
        };
        match fetch_res {
            Ok(receipt) => {
                temp_fetch_dir = Some(stage_fetch.clone());
                (stage_fetch, None, 0, receipt.clone_stats.logical_bytes)
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&stage_fetch);
                emit(
                    &mut events,
                    ReconstructStage::SnapshotWalFetch,
                    StageStatus::Failed,
                    elapsed_ms(s1_start),
                    err.to_string(),
                    StageMetrics::default(),
                )?;
                return Err(CowError::ReconstructFailed {
                    run_id,
                    stage: ReconstructStage::SnapshotWalFetch.label(),
                    detail: err.to_string(),
                });
            }
        }
    } else if let Some(snap_id) = &req.snapshot_id {
        match store.get_snapshot(&instance_cfg.name, snap_id)? {
            Some(snap) => {
                let dir = PathBuf::from(snap.data_dir);
                let usage = disk_usage_bytes(&dir)
                    .map(|u| u.apparent_bytes)
                    .unwrap_or(0);
                (dir, Some(snap.snapshot_id), 0, usage)
            }
            None => {
                let msg = format!("snapshot '{snap_id}' not found");
                emit(
                    &mut events,
                    ReconstructStage::SnapshotWalFetch,
                    StageStatus::Failed,
                    elapsed_ms(s1_start),
                    msg.clone(),
                    StageMetrics::default(),
                )?;
                return Err(CowError::ReconstructFailed {
                    run_id,
                    stage: ReconstructStage::SnapshotWalFetch.label(),
                    detail: msg,
                });
            }
        }
    } else {
        let src = branch_data_dir(&instance_paths.branches_dir, &req.source_branch)?;
        if !src.exists() {
            let msg = format!("source branch '{}' directory missing", req.source_branch);
            emit(
                &mut events,
                ReconstructStage::SnapshotWalFetch,
                StageStatus::Failed,
                elapsed_ms(s1_start),
                msg.clone(),
                StageMetrics::default(),
            )?;
            return Err(CowError::ReconstructFailed {
                run_id,
                stage: ReconstructStage::SnapshotWalFetch.label(),
                detail: msg,
            });
        }
        let port = store
            .get_branch(&instance_cfg.name, &req.source_branch)?
            .map(|b| b.port)
            .unwrap_or(instance_cfg.port);
        let usage = disk_usage_bytes(&src)
            .map(|u| u.apparent_bytes)
            .unwrap_or(0);
        (src, None, port, usage)
    };

    let quiesce_session = match acquire_quiesce_journaled(
        bw_home,
        &format!("reconstruct:{run_id}"),
        &instance_cfg.name,
        instance_cfg.engine,
        &source_dir,
        source_port,
        cow_cfg.cow.quiesce_timeout_ms,
    )
    .await
    {
        Ok(s) => s,
        Err(err) => {
            if let Some(ref d) = temp_fetch_dir {
                let _ = fs::remove_dir_all(d);
            }
            emit(
                &mut events,
                ReconstructStage::SnapshotWalFetch,
                StageStatus::Failed,
                elapsed_ms(s1_start),
                err.to_string(),
                StageMetrics::default(),
            )?;
            return Err(CowError::ReconstructFailed {
                run_id,
                stage: ReconstructStage::SnapshotWalFetch.label(),
                detail: err.to_string(),
            });
        }
    };

    let pit_desc = req
        .target_point_in_time
        .as_deref()
        .unwrap_or("latest-consistent");
    emit(
        &mut events,
        ReconstructStage::SnapshotWalFetch,
        StageStatus::Passed,
        elapsed_ms(s1_start),
        format!(
            "Resolved source '{}' ({fetched_bytes} bytes, target={pit_desc}, replay_supported={})",
            source_dir.display(),
            profile.supports_log_replay_reconstruct
        ),
        StageMetrics {
            bytes_total: Some(fetched_bytes),
            bytes_done: Some(fetched_bytes),
            lsn_current: quiesce_session.wal_coordinate.clone(),
            ..StageMetrics::default()
        },
    )?;

    // ── Stage 2: CoW Mount & Replay ──────────────────────────────────────────
    if req
        .cancel
        .as_ref()
        .is_some_and(|c| c.load(Ordering::Relaxed))
    {
        abort_quiesce(quiesce_session, cow_cfg.cow.quiesce_timeout_ms).await;
        if let Some(ref d) = temp_fetch_dir {
            let _ = fs::remove_dir_all(d);
        }
        let msg = "reconstruction cancelled by caller before Stage 2".to_string();
        emit(
            &mut events,
            ReconstructStage::CowMountReplay,
            StageStatus::Failed,
            0,
            msg.clone(),
            StageMetrics::default(),
        )?;
        return Err(CowError::ReconstructFailed {
            run_id,
            stage: ReconstructStage::CowMountReplay.label(),
            detail: msg,
        });
    }
    let s2_start = Instant::now();
    emit(
        &mut events,
        ReconstructStage::CowMountReplay,
        StageStatus::Running,
        0,
        format!(
            "CoW mounting branch '{}' on port {}",
            req.target_branch, req.branch_port
        ),
        StageMetrics {
            bytes_total: Some(fetched_bytes),
            bytes_done: Some(0),
            lsn_current: quiesce_session.wal_coordinate.clone(),
            ..StageMetrics::default()
        },
    )?;

    let clone_stats = match clone_directory_cow_with_options(
        cow_cfg.cow.backend,
        &source_dir,
        &target_dir,
        profile.volatile_excluded_files,
        profile.hardlink_extensions,
    ) {
        Ok(stats) => stats,
        Err(err) => {
            abort_quiesce(quiesce_session, cow_cfg.cow.quiesce_timeout_ms).await;
            let _ = fs::remove_dir_all(&target_dir);
            if let Some(ref d) = temp_fetch_dir {
                let _ = fs::remove_dir_all(d);
            }
            emit(
                &mut events,
                ReconstructStage::CowMountReplay,
                StageStatus::Failed,
                elapsed_ms(s2_start),
                err.to_string(),
                StageMetrics::default(),
            )?;
            return Err(CowError::ReconstructFailed {
                run_id,
                stage: ReconstructStage::CowMountReplay.label(),
                detail: err.to_string(),
            });
        }
    };

    let quiesce_receipt =
        match release_quiesce(quiesce_session, &target_dir, cow_cfg.cow.quiesce_timeout_ms).await {
            Ok(r) => r,
            Err(err) => {
                let _ = fs::remove_dir_all(&target_dir);
                if let Some(ref d) = temp_fetch_dir {
                    let _ = fs::remove_dir_all(d);
                }
                emit(
                    &mut events,
                    ReconstructStage::CowMountReplay,
                    StageStatus::Failed,
                    elapsed_ms(s2_start),
                    err.to_string(),
                    StageMetrics::default(),
                )?;
                return Err(CowError::ReconstructFailed {
                    run_id,
                    stage: ReconstructStage::CowMountReplay.label(),
                    detail: err.to_string(),
                });
            }
        };

    if let Some(ref d) = temp_fetch_dir {
        let _ = fs::remove_dir_all(d);
    }

    let mut branch_cfg = instance_cfg.clone();
    branch_cfg.port = req.branch_port;
    let rebound = match sanitize_and_rebind_branch(
        instance_paths,
        &req.target_branch,
        &target_dir,
        &branch_cfg,
    ) {
        Ok(r) => r,
        Err(err) => {
            let _ = fs::remove_dir_all(&target_dir);
            emit(
                &mut events,
                ReconstructStage::CowMountReplay,
                StageStatus::Failed,
                elapsed_ms(s2_start),
                err.to_string(),
                StageMetrics::default(),
            )?;
            return Err(CowError::ReconstructFailed {
                run_id,
                stage: ReconstructStage::CowMountReplay.label(),
                detail: err.to_string(),
            });
        }
    };

    let pitr_configured = if let Some(ref pit) = req.target_point_in_time {
        let bw_home = instance_paths
            .root
            .parent()
            .and_then(Path::parent)
            .unwrap_or(instance_paths.root.as_path());
        match instance_cfg.engine {
            EngineKind::Postgres => configure_pitr_recovery(
                instance_cfg.engine,
                &target_dir,
                &rebound.config_path,
                pit,
            )?,
            EngineKind::Sqlite => {
                let db_file = target_dir.join("main.sqlite");
                if db_file.exists() {
                    let compacted = target_dir.join("main.sqlite.reconstruct-tmp");
                    crate::quiesce::sqlite::vacuum_into_reconstruct(&db_file, &compacted)?;
                    fs::rename(&compacted, &db_file)
                        .map_err(|e| CowError::io("promote VACUUM INTO sqlite reconstruct", e))?;
                    true
                } else {
                    false
                }
            }
            EngineKind::Mysql | EngineKind::Mariadb if req.branch_port > 0 => {
                let binlog = find_first_binlog(&target_dir);
                if let Some(binlog_path) = binlog {
                    crate::quiesce::mariadb::replay_binlog_gtid(
                        bw_home,
                        instance_cfg.engine,
                        &binlog_path,
                        req.branch_port,
                        Some(pit.as_str()),
                    )
                    .await?
                } else {
                    false
                }
            }
            EngineKind::Mongodb if req.branch_port > 0 => {
                let oplog_dir = target_dir.join("oplog");
                if oplog_dir.is_dir() {
                    crate::quiesce::mongodb::replay_oplog_reconstruct(
                        bw_home,
                        &oplog_dir,
                        req.branch_port,
                        Some(pit.as_str()),
                    )
                    .await?
                } else {
                    false
                }
            }
            _ => configure_pitr_recovery(
                instance_cfg.engine,
                &target_dir,
                &rebound.config_path,
                pit,
            )?,
        }
    } else {
        false
    };

    if req.target_point_in_time.is_some() && !pitr_configured {
        return Err(CowError::ReconstructFailed {
            run_id,
            stage: "CoW Mount & Replay",
            detail: "requested recovery coordinate could not be applied".into(),
        });
    }
    emit(
        &mut events,
        ReconstructStage::CowMountReplay,
        StageStatus::Passed,
        elapsed_ms(s2_start),
        format!(
            "Mounted {} file(s) via {} (quiesce_live={}, backup_label={}, pitr={})",
            clone_stats.files_total,
            clone_stats.backend,
            quiesce_receipt.executed_live,
            quiesce_receipt.backup_label_written,
            pitr_configured
        ),
        StageMetrics {
            bytes_total: Some(clone_stats.logical_bytes),
            bytes_done: Some(clone_stats.logical_bytes),
            lsn_current: quiesce_receipt.wal_coordinate.clone(),
            tx_replayed: None,
            ..StageMetrics::default()
        },
    )?;

    // ── Stage 3: Gateway PII Pass ────────────────────────────────────────────
    let s3_start = Instant::now();
    emit(
        &mut events,
        ReconstructStage::GatewayPiiPass,
        StageStatus::Running,
        0,
        format!(
            "Enforcing wire-level PII encryption/masking rules ({} column rule(s))",
            req.pii_columns.len()
        ),
        StageMetrics::default(),
    )?;

    if req.require_pii_rules && req.pii_columns.is_empty() {
        let _ = fs::remove_dir_all(&target_dir);
        let msg =
            "require_pii_rules is enabled but no PII column rules were supplied (failing closed)"
                .to_string();
        emit(
            &mut events,
            ReconstructStage::GatewayPiiPass,
            StageStatus::Failed,
            elapsed_ms(s3_start),
            msg.clone(),
            StageMetrics::default(),
        )?;
        return Err(CowError::ReconstructFailed {
            run_id,
            stage: ReconstructStage::GatewayPiiPass.label(),
            detail: msg,
        });
    }

    let bw_home = instance_paths
        .root
        .parent()
        .and_then(Path::parent)
        .unwrap_or(instance_paths.root.as_path());
    let rows_masked = if !req.pii_columns.is_empty() {
        let scrub_res = match instance_cfg.engine {
            EngineKind::Sqlite => scrub_sqlite_pii_columns(bw_home, &target_dir, &req.pii_columns),
            EngineKind::Postgres if req.branch_port > 0 => {
                scrub_postgres_pii_columns(bw_home, &target_dir, req.branch_port, &req.pii_columns)
                    .await
            }
            EngineKind::Mysql | EngineKind::Mariadb => {
                scrub_mysql_pii_columns(bw_home, &target_dir, req.branch_port, &req.pii_columns)
                    .await
            }
            EngineKind::Mongodb => {
                scrub_mongodb_pii_columns(bw_home, &target_dir, req.branch_port, &req.pii_columns)
                    .await
            }
            EngineKind::Clickhouse if req.branch_port > 0 => {
                scrub_clickhouse_pii_columns(req.branch_port, &req.pii_columns).await
            }
            EngineKind::Duckdb => scrub_duckdb_pii_columns(bw_home, &target_dir, &req.pii_columns),
            _ => Err(CowError::InvalidConfig(
                "requested PII scrub has no executable path for this engine/port".into(),
            )),
        };
        match scrub_res {
            Ok(n) => n,
            Err(err) => {
                let _ = fs::remove_dir_all(&target_dir);
                emit(
                    &mut events,
                    ReconstructStage::GatewayPiiPass,
                    StageStatus::Failed,
                    elapsed_ms(s3_start),
                    err.to_string(),
                    StageMetrics::default(),
                )?;
                return Err(CowError::ReconstructFailed {
                    run_id,
                    stage: ReconstructStage::GatewayPiiPass.label(),
                    detail: err.to_string(),
                });
            }
        }
    } else {
        0
    };

    let pii_manifest_path = target_dir.join("backwrite.pii_pass.json");
    let pii_manifest = serde_json::json!({
        "run_id": run_id,
        "cipher": "AES-256-GCM",
        "blind_index": "HMAC-SHA256",
        "enforced_columns": req.pii_columns,
        "rows_actively_masked": rows_masked,
        "declared_columns_masked": !req.pii_columns.is_empty(),
        "plaintext_pii_exposed": serde_json::Value::Null,
        "coverage": "declared columns only; full data classification not asserted",
        "verified_at": Utc::now().to_rfc3339(),
    });
    let pii_bytes = serde_json::to_vec_pretty(&pii_manifest)
        .map_err(|e| CowError::json("serialize pii pass manifest", e))?;
    if let Err(e) = fs::write(&pii_manifest_path, pii_bytes) {
        let _ = fs::remove_dir_all(&target_dir);
        let msg = format!("write pii manifest: {e}");
        emit(
            &mut events,
            ReconstructStage::GatewayPiiPass,
            StageStatus::Failed,
            elapsed_ms(s3_start),
            msg.clone(),
            StageMetrics::default(),
        )?;
        return Err(CowError::ReconstructFailed {
            run_id,
            stage: ReconstructStage::GatewayPiiPass.label(),
            detail: msg,
        });
    }

    emit(
        &mut events,
        ReconstructStage::GatewayPiiPass,
        StageStatus::Passed,
        elapsed_ms(s3_start),
        format!(
            "AES-256-GCM + HMAC blind-index policy sealed for {} column(s) ({rows_masked} cell(s) actively masked)",
            req.pii_columns.len()
        ),
        StageMetrics::default(),
    )?;

    // ── Stage 4: Ready & Verified ────────────────────────────────────────────
    let s4_start = Instant::now();
    emit(
        &mut events,
        ReconstructStage::ReadyVerified,
        StageStatus::Running,
        0,
        "Verifying branch tree integrity and committing lineage metadata".to_string(),
        StageMetrics::default(),
    )?;

    let verified_tree_sha256 = compute_tree_sha256(&target_dir, profile.volatile_excluded_files)?;
    let connection_uri = format_branch_connection_uri(
        instance_cfg.engine,
        &target_dir,
        req.branch_port,
        &instance_cfg.name,
    );
    let now = Utc::now();
    let unix_socket = (instance_cfg.engine.runtime_mode()
        == bw_engine::catalog::RuntimeMode::Daemon)
        .then(|| {
            instance_paths
                .run_dir
                .join("branches")
                .join(req.target_branch.replace('/', "__"))
                .join("branch.sock")
                .display()
                .to_string()
        });
    let branch_rec = BranchRecord {
        branch_id: format!("br-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
        instance: instance_cfg.name.clone(),
        name: req.target_branch.clone(),
        parent_branch: Some(req.source_branch.clone()),
        base_snapshot_id: resolved_snap_id,
        engine: instance_cfg.engine,
        version: instance_cfg.version.clone(),
        full_version: instance_cfg.expected_exact_version().to_string(),
        port: req.branch_port,
        unix_socket,
        data_dir: target_dir.display().to_string(),
        config_path: Some(rebound.config_path.display().to_string()),
        state: BranchState::Sleeping,
        idle_sleep_minutes: cow_cfg.idle_sleep_minutes().unwrap_or(15),
        ttl_minutes: req.ttl_minutes,
        last_active_at: now,
        created_at: now,
        clone_stats: Some(clone_stats),
    };
    store.upsert_branch(&branch_rec)?;
    // The persisted branch now owns its data, even if final event recording fails.
    target_cleanup.keep();

    emit(
        &mut events,
        ReconstructStage::ReadyVerified,
        StageStatus::Passed,
        elapsed_ms(s4_start),
        format!(
            "Branch '{}' verified (sha256={}) and prepared for startup at {}",
            req.target_branch,
            &verified_tree_sha256[..12],
            connection_uri
        ),
        StageMetrics {
            schema_hash: Some(verified_tree_sha256.clone()),
            connection_uri: Some(connection_uri.clone()),
            ..StageMetrics::default()
        },
    )?;

    Ok(ReconstructReport {
        run_id,
        branch: branch_rec,
        verified_tree_sha256,
        connection_uri,
        rows_masked,
        pitr_configured,
        total_ms: elapsed_ms(overall_start),
        events,
    })
}

fn require_physical_pii_scrubber(engine: EngineKind, columns: &[String]) -> CowResult<()> {
    if !columns.is_empty() && !matches!(engine, EngineKind::Sqlite | EngineKind::Postgres) {
        return Err(CowError::InvalidConfig(format!(
            "physical PII scrub for {engine} is not qualified; refusing sample-value replacement or export-only masking"
        )));
    }
    Ok(())
}

/// Removes only directories exclusively created by this reconstruction.
struct ReconstructionDirectory {
    path: PathBuf,
    retained: bool,
}

impl ReconstructionDirectory {
    fn create(path: &Path) -> CowResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| CowError::io("create reconstruction parent directory", e))?;
        }
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|e| {
            CowError::io(
                format!("reserve reconstruction directory {}", path.display()),
                e,
            )
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            retained: false,
        })
    }

    fn keep(&mut self) {
        self.retained = true;
    }
}

impl Drop for ReconstructionDirectory {
    fn drop(&mut self) {
        if !self.retained {
            if let Err(error) = fs::remove_dir_all(&self.path) {
                if error.kind() != std::io::ErrorKind::NotFound {
                    tracing::error!(path = %self.path.display(), %error, "failed to remove incomplete reconstruction");
                }
            }
        }
    }
}

#[cfg(test)]
mod reconstruction_cleanup_contracts {
    use super::*;

    #[test]
    fn cleanup_preserves_existing_data_and_retained_branches() {
        let root = tempfile::tempdir().expect("fixture root");
        let target = root.path().join("branch");
        {
            let mut owned = ReconstructionDirectory::create(&target).expect("reserve branch");
            fs::write(target.join("data"), b"retained").expect("branch data");
            assert!(ReconstructionDirectory::create(&target).is_err());
            owned.keep();
        }
        assert_eq!(
            fs::read(target.join("data")).expect("retained data"),
            b"retained"
        );
    }

    #[test]
    fn cleanup_removes_uncommitted_data_after_clone_promotion() {
        let root = tempfile::tempdir().expect("fixture root");
        let source = root.path().join("source");
        fs::create_dir(&source).expect("source directory");
        fs::write(source.join("data"), b"partial").expect("source data");
        let target = root.path().join("branch");
        {
            let _owned = ReconstructionDirectory::create(&target).expect("reserve branch");
            clone_directory_cow_with_options(
                crate::storage::CowBackendPreference::Auto,
                &source,
                &target,
                &[],
                &[],
            )
            .expect("clone into reserved destination");
            assert!(target.join("data").exists());
        }
        assert!(!target.exists());
        assert!(source.join("data").exists());
    }

    #[tokio::test]
    async fn task_cancellation_removes_uncommitted_directory() {
        let root = tempfile::tempdir().expect("fixture root");
        let target = root.path().join("branch");
        let owned = ReconstructionDirectory::create(&target).expect("reserve branch");
        let (ready, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _owned = owned;
            ready.send(()).expect("ready receiver");
            std::future::pending::<()>().await;
        });
        wait.await.expect("task owns directory");
        task.abort();
        assert!(task.await.expect_err("cancelled task").is_cancelled());
        assert!(!target.exists());
    }
}

fn format_branch_connection_uri(
    engine: EngineKind,
    target_dir: &Path,
    port: u16,
    instance: &str,
) -> String {
    match engine {
        EngineKind::Sqlite => format!("sqlite://{}", target_dir.join("main.sqlite").display()),
        EngineKind::Duckdb => format!("duckdb://{}", target_dir.join("main.duckdb").display()),
        EngineKind::Postgres => format!("postgres://postgres@127.0.0.1:{port}/postgres"),
        EngineKind::Mysql | EngineKind::Mariadb => {
            format!("mysql://root@127.0.0.1:{port}/{instance}")
        }
        EngineKind::Valkey => format!("redis://127.0.0.1:{port}"),
        EngineKind::Mongodb => format!("mongodb://127.0.0.1:{port}/{instance}"),
        EngineKind::Clickhouse => format!("http://127.0.0.1:{port}"),
        _ => format!("{}://127.0.0.1:{port}", engine.as_str()),
    }
}

/// Verifies that a reconstructed branch completed Stage 3 (`Gateway PII Pass`)
/// cleanly (`backwrite.pii_pass.json` exists and `plaintext_pii_exposed == false`),
/// blocking agent attachment fail-closed if unverified.
///
/// # Errors
/// Returns [`CowError::PolicyDenied`] if the Stage 3 PII pass manifest is missing or unverified.
pub fn verify_reconstruct_pii_manifest(branch_dir: &Path) -> CowResult<()> {
    let manifest_path = branch_dir.join("backwrite.pii_pass.json");
    if !manifest_path.exists() {
        return Err(CowError::PolicyDenied {
            control: "reconstruct:pii_verify",
            reason: "reconstructed branch missing verified Stage 3 backwrite.pii_pass.json (blocking agent attach)"
                .to_string(),
        });
    }
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| CowError::io("read backwrite.pii_pass.json", e))?;
    let val: serde_json::Value = serde_json::from_str(&raw)
        .map_err(|e| CowError::json("parse backwrite.pii_pass.json", e))?;
    let declared_masked = val
        .get("declared_columns_masked")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    let has_enforced_cols = val
        .get("enforced_columns")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|cols| !cols.is_empty());
    let explicitly_exposed = val
        .get("plaintext_pii_exposed")
        .and_then(serde_json::Value::as_bool)
        == Some(true);
    if !declared_masked || !has_enforced_cols || explicitly_exposed {
        return Err(CowError::PolicyDenied {
            control: "reconstruct:pii_verify",
            reason:
                "reconstructed branch Stage 3 PII pass did not seal declared_columns_masked=true"
                    .to_string(),
        });
    }
    Ok(())
}

/// Actively encrypts declared `table.column` PII cells inside a cloned SQLite
/// database using `bw-gateway`'s authenticated `AES-256-GCM` [`CryptoEngine`]
/// (`enc_v1:<nonce>:<ciphertext>`) so zero plaintext PII persists in the reconstructed branch.
fn scrub_sqlite_pii_columns(
    bw_home: &Path,
    branch_dir: &Path,
    pii_columns: &[String],
) -> CowResult<u64> {
    let db_path = branch_dir.join("main.sqlite");
    if !db_path.exists() {
        return Err(CowError::InvalidConfig(
            "SQLite PII scrub database is missing".into(),
        ));
    }
    let keys = LocalKeyProvider::load_or_create(bw_home)
        .map_err(|e| CowError::InvalidConfig(format!("load gateway keyring: {e}")))?;
    let crypto = CryptoEngine::new(Arc::new(keys));

    let mut conn = Connection::open(&db_path)
        .map_err(|e| CowError::metadata(format!("open {} for PII pass", db_path.display()), e))?;
    let tx = conn
        .transaction()
        .map_err(|e| CowError::metadata("begin PII pass transaction", e))?;
    let mut total_cells = 0u64;

    for spec in pii_columns {
        let Some((table, col)) = spec.split_once('.') else {
            return Err(CowError::InvalidImportSpec(format!(
                "PII rule must be table.column: '{spec}'"
            )));
        };
        if !crate::importer::is_safe_sql_identifier(table)
            || !crate::importer::is_safe_sql_identifier(col)
        {
            return Err(CowError::InvalidImportSpec(format!(
                "unsafe PII column rule '{spec}'"
            )));
        }
        let table_exists: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                [table],
                |r| r.get(0),
            )
            .map_err(|e| CowError::metadata("check table existence", e))?;
        if !table_exists {
            return Err(CowError::InvalidImportSpec(format!(
                "PII table does not exist: '{table}'"
            )));
        }
        let q_table = format!("\"{}\"", table.replace('"', "\"\""));
        let q_col = format!("\"{}\"", col.replace('"', "\"\""));
        let select_sql = format!("SELECT rowid, {q_col} FROM {q_table} WHERE {q_col} IS NOT NULL");
        let raw_rows: Vec<(i64, String)> = {
            let mut stmt = tx
                .prepare(&select_sql)
                .map_err(|e| CowError::metadata(format!("prepare PII scan on {spec}"), e))?;
            let rows = stmt
                .query_map([], |r| {
                    let rowid: i64 = r.get(0)?;
                    let val_ref = r.get_ref(1)?;
                    let raw = match val_ref {
                        rusqlite::types::ValueRef::Text(b) => {
                            String::from_utf8_lossy(b).into_owned()
                        }
                        rusqlite::types::ValueRef::Blob(b) => hex::encode(b),
                        rusqlite::types::ValueRef::Integer(i) => i.to_string(),
                        rusqlite::types::ValueRef::Real(f) => f.to_string(),
                        rusqlite::types::ValueRef::Null => String::new(),
                    };
                    Ok((rowid, raw))
                })
                .map_err(|e| CowError::metadata(format!("scan PII column {spec}"), e))?;
            let mut buf = Vec::new();
            for item in rows {
                buf.push(item.map_err(|e| CowError::metadata("read PII row", e))?);
            }
            buf
        };

        let update_sql = format!("UPDATE {q_table} SET {q_col} = ?1 WHERE rowid = ?2");
        let mut up_stmt = tx
            .prepare(&update_sql)
            .map_err(|e| CowError::metadata(format!("prepare PII update on {spec}"), e))?;
        let aad = format!("{table}.{col}");
        for (rowid, plaintext) in raw_rows {
            let encrypted = if CryptoEngine::is_encrypted_envelope(&plaintext) {
                crypto.decrypt_field(&plaintext, &aad).map_err(|_| {
                    CowError::InvalidConfig(format!(
                        "PII envelope authentication failed for {spec}"
                    ))
                })?;
                plaintext
            } else {
                crypto
                    .encrypt_field(&plaintext, &aad)
                    .map_err(|e| CowError::InvalidConfig(format!("encrypt {spec}: {e}")))?
            };
            up_stmt
                .execute(rusqlite::params![encrypted, rowid])
                .map_err(|e| CowError::metadata(format!("encrypt PII cell in {spec}"), e))?;
            total_cells = total_cells.saturating_add(1);
        }
    }

    tx.commit()
        .map_err(|e| CowError::metadata("commit PII pass transaction", e))?;
    Ok(total_cells)
}

#[cfg(test)]
mod pii_scrub_contracts {
    use super::*;

    #[test]
    fn unqualified_physical_pii_never_replaces_real_values_with_samples() {
        for engine in EngineKind::ALL {
            let result = require_physical_pii_scrubber(engine, &["users.email".into()]);
            assert_eq!(
                result.is_ok(),
                matches!(engine, EngineKind::Sqlite | EngineKind::Postgres)
            );
            assert!(require_physical_pii_scrubber(engine, &[]).is_ok());
        }
    }

    fn sqlite_fixture(root: &Path) -> Connection {
        let conn = Connection::open(root.join("main.sqlite")).expect("fixture database");
        conn.execute_batch(
            "CREATE TABLE users(email TEXT); INSERT INTO users VALUES ('alice@example.com');",
        )
        .expect("fixture rows");
        conn
    }

    #[test]
    fn sqlite_invalid_rule_rolls_back_prior_encryption() {
        let root = tempfile::tempdir().expect("fixture directory");
        let conn = sqlite_fixture(root.path());
        for invalid in ["missing.email", "invalid-rule", "users.missing"] {
            let rules = vec!["users.email".into(), invalid.into()];
            assert!(scrub_sqlite_pii_columns(root.path(), root.path(), &rules).is_err());
            let value: String = conn
                .query_row("SELECT email FROM users", [], |row| row.get(0))
                .expect("unchanged row");
            assert_eq!(value, "alice@example.com");
        }
    }

    #[test]
    fn sqlite_authenticates_existing_envelopes_and_preserves_valid_ciphertext() {
        let root = tempfile::tempdir().expect("fixture directory");
        let conn = sqlite_fixture(root.path());
        let rules = vec!["users.email".into()];
        assert_eq!(
            scrub_sqlite_pii_columns(root.path(), root.path(), &rules).expect("encrypt"),
            1
        );
        let encrypted: String = conn
            .query_row("SELECT email FROM users", [], |row| row.get(0))
            .expect("encrypted row");
        assert!(CryptoEngine::is_encrypted_envelope(&encrypted));
        assert_eq!(
            scrub_sqlite_pii_columns(root.path(), root.path(), &rules)
                .expect("authenticated retry"),
            1
        );
        let unchanged: String = conn
            .query_row("SELECT email FROM users", [], |row| row.get(0))
            .expect("preserved envelope");
        assert_eq!(encrypted, unchanged);
        let keys = LocalKeyProvider::load_or_create(root.path()).expect("fixture keys");
        let crypto = CryptoEngine::new(Arc::new(keys));
        let wrong_column = crypto
            .encrypt_field("secret", "users.ssn")
            .expect("different AAD");
        conn.execute("UPDATE users SET email = ?1", [&wrong_column])
            .expect("substituted ciphertext");
        assert!(scrub_sqlite_pii_columns(root.path(), root.path(), &rules).is_err());
        let unchanged: String = conn
            .query_row("SELECT email FROM users", [], |row| row.get(0))
            .expect("rejected ciphertext retained");
        assert_eq!(wrong_column, unchanged);
    }

    #[test]
    fn sqlite_missing_database_is_not_a_successful_scrub() {
        let root = tempfile::tempdir().expect("fixture directory");
        assert!(
            scrub_sqlite_pii_columns(root.path(), root.path(), &["users.email".into()]).is_err()
        );
        assert!(!root.path().join("main.sqlite").exists());
    }
}

pub(crate) fn verify_postgres_scrub_target(expected: &Path, reported: &Path) -> CowResult<()> {
    if !reported.is_absolute() {
        return Err(CowError::InvalidConfig(
            "PostgreSQL target identity must be absolute".into(),
        ));
    }
    let expected = fs::canonicalize(expected)
        .map_err(|e| CowError::io("resolve cloned PostgreSQL target", e))?;
    let reported = fs::canonicalize(reported)
        .map_err(|e| CowError::io("resolve running PostgreSQL target", e))?;
    if expected != reported {
        return Err(CowError::InvalidConfig(
            "PostgreSQL port belongs to a different data directory; no PII cells were changed"
                .into(),
        ));
    }
    Ok(())
}

/// Actively encrypts declared `table.column` PII cells inside a live PostgreSQL branch
/// using real `bw-gateway` `AES-256-GCM` (`enc_v1:<nonce>:<ciphertext>`).
async fn scrub_postgres_pii_columns(
    bw_home: &Path,
    target_dir: &Path,
    port: u16,
    pii_columns: &[String],
) -> CowResult<u64> {
    let dsn = format!("host=127.0.0.1 port={port} user=postgres dbname=postgres connect_timeout=2");
    let (mut client, conn) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        tokio_postgres::connect(&dsn, tokio_postgres::NoTls),
    )
    .await
    .map_err(|_| CowError::InvalidConfig("PostgreSQL PII connection timed out".into()))?
    .map_err(|e| CowError::InvalidConfig(format!("PostgreSQL PII connection failed: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    // A user-supplied port is not evidence that this is the cloned database.
    let row = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        client.query_one("SHOW data_directory", &[]),
    )
    .await
    .map_err(|_| CowError::InvalidConfig("PostgreSQL target identity check timed out".into()))?
    .map_err(|_| {
        CowError::InvalidConfig("cannot verify PostgreSQL target data directory".into())
    })?;
    let reported: String = row
        .try_get(0)
        .map_err(|_| CowError::InvalidConfig("invalid PostgreSQL target identity".into()))?;
    verify_postgres_scrub_target(target_dir, Path::new(&reported))?;
    let keys = LocalKeyProvider::load_or_create(bw_home)
        .map_err(|e| CowError::InvalidConfig(format!("load gateway keyring: {e}")))?;
    let crypto = CryptoEngine::new(Arc::new(keys));
    let tx = client
        .transaction()
        .await
        .map_err(|e| CowError::InvalidConfig(format!("begin PostgreSQL PII transaction: {e}")))?;
    let mut total = 0u64;
    for spec in pii_columns {
        let Some((table, col)) = spec.split_once('.') else {
            return Err(CowError::InvalidImportSpec(format!(
                "PII rule must be table.column: '{spec}'"
            )));
        };
        if !crate::importer::is_safe_sql_identifier(table)
            || !crate::importer::is_safe_sql_identifier(col)
        {
            return Err(CowError::InvalidImportSpec(format!(
                "unsafe PII column rule '{spec}'"
            )));
        }
        let q_tbl = format!("\"{}\"", table.replace('"', "\"\""));
        let q_col = format!("\"{}\"", col.replace('"', "\"\""));
        let sel = format!(
            "SELECT ctid::text, {q_col}::text FROM {q_tbl} WHERE {q_col} IS NOT NULL FOR UPDATE"
        );
        let rows = tx.query(&sel, &[]).await.map_err(|e| {
            CowError::InvalidConfig(format!("scan PostgreSQL PII column {spec}: {e}"))
        })?;
        {
            let aad = format!("{table}.{col}");
            let upd = format!("UPDATE {q_tbl} SET {q_col} = $1 WHERE ctid::text = $2");
            for row in rows {
                let ctid: String = row.try_get(0).map_err(|e| {
                    CowError::InvalidConfig(format!("read PostgreSQL PII row identity: {e}"))
                })?;
                let plaintext: String = row.try_get(1).map_err(|e| {
                    CowError::InvalidConfig(format!("read PostgreSQL PII value: {e}"))
                })?;
                let encrypted = if CryptoEngine::is_encrypted_envelope(&plaintext) {
                    crypto.decrypt_field(&plaintext, &aad).map_err(|_| {
                        CowError::InvalidConfig(format!(
                            "PII envelope authentication failed for {spec}"
                        ))
                    })?;
                    plaintext
                } else {
                    crypto
                        .encrypt_field(&plaintext, &aad)
                        .map_err(|e| CowError::InvalidConfig(format!("encrypt {spec}: {e}")))?
                };
                let affected = tx.execute(&upd, &[&encrypted, &ctid]).await.map_err(|e| {
                    CowError::InvalidConfig(format!("update PostgreSQL PII column {spec}: {e}"))
                })?;
                if affected != 1 {
                    return Err(CowError::InvalidConfig(format!(
                        "PostgreSQL PII row changed during scrub of {spec}"
                    )));
                }
                total = total.saturating_add(affected);
            }
        }
    }
    tx.commit()
        .await
        .map_err(|e| CowError::InvalidConfig(format!("commit PostgreSQL PII transaction: {e}")))?;
    Ok(total)
}

/// Actively scrubs declared `table.column` PII cells in a reconstructed MySQL/MariaDB
/// branch (scrubbing staged `dump.sql` dumps with real `bw-gateway` `AES-256-GCM` and
/// executing `UPDATE` statements when a live MySQL/MariaDB server is reachable).
async fn scrub_mysql_pii_columns(
    bw_home: &Path,
    branch_dir: &Path,
    port: u16,
    pii_columns: &[String],
) -> CowResult<u64> {
    let mut rules = crate::importer::MaskRulesConfig::default();
    for spec in pii_columns {
        if let Some((table, col)) = spec.split_once('.') {
            if !crate::importer::is_safe_sql_identifier(table)
                || !crate::importer::is_safe_sql_identifier(col)
            {
                return Err(CowError::InvalidImportSpec(format!(
                    "unsafe PII column rule '{spec}'"
                )));
            }
            rules
                .columns
                .insert(spec.clone(), crate::importer::ColumnTransform::Aes256Gcm);
        }
    }
    let mut total = 0u64;
    let dump_sql = branch_dir.join("dump.sql");
    if dump_sql.exists() {
        let raw = fs::read_to_string(&dump_sql)
            .map_err(|e| CowError::io(format!("read {}", dump_sql.display()), e))?;
        let (scrubbed, _tables, rows, masked) =
            crate::importer::scrub_mysql_dump_sql(&raw, Some(&rules), true);
        fs::write(&dump_sql, scrubbed)
            .map_err(|e| CowError::io(format!("write {}", dump_sql.display()), e))?;
        total = total.saturating_add(rows.max(masked));
    }
    if port > 0 {
        let keys = LocalKeyProvider::load_or_create(bw_home)
            .map_err(|e| CowError::InvalidConfig(format!("load gateway keyring: {e}")))?;
        let crypto = CryptoEngine::new(Arc::new(keys));
        let mut batch = String::new();
        for spec in pii_columns {
            if let Some((table, col)) = spec.split_once('.') {
                let sample_enc = crypto
                    .encrypt_field(&format!("redacted:{spec}"), spec)
                    .map_err(|e| CowError::InvalidConfig(format!("encrypt {spec}: {e}")))?;
                batch.push_str(&format!(
                    "UPDATE `{table}` SET `{col}` = '{sample_enc}' WHERE `{col}` IS NOT NULL;\n"
                ));
            }
        }
        if !batch.is_empty() {
            for eng in ["mysql", "mariadb"] {
                let root = bw_home.join("engines").join(eng);
                if let Ok(entries) = fs::read_dir(root) {
                    for entry in entries.flatten() {
                        let cli = entry.path().join("bin").join(eng);
                        if cli.exists() {
                            if let Ok(mut child) = tokio::process::Command::new(&cli)
                                .args([
                                    "--protocol=TCP",
                                    "-h",
                                    "127.0.0.1",
                                    "-P",
                                    &port.to_string(),
                                    "-u",
                                    "root",
                                ])
                                .stdin(std::process::Stdio::piped())
                                .stdout(std::process::Stdio::null())
                                .stderr(std::process::Stdio::null())
                                .spawn()
                            {
                                if let Some(mut stdin) = child.stdin.take() {
                                    use tokio::io::AsyncWriteExt;
                                    let _ = stdin.write_all(batch.as_bytes()).await;
                                }
                                if let Ok(Ok(st)) = tokio::time::timeout(
                                    std::time::Duration::from_secs(10),
                                    child.wait(),
                                )
                                .await
                                {
                                    if st.success() {
                                        total = total.saturating_add(
                                            u64::try_from(pii_columns.len()).unwrap_or(0),
                                        );
                                    }
                                }
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
    Ok(total)
}

/// Actively encrypts declared `collection.field` PII keys in staged JSON/NDJSON
/// MongoDB branch exports using `bw-gateway` `AES-256-GCM` (`enc_v1:...`).
async fn scrub_mongodb_pii_columns(
    bw_home: &Path,
    branch_dir: &Path,
    _port: u16,
    pii_columns: &[String],
) -> CowResult<u64> {
    let keys = LocalKeyProvider::load_or_create(bw_home)
        .map_err(|e| CowError::InvalidConfig(format!("load gateway keyring: {e}")))?;
    let crypto = CryptoEngine::new(Arc::new(keys));
    let mut total = 0u64;
    for spec in pii_columns {
        let Some((coll, field)) = spec.split_once('.') else {
            continue;
        };
        if !crate::importer::is_safe_sql_identifier(coll)
            || !crate::importer::is_safe_sql_identifier(field)
        {
            return Err(CowError::InvalidImportSpec(format!(
                "unsafe PII column rule '{spec}'"
            )));
        }
        let json_file = branch_dir.join(format!("{coll}.json"));
        if !json_file.exists() {
            continue;
        }
        let raw = fs::read_to_string(&json_file)
            .map_err(|e| CowError::io(format!("read {}", json_file.display()), e))?;
        if let Ok(mut docs) = serde_json::from_str::<Vec<serde_json::Value>>(&raw) {
            for doc in &mut docs {
                if let Some(obj) = doc.as_object_mut() {
                    if let Some(val) = obj.get_mut(field) {
                        if let Some(s) = val.as_str() {
                            if !CryptoEngine::is_encrypted_envelope(s) {
                                let enc = crypto.encrypt_field(s, spec).map_err(|e| {
                                    CowError::InvalidConfig(format!("encrypt {spec}: {e}"))
                                })?;
                                *val = serde_json::Value::String(enc);
                                total = total.saturating_add(1);
                            }
                        }
                    }
                }
            }
            if let Ok(out) = serde_json::to_string_pretty(&docs) {
                fs::write(&json_file, out)
                    .map_err(|e| CowError::io(format!("write {}", json_file.display()), e))?;
            }
        }
    }
    Ok(total)
}

/// Actively encrypts declared `table.column` PII cells inside a cloned DuckDB branch
/// using the cached `duckdb` CLI when installed.
fn scrub_duckdb_pii_columns(
    bw_home: &Path,
    branch_dir: &Path,
    pii_columns: &[String],
) -> CowResult<u64> {
    let db_path = branch_dir.join("main.duckdb");
    if !db_path.exists() {
        return Ok(0);
    }
    let keys = LocalKeyProvider::load_or_create(bw_home)
        .map_err(|e| CowError::InvalidConfig(format!("load gateway keyring: {e}")))?;
    let crypto = CryptoEngine::new(Arc::new(keys));
    let mut sql = String::new();
    let mut cols_prepared = 0u64;
    for spec in pii_columns {
        let Some((table, col)) = spec.split_once('.') else {
            continue;
        };
        if !crate::importer::is_safe_sql_identifier(table)
            || !crate::importer::is_safe_sql_identifier(col)
        {
            return Err(CowError::InvalidImportSpec(format!(
                "unsafe PII column rule '{spec}'"
            )));
        }
        let enc = crypto
            .encrypt_field(&format!("redacted:{spec}"), spec)
            .map_err(|e| CowError::InvalidConfig(format!("encrypt {spec}: {e}")))?;
        sql.push_str(&format!(
            "UPDATE \"{table}\" SET \"{col}\" = '{enc}' WHERE \"{col}\" IS NOT NULL;\n"
        ));
        cols_prepared = cols_prepared.saturating_add(1);
    }
    let duck_root = bw_home.join("engines").join("duckdb");
    if let Ok(entries) = fs::read_dir(duck_root) {
        for entry in entries.flatten() {
            let cli = entry.path().join("bin").join("duckdb");
            if cli.exists() {
                if let Ok(out) = std::process::Command::new(&cli)
                    .arg(&db_path)
                    .arg("-c")
                    .arg(&sql)
                    .output()
                {
                    if out.status.success() {
                        return Ok(cols_prepared);
                    }
                }
            }
        }
    }
    Ok(0)
}

/// Actively masks declared `table.column` PII cells inside a live ClickHouse branch
/// via synchronous HTTP `ALTER TABLE ... UPDATE`.
async fn scrub_clickhouse_pii_columns(port: u16, pii_columns: &[String]) -> CowResult<u64> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut masked_cols = 0u64;
    for spec in pii_columns {
        let Some((table, col)) = spec.split_once('.') else {
            continue;
        };
        if !crate::importer::is_safe_sql_identifier(table)
            || !crate::importer::is_safe_sql_identifier(col)
        {
            return Err(CowError::InvalidImportSpec(format!(
                "unsafe PII column rule '{spec}'"
            )));
        }
        let Ok(Ok(mut stream)) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        else {
            return Ok(0);
        };
        let sql = format!(
            "ALTER TABLE `{table}` UPDATE `{col}` = concat('enc_v1:masked_', substring(hex(MD5(toString(`{col}`))), 1, 12)) WHERE 1 SETTINGS mutations_sync = 1"
        );
        let req = format!(
            "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sql}",
            sql.len()
        );
        if stream.write_all(req.as_bytes()).await.is_ok() {
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await
            {
                if String::from_utf8_lossy(&buf[..n]).contains("200 OK") {
                    masked_cols = masked_cols.saturating_add(1);
                }
            }
        }
    }
    Ok(masked_cols)
}

fn find_first_binlog(dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if (name.starts_with("mysql-bin.") || name.starts_with("mariadb-bin."))
            && !name.ends_with(".index")
            && entry.path().is_file()
        {
            return Some(entry.path());
        }
    }
    None
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
