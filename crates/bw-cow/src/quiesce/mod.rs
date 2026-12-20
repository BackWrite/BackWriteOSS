// SPDX-License-Identifier: Apache-2.0

//! Per-engine Copy-on-Write quiesce, post-clone sanitization, and isolated
//! branch config rebinding drivers across all 8 supported engines.

pub mod clickhouse;
pub mod duckdb;
mod fence_probe;
pub mod journal;
pub mod mariadb;
pub mod mongodb;
pub mod mysql;
pub mod postgres;
pub mod sqlite;
pub mod valkey;

use crate::error::{CowError, CowResult};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use bw_engine::drivers::{InstanceConfig, InstancePaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_postgres::Client;

/// Pre-clone quiesce or consistency-fence strategy required by an engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum QuiesceMethod {
    /// PostgreSQL `pg_backup_start()` / `pg_backup_stop()` + `backup_label` WAL fence.
    PostgresBackupFence,
    /// MySQL `FLUSH TABLES WITH READ LOCK` / `LOCK INSTANCE FOR BACKUP`.
    MysqlFlushTablesReadLock,
    /// MariaDB `BACKUP STAGE START` / `BLOCK_COMMIT` / `END`.
    MariadbBackupStage,
    /// SQLite `PRAGMA wal_checkpoint(TRUNCATE)`.
    SqliteWalCheckpointTruncate,
    /// DuckDB `CHECKPOINT` + `.wal` truncation.
    DuckdbCheckpoint,
    /// Valkey `BGSAVE` / `SAVE` forkless snapshot (Valkey 9.2+).
    ValkeyForklessSnapshot,
    /// MongoDB `db.fsyncLock()` -> clone -> `db.fsyncUnlock()`.
    MongoFsyncLock,
    /// ClickHouse `ALTER TABLE ... FREEZE` zero-copy `MergeTree` hardlink snapshot.
    ClickhouseFreezeParts,
}

/// Authoritative Copy-on-Write behavioral profile for one database engine family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineCowProfile {
    /// Engine family.
    pub engine: EngineKind,
    /// Pre-clone quiesce / consistency-fence strategy.
    pub quiesce: QuiesceMethod,
    /// SQL or native control command executed before cloning a live cluster.
    pub pre_clone_command: &'static str,
    /// SQL or native control command executed immediately after cloning completes.
    pub post_clone_release_command: &'static str,
    /// Volatile lock, PID, socket, or identity files stripped so branches never collide.
    pub volatile_excluded_files: &'static [&'static str],
    /// Immutable file extensions zero-copy hardlinked across branches (e.g., `.parquet`).
    pub hardlink_extensions: &'static [&'static str],
    /// Whether this engine supports cross-version CoW upgrade testing (e.g., `17 -> 19`).
    pub supports_version_upgrade_branch: bool,
    /// Whether this engine supports log/WAL/binlog/oplog replay during `Prod Reconstruct`.
    pub supports_log_replay_reconstruct: bool,
    /// Concise summary of how CoW cloning and reconstruction operate for this engine.
    pub mechanics_summary: &'static str,
}

/// Telemetry returned once a quiesce fence has been acquired and cleanly released.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuiesceReceipt {
    /// Quiesce protocol associated with the engine.
    pub method: QuiesceMethod,
    /// `true` if a live server or open SQLite file was actively quiesced.
    pub executed_live: bool,
    /// WAL LSN or snapshot coordinate captured from the live engine, if available.
    pub wal_coordinate: Option<String>,
    /// `true` if a PostgreSQL `backup_label` file was written into the cloned `PGDATA`.
    pub backup_label_written: bool,
}

/// Prefix of every ClickHouse freeze snapshot that Backwrite takes.
///
/// The driver names its snapshots with this prefix and the recovery probe only
/// trusts `shadow/` directories that carry it, so both read this one constant.
pub(crate) const CLICKHOUSE_SNAPSHOT_PREFIX: &str = "bw_snap_";

/// Active pre-clone quiesce handle finalized via [`release_quiesce`] or [`abort_quiesce`].
pub struct QuiesceSession {
    cleanup_on_drop: bool,
    pub(crate) engine: EngineKind,
    pub(crate) method: QuiesceMethod,
    pub(crate) executed_live: bool,
    pub(crate) wal_coordinate: Option<String>,
    pub(crate) pg_client: Option<Client>,
    pub(crate) pg_source_dir: Option<PathBuf>,
    pub(crate) mongodb_port: Option<u16>,
    pub(crate) mysql_source_dir: Option<PathBuf>,
    pub(crate) sqlite_snapshot: Option<rusqlite::Connection>,
    pub(crate) clickhouse_port: u16,
    pub(crate) clickhouse_snapshot_name: String,
    pub(crate) clickhouse_frozen_tables: Vec<String>,
    pub(crate) release_binary: Option<(PathBuf, Vec<String>)>,
    /// Persistent interactive client process holding a session-scoped lock
    /// (MySQL `FLUSH TABLES WITH READ LOCK` / MariaDB `BACKUP STAGE`) plus the
    /// SQL unlock command written on release or abort.
    pub(crate) held_child: Option<(tokio::process::Child, &'static str)>,
    /// Durable operation-owned intent. Present for journaled acquisitions so the
    /// fence survives process death and is never released by another operation.
    pub(crate) journal: Option<journal::QuiesceIntent>,
}

impl QuiesceSession {
    /// Constructs a cold/inactive session with no active remote lock.
    pub(crate) fn cold(engine: EngineKind, method: QuiesceMethod) -> Self {
        Self {
            cleanup_on_drop: true,
            engine,
            method,
            executed_live: false,
            wal_coordinate: None,
            pg_client: None,
            pg_source_dir: None,
            mongodb_port: None,
            mysql_source_dir: None,
            sqlite_snapshot: None,
            clickhouse_port: 0,
            clickhouse_snapshot_name: format!(
                "{CLICKHOUSE_SNAPSHOT_PREFIX}{}",
                uuid::Uuid::new_v4().simple()
            ),
            clickhouse_frozen_tables: Vec::new(),
            release_binary: None,
            held_child: None,
            journal: None,
        }
    }
}

/// Preserve legacy transaction-coordinator logs while the native backup fence is held.
pub(crate) fn copy_legacy_mysql_logs(source: &Path, destination: &Path) -> CowResult<()> {
    if destination.as_os_str().is_empty() {
        return Ok(());
    }
    let branches = source
        .parent()
        .ok_or_else(|| CowError::InvalidConfig("missing source branch parent".into()))?;
    let root = branches
        .parent()
        .ok_or_else(|| CowError::InvalidConfig("missing source instance".into()))?;
    let slug = source
        .file_name()
        .ok_or_else(|| CowError::InvalidConfig("missing branch identity".into()))?;
    let config = if slug == "main" {
        root.join("config")
    } else {
        root.join("config/branches").join(slug)
    };
    let index = config.join("mysql-bin.index");
    if !index
        .try_exists()
        .map_err(|e| CowError::io("inspect legacy binlog index", e))?
    {
        return Ok(());
    }
    let mut rebound = String::new();
    for line in fs::read_to_string(index)
        .map_err(|e| CowError::io("read legacy binlog index", e))?
        .lines()
    {
        let path = Path::new(line.trim());
        let name = path
            .file_name()
            .and_then(|v| v.to_str())
            .ok_or_else(|| CowError::InvalidConfig("invalid binlog name".into()))?;
        if !name
            .strip_prefix("mysql-bin.")
            .is_some_and(|n| n.len() == 6 && n.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(CowError::InvalidConfig(
                "legacy binlog index has an unexpected file name".into(),
            ));
        }
        let source_file = config.join(name);
        if !fs::symlink_metadata(&source_file)
            .map_err(|e| CowError::io("inspect legacy binlog", e))?
            .file_type()
            .is_file()
        {
            return Err(CowError::InvalidConfig(
                "legacy binlog is not a regular file".into(),
            ));
        }
        fs::copy(source_file, destination.join(name))
            .map_err(|e| CowError::io("retain transaction-coordinator binlog", e))?;
        rebound.push_str(&format!("./{name}\n"));
    }
    fs::write(destination.join("mysql-bin.index"), rebound)
        .map_err(|e| CowError::io("write portable binlog index", e))?;
    let state = config.join("mysql-bin.state");
    if state.is_file() {
        fs::copy(state, destination.join("mysql-bin.state"))
            .map_err(|e| CowError::io("copy binlog GTID state", e))?;
    }
    Ok(())
}

/// Searches cached `<bw_home>/engines/<engine>/*/bin/<binary>` for a previously
/// verified engine client executable (never falls back to OS `$PATH`).
pub(crate) fn find_cached_client_binary(
    source_dir: &Path,
    engine: EngineKind,
    binary: &str,
) -> Option<PathBuf> {
    // Walk up from `<bw_home>/instances/<name>/branches/<branch>` to `<bw_home>`.
    let bw_home = source_dir
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)?;
    find_cached_engine_binary(bw_home, engine, binary)
}

/// Searches `<bw_home>/engines/<engine>/*/bin/<binary>` for a cached engine
/// executable. Never falls back to the host `$PATH`.
pub(crate) fn find_cached_engine_binary(
    bw_home: &Path,
    engine: EngineKind,
    binary: &str,
) -> Option<PathBuf> {
    let engine_root = bw_home.join("engines").join(engine.as_str());
    let entries = fs::read_dir(&engine_root).ok()?;
    for entry in entries.flatten() {
        let candidate = entry.path().join("bin").join(binary);
        if candidate.exists() {
            return Some(candidate);
        }
        let flat = entry.path().join(binary);
        if flat.exists() {
            return Some(flat);
        }
    }
    None
}

/// Output paths generated when rebinding a cloned branch for isolated execution.
#[derive(Debug, Clone)]
pub struct ReboundBranchPaths {
    /// Path to the generated branch-local engine config file.
    pub config_path: PathBuf,
    /// Path to the isolated Unix socket / PID runtime directory for this branch.
    pub run_dir: PathBuf,
}

/// Per-engine CoW quiesce, sanitization, and branch config rebinding interface.
#[async_trait]
pub trait EngineQuiesceDriver: Send + Sync {
    /// Returns the static CoW profile describing this engine's safety invariants.
    fn profile(&self) -> EngineCowProfile;

    /// Acquires a pre-clone quiesce / consistency fence on `source_dir` / `source_port`.
    ///
    /// # Errors
    /// Returns [`CowError::QuiesceFailed`] if a live quiesce command fails.
    async fn acquire(
        &self,
        source_dir: &Path,
        source_port: u16,
        timeout_ms: u64,
    ) -> CowResult<QuiesceSession>;

    /// Releases the quiesce fence after cloning succeeded and writes recovery metadata.
    ///
    /// # Errors
    /// Returns [`CowError::QuiesceFailed`] or [`CowError::Io`] on failure.
    async fn release(
        &self,
        session: QuiesceSession,
        cloned_dir: &Path,
        timeout_ms: u64,
    ) -> CowResult<QuiesceReceipt> {
        let _ = (cloned_dir, timeout_ms);
        Ok(QuiesceReceipt {
            method: session.method,
            executed_live: session.executed_live,
            wal_coordinate: session.wal_coordinate.clone(),
            backup_label_written: false,
        })
    }

    /// Best-effort cleanup if cloning fails while a quiesce fence is active.
    async fn abort(&self, session: QuiesceSession, timeout_ms: u64) {
        let _ = (session, timeout_ms);
    }

    /// Strips volatile lock/UUID files and writes isolated branch configuration.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] on filesystem failure.
    fn sanitize_and_rebind(
        &self,
        instance_paths: &InstancePaths,
        branch_name: &str,
        branch_data_dir: &Path,
        branch_cfg: &InstanceConfig,
    ) -> CowResult<ReboundBranchPaths>;
}

/// Resolves the concrete [`EngineQuiesceDriver`] for `engine`.
///
/// # Errors
/// Returns [`CowError::Engine`] if `engine` is an unrecognized future variant.
pub fn driver_for_engine(engine: EngineKind) -> CowResult<Box<dyn EngineQuiesceDriver>> {
    let drv: Box<dyn EngineQuiesceDriver> = match engine {
        EngineKind::Postgres => Box::new(postgres::PostgresQuiesceDriver),
        EngineKind::Mysql => Box::new(mysql::MysqlQuiesceDriver),
        EngineKind::Mariadb => Box::new(mariadb::MariadbQuiesceDriver),
        EngineKind::Sqlite => Box::new(sqlite::SqliteQuiesceDriver),
        EngineKind::Duckdb => Box::new(duckdb::DuckdbQuiesceDriver),
        EngineKind::Valkey => Box::new(valkey::ValkeyQuiesceDriver),
        EngineKind::Mongodb => Box::new(mongodb::MongodbQuiesceDriver),
        EngineKind::Clickhouse => Box::new(clickhouse::ClickhouseQuiesceDriver),
        other => {
            return Err(CowError::Engine(
                bw_engine::error::EngineError::UnknownEngine(other.as_str().to_string()),
            ));
        }
    };
    Ok(drv)
}

/// Returns the authoritative [`EngineCowProfile`] for `engine`.
///
/// # Errors
/// Returns [`CowError::Engine`] if `engine` is unsupported.
pub fn cow_profile_for(engine: EngineKind) -> CowResult<EngineCowProfile> {
    Ok(driver_for_engine(engine)?.profile())
}

/// Acquires the pre-clone quiesce fence for `engine`.
///
/// # Errors
/// Returns [`CowError::QuiesceFailed`] or [`CowError::Engine`].
pub async fn acquire_quiesce(
    engine: EngineKind,
    source_dir: &Path,
    source_port: u16,
    timeout_ms: u64,
) -> CowResult<QuiesceSession> {
    // A cancelled caller must not interrupt acquisition after the remote lock is taken.
    let source = source_dir.to_path_buf();
    let acquired = tokio::spawn(async move {
        driver_for_engine(engine)?
            .acquire(&source, source_port, timeout_ms)
            .await
    })
    .await
    .map_err(|e| CowError::QuiesceFailed {
        engine: engine.as_str(),
        detail: format!("quiesce acquisition task failed: {e}"),
    })??;
    Ok(acquired)
}

/// Acquires a quiesce fence with a durable, operation-owned intent published
/// before the remote fence is taken.
///
/// A crash leaves the intent in place; [`journal::QuiesceJournal::recover`]
/// then reports the ambiguous state instead of releasing another operation's
/// fence. An acquisition that fails before confirmation removes only its own
/// unpublished intent.
///
/// # Errors
/// Returns [`CowError::QuiesceFailed`], [`CowError::Engine`], or
/// [`CowError::Io`] when the intent or fence cannot be published.
#[allow(clippy::too_many_arguments)]
pub async fn acquire_quiesce_journaled(
    bw_home: &Path,
    operation_id: &str,
    instance: &str,
    engine: EngineKind,
    source_dir: &Path,
    source_port: u16,
    timeout_ms: u64,
) -> CowResult<QuiesceSession> {
    let method = serde_json::to_value(cow_profile_for(engine)?.quiesce)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_else(|| "quiesce".to_string());
    let journal = journal::QuiesceJournal::open(bw_home)?;
    let mut intent = journal.begin(journal::IntentSpec {
        operation_id: operation_id.to_string(),
        instance: instance.to_string(),
        engine: engine.as_str().to_string(),
        method,
        source_dir: source_dir.to_path_buf(),
        remote_coordinate: (source_port != 0).then(|| format!("127.0.0.1:{source_port}")),
    })?;
    let mut session = match acquire_quiesce(engine, source_dir, source_port, timeout_ms).await {
        Ok(session) => session,
        Err(error) => {
            // The engine drivers kill their client and report failure before a
            // fence is confirmed, so this intent never published a remote lock.
            // MongoDB locks are server-owned, not connection-owned: a lost
            // fsync acknowledgement must retain its intent for reconciliation.
            if engine != EngineKind::Mongodb {
                if let Err(cleanup) = intent.abandon_before_fence() {
                    tracing::error!(%cleanup, "cannot discard unpublished quiesce intent");
                }
            }
            return Err(error);
        }
    };
    if let Err(error) = intent.acquired(session.wal_coordinate.clone()) {
        tracing::error!(%error, "quiesce fence acquired but its intent is not durable");
        return Err(error);
    }
    session.journal = Some(intent);
    Ok(session)
}

/// Releases an active quiesce fence after cloning succeeded.
///
/// # Errors
/// Returns [`CowError::QuiesceFailed`] or [`CowError::Io`].
pub async fn release_quiesce(
    mut session: QuiesceSession,
    cloned_dir: &Path,
    timeout_ms: u64,
) -> CowResult<QuiesceReceipt> {
    let engine = session.engine;
    let cloned = cloned_dir.to_path_buf();
    let mut intent = session.journal.take();
    if let Some(intent) = intent.as_mut() {
        if let Err(error) = intent.releasing() {
            tracing::error!(%error, "cannot persist quiesce release boundary; intent retained");
        }
    }
    let receipt = tokio::spawn(async move {
        driver_for_engine(engine)?
            .release(session, &cloned, timeout_ms)
            .await
    })
    .await
    .map_err(|e| CowError::QuiesceFailed {
        engine: engine.as_str(),
        detail: format!("quiesce release task failed: {e}"),
    })??;
    if let Some(intent) = intent {
        if let Err(error) = intent.released() {
            tracing::error!(%error, "quiesce released but intent cleanup failed; operator resolution required");
        }
    }
    Ok(receipt)
}

/// Releases an active quiesce fence after a failed clone so the source DB never stays locked.
pub async fn abort_quiesce(mut session: QuiesceSession, timeout_ms: u64) {
    let Some(drv) = driver_for_engine(session.engine).ok() else {
        return;
    };
    let mut intent = session.journal.take();
    if let Some(intent) = intent.as_mut() {
        if let Err(error) = intent.releasing() {
            tracing::error!(%error, "cannot persist quiesce abort boundary; intent retained");
        }
    }
    drv.abort(session, timeout_ms).await;
    if let Some(intent) = intent {
        if let Err(error) = intent.released() {
            tracing::error!(%error, "quiesce abort finished but intent cleanup failed");
        }
    }
}

/// Strips volatile files and writes isolated branch configuration for `engine`.
///
/// # Errors
/// Returns [`CowError::Io`] or [`CowError::Engine`].
pub fn sanitize_and_rebind_branch(
    instance_paths: &InstancePaths,
    branch_name: &str,
    branch_data_dir: &Path,
    branch_cfg: &InstanceConfig,
) -> CowResult<ReboundBranchPaths> {
    driver_for_engine(branch_cfg.engine)?.sanitize_and_rebind(
        instance_paths,
        branch_name,
        branch_data_dir,
        branch_cfg,
    )
}

/// Configures PostgreSQL point-in-time recovery (`recovery.signal` + target directive).
///
/// # Errors
/// Returns [`CowError::Io`] if writing recovery files fails.
pub fn configure_pitr_recovery(
    engine: EngineKind,
    branch_data_dir: &Path,
    branch_config_path: &Path,
    target_pit: &str,
) -> CowResult<bool> {
    if engine == EngineKind::Postgres {
        postgres::configure_postgres_pitr(branch_data_dir, branch_config_path, target_pit)
    } else {
        Ok(false)
    }
}

/// Shared helper stripping volatile files and creating isolated branch `config`/`run` dirs.
pub(crate) fn prepare_branch_dirs_and_strip(
    instance_paths: &InstancePaths,
    branch_name: &str,
    branch_data_dir: &Path,
    volatile_files: &[&str],
) -> CowResult<InstancePaths> {
    for volatile in volatile_files {
        let candidate = branch_data_dir.join(volatile);
        if candidate.exists() {
            fs::remove_file(&candidate).map_err(|e| {
                CowError::io(format!("strip volatile file '{}'", candidate.display()), e)
            })?;
        }
    }

    let slug = branch_name.replace('/', "__");
    let config_dir = instance_paths.config_dir.join("branches").join(&slug);
    let run_dir = instance_paths.run_dir.join("branches").join(&slug);
    fs::create_dir_all(&config_dir)
        .map_err(|e| CowError::io(format!("create {}", config_dir.display()), e))?;
    fs::create_dir_all(&run_dir)
        .map_err(|e| CowError::io(format!("create {}", run_dir.display()), e))?;

    Ok(InstancePaths {
        root: instance_paths.root.clone(),
        branches_dir: instance_paths.branches_dir.clone(),
        main_data_dir: branch_data_dir.to_path_buf(),
        config_dir,
        pid_file: run_dir.join("engine.pid"),
        run_dir,
        logs_dir: instance_paths.logs_dir.clone(),
        config_json: instance_paths.config_json.clone(),
        log_file: instance_paths.logs_dir.join(format!("branch-{slug}.log")),
    })
}

impl Drop for QuiesceSession {
    fn drop(&mut self) {
        if !self.cleanup_on_drop {
            return;
        }
        // SQLite read snapshots release synchronously; remote locks need asynchronous cleanup.
        self.sqlite_snapshot.take();
        if self.mongodb_port.is_none()
            && self.pg_client.is_none()
            && self.held_child.is_none()
            && self.release_binary.is_none()
            && self.clickhouse_frozen_tables.is_empty()
        {
            return;
        }
        let mut cleanup = Self::cold(self.engine, self.method);
        cleanup.cleanup_on_drop = false;
        cleanup.executed_live = self.executed_live;
        cleanup.pg_client = self.pg_client.take();
        cleanup.pg_source_dir = self.pg_source_dir.take();
        cleanup.mongodb_port = self.mongodb_port.take();
        cleanup.mysql_source_dir = self.mysql_source_dir.take();
        cleanup.held_child = self.held_child.take();
        cleanup.journal = self.journal.take();
        cleanup.release_binary = self.release_binary.take();
        cleanup.clickhouse_port = self.clickhouse_port;
        cleanup.clickhouse_snapshot_name = self.clickhouse_snapshot_name.clone();
        cleanup.clickhouse_frozen_tables = std::mem::take(&mut self.clickhouse_frozen_tables);
        // Independent runtime survives cancellation/shutdown of the caller's Tokio runtime.
        if let Err(error) = std::thread::Builder::new()
            .name("bw-quiesce-cleanup".into())
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime.block_on(abort_quiesce(cleanup, 5_000)),
                    Err(error) => tracing::error!(%error, "cannot start quiesce cleanup runtime"),
                }
            })
        {
            tracing::error!(%error, "cannot start quiesce cleanup worker");
        }
    }
}

pub(crate) async fn release_held_client(
    child: &mut tokio::process::Child,
    sql: &str,
    timeout_ms: u64,
    engine: &'static str,
) -> CowResult<()> {
    use tokio::io::AsyncWriteExt;
    let mut stdout = child.stdout.take();
    let result = tokio::time::timeout(Duration::from_millis(timeout_ms.max(1_000)), async {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| std::io::Error::other("missing lock client stdin"))?;
        stdin.write_all(sql.as_bytes()).await?;
        stdin.flush().await?;
        drop(stdin);
        let drain = async {
            if let Some(output) = stdout.as_mut() {
                tokio::io::copy(output, &mut tokio::io::sink()).await?;
            }
            Ok::<_, std::io::Error>(())
        };
        let (status, drained) = tokio::join!(child.wait(), drain);
        drained?;
        let status = status?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "lock client rejected release ({status})"
            )));
        }
        Ok::<_, std::io::Error>(())
    })
    .await;
    if !matches!(&result, Ok(Ok(()))) {
        let _ = child.kill().await;
        return Err(CowError::QuiesceFailed {
            engine,
            detail: match result {
                Ok(Err(error)) => format!("lock client release failed: {error}"),
                _ => "lock client release timed out".into(),
            },
        });
    }
    Ok(())
}

pub(crate) async fn tcp_reachable(port: u16) -> bool {
    if port == 0 {
        return false;
    }
    matches!(
        tokio::time::timeout(
            Duration::from_millis(250),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn lock_release_drains_client_output_without_closing_its_pipe() {
        let mut child = tokio::process::Command::new("/bin/sh")
            .args([
                "-c",
                "read line; i=0; while [ $i -lt 20000 ]; do printf 'released\\n'; i=$((i+1)); done",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        release_held_client(&mut child, "UNLOCK\n", 5000, "mysql")
            .await
            .unwrap();
    }

    #[cfg(unix)]
    fn unlock_fixture(marker: &Path) -> QuiesceSession {
        let mut session = QuiesceSession::cold(EngineKind::Mongodb, QuiesceMethod::MongoFsyncLock);
        session.executed_live = true;
        session.release_binary = Some((
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "printf unlocked > \"$1\"".into(),
                "cleanup-fixture".into(),
                marker.display().to_string(),
            ],
        ));
        session
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelled_session_runs_async_unlock() {
        let root = tempfile::tempdir().expect("fixture root");
        let marker = root.path().join("unlocked");
        let session = unlock_fixture(&marker);
        let (ready, wait) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _session = session;
            ready.send(()).expect("ready");
            std::future::pending::<()>().await;
        });
        wait.await.expect("session acquired");
        task.abort();
        assert!(task.await.expect_err("cancelled").is_cancelled());
        tokio::time::timeout(Duration::from_secs(3), async {
            while fs::read_to_string(&marker).ok().as_deref() != Some("unlocked") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("asynchronous unlock completed");
        assert_eq!(
            fs::read_to_string(&marker).expect("release marker"),
            "unlocked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn abandoned_session_cleanup_survives_runtime_shutdown() {
        let root = tempfile::tempdir().expect("fixture root");
        let marker = root.path().join("unlocked");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let session = unlock_fixture(&marker);
        runtime.spawn(async move {
            let _session = session;
            std::future::pending::<()>().await;
        });
        drop(runtime);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while fs::read_to_string(&marker).ok().as_deref() != Some("unlocked")
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            fs::read_to_string(&marker).expect("release after runtime shutdown"),
            "unlocked"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unlock_failure_is_not_a_successful_release() {
        let mut session = QuiesceSession::cold(EngineKind::Mongodb, QuiesceMethod::MongoFsyncLock);
        session.release_binary = Some(("/bin/sh".into(), vec!["-c".into(), "exit 1".into()]));
        assert!(release_quiesce(session, Path::new("/tmp"), 1_000)
            .await
            .is_err());
    }

    fn sqlite_source(home: &Path) -> PathBuf {
        let data = home.join("instances/app");
        fs::create_dir_all(&data).unwrap();
        let conn = rusqlite::Connection::open(data.join("main.sqlite")).unwrap();
        conn.execute_batch("CREATE TABLE t(id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1);")
            .unwrap();
        drop(conn);
        data
    }

    #[tokio::test]
    async fn journaled_acquisition_publishes_and_clears_an_operation_intent() {
        let home = tempfile::tempdir().unwrap();
        let data = sqlite_source(home.path());
        let cloned = home.path().join("clone");
        fs::create_dir_all(&cloned).unwrap();
        let journal = journal::QuiesceJournal::open(home.path()).unwrap();
        let session = acquire_quiesce_journaled(
            home.path(),
            "branch-create:app:work",
            "app",
            EngineKind::Sqlite,
            &data,
            0,
            5_000,
        )
        .await
        .unwrap();
        assert!(session.journal.is_some());
        let listed = journal.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].phase, journal::IntentPhase::Acquired);
        let receipt = release_quiesce(session, &cloned, 5_000).await.unwrap();
        assert!(receipt.executed_live);
        assert!(journal.list().unwrap().is_empty());
        assert!(journal.attention_required().unwrap().is_empty());
    }

    #[tokio::test]
    async fn aborted_journaled_session_releases_only_its_own_intent() {
        let home = tempfile::tempdir().unwrap();
        let data = sqlite_source(home.path());
        let journal = journal::QuiesceJournal::open(home.path()).unwrap();
        let session = acquire_quiesce_journaled(
            home.path(),
            "reconstruct:rec-test",
            "app",
            EngineKind::Sqlite,
            &data,
            0,
            5_000,
        )
        .await
        .unwrap();
        assert_eq!(journal.list().unwrap().len(), 1);
        abort_quiesce(session, 5_000).await;
        assert!(journal.list().unwrap().is_empty());
        assert!(journal.attention_required().unwrap().is_empty());
    }

    #[tokio::test]
    async fn journaled_acquisition_with_a_missing_source_creates_no_intent() {
        let home = tempfile::tempdir().unwrap();
        let journal = journal::QuiesceJournal::open(home.path()).unwrap();
        let missing = home.path().join("instances/absent");
        assert!(acquire_quiesce_journaled(
            home.path(),
            "branch-create:app:work",
            "app",
            EngineKind::Sqlite,
            &missing,
            0,
            1_000,
        )
        .await
        .is_err());
        assert!(journal.list().unwrap().is_empty());
    }

    #[test]
    fn every_engine_has_dedicated_quiesce_driver_and_strips_volatile_files() {
        let tmp = tempfile::tempdir().unwrap();
        let inst_paths = InstancePaths::for_instance(tmp.path(), "app-db");
        inst_paths.ensure_dirs().unwrap();

        for kind in EngineKind::ALL {
            let profile = cow_profile_for(kind).unwrap();
            assert_eq!(profile.engine, kind);
            assert!(!profile.pre_clone_command.is_empty());
            assert!(!profile.volatile_excluded_files.is_empty());

            let branch_dir = tmp.path().join(format!("branch_{}", kind.as_str()));
            fs::create_dir_all(&branch_dir).unwrap();
            let planted = branch_dir.join(profile.volatile_excluded_files[0]);
            fs::write(&planted, "stale").unwrap();

            let cfg = InstanceConfig::new(
                "app-db".into(),
                kind,
                "1".into(),
                "1.0".into(),
                Some(if kind.default_port() == 0 { 0 } else { 5510 }),
            );
            let out =
                sanitize_and_rebind_branch(&inst_paths, "feat/test", &branch_dir, &cfg).unwrap();
            assert!(
                !planted.exists(),
                "volatile file must be stripped for {kind}"
            );
            assert!(out.config_path.exists());
            if kind == EngineKind::Mysql {
                assert!(profile.volatile_excluded_files.contains(&"auto.cnf"));
            }
            if kind == EngineKind::Duckdb {
                assert!(profile.hardlink_extensions.contains(&".parquet"));
            }
        }
    }
}
