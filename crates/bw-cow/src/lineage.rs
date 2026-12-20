// SPDX-License-Identifier: Apache-2.0

//! Embedded SQLite lineage store (`cow.sqlite`) tracking branch trees
//! (`branch_id`, `parent_id`, `engine@version`, `port`, `state`, `ttl`),
//! immutable tagged snapshots, multiplayer branch lock leases (`claim`/`release`/`handoff`),
//! external import provenance, and 4-stage `Prod Reconstruct` trace logs.

use crate::branch_policy::BranchSafetyPolicy;
use crate::error::{CowError, CowResult};
use crate::storage::CloneStats;
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Duration, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Lifecycle state of a tracked Copy-on-Write branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
#[non_exhaustive]
pub enum BranchState {
    /// Branch is currently being cloned and initialized.
    Creating,
    /// Branch is active/running and ready for client or agent connections.
    Running,
    /// Branch was auto-suspended after exceeding its idle timeout.
    Sleeping,
    /// Branch is frozen as a read-only template/golden snapshot.
    Frozen,
    /// Branch is being torn down and cleaned up.
    Deleting,
    /// Branch encountered an error during creation or startup.
    Error,
}

impl BranchState {
    /// Returns the canonical uppercase state string stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            BranchState::Creating => "CREATING",
            BranchState::Running => "RUNNING",
            BranchState::Sleeping => "SLEEPING",
            BranchState::Frozen => "FROZEN",
            BranchState::Deleting => "DELETING",
            BranchState::Error => "ERROR",
        }
    }

    /// Strictly parses a stored state string, failing closed on unrecognized persisted values.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "CREATING" => Some(BranchState::Creating),
            "RUNNING" | "ACTIVE" => Some(BranchState::Running),
            "SLEEPING" | "STOPPED" => Some(BranchState::Sleeping),
            "FROZEN" => Some(BranchState::Frozen),
            "DELETING" => Some(BranchState::Deleting),
            "ERROR" => Some(BranchState::Error),
            _ => None,
        }
    }
}

impl std::fmt::Display for BranchState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.as_str())
    }
}

/// Durable lineage record for one branch belonging to a local instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchRecord {
    /// Unique stable branch identifier (`br-<short-uuid>`).
    pub branch_id: String,
    /// Owning Backwrite instance name.
    pub instance: String,
    /// Logical branch name (e.g., `"main"`, `"claude/auth"`, `"reconstruct/pit-1"`).
    pub name: String,
    /// Parent branch name (`None` only for `"main"`).
    pub parent_branch: Option<String>,
    /// Optional immutable snapshot ID this branch was cloned from (used by `bw-git`).
    pub base_snapshot_id: Option<String>,
    /// Database engine family.
    pub engine: EngineKind,
    /// Pinned engine channel (e.g., `"19"`).
    pub version: String,
    /// Exact packaged patch version (e.g., `"19.1"`).
    pub full_version: String,
    /// Isolated localhost TCP port allocated for this branch (`0` for embedded).
    pub port: u16,
    /// Optional branch-scoped Unix socket path (for daemon engines; `None` for embedded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unix_socket: Option<String>,
    /// Branch data directory path on disk.
    pub data_dir: String,
    /// Generated branch-specific engine configuration path (if rebound).
    pub config_path: Option<String>,
    /// Current branch lifecycle state.
    pub state: BranchState,
    /// Idle auto-sleep timeout in minutes (`0` disables auto-sleep).
    pub idle_sleep_minutes: u32,
    /// Total expiration TTL in minutes (`0` disables auto-expiration).
    pub ttl_minutes: u32,
    /// Last recorded activity timestamp (UTC).
    pub last_active_at: DateTime<Utc>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Clone telemetry captured when this branch was created or reset.
    pub clone_stats: Option<CloneStats>,
}

/// Immutable point-in-time CoW snapshot record (serves as `bw-git` `base_snapshot`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    /// Content-linked unique snapshot identifier (`snap-<short-hash>`).
    pub snapshot_id: String,
    /// Optional human-friendly snapshot tag (e.g., `"pre-billing-migration"`).
    pub tag: Option<String>,
    /// Owning Backwrite instance name.
    pub instance: String,
    /// Source branch from which this snapshot was captured.
    pub source_branch: String,
    /// Database engine family.
    pub engine: EngineKind,
    /// Deterministic SHA-256 hash over the snapshot directory tree.
    pub tree_sha256: String,
    /// Optional engine WAL LSN, binlog file/pos, or oplog timestamp coordinate.
    pub wal_coordinate: Option<String>,
    /// Immutable snapshot directory path on disk.
    pub data_dir: String,
    /// UTC timestamp when the snapshot was sealed.
    pub created_at: DateTime<Utc>,
    /// `true` when the snapshot is protected from garbage collection.
    #[serde(default)]
    pub pinned: bool,
    /// UTC timestamp when the snapshot was pinned.
    #[serde(default)]
    pub pinned_at: Option<DateTime<Utc>>,
}

/// Active multiplayer agent write-lock lease on a branch (and optional table scope).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchLockRecord {
    /// Unique lease token (`lk-<short-uuid>`).
    pub lock_token: String,
    /// Owning instance name.
    pub instance: String,
    /// Locked branch name.
    pub branch: String,
    /// Agent or developer identifier holding the lock (e.g., `"claude-code"`, `"cursor"`).
    pub agent_id: String,
    /// Optional scoped table list (empty means whole-branch exclusive write lock).
    pub tables: Vec<String>,
    /// Optional handoff note from the previous owner.
    pub note: Option<String>,
    /// Lease expiration timestamp (UTC).
    pub expires_at: DateTime<Utc>,
    /// Lease acquisition timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Persistent record describing a completed external database import.
#[derive(Debug, Clone)]
pub struct StoredImportRecord<'a> {
    /// Unique import identifier.
    pub import_id: &'a str,
    /// Target Backwrite instance name.
    pub instance: &'a str,
    /// Detected vendor slug.
    pub vendor: &'a str,
    /// Credential-redacted source URI.
    pub redacted_uri: &'a str,
    /// Serialized [`crate::importer::ImportMode`] JSON.
    pub mode_json: &'a str,
    /// Number of imported files.
    pub files_imported: u64,
    /// Total imported logical bytes.
    pub bytes_imported: u64,
    /// Verified SHA-256 tree digest.
    pub tree_sha256: &'a str,
    /// Completion timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Owned history record returned when inspecting recorded external database imports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportHistoryRecord {
    /// Unique import identifier.
    pub import_id: String,
    /// Target Backwrite instance name.
    pub instance: String,
    /// Detected vendor slug.
    pub vendor: String,
    /// Credential-redacted source URI.
    pub redacted_uri: String,
    /// Serialized [`crate::importer::ImportMode`] JSON.
    pub mode_json: String,
    /// Number of imported files.
    pub files_imported: u64,
    /// Total imported logical bytes.
    pub bytes_imported: u64,
    /// Verified SHA-256 tree digest.
    pub tree_sha256: String,
    /// Completion timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Structured audit log record stored in `cow.sqlite` with automatic credential redaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    /// Owning Backwrite instance name.
    pub instance: String,
    /// Actor or agent identifier (e.g., `"claude-code"`, `"solo_oss"`).
    pub actor: String,
    /// Canonical action slug (e.g., `"branch:create"`, `"reconstruct:start"`).
    pub action: String,
    /// Target branch, snapshot, or URI (redacted).
    pub target: String,
    /// Outcome (`"allow"`, `"deny"`, `"error"`, `"completed"`).
    pub outcome: String,
    /// Actionable redacted detail string.
    pub detail: String,
    /// UTC timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Persisted stage transition event for a `Prod Reconstruct` run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredStageEvent {
    /// Reconstruct run identifier.
    pub run_id: String,
    /// Owning instance name.
    pub instance: String,
    /// Target reconstructed branch name.
    pub target_branch: String,
    /// Pipeline stage slug.
    pub stage: String,
    /// Stage status (`running`, `passed`, `failed`).
    pub status: String,
    /// Stage duration in milliseconds.
    pub elapsed_ms: u64,
    /// Human-readable progress or error message.
    pub detail: String,
    /// UTC timestamp when this event occurred.
    pub timestamp: DateTime<Utc>,
}

/// Embedded SQLite store backing `bw-cow` lineage, locks, snapshots, imports, and traces.
#[derive(Debug, Clone)]
pub struct LineageStore {
    db_path: PathBuf,
}

impl LineageStore {
    /// Opens (and initializes if needed) `<bw_home>/state/cow.sqlite` with WAL mode
    /// and `0o600` permissions on Unix.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] or [`CowError::Metadata`] if initialization fails.
    pub fn open(bw_home: &Path) -> CowResult<Self> {
        let state_dir = bw_home.join("state");
        fs::create_dir_all(&state_dir)
            .map_err(|e| CowError::io(format!("create {}", state_dir.display()), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| CowError::io(format!("chmod 0700 {}", state_dir.display()), e))?;
        }

        let db_path = state_dir.join("cow.sqlite");
        let store = Self { db_path };
        let conn = store.connect()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;

             CREATE TABLE IF NOT EXISTS branches (
                 branch_id          TEXT NOT NULL,
                 instance           TEXT NOT NULL,
                 name               TEXT NOT NULL,
                 parent_branch      TEXT,
                 base_snapshot_id   TEXT,
                 engine             TEXT NOT NULL,
                 version            TEXT NOT NULL,
                 full_version       TEXT NOT NULL,
                 port               INTEGER NOT NULL,
                 unix_socket        TEXT,
                 data_dir           TEXT NOT NULL,
                 config_path        TEXT,
                 state              TEXT NOT NULL,
                 idle_sleep_minutes INTEGER NOT NULL DEFAULT 15,
                 ttl_minutes        INTEGER NOT NULL DEFAULT 1440,
                 last_active_at     TEXT NOT NULL,
                 created_at         TEXT NOT NULL,
                 clone_stats_json   TEXT,
                 PRIMARY KEY (instance, name)
             );

             CREATE TABLE IF NOT EXISTS branch_pins (
                 instance TEXT NOT NULL,
                 branch_id TEXT NOT NULL,
                 PRIMARY KEY (instance, branch_id)
             );

             CREATE TABLE IF NOT EXISTS snapshot_annotations (
                 snapshot_id TEXT PRIMARY KEY,
                 instance TEXT NOT NULL,
                 metadata_json TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS snapshots (
                 snapshot_id      TEXT PRIMARY KEY,
                 tag              TEXT,
                 instance         TEXT NOT NULL,
                 source_branch    TEXT NOT NULL,
                 engine           TEXT NOT NULL,
                 tree_sha256      TEXT NOT NULL,
                 wal_coordinate   TEXT,
                 data_dir         TEXT NOT NULL,
                 created_at       TEXT NOT NULL,
                 pinned           INTEGER NOT NULL DEFAULT 0,
                 pinned_at        TEXT
             );

             CREATE TABLE IF NOT EXISTS branch_locks (
                 lock_token       TEXT PRIMARY KEY,
                 instance         TEXT NOT NULL,
                 branch           TEXT NOT NULL,
                 agent_id         TEXT NOT NULL,
                 tables_json      TEXT NOT NULL,
                 note             TEXT,
                 expires_at       TEXT NOT NULL,
                 created_at       TEXT NOT NULL,
                 UNIQUE (instance, branch)
             );

             CREATE TABLE IF NOT EXISTS branch_policies (
                 instance         TEXT NOT NULL,
                 branch           TEXT NOT NULL,
                 policy_json      TEXT NOT NULL,
                 updated_at       TEXT NOT NULL,
                 PRIMARY KEY (instance, branch)
             );

             CREATE TABLE IF NOT EXISTS reconstruct_events (
                 id               INTEGER PRIMARY KEY AUTOINCREMENT,
                 run_id           TEXT NOT NULL,
                 instance         TEXT NOT NULL,
                 target_branch    TEXT NOT NULL,
                 stage            TEXT NOT NULL,
                 status           TEXT NOT NULL,
                 elapsed_ms       INTEGER NOT NULL,
                 detail           TEXT NOT NULL,
                 timestamp        TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS imports (
                 import_id        TEXT PRIMARY KEY,
                 instance         TEXT NOT NULL,
                 vendor           TEXT NOT NULL,
                 redacted_uri     TEXT NOT NULL,
                 mode_json        TEXT NOT NULL,
                 files_imported   INTEGER NOT NULL,
                 bytes_imported   INTEGER NOT NULL,
                 tree_sha256      TEXT NOT NULL,
                 created_at       TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS audit_logs (
                 id               INTEGER PRIMARY KEY AUTOINCREMENT,
                 instance         TEXT NOT NULL,
                 actor            TEXT NOT NULL,
                 action           TEXT NOT NULL,
                 target           TEXT NOT NULL,
                 outcome          TEXT NOT NULL,
                 detail           TEXT NOT NULL,
                 timestamp        TEXT NOT NULL
             );",
        )
        .map_err(|e| CowError::metadata("initialize cow.sqlite schema", e))?;

        // Backwards-compatible migration for existing cow.sqlite databases.
        let _ = conn.execute("ALTER TABLE branches ADD COLUMN unix_socket TEXT", []);
        // Snapshots gained pin protection after the first release.
        let _ = conn.execute(
            "ALTER TABLE snapshots ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute("ALTER TABLE snapshots ADD COLUMN pinned_at TEXT", []);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for target in [
                store.db_path.as_path(),
                store.db_path.with_extension("sqlite-wal").as_path(),
                store.db_path.with_extension("sqlite-shm").as_path(),
            ] {
                if target.exists() {
                    fs::set_permissions(target, fs::Permissions::from_mode(0o600))
                        .map_err(|e| CowError::io(format!("chmod 0600 {}", target.display()), e))?;
                }
            }
        }

        Ok(store)
    }

    /// Returns the filesystem path to `cow.sqlite`.
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn connect(&self) -> CowResult<Connection> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| CowError::metadata(format!("open {}", self.db_path.display()), e))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| CowError::metadata("set busy_timeout", e))?;
        Ok(conn)
    }

    /// Pin protection is keyed by immutable ID so a reused branch name cannot inherit it.
    pub fn branch_pinned(&self, instance: &str, name: &str) -> CowResult<bool> {
        let conn = self.connect()?;
        conn.query_row("SELECT EXISTS(SELECT 1 FROM branch_pins p JOIN branches b ON p.instance=b.instance AND p.branch_id=b.branch_id WHERE b.instance=?1 AND b.name=?2)", params![instance, name], |row| row.get(0))
            .map_err(|e| CowError::metadata("read branch pin", e))
    }

    pub(crate) fn set_branch_retention(
        &self,
        rec: &BranchRecord,
        ttl: u32,
        pinned: bool,
    ) -> CowResult<()> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction()
            .map_err(|e| CowError::metadata("begin retention", e))?;
        let changed = tx.execute("UPDATE branches SET ttl_minutes=?1 WHERE instance=?2 AND name=?3 AND branch_id=?4 AND state NOT IN ('CREATING','DELETING','ERROR')", params![ttl, rec.instance, rec.name, rec.branch_id])
            .map_err(|e| CowError::metadata("update branch TTL", e))?;
        if changed != 1 {
            return Err(CowError::InvalidConfig(
                "branch is unavailable for retention changes".into(),
            ));
        }
        if pinned {
            tx.execute(
                "INSERT OR IGNORE INTO branch_pins(instance,branch_id) VALUES(?1,?2)",
                params![rec.instance, rec.branch_id],
            )
        } else {
            tx.execute(
                "DELETE FROM branch_pins WHERE instance=?1 AND branch_id=?2",
                params![rec.instance, rec.branch_id],
            )
        }
        .map_err(|e| CowError::metadata("update branch pin", e))?;
        tx.commit()
            .map_err(|e| CowError::metadata("commit branch retention", e))
    }

    /// Inserts or updates a branch lineage record.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] or [`CowError::Json`] on failure.
    pub fn upsert_branch(&self, rec: &BranchRecord) -> CowResult<()> {
        let conn = self.connect()?;
        let stats_json = rec
            .clone_stats
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| CowError::json("serialize clone_stats", e))?;
        conn.execute(
            "INSERT INTO branches (
                 branch_id, instance, name, parent_branch, base_snapshot_id, engine, version,
                 full_version, port, unix_socket, data_dir, config_path, state, idle_sleep_minutes,
                 ttl_minutes, last_active_at, created_at, clone_stats_json
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(instance, name) DO UPDATE SET
                 parent_branch      = excluded.parent_branch,
                 base_snapshot_id   = excluded.base_snapshot_id,
                 engine             = excluded.engine,
                 version            = excluded.version,
                 full_version       = excluded.full_version,
                 port               = excluded.port,
                 unix_socket        = excluded.unix_socket,
                 data_dir           = excluded.data_dir,
                 config_path        = excluded.config_path,
                 state              = excluded.state,
                 idle_sleep_minutes = excluded.idle_sleep_minutes,
                 ttl_minutes        = excluded.ttl_minutes,
                 last_active_at     = excluded.last_active_at,
                 clone_stats_json   = excluded.clone_stats_json",
            params![
                rec.branch_id,
                rec.instance,
                rec.name,
                rec.parent_branch,
                rec.base_snapshot_id,
                rec.engine.as_str(),
                rec.version,
                rec.full_version,
                i64::from(rec.port),
                rec.unix_socket,
                rec.data_dir,
                rec.config_path,
                rec.state.as_str(),
                i64::from(rec.idle_sleep_minutes),
                i64::from(rec.ttl_minutes),
                rec.last_active_at.to_rfc3339(),
                rec.created_at.to_rfc3339(),
                stats_json,
            ],
        )
        .map_err(|e| CowError::metadata("upsert branch record", e))?;
        Ok(())
    }

    /// Atomically reserves a new branch name and quota slot before cloning.
    pub fn reserve_branch(&self, rec: &BranchRecord, maximum: usize) -> CowResult<()> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| CowError::metadata("begin branch reservation", e))?;
        let aliases: i64 = tx.query_row(
            "SELECT count(*) FROM branches WHERE instance=?1 AND (replace(name,'/','__')=?2 OR data_dir=?3)",
            params![rec.instance, rec.name.replace('/', "__"), rec.data_dir], |r| r.get(0))
            .map_err(|e| CowError::metadata("check branch path ownership", e))?;
        if aliases != 0 {
            return Err(CowError::BranchAlreadyExists {
                instance: rec.instance.clone(),
                branch: rec.name.clone(),
            });
        }
        let used: i64 = tx
            .query_row(
                "SELECT count(*) FROM branches WHERE instance=?1 AND name!='main'",
                [&rec.instance],
                |r| r.get(0),
            )
            .map_err(|e| CowError::metadata("count reserved branches", e))?;
        if used >= i64::try_from(maximum).unwrap_or(i64::MAX) {
            return Err(CowError::QuotaExceeded(
                "instance branch limit reached".into(),
            ));
        }
        let changed = tx.execute("INSERT INTO branches
            (branch_id,instance,name,parent_branch,base_snapshot_id,engine,version,full_version,port,unix_socket,
             data_dir,config_path,state,idle_sleep_minutes,ttl_minutes,last_active_at,created_at,clone_stats_json)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'CREATING',?13,?14,?15,?16,NULL)
            ON CONFLICT(instance,name) DO NOTHING",
            params![rec.branch_id,rec.instance,rec.name,rec.parent_branch,rec.base_snapshot_id,rec.engine.as_str(),
                rec.version,rec.full_version,i64::from(rec.port),rec.unix_socket,rec.data_dir,rec.config_path,
                i64::from(rec.idle_sleep_minutes),i64::from(rec.ttl_minutes),rec.last_active_at.to_rfc3339(),rec.created_at.to_rfc3339()])
            .map_err(|e| CowError::metadata("reserve branch",e))?;
        if changed != 1 {
            return Err(CowError::BranchAlreadyExists {
                instance: rec.instance.clone(),
                branch: rec.name.clone(),
            });
        }
        tx.commit()
            .map_err(|e| CowError::metadata("commit branch reservation", e))?;
        Ok(())
    }

    /// Publishes only the clone owned by the original reservation.
    pub fn finish_branch_creation(&self, rec: &BranchRecord) -> CowResult<()> {
        let stats = rec
            .clone_stats
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| CowError::json("serialize clone stats", e))?;
        let changed = self
            .connect()?
            .execute(
                "UPDATE branches SET state=?1,config_path=?2,clone_stats_json=?3
            WHERE instance=?4 AND name=?5 AND branch_id=?6 AND state='CREATING'",
                params![
                    rec.state.as_str(),
                    rec.config_path,
                    stats,
                    rec.instance,
                    rec.name,
                    rec.branch_id
                ],
            )
            .map_err(|e| CowError::metadata("finish branch creation", e))?;
        if changed != 1 {
            return Err(CowError::InvalidConfig(
                "branch reservation changed during creation".into(),
            ));
        }
        Ok(())
    }

    /// Marks interrupted creation without deleting data or changing a replacement owner's record.
    pub fn fail_branch_creation(&self, rec: &BranchRecord) -> CowResult<()> {
        self.connect()?
            .execute(
                "UPDATE branches SET state='ERROR'
            WHERE instance=?1 AND name=?2 AND branch_id=?3 AND state='CREATING'",
                params![rec.instance, rec.name, rec.branch_id],
            )
            .map_err(|e| CowError::metadata("mark interrupted branch creation", e))?;
        Ok(())
    }

    /// Fetches a single branch record by `(instance, name)`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] if the query fails.
    pub fn get_branch(&self, instance: &str, name: &str) -> CowResult<Option<BranchRecord>> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT branch_id, instance, name, parent_branch, base_snapshot_id, engine, version,
                    full_version, port, unix_socket, data_dir, config_path, state, idle_sleep_minutes,
                    ttl_minutes, last_active_at, created_at, clone_stats_json
             FROM branches WHERE instance = ?1 AND name = ?2",
            params![instance, name],
            parse_branch_row,
        )
        .optional()
        .map_err(|e| CowError::metadata("get branch", e))
    }

    /// Lists every instance represented in the durable branch lineage.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] if the query fails.
    pub fn instance_names(&self) -> CowResult<Vec<String>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare("SELECT DISTINCT instance FROM branches ORDER BY instance")
            .map_err(|e| CowError::metadata("prepare instance names", e))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| CowError::metadata("query instance names", e))?;
        rows.map(|r| r.map_err(|e| CowError::metadata("read instance name", e)))
            .collect()
    }

    /// Lists all branches for `instance` (`main` first, then lexicographically).
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] if the query fails.
    pub fn list_branches(&self, instance: &str) -> CowResult<Vec<BranchRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT branch_id, instance, name, parent_branch, base_snapshot_id, engine, version,
                        full_version, port, unix_socket, data_dir, config_path, state, idle_sleep_minutes,
                        ttl_minutes, last_active_at, created_at, clone_stats_json
                 FROM branches
                 WHERE instance = ?1
                 ORDER BY CASE WHEN name = 'main' THEN 0 ELSE 1 END, name ASC",
            )
            .map_err(|e| CowError::metadata("prepare list_branches", e))?;
        let rows = stmt
            .query_map(params![instance], parse_branch_row)
            .map_err(|e| CowError::metadata("query list_branches", e))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| CowError::metadata("read branch row", e))?);
        }
        Ok(out)
    }

    /// Returns direct child branch names whose `parent_branch` equals `parent`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] if the query fails.
    pub fn child_branches(&self, instance: &str, parent: &str) -> CowResult<Vec<String>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT name FROM branches WHERE instance = ?1 AND parent_branch = ?2 ORDER BY name",
            )
            .map_err(|e| CowError::metadata("prepare child_branches", e))?;
        let rows = stmt
            .query_map(params![instance, parent], |r| r.get::<_, String>(0))
            .map_err(|e| CowError::metadata("query child_branches", e))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| CowError::metadata("read child branch name", e))?);
        }
        Ok(out)
    }

    /// Persists the per-branch safety policy (scope, masking, AST, role).
    ///
    /// # Errors
    /// Returns [`CowError::Json`] or [`CowError::Metadata`] on failure.
    pub fn set_branch_policy(
        &self,
        instance: &str,
        branch: &str,
        policy: &BranchSafetyPolicy,
    ) -> CowResult<()> {
        let payload = serde_json::to_string(policy)
            .map_err(|e| CowError::json("serialize branch policy", e))?;
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO branch_policies(instance, branch, policy_json, updated_at)
             VALUES(?1, ?2, ?3, ?4)
             ON CONFLICT(instance, branch) DO UPDATE SET
                 policy_json = excluded.policy_json,
                 updated_at = excluded.updated_at",
            params![instance, branch, payload, Utc::now().to_rfc3339()],
        )
        .map_err(|e| CowError::metadata("persist branch policy", e))?;
        Ok(())
    }

    /// Returns the persisted per-branch safety policy, if any.
    ///
    /// # Errors
    /// Returns [`CowError::Json`] or [`CowError::Metadata`] on failure.
    pub fn get_branch_policy(
        &self,
        instance: &str,
        branch: &str,
    ) -> CowResult<Option<BranchSafetyPolicy>> {
        let conn = self.connect()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT policy_json FROM branch_policies WHERE instance=?1 AND branch=?2",
                params![instance, branch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| CowError::metadata("read branch policy", e))?;
        match raw {
            Some(json) => serde_json::from_str(&json)
                .map(Some)
                .map_err(|e| CowError::json("parse branch policy", e)),
            None => Ok(None),
        }
    }

    /// Deletes a branch row and any associated lock from SQLite.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn delete_branch(&self, instance: &str, name: &str) -> CowResult<()> {
        let conn = self.connect()?;
        conn.execute(
            "DELETE FROM branch_locks WHERE instance = ?1 AND branch = ?2",
            params![instance, name],
        )
        .map_err(|e| CowError::metadata("delete branch locks", e))?;
        conn.execute(
            "DELETE FROM branch_policies WHERE instance = ?1 AND branch = ?2",
            params![instance, name],
        )
        .map_err(|e| CowError::metadata("delete branch policy", e))?;
        conn.execute(
            "DELETE FROM branches WHERE instance = ?1 AND name = ?2",
            params![instance, name],
        )
        .map_err(|e| CowError::metadata("delete branch", e))?;
        Ok(())
    }

    /// Updates a branch's lifecycle state and `last_active_at` timestamp.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn set_branch_state(
        &self,
        instance: &str,
        name: &str,
        state: BranchState,
        timestamp: DateTime<Utc>,
    ) -> CowResult<()> {
        let conn = self.connect()?;
        conn.execute(
            "UPDATE branches SET state = ?1, last_active_at = ?2 WHERE instance = ?3 AND name = ?4",
            params![state.as_str(), timestamp.to_rfc3339(), instance, name],
        )
        .map_err(|e| CowError::metadata("update branch state", e))?;
        Ok(())
    }

    /// Returns every non-zero port currently reserved by any tracked branch across all instances.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn reserved_branch_ports(&self) -> CowResult<Vec<u16>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare("SELECT port FROM branches WHERE port > 0")
            .map_err(|e| CowError::metadata("prepare reserved_branch_ports", e))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, i64>(0))
            .map_err(|e| CowError::metadata("query reserved_branch_ports", e))?;
        let mut ports = Vec::new();
        for item in rows {
            let raw = item.map_err(|e| CowError::metadata("read reserved port", e))?;
            if let Ok(port) = u16::try_from(raw) {
                ports.push(port);
            }
        }
        Ok(ports)
    }

    /// Acquires (or renews for the same agent) an exclusive multiplayer write lock
    /// on `(instance, branch)`, rejecting competing agents while an unexpired lease exists.
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if another agent holds an active lease.
    pub fn claim_lock(
        &self,
        instance: &str,
        branch: &str,
        agent_id: &str,
        tables: &[String],
        ttl_sec: u64,
    ) -> CowResult<BranchLockRecord> {
        let now = Utc::now();
        let ttl_i64 = i64::try_from(ttl_sec.max(1)).unwrap_or(900);
        let expires_at = now + Duration::seconds(ttl_i64);
        let rec = BranchLockRecord {
            lock_token: format!("lk-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            instance: instance.to_string(),
            branch: branch.to_string(),
            agent_id: agent_id.to_string(),
            tables: tables.to_vec(),
            note: None,
            expires_at,
            created_at: now,
        };
        let tables_json = serde_json::to_string(&rec.tables)
            .map_err(|e| CowError::json("serialize lock tables", e))?;

        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| CowError::metadata("begin claim_lock tx", e))?;

        if let Some(existing) = tx
            .query_row(
                "SELECT lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
                 FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                params![instance, branch],
                parse_lock_row,
            )
            .optional()
            .map_err(|e| CowError::metadata("check existing lock in tx", e))?
        {
            if existing.expires_at > now && existing.agent_id != agent_id {
                return Err(CowError::BranchLocked {
                    branch: branch.to_string(),
                    holder: existing.agent_id,
                    expires_at: existing.expires_at.to_rfc3339(),
                });
            }
        }

        tx.execute(
            "INSERT INTO branch_locks (
                 lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(instance, branch) DO UPDATE SET
                 lock_token  = excluded.lock_token,
                 agent_id    = excluded.agent_id,
                 tables_json = excluded.tables_json,
                 note        = excluded.note,
                 expires_at  = excluded.expires_at,
                 created_at  = excluded.created_at",
            params![
                rec.lock_token,
                rec.instance,
                rec.branch,
                rec.agent_id,
                tables_json,
                rec.note,
                rec.expires_at.to_rfc3339(),
                rec.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| CowError::metadata("upsert branch lock", e))?;
        tx.commit()
            .map_err(|e| CowError::metadata("commit claim_lock tx", e))?;
        Ok(rec)
    }

    /// Atomically transfers lock ownership of `(instance, branch)` to `to_agent`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn handoff_lock(
        &self,
        instance: &str,
        branch: &str,
        to_agent: &str,
        note: Option<String>,
        ttl_sec: u64,
    ) -> CowResult<BranchLockRecord> {
        let now = Utc::now();
        let ttl_i64 = i64::try_from(ttl_sec.max(1)).unwrap_or(900);
        let expires_at = now + Duration::seconds(ttl_i64);
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| CowError::metadata("begin handoff_lock tx", e))?;
        let prev_tables = tx
            .query_row(
                "SELECT lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
                 FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                params![instance, branch],
                parse_lock_row,
            )
            .optional()
            .map_err(|e| CowError::metadata("read prior lock in handoff tx", e))?
            .filter(|l| l.expires_at > now)
            .map(|l| l.tables)
            .unwrap_or_default();
        let rec = BranchLockRecord {
            lock_token: format!("lk-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            instance: instance.to_string(),
            branch: branch.to_string(),
            agent_id: to_agent.to_string(),
            tables: prev_tables,
            note,
            expires_at,
            created_at: now,
        };
        let tables_json = serde_json::to_string(&rec.tables)
            .map_err(|e| CowError::json("serialize handoff tables", e))?;
        tx.execute(
            "INSERT INTO branch_locks (
                 lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(instance, branch) DO UPDATE SET
                 lock_token  = excluded.lock_token,
                 agent_id    = excluded.agent_id,
                 tables_json = excluded.tables_json,
                 note        = excluded.note,
                 expires_at  = excluded.expires_at,
                 created_at  = excluded.created_at",
            params![
                rec.lock_token,
                rec.instance,
                rec.branch,
                rec.agent_id,
                tables_json,
                rec.note,
                rec.expires_at.to_rfc3339(),
                rec.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| CowError::metadata("handoff branch lock", e))?;
        tx.commit()
            .map_err(|e| CowError::metadata("commit handoff_lock tx", e))?;
        Ok(rec)
    }

    /// Atomically renews (extends) an active multiplayer lock lease held by `agent_id`.
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if no active lock exists or another agent owns it.
    pub fn renew_lock(
        &self,
        instance: &str,
        branch: &str,
        agent_id: &str,
        ttl_sec: u64,
    ) -> CowResult<BranchLockRecord> {
        let now = Utc::now();
        let lease_secs = i64::try_from(ttl_sec.max(10)).unwrap_or(1800);
        let new_expires = now + Duration::seconds(lease_secs);
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| CowError::metadata("begin renew_lock tx", e))?;
        let existing = tx
            .query_row(
                "SELECT lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
                 FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                params![instance, branch],
                parse_lock_row,
            )
            .optional()
            .map_err(|e| CowError::metadata("lookup lock in renew tx", e))?
            .filter(|l| l.expires_at > now)
            .ok_or_else(|| CowError::BranchLocked {
                branch: branch.to_string(),
                holder: "<none>".to_string(),
                expires_at: now.to_rfc3339(),
            })?;
        if existing.agent_id != agent_id {
            return Err(CowError::BranchLocked {
                branch: branch.to_string(),
                holder: existing.agent_id,
                expires_at: existing.expires_at.to_rfc3339(),
            });
        }
        let changed = tx
            .execute(
                "UPDATE branch_locks
                 SET expires_at = ?1
                 WHERE instance = ?2 AND branch = ?3 AND agent_id = ?4 AND expires_at > ?5",
                params![
                    new_expires.to_rfc3339(),
                    instance,
                    branch,
                    agent_id,
                    now.to_rfc3339()
                ],
            )
            .map_err(|e| CowError::metadata("renew branch lock", e))?;
        if changed == 0 {
            return Err(CowError::BranchLocked {
                branch: branch.to_string(),
                holder: "<expired>".to_string(),
                expires_at: now.to_rfc3339(),
            });
        }
        tx.commit()
            .map_err(|e| CowError::metadata("commit renew_lock tx", e))?;
        Ok(BranchLockRecord {
            expires_at: new_expires,
            ..existing
        })
    }

    /// Removes only the exact lease incarnation, so a delayed rollback cannot delete a replacement lease.
    pub fn release_lock_token(&self, instance: &str, branch: &str, token: &str) -> CowResult<bool> {
        let connection = self.connect()?;
        let changed = connection
            .execute(
                "DELETE FROM branch_locks WHERE instance=?1 AND branch=?2 AND lock_token=?3",
                params![instance, branch, token],
            )
            .map_err(|e| CowError::metadata("release exact branch lease", e))?;
        Ok(changed == 1)
    }

    /// Atomically releases a branch lock (enforcing `agent_id` ownership when specified).
    ///
    /// # Errors
    /// Returns [`CowError::BranchLocked`] if another agent owns the lock.
    pub fn release_lock(
        &self,
        instance: &str,
        branch: &str,
        agent_id: Option<&str>,
    ) -> CowResult<bool> {
        let now = Utc::now();
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| CowError::metadata("begin release_lock tx", e))?;
        if let Some(existing) = tx
            .query_row(
                "SELECT lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
                 FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                params![instance, branch],
                parse_lock_row,
            )
            .optional()
            .map_err(|e| CowError::metadata("lookup lock in release tx", e))?
            .filter(|l| l.expires_at > now)
        {
            if let Some(caller) = agent_id {
                if existing.agent_id != caller {
                    return Err(CowError::BranchLocked {
                        branch: branch.to_string(),
                        holder: existing.agent_id,
                        expires_at: existing.expires_at.to_rfc3339(),
                    });
                }
            }
        }
        let affected = if let Some(caller) = agent_id {
            tx.execute(
                "DELETE FROM branch_locks
                 WHERE instance = ?1 AND branch = ?2 AND (agent_id = ?3 OR expires_at <= ?4)",
                params![instance, branch, caller, now.to_rfc3339()],
            )
        } else {
            tx.execute(
                "DELETE FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                params![instance, branch],
            )
        }
        .map_err(|e| CowError::metadata("release branch lock", e))?;
        tx.commit()
            .map_err(|e| CowError::metadata("commit release_lock tx", e))?;
        Ok(affected > 0)
    }

    /// Returns the active (unexpired) lock on `(instance, branch)`, reaping expired leases.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn get_active_lock(
        &self,
        instance: &str,
        branch: &str,
        now: DateTime<Utc>,
    ) -> CowResult<Option<BranchLockRecord>> {
        let conn = self.connect()?;
        let row = conn
            .query_row(
                "SELECT lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
                 FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                params![instance, branch],
                parse_lock_row,
            )
            .optional()
            .map_err(|e| CowError::metadata("get branch lock", e))?;
        if let Some(rec) = row {
            if rec.expires_at <= now {
                let _ = conn.execute(
                    "DELETE FROM branch_locks WHERE instance = ?1 AND branch = ?2",
                    params![instance, branch],
                );
                return Ok(None);
            }
            return Ok(Some(rec));
        }
        Ok(None)
    }

    /// Lists all active unexpired multiplayer locks for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn list_active_locks(&self, instance: &str) -> CowResult<Vec<BranchLockRecord>> {
        let now = Utc::now();
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT lock_token, instance, branch, agent_id, tables_json, note, expires_at, created_at
                 FROM branch_locks WHERE instance = ?1 ORDER BY branch ASC",
            )
            .map_err(|e| CowError::metadata("prepare list_active_locks", e))?;
        let rows = stmt
            .query_map(params![instance], parse_lock_row)
            .map_err(|e| CowError::metadata("query list_active_locks", e))?;
        let mut out = Vec::new();
        for item in rows {
            let rec = item.map_err(|e| CowError::metadata("read lock row", e))?;
            if rec.expires_at > now {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// Store provenance separately without invalidating immutable snapshot content hashes.
    pub fn set_snapshot_annotations(
        &self,
        instance: &str,
        snapshot: &str,
        metadata: &serde_json::Value,
    ) -> CowResult<()> {
        let record = self.get_snapshot(instance, snapshot)?.ok_or_else(|| {
            CowError::InvalidConfig("snapshot not found in selected database".into())
        })?;
        self.connect()?.execute("INSERT INTO snapshot_annotations(snapshot_id,instance,metadata_json) VALUES(?1,?2,?3) ON CONFLICT(snapshot_id) DO UPDATE SET metadata_json=excluded.metadata_json WHERE instance=excluded.instance",params![record.snapshot_id,instance,metadata.to_string()])
            .map_err(|e|CowError::metadata("write snapshot provenance",e))?;
        Ok(())
    }
    /// Return persisted provenance, or an empty object for legacy snapshots.
    pub fn snapshot_annotations(
        &self,
        instance: &str,
        snapshot: &str,
    ) -> CowResult<serde_json::Value> {
        let text: Option<String>=self.connect()?.query_row("SELECT metadata_json FROM snapshot_annotations WHERE snapshot_id=?1 AND instance=?2",params![snapshot,instance],|row|row.get(0)).optional().map_err(|e|CowError::metadata("read snapshot provenance",e))?;
        text.map(|s| {
            serde_json::from_str(&s).map_err(|e| CowError::json("decode snapshot provenance", e))
        })
        .unwrap_or(Ok(serde_json::json!({})))
    }

    /// Inserts an immutable snapshot record.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn insert_snapshot(&self, snap: &SnapshotRecord) -> CowResult<()> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO snapshots (
                 snapshot_id, tag, instance, source_branch, engine, tree_sha256,
                 wal_coordinate, data_dir, created_at, pinned, pinned_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                snap.snapshot_id,
                snap.tag,
                snap.instance,
                snap.source_branch,
                snap.engine.as_str(),
                snap.tree_sha256,
                snap.wal_coordinate,
                snap.data_dir,
                snap.created_at.to_rfc3339(),
                i64::from(snap.pinned),
                snap.pinned_at.map(|t| t.to_rfc3339()),
            ],
        )
        .map_err(|e| CowError::metadata("insert snapshot", e))?;
        Ok(())
    }

    /// Looks up a snapshot by `snapshot_id` OR human `tag` within `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn get_snapshot(
        &self,
        instance: &str,
        id_or_tag: &str,
    ) -> CowResult<Option<SnapshotRecord>> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT snapshot_id, tag, instance, source_branch, engine, tree_sha256,
                    wal_coordinate, data_dir, created_at, pinned, pinned_at
             FROM snapshots
             WHERE instance = ?1 AND (snapshot_id = ?2 OR tag = ?2)
             ORDER BY created_at DESC LIMIT 1",
            params![instance, id_or_tag],
            parse_snapshot_row,
        )
        .optional()
        .map_err(|e| CowError::metadata("get snapshot", e))
    }

    /// Lists all snapshots recorded for `instance`, newest first.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn list_snapshots(&self, instance: &str) -> CowResult<Vec<SnapshotRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT snapshot_id, tag, instance, source_branch, engine, tree_sha256,
                        wal_coordinate, data_dir, created_at, pinned, pinned_at
                 FROM snapshots WHERE instance = ?1 ORDER BY created_at DESC",
            )
            .map_err(|e| CowError::metadata("prepare list_snapshots", e))?;
        let rows = stmt
            .query_map(params![instance], parse_snapshot_row)
            .map_err(|e| CowError::metadata("query list_snapshots", e))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| CowError::metadata("read snapshot row", e))?);
        }
        Ok(out)
    }

    /// Pins or unpins a snapshot so garbage collection keeps it.
    ///
    /// # Errors
    /// Returns [`CowError::InvalidConfig`] when the snapshot is unknown.
    pub fn set_snapshot_pinned(
        &self,
        instance: &str,
        id_or_tag: &str,
        pinned: bool,
    ) -> CowResult<SnapshotRecord> {
        let snap = self.get_snapshot(instance, id_or_tag)?.ok_or_else(|| {
            CowError::InvalidConfig(format!("snapshot '{id_or_tag}' not found in '{instance}'"))
        })?;
        let conn = self.connect()?;
        let pinned_at = pinned.then(|| Utc::now().to_rfc3339());
        conn.execute(
            "UPDATE snapshots SET pinned = ?1, pinned_at = ?2 WHERE snapshot_id = ?3",
            params![i64::from(pinned), pinned_at, snap.snapshot_id],
        )
        .map_err(|e| CowError::metadata("pin snapshot", e))?;
        self.get_snapshot(instance, &snap.snapshot_id)?
            .ok_or_else(|| CowError::InvalidConfig("snapshot vanished after pin".into()))
    }

    /// Deletes one snapshot row. The caller removes the directory.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn delete_snapshot(&self, snapshot_id: &str) -> CowResult<()> {
        let conn = self.connect()?;
        conn.execute(
            "DELETE FROM snapshots WHERE snapshot_id = ?1 AND pinned = 0 AND NOT EXISTS (SELECT 1 FROM branches WHERE base_snapshot_id = ?1)",
            params![snapshot_id],
        )
        .map_err(|e| CowError::metadata("delete snapshot", e))?;
        Ok(())
    }

    /// Appends one `Prod Reconstruct` stage event to the persistent audit trail.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn record_reconstruct_event(&self, ev: &StoredStageEvent) -> CowResult<()> {
        let conn = self.connect()?;
        let elapsed_i64 = i64::try_from(ev.elapsed_ms).unwrap_or(i64::MAX);
        conn.execute(
            "INSERT INTO reconstruct_events (
                 run_id, instance, target_branch, stage, status, elapsed_ms, detail, timestamp
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                ev.run_id,
                ev.instance,
                ev.target_branch,
                ev.stage,
                ev.status,
                elapsed_i64,
                ev.detail,
                ev.timestamp.to_rfc3339(),
            ],
        )
        .map_err(|e| CowError::metadata("insert reconstruct_event", e))?;
        Ok(())
    }

    /// Lists recorded `Prod Reconstruct` stage events for `instance` (or filtered by `run_id`).
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn list_reconstruct_events(
        &self,
        instance: &str,
        run_id: Option<&str>,
    ) -> CowResult<Vec<StoredStageEvent>> {
        let conn = self.connect()?;
        let mut out = Vec::new();
        if let Some(rid) = run_id {
            let mut stmt = conn
                .prepare(
                    "SELECT run_id, instance, target_branch, stage, status, elapsed_ms, detail, timestamp
                     FROM reconstruct_events
                     WHERE instance = ?1 AND run_id = ?2
                     ORDER BY id ASC",
                )
                .map_err(|e| CowError::metadata("prepare list_reconstruct_events by run", e))?;
            let rows = stmt
                .query_map(params![instance, rid], parse_stage_event_row)
                .map_err(|e| CowError::metadata("query list_reconstruct_events", e))?;
            for item in rows {
                out.push(item.map_err(|e| CowError::metadata("read reconstruct_event", e))?);
            }
        } else {
            let mut stmt = conn
                .prepare(
                    "SELECT run_id, instance, target_branch, stage, status, elapsed_ms, detail, timestamp
                     FROM reconstruct_events
                     WHERE instance = ?1
                     ORDER BY id ASC",
                )
                .map_err(|e| CowError::metadata("prepare list_reconstruct_events", e))?;
            let rows = stmt
                .query_map(params![instance], parse_stage_event_row)
                .map_err(|e| CowError::metadata("query list_reconstruct_events", e))?;
            for item in rows {
                out.push(item.map_err(|e| CowError::metadata("read reconstruct_event", e))?);
            }
        }
        Ok(out)
    }

    /// Records a completed external database import receipt (with redacted URI).
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn record_import(&self, rec: &StoredImportRecord<'_>) -> CowResult<()> {
        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO imports (
                 import_id, instance, vendor, redacted_uri, mode_json,
                 files_imported, bytes_imported, tree_sha256, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.import_id,
                rec.instance,
                rec.vendor,
                rec.redacted_uri,
                rec.mode_json,
                i64::try_from(rec.files_imported).unwrap_or(i64::MAX),
                i64::try_from(rec.bytes_imported).unwrap_or(i64::MAX),
                rec.tree_sha256,
                rec.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| CowError::metadata("insert import record", e))?;
        Ok(())
    }

    /// Looks up a recorded external database import by `import_id`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn get_import(&self, import_id: &str) -> CowResult<Option<ImportHistoryRecord>> {
        let conn = self.connect()?;
        conn.query_row(
            "SELECT import_id, instance, vendor, redacted_uri, mode_json,
                    files_imported, bytes_imported, tree_sha256, created_at
             FROM imports WHERE import_id = ?1",
            params![import_id],
            parse_import_row,
        )
        .optional()
        .map_err(|e| CowError::metadata("get import record", e))
    }

    /// Appends a structured audit log entry to `cow.sqlite`, automatically redacting
    /// embedded `scheme://user:password@host` secrets from `target` and `detail`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn record_audit_log(&self, entry: &AuditLogEntry) -> CowResult<()> {
        let conn = self.connect()?;
        let safe_target = redact_inline_secrets(&entry.target);
        let safe_detail = redact_inline_secrets(&entry.detail);
        conn.execute(
            "INSERT INTO audit_logs (instance, actor, action, target, outcome, detail, timestamp)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.instance,
                entry.actor,
                entry.action,
                safe_target,
                entry.outcome,
                safe_detail,
                entry.timestamp.to_rfc3339(),
            ],
        )
        .map_err(|e| CowError::metadata("insert audit log", e))?;
        Ok(())
    }

    /// Lists the most recent `limit` audit log entries for `instance`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] on failure.
    pub fn list_audit_logs(&self, instance: &str, limit: usize) -> CowResult<Vec<AuditLogEntry>> {
        let conn = self.connect()?;
        let lim = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let mut stmt = conn
            .prepare(
                "SELECT instance, actor, action, target, outcome, detail, timestamp
                 FROM audit_logs
                 WHERE instance = ?1
                 ORDER BY id DESC
                 LIMIT ?2",
            )
            .map_err(|e| CowError::metadata("prepare list_audit_logs", e))?;
        let rows = stmt
            .query_map(params![instance, lim], |row| {
                let ts_str: String = row.get(6)?;
                let timestamp = parse_rfc3339_col(&ts_str, 6)?;
                Ok(AuditLogEntry {
                    instance: row.get(0)?,
                    actor: row.get(1)?,
                    action: row.get(2)?,
                    target: row.get(3)?,
                    outcome: row.get(4)?,
                    detail: row.get(5)?,
                    timestamp,
                })
            })
            .map_err(|e| CowError::metadata("query list_audit_logs", e))?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| CowError::metadata("read audit log row", e))?);
        }
        Ok(out)
    }

    /// Creates an atomic, consistent point-in-time backup of `cow.sqlite` using
    /// SQLite `VACUUM INTO`.
    ///
    /// # Errors
    /// Returns [`CowError::Metadata`] or [`CowError::Io`] on failure.
    pub fn backup_metadata_to(&self, backup_path: &Path) -> CowResult<()> {
        if let Some(parent) = backup_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| CowError::io(format!("create {}", parent.display()), e))?;
        }
        if backup_path.exists() {
            let _ = fs::remove_file(backup_path);
        }
        let conn = self.connect()?;
        conn.execute("VACUUM INTO ?1", [backup_path.display().to_string()])
            .map_err(|e| CowError::metadata("backup cow.sqlite via VACUUM INTO", e))?;
        Ok(())
    }

    /// Restores `cow.sqlite` atomically from a verified metadata backup file.
    ///
    /// # Errors
    /// Returns [`CowError::Io`] or [`CowError::Metadata`] if the backup is missing or corrupt.
    pub fn restore_metadata_from(&self, backup_path: &Path) -> CowResult<()> {
        // Verify backup SQLite integrity before replacing live metadata store.
        let check = Connection::open(backup_path)
            .map_err(|e| CowError::metadata("open backup for integrity check", e))?;
        let integrity: String = check
            .query_row("PRAGMA quick_check", [], |r| r.get(0))
            .map_err(|e| CowError::metadata("verify backup integrity", e))?;
        drop(check);
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(CowError::InvalidConfig(format!(
                "metadata backup failed integrity check: {integrity}"
            )));
        }
        let tmp_copy = self.db_path.with_extension("sqlite.restore-tmp");
        fs::copy(backup_path, &tmp_copy).map_err(|e| CowError::io("stage metadata restore", e))?;
        fs::rename(&tmp_copy, &self.db_path)
            .map_err(|e| CowError::io("promote restored cow.sqlite", e))?;
        let _ = fs::remove_file(self.db_path.with_extension("sqlite-wal"));
        let _ = fs::remove_file(self.db_path.with_extension("sqlite-shm"));
        Ok(())
    }
}

/// Redacts embedded URI passwords (`scheme://user:secret@host`) from log strings.
pub fn redact_inline_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for word in input.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        if let Ok(mut parsed) = url::Url::parse(word) {
            if parsed.password().is_some() {
                let _ = parsed.set_password(Some("***"));
                out.push_str(parsed.as_str());
                continue;
            }
        }
        out.push_str(word);
    }
    out
}

fn parse_rfc3339_col(raw: &str, col_idx: usize) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|d| d.with_timezone(&Utc))
        .map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(
                col_idx,
                rusqlite::types::Type::Text,
                Box::new(e),
            )
        })
}

fn parse_import_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ImportHistoryRecord> {
    let files_i64: i64 = row.get(5)?;
    let bytes_i64: i64 = row.get(6)?;
    let created_str: String = row.get(8)?;
    let created_at = parse_rfc3339_col(&created_str, 8)?;
    Ok(ImportHistoryRecord {
        import_id: row.get(0)?,
        instance: row.get(1)?,
        vendor: row.get(2)?,
        redacted_uri: row.get(3)?,
        mode_json: row.get(4)?,
        files_imported: u64::try_from(files_i64).unwrap_or(0),
        bytes_imported: u64::try_from(bytes_i64).unwrap_or(0),
        tree_sha256: row.get(7)?,
        created_at,
    })
}

fn parse_branch_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BranchRecord> {
    let engine_str: String = row.get(5)?;
    let engine = EngineKind::parse(&engine_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            format!("unknown engine '{engine_str}'").into(),
        )
    })?;
    let port_i64: i64 = row.get(8)?;
    let unix_socket: Option<String> = row.get(9)?;
    let state_str: String = row.get(12)?;
    let idle_i64: i64 = row.get(13)?;
    let ttl_i64: i64 = row.get(14)?;
    let last_active_str: String = row.get(15)?;
    let created_str: String = row.get(16)?;
    let stats_raw: Option<String> = row.get(17)?;

    let clone_stats = stats_raw.and_then(|s| serde_json::from_str::<CloneStats>(&s).ok());
    let last_active_at = parse_rfc3339_col(&last_active_str, 15)?;
    let created_at = parse_rfc3339_col(&created_str, 16)?;

    Ok(BranchRecord {
        branch_id: row.get(0)?,
        instance: row.get(1)?,
        name: row.get(2)?,
        parent_branch: row.get(3)?,
        base_snapshot_id: row.get(4)?,
        engine,
        version: row.get(6)?,
        full_version: row.get(7)?,
        port: u16::try_from(port_i64).unwrap_or(0),
        unix_socket,
        data_dir: row.get(10)?,
        config_path: row.get(11)?,
        state: BranchState::parse_strict(&state_str).ok_or_else(|| {
            rusqlite::Error::FromSqlConversionFailure(
                12,
                rusqlite::types::Type::Text,
                format!("invalid persisted branch state '{state_str}'").into(),
            )
        })?,
        idle_sleep_minutes: u32::try_from(idle_i64).unwrap_or(15),
        ttl_minutes: u32::try_from(ttl_i64).unwrap_or(1440),
        last_active_at,
        created_at,
        clone_stats,
    })
}

fn parse_snapshot_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRecord> {
    let engine_str: String = row.get(4)?;
    let engine = EngineKind::parse(&engine_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("unknown engine '{engine_str}'").into(),
        )
    })?;
    let created_str: String = row.get(8)?;
    let created_at = parse_rfc3339_col(&created_str, 8)?;

    Ok(SnapshotRecord {
        snapshot_id: row.get(0)?,
        tag: row.get(1)?,
        instance: row.get(2)?,
        source_branch: row.get(3)?,
        engine,
        tree_sha256: row.get(5)?,
        wal_coordinate: row.get(6)?,
        data_dir: row.get(7)?,
        created_at,
        pinned: row.get::<_, i64>(9)? != 0,
        pinned_at: row
            .get::<_, Option<String>>(10)?
            .map(|raw| parse_rfc3339_col(&raw, 10))
            .transpose()?,
    })
}

fn parse_lock_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<BranchLockRecord> {
    let tables_raw: String = row.get(4)?;
    let tables = serde_json::from_str::<Vec<String>>(&tables_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(4, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let expires_str: String = row.get(6)?;
    let created_str: String = row.get(7)?;
    let expires_at = parse_rfc3339_col(&expires_str, 6)?;
    let created_at = parse_rfc3339_col(&created_str, 7)?;
    Ok(BranchLockRecord {
        lock_token: row.get(0)?,
        instance: row.get(1)?,
        branch: row.get(2)?,
        agent_id: row.get(3)?,
        tables,
        note: row.get(5)?,
        expires_at,
        created_at,
    })
}

fn parse_stage_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredStageEvent> {
    let elapsed_i64: i64 = row.get(5)?;
    let ts_str: String = row.get(7)?;
    let timestamp = parse_rfc3339_col(&ts_str, 7)?;

    Ok(StoredStageEvent {
        run_id: row.get(0)?,
        instance: row.get(1)?,
        target_branch: row.get(2)?,
        stage: row.get(3)?,
        status: row.get(4)?,
        elapsed_ms: u64::try_from(elapsed_i64).unwrap_or(0),
        detail: row.get(6)?,
        timestamp,
    })
}

#[cfg(test)]
mod audit_and_backup_tests {
    use super::*;

    #[test]
    fn audit_log_redacts_secrets_and_metadata_backup_restores_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = LineageStore::open(tmp.path()).expect("open");
        store
            .record_audit_log(&AuditLogEntry {
                instance: "app".into(),
                actor: "claude-code".into(),
                action: "import:external_source".into(),
                target: "postgres://admin:super_secret_pw@db.acme.io:5432/prod".into(),
                outcome: "allow".into(),
                detail: "connected to postgres://admin:super_secret_pw@db.acme.io:5432/prod".into(),
                timestamp: Utc::now(),
            })
            .expect("record audit");
        let logs = store.list_audit_logs("app", 10).expect("list logs");
        assert_eq!(logs.len(), 1);
        assert!(!logs[0].target.contains("super_secret_pw"));
        assert!(!logs[0].detail.contains("super_secret_pw"));
        assert!(logs[0].target.contains("***"));

        let backup = tmp.path().join("backup/cow_backup.sqlite");
        store.backup_metadata_to(&backup).expect("backup");
        assert!(backup.exists());

        store
            .record_audit_log(&AuditLogEntry {
                instance: "app".into(),
                actor: "cursor".into(),
                action: "branch:delete".into(),
                target: "feat/x".into(),
                outcome: "allow".into(),
                detail: "deleted".into(),
                timestamp: Utc::now(),
            })
            .expect("record 2");
        assert_eq!(store.list_audit_logs("app", 10).expect("list 2").len(), 2);

        store.restore_metadata_from(&backup).expect("restore");
        assert_eq!(
            store
                .list_audit_logs("app", 10)
                .expect("list restored")
                .len(),
            1
        );
    }

    #[test]
    fn expired_lock_is_reaped_and_reclaimed_by_competing_agent() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = LineageStore::open(tmp.path()).expect("open");

        let lock = store
            .claim_lock("app", "feat/locks", "claude-code", &[], 60)
            .expect("initial claim");
        assert_eq!(lock.agent_id, "claude-code");

        // Competing agent must be blocked while lease is active.
        let conflict = store.claim_lock("app", "feat/locks", "cursor", &[], 60);
        assert!(matches!(conflict, Err(CowError::BranchLocked { .. })));

        // Force lease expiration in SQLite to deterministically simulate TTL expiry.
        let past = (Utc::now() - Duration::seconds(120)).to_rfc3339();
        let conn = store.connect().expect("connect");
        conn.execute(
            "UPDATE branch_locks SET expires_at = ?1 WHERE lock_token = ?2",
            params![past, lock.lock_token],
        )
        .expect("backdate expires_at");
        drop(conn);

        // `get_active_lock` returns None once expired.
        assert!(store
            .get_active_lock("app", "feat/locks", Utc::now())
            .expect("get_active_lock")
            .is_none());

        // Competing agent automatically reaps expired lease and acquires ownership.
        let reclaimed = store
            .claim_lock("app", "feat/locks", "cursor", &["users".into()], 120)
            .expect("reclaim expired lock");
        assert_eq!(reclaimed.agent_id, "cursor");
        assert_eq!(reclaimed.tables, vec!["users".to_string()]);
        assert_ne!(reclaimed.lock_token, lock.lock_token);
    }
}
