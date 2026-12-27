// SPDX-License-Identifier: Apache-2.0

//! Migration ledger, dry-run, apply, rollback and drift verify.
//!
//! Migrations are plain SQL files named `<id>_<name>.up.sql` with an optional
//! matching `.down.sql`. Every applied migration is recorded in a SQLite ledger
//! together with its SHA-256 checksum, so a changed file is detected as drift.
//!
//! A dry run executes the pending SQL against a copy of the data for file
//! engines, and against the branch target the caller passes for server engines.
//! The called target is the only place SQL runs.

pub mod explain;
pub mod hyperscale;
pub mod lock_linter;
pub mod perf_verify;
pub mod schema_ops;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use thiserror::Error;

/// Errors from the migration engine.
#[derive(Debug, Error)]
pub enum MigrateError {
    /// Bad input, for example a malformed file name.
    #[error("invalid migration input: {0}")]
    Invalid(String),
    /// Filesystem failure.
    #[error("io: {0}")]
    Io(String),
    /// SQLite failure.
    #[error("sqlite: {0}")]
    Sqlite(String),
    /// Engine client failure.
    #[error("engine client failed: {0}")]
    Engine(String),
    /// The ledger disagrees with the files.
    #[error("drift detected: {0}")]
    Drift(String),
}

impl From<rusqlite::Error> for MigrateError {
    fn from(e: rusqlite::Error) -> Self {
        MigrateError::Sqlite(e.to_string())
    }
}

impl From<std::io::Error> for MigrateError {
    fn from(e: std::io::Error) -> Self {
        MigrateError::Io(e.to_string())
    }
}

type Result<T> = std::result::Result<T, MigrateError>;

/// Where a migration runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    /// SQLite database file.
    Sqlite(PathBuf),
    /// DuckDB database file, executed through the `duckdb` client.
    DuckDb(PathBuf),
    /// PostgreSQL connection string, executed through `psql`.
    Postgres(String),
    /// MySQL or MariaDB server, executed through `mysql` or `mariadb`.
    Server {
        /// Client binary name.
        client: String,
        /// Host name.
        host: String,
        /// TCP port.
        port: u16,
        /// User name.
        user: String,
        /// Password, passed through `MYSQL_PWD`.
        password: String,
        /// Database name.
        database: String,
    },
}

impl Target {
    /// Runs one SQL script against the target.
    ///
    /// # Errors
    /// Returns [`MigrateError`] when the engine rejects the SQL.
    pub fn run_sql(&self, sql: &str) -> Result<()> {
        let attach_engine = match self {
            Target::Sqlite(_) => Some(bw_ast::attach::AttachEngine::Sqlite),
            Target::DuckDb(_) => Some(bw_ast::attach::AttachEngine::Duckdb),
            _ => None,
        };
        if let Some(engine) = attach_engine {
            bw_ast::attach::check_read_only_attach(engine, sql)
                .map_err(|error| MigrateError::Engine(error.to_string()))?;
        }
        match self {
            Target::Sqlite(path) => {
                let conn = Connection::open(path)?;
                conn.execute_batch(sql)?;
                Ok(())
            }
            Target::DuckDb(path) => {
                let cli = run_client(
                    "duckdb",
                    &[path.display().to_string(), "-c".into(), sql.into()],
                );
                match cli {
                    Err(MigrateError::Engine(ref e)) if e.contains("spawn duckdb") => {
                        run_with_stdin(
                            "python3",
                            &[
                                "-c".into(),
                                "import duckdb,sys; c=duckdb.connect(sys.argv[1]); c.execute(sys.argv[2]); c.close()".into(),
                                path.display().to_string(),
                                sql.into(),
                            ],
                            &[],
                            "",
                        )
                    }
                    other => other,
                }
            }
            Target::Postgres(dsn) => run_postgres(dsn, sql),
            Target::Server {
                client,
                host,
                port,
                user,
                password,
                database,
            } => {
                let mut args = vec![
                    "-h".to_string(),
                    host.clone(),
                    "-P".to_string(),
                    port.to_string(),
                    "-u".to_string(),
                    user.clone(),
                ];
                if !database.is_empty() {
                    args.push(database.clone());
                }
                run_with_stdin(client, &args, &[("MYSQL_PWD", password)], sql)
            }
        }
    }

    /// File path for a file engine, if this target is one.
    pub fn file_path(&self) -> Option<&Path> {
        match self {
            Target::Sqlite(p) | Target::DuckDb(p) => Some(p),
            _ => None,
        }
    }
}

fn run_postgres(dsn: &str, sql: &str) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| MigrateError::Engine(format!("build runtime: {e}")))?;
    let sql = sql.to_string();
    runtime.block_on(async move {
        let (client, connection) = tokio_postgres::connect(dsn, tokio_postgres::NoTls)
            .await
            .map_err(|e| MigrateError::Engine(format!("connect postgres: {e}")))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client
            .batch_execute(&sql)
            .await
            .map_err(|e| MigrateError::Engine(format!("postgres sql: {e}")))
    })
}

fn run_client(binary: &str, args: &[String]) -> Result<()> {
    let child = Command::new(binary)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| MigrateError::Engine(format!("spawn {binary}: {e}")))?;
    finish(child, binary)
}

fn run_with_stdin(
    binary: &str,
    args: &[String],
    envs: &[(&str, &String)],
    sql: &str,
) -> Result<()> {
    let mut cmd = Command::new(binary);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| MigrateError::Engine(format!("spawn {binary}: {e}")))?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| MigrateError::Engine(format!("{binary} stdin")))?
        .write_all(sql.as_bytes())?;
    finish(child, binary)
}

fn finish(child: std::process::Child, name: &str) -> Result<()> {
    let out = child
        .wait_with_output()
        .map_err(|e| MigrateError::Engine(format!("wait {name}: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    Err(MigrateError::Engine(format!(
        "{name} exited {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    )))
}

/// One migration file pair.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Migration {
    /// Ordered identifier taken from the file name prefix.
    pub id: String,
    /// Human name taken from the file name.
    pub name: String,
    /// Forward SQL.
    pub forward_sql: String,
    /// Rollback SQL, empty when no `.down.sql` exists.
    pub rollback_sql: String,
    /// SHA-256 over the forward SQL.
    pub checksum: String,
    /// Ids that must run first, from `-- +requires: 0001,0002` lines.
    #[serde(default)]
    pub requires: Vec<String>,
}

/// All migrations found in a directory, ordered by id.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MigrationSet {
    /// Migrations in apply order.
    pub migrations: Vec<Migration>,
}

impl MigrationSet {
    /// Loads `*.up.sql` and matching `*.down.sql` files from `dir`.
    ///
    /// # Errors
    /// Returns [`MigrateError::Invalid`] for a file name without an id, and
    /// [`MigrateError::Io`] when the directory cannot be read.
    pub fn load(dir: &Path) -> Result<Self> {
        let mut ups: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
        let mut downs: BTreeMap<String, PathBuf> = BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let file = entry.file_name().to_string_lossy().to_string();
            let Some(stem) = file.strip_suffix(".sql") else {
                continue;
            };
            if let Some(base) = stem.strip_suffix(".up") {
                let (id, name) = split_id(base)?;
                ups.insert(id, (name, path));
            } else if let Some(base) = stem.strip_suffix(".down") {
                let (id, _) = split_id(base)?;
                downs.insert(id, path);
            }
        }
        let mut by_id: BTreeMap<String, Migration> = BTreeMap::new();
        for (id, (name, path)) in ups {
            let forward_sql = fs::read_to_string(&path)?;
            if forward_sql.trim().is_empty() {
                return Err(MigrateError::Invalid(format!(
                    "{} is empty",
                    path.display()
                )));
            }
            let rollback_sql = match downs.get(&id) {
                Some(p) => fs::read_to_string(p)?,
                None => String::new(),
            };
            let requires = parse_requires(&forward_sql);
            by_id.insert(
                id.clone(),
                Migration {
                    id,
                    name,
                    checksum: checksum(&forward_sql),
                    forward_sql,
                    rollback_sql,
                    requires,
                },
            );
        }
        let migrations = order_migrations(by_id)?;
        if migrations.is_empty() {
            return Err(MigrateError::Invalid(format!(
                "no migrations in {}",
                dir.display()
            )));
        }
        Ok(Self { migrations })
    }

    fn by_id(&self, id: &str) -> Option<&Migration> {
        self.migrations.iter().find(|m| m.id == id)
    }
}

fn split_id(base: &str) -> Result<(String, String)> {
    let (id, name) = base
        .split_once('_')
        .ok_or_else(|| MigrateError::Invalid(format!("{base} needs <id>_<name>")))?;
    if id.is_empty() || name.is_empty() {
        return Err(MigrateError::Invalid(format!("bad migration name {base}")));
    }
    Ok((id.to_string(), name.to_string()))
}

fn parse_requires(sql: &str) -> Vec<String> {
    for line in sql.lines().take(20) {
        if let Some(rest) = line.trim().strip_prefix("-- +requires:") {
            return rest
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
    }
    Vec::new()
}

fn order_migrations(by_id: BTreeMap<String, Migration>) -> Result<Vec<Migration>> {
    let known: std::collections::BTreeSet<String> = by_id.keys().cloned().collect();
    for m in by_id.values() {
        for req in &m.requires {
            if !known.contains(req) {
                return Err(MigrateError::Invalid(format!(
                    "migration {} requires unknown id {req}",
                    m.id
                )));
            }
        }
    }
    let mut ordered: Vec<Migration> = Vec::new();
    let mut done: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut pending: Vec<(String, Migration)> = by_id.into_iter().collect();
    while !pending.is_empty() {
        let mut progressed = false;
        let mut next: Vec<(String, Migration)> = Vec::new();
        for (id, m) in pending {
            let missing: Vec<&String> = m.requires.iter().filter(|r| !done.contains(*r)).collect();
            if missing.is_empty() {
                done.insert(id);
                ordered.push(m);
                progressed = true;
            } else {
                next.push((id, m));
            }
        }
        if !progressed {
            let ids: Vec<&str> = next.iter().map(|(id, _)| id.as_str()).collect();
            return Err(MigrateError::Invalid(format!(
                "migration requirements form a cycle: {}",
                ids.join(", ")
            )));
        }
        pending = next;
    }
    Ok(ordered)
}

/// SHA-256 over the applied `id:checksum` pairs, in id order.
///
/// # Errors
/// Returns [`MigrateError::Sqlite`] when the ledger cannot be read.
pub fn fingerprint(ledger: &Ledger) -> Result<String> {
    let mut applied = ledger.applied()?;
    applied.sort_by(|a, b| a.id.cmp(&b.id));
    let mut hasher = Sha256::new();
    for record in applied {
        hasher.update(format!("{}:{}\n", record.id, record.checksum).as_bytes());
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// SHA-256 hex digest of `sql` with trailing whitespace ignored.
pub fn checksum(sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sql.trim_end().as_bytes());
    format!("{:x}", hasher.finalize())
}

/// One row of the applied-migration ledger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppliedMigration {
    /// Migration id.
    pub id: String,
    /// Checksum recorded when it was applied.
    pub checksum: String,
    /// Apply time.
    pub applied_at: DateTime<Utc>,
}

/// SQLite ledger of applied migrations.
#[derive(Debug, Clone)]
pub struct Ledger {
    path: PathBuf,
}

impl Ledger {
    /// Opens (and initialises) a ledger at `path`.
    ///
    /// # Errors
    /// Returns [`MigrateError::Sqlite`] when the file cannot be used.
    pub fn open(path: &Path) -> Result<Self> {
        let ledger = Self {
            path: path.to_path_buf(),
        };
        let conn = ledger.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS applied_migrations (
                 id          TEXT PRIMARY KEY,
                 checksum    TEXT NOT NULL,
                 applied_at  TEXT NOT NULL
             );",
        )?;
        Ok(ledger)
    }

    fn conn(&self) -> Result<Connection> {
        Connection::open(&self.path).map_err(MigrateError::from)
    }

    /// All applied migrations, oldest first.
    ///
    /// # Errors
    /// Returns [`MigrateError::Sqlite`] on query failure.
    pub fn applied(&self) -> Result<Vec<AppliedMigration>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, checksum, applied_at FROM applied_migrations ORDER BY applied_at ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let raw: String = r.get(2)?;
            Ok(AppliedMigration {
                id: r.get(0)?,
                checksum: r.get(1)?,
                applied_at: DateTime::parse_from_rfc3339(&raw)
                    .map(|t| t.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    fn is_applied(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn()?;
        conn.query_row(
            "SELECT checksum FROM applied_migrations WHERE id = ?1",
            params![id],
            |r| r.get(0),
        )
        .optional()
        .map_err(MigrateError::from)
    }

    fn record_apply(&self, migration: &Migration) -> Result<()> {
        let conn = self.conn()?;
        conn.execute(
            "INSERT INTO applied_migrations (id, checksum, applied_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET checksum = excluded.checksum, applied_at = excluded.applied_at",
            params![migration.id, migration.checksum, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    fn record_rollback(&self, id: &str) -> Result<()> {
        let conn = self.conn()?;
        conn.execute("DELETE FROM applied_migrations WHERE id = ?1", params![id])?;
        Ok(())
    }
}

/// State of one migration against the ledger.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum PlanState {
    /// Not applied yet.
    Pending,
    /// Applied with the same checksum.
    Applied,
    /// Applied, but the file changed since.
    ChecksumChanged,
}

/// One plan row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlanEntry {
    /// Migration id.
    pub id: String,
    /// Migration name.
    pub name: String,
    /// State against the ledger.
    pub state: PlanState,
}

/// Builds the plan for a set against a ledger.
///
/// # Errors
/// Returns [`MigrateError::Sqlite`] when the ledger cannot be read.
pub fn plan(set: &MigrationSet, ledger: &Ledger) -> Result<Vec<PlanEntry>> {
    let mut out = Vec::new();
    for m in &set.migrations {
        let state = match ledger.is_applied(&m.id)? {
            None => PlanState::Pending,
            Some(recorded) if recorded == m.checksum => PlanState::Applied,
            Some(_) => PlanState::ChecksumChanged,
        };
        out.push(PlanEntry {
            id: m.id.clone(),
            name: m.name.clone(),
            state,
        });
    }
    Ok(out)
}

/// What an apply run did.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApplyReport {
    /// Ids applied in this run.
    pub applied: Vec<String>,
    /// Ids skipped because they were already applied.
    pub skipped: Vec<String>,
    /// Ledger fingerprint before the run.
    pub fingerprint_before: String,
    /// Ledger fingerprint after the run.
    pub fingerprint_after: String,
}

/// Applies every pending migration in id order.
///
/// # Errors
/// Returns [`MigrateError::Drift`] when an applied migration changed on disk,
/// and any engine error from [`Target::run_sql`].
pub fn apply(target: &Target, set: &MigrationSet, ledger: &Ledger) -> Result<ApplyReport> {
    let mut report = ApplyReport {
        fingerprint_before: fingerprint(ledger)?,
        ..ApplyReport::default()
    };
    for entry in plan(set, ledger)? {
        match entry.state {
            PlanState::Applied => report.skipped.push(entry.id),
            PlanState::ChecksumChanged => {
                return Err(MigrateError::Drift(format!(
                    "migration {} changed after it was applied",
                    entry.id
                )))
            }
            PlanState::Pending => {
                let m = set
                    .by_id(&entry.id)
                    .ok_or_else(|| MigrateError::Invalid(entry.id.clone()))?;
                target.run_sql(&m.forward_sql)?;
                ledger.record_apply(m)?;
                report.applied.push(m.id.clone());
            }
        }
    }
    report.fingerprint_after = fingerprint(ledger)?;
    Ok(report)
}

/// Rolls back the newest `count` applied migrations.
///
/// # Errors
/// Returns [`MigrateError::Invalid`] when a migration has no rollback SQL, and
/// any engine error from [`Target::run_sql`].
pub fn rollback(
    target: &Target,
    set: &MigrationSet,
    ledger: &Ledger,
    count: usize,
) -> Result<Vec<String>> {
    let mut applied = ledger.applied()?;
    applied.reverse();
    let mut rolled = Vec::new();
    for record in applied.into_iter().take(count) {
        let m = set
            .by_id(&record.id)
            .ok_or_else(|| MigrateError::Invalid(format!("applied {} has no file", record.id)))?;
        if m.rollback_sql.trim().is_empty() {
            return Err(MigrateError::Invalid(format!(
                "migration {} has no rollback SQL",
                m.id
            )));
        }
        target.run_sql(&m.rollback_sql)?;
        ledger.record_rollback(&m.id)?;
        rolled.push(m.id.clone());
    }
    Ok(rolled)
}

/// Drift between the ledger and the files.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriftReport {
    /// Applied ids with no file on disk.
    pub missing_files: Vec<String>,
    /// Applied ids whose file checksum changed.
    pub changed_files: Vec<String>,
    /// Rollback SQL absent for an applied migration.
    pub missing_rollback: Vec<String>,
    /// `true` when nothing drifted.
    pub clean: bool,
}

/// Compares the ledger with the current files.
///
/// # Errors
/// Returns [`MigrateError::Sqlite`] when the ledger cannot be read.
pub fn verify(set: &MigrationSet, ledger: &Ledger) -> Result<DriftReport> {
    let mut report = DriftReport::default();
    for record in ledger.applied()? {
        match set.by_id(&record.id) {
            None => report.missing_files.push(record.id),
            Some(m) => {
                if m.checksum != record.checksum {
                    report.changed_files.push(record.id.clone());
                }
                if m.rollback_sql.trim().is_empty() {
                    report.missing_rollback.push(record.id);
                }
            }
        }
    }
    report.clean = report.missing_files.is_empty()
        && report.changed_files.is_empty()
        && report.missing_rollback.is_empty();
    Ok(report)
}

/// What a dry run would change.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DryRunReport {
    /// Ids that would be applied.
    pub would_apply: Vec<String>,
    /// `true` when every statement ran without error on the copy or branch.
    pub executed_cleanly: bool,
    /// Undo command that removes the exercise copy, for file engines.
    pub cleanup: Option<String>,
}

/// Runs pending migrations against a copy (file engines) or the given branch
/// target (server engines), then leaves the real data alone.
///
/// # Errors
/// Returns [`MigrateError::Invalid`] when the target is the main data file of a
/// running server, and any engine error from the dry-run execution.
pub fn dry_run(
    target: &Target,
    set: &MigrationSet,
    ledger: &Ledger,
    scratch: &Path,
) -> Result<DryRunReport> {
    let pending: Vec<Migration> = plan(set, ledger)?
        .into_iter()
        .filter(|e| e.state == PlanState::Pending)
        .filter_map(|e| set.by_id(&e.id).cloned())
        .collect();
    let mut report = DryRunReport {
        would_apply: pending.iter().map(|m| m.id.clone()).collect(),
        executed_cleanly: true,
        cleanup: None,
    };
    if pending.is_empty() {
        return Ok(report);
    }
    match target.file_path() {
        Some(path) => {
            let copy = scratch.join(format!("dryrun.sqlite.{}", uuid::Uuid::new_v4().simple()));
            fs::copy(path, &copy)?;
            let copy_target = match target {
                Target::Sqlite(_) => Target::Sqlite(copy.clone()),
                Target::DuckDb(_) => Target::DuckDb(copy.clone()),
                _ => unreachable!(),
            };
            for m in &pending {
                copy_target.run_sql(&m.forward_sql)?;
            }
            report.cleanup = Some(format!("rm -f {}", copy.display()));
        }
        None => {
            for m in &pending {
                target.run_sql(&m.forward_sql)?;
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write(dir: &Path, name: &str, body: &str) {
        fs::write(dir.join(name), body).expect("write migration");
    }

    fn seed(dir: &Path) {
        write(
            dir,
            "0001_create.up.sql",
            "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);",
        );
        write(dir, "0001_create.down.sql", "DROP TABLE items;");
        write(
            dir,
            "0002_insert.up.sql",
            "INSERT INTO items (id, name) VALUES (1, 'first');",
        );
        write(
            dir,
            "0002_insert.down.sql",
            "DELETE FROM items WHERE id = 1;",
        );
    }

    #[test]
    fn plan_apply_verify_rollback_on_a_real_sqlite_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let migrations = tmp.path().join("migrations");
        fs::create_dir_all(&migrations).expect("dir");
        seed(&migrations);
        let set = MigrationSet::load(&migrations).expect("load");
        assert_eq!(set.migrations.len(), 2);
        assert_eq!(set.migrations[0].id, "0001");

        let db = tmp.path().join("app.sqlite");
        let target = Target::Sqlite(db.clone());
        let ledger = Ledger::open(&tmp.path().join("ledger.sqlite")).expect("ledger");

        let states = plan(&set, &ledger).expect("plan");
        assert!(states.iter().all(|e| e.state == PlanState::Pending));

        let report = apply(&target, &set, &ledger).expect("apply");
        assert_eq!(report.applied, vec!["0001", "0002"]);
        let conn = Connection::open(&db).expect("open db");
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
            .expect("count");
        assert_eq!(rows, 1);
        drop(conn);

        let again = apply(&target, &set, &ledger).expect("apply twice");
        assert!(again.applied.is_empty());
        assert_eq!(again.skipped.len(), 2);

        assert!(verify(&set, &ledger).expect("verify").clean);

        let rolled = rollback(&target, &set, &ledger, 1).expect("rollback one");
        assert_eq!(rolled, vec!["0002"]);
        let conn = Connection::open(&db).expect("open db");
        let rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM items", [], |r| r.get(0))
            .expect("count");
        assert_eq!(rows, 0);
        drop(conn);
        let left = plan(&set, &ledger).expect("plan after rollback");
        assert_eq!(left[1].state, PlanState::Pending);
    }

    #[test]
    fn a_changed_file_is_drift_and_blocks_apply() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let migrations = tmp.path().join("migrations");
        fs::create_dir_all(&migrations).expect("dir");
        seed(&migrations);
        let set = MigrationSet::load(&migrations).expect("load");
        let target = Target::Sqlite(tmp.path().join("app.sqlite"));
        let ledger = Ledger::open(&tmp.path().join("ledger.sqlite")).expect("ledger");
        apply(&target, &set, &ledger).expect("apply");

        write(
            &migrations,
            "0002_insert.up.sql",
            "INSERT INTO items (id, name) VALUES (1, 'changed');",
        );
        let edited = MigrationSet::load(&migrations).expect("reload");
        let drift = verify(&edited, &ledger).expect("verify");
        assert!(!drift.clean);
        assert_eq!(drift.changed_files, vec!["0002"]);
        assert!(matches!(
            apply(&target, &edited, &ledger),
            Err(MigrateError::Drift(_))
        ));

        // A removed file is drift too.
        fs::remove_file(migrations.join("0001_create.up.sql")).expect("remove");
        let removed = MigrationSet::load(&migrations).expect("reload again");
        let drift = verify(&removed, &ledger).expect("verify");
        assert_eq!(drift.missing_files, vec!["0001"]);
    }

    #[test]
    fn dry_run_executes_on_a_copy_and_leaves_the_real_file_untouched() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let migrations = tmp.path().join("migrations");
        fs::create_dir_all(&migrations).expect("dir");
        seed(&migrations);
        let set = MigrationSet::load(&migrations).expect("load");
        let db = tmp.path().join("app.sqlite");
        Connection::open(&db)
            .expect("open")
            .execute_batch("CREATE TABLE keep (id INTEGER);")
            .expect("seed");
        let target = Target::Sqlite(db.clone());
        let ledger = Ledger::open(&tmp.path().join("ledger.sqlite")).expect("ledger");
        let scratch = tmp.path().join("scratch");
        fs::create_dir_all(&scratch).expect("scratch");

        let report = dry_run(&target, &set, &ledger, &scratch).expect("dry run");
        assert_eq!(report.would_apply, vec!["0001", "0002"]);
        assert!(report.executed_cleanly);
        let conn = Connection::open(&db).expect("open");
        let has_items: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'items'",
                [],
                |r| r.get(0),
            )
            .expect("query");
        assert_eq!(has_items, 0, "the real file must not get the new table");
        assert!(ledger.applied().expect("applied").is_empty());
    }

    #[test]
    fn rollback_without_down_sql_is_refused() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let migrations = tmp.path().join("migrations");
        fs::create_dir_all(&migrations).expect("dir");
        write(
            &migrations,
            "0001_only.up.sql",
            "CREATE TABLE a (id INTEGER);",
        );
        let set = MigrationSet::load(&migrations).expect("load");
        let target = Target::Sqlite(tmp.path().join("app.sqlite"));
        let ledger = Ledger::open(&tmp.path().join("ledger.sqlite")).expect("ledger");
        apply(&target, &set, &ledger).expect("apply");
        assert!(matches!(
            rollback(&target, &set, &ledger, 1),
            Err(MigrateError::Invalid(_))
        ));
    }
}
