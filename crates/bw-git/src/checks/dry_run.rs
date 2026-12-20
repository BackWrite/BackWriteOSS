// SPDX-License-Identifier: Apache-2.0

//! Check 3 — Dry-Run & Rollback Verification (`checks/dry_run.rs`).
//!
//! Supports both:
//! - **SQLite:** Isolates the target `.sqlite` file (+ `-wal`/`-shm` sidecars) via OS CoW
//!   (never cloning unrelated sibling files in `/tmp` or shared directories), enables
//!   `PRAGMA foreign_keys = ON`, executes `forward_sql`, executes `rollback_sql`, and proves
//!   `post_rollback_hash == pre_release_schema_hash`.
//! - **PostgreSQL:** Connects via verified `rustls` TLS ([`crate::pg_conn::connect_postgres`]),
//!   opens a rolled-back transaction (`BEGIN ... ROLLBACK`), checks `base_schema_hash`,
//!   executes `forward_sql`, executes `rollback_sql`, and proves exact `schema_hash` roundtrip
//!   without persisting a single change to production.

use crate::capture::split_sql_statements;
use crate::diff::{compute_schema_hash, introspect_postgres_client, introspect_sqlite_conn};
use crate::error::{GitError, GitResult};
use crate::pg_conn::connect_postgres;
use crate::promote::requires_non_transactional_exec;
use crate::traits::{CheckFinding, CheckReport, CheckStatus, FindingSeverity, ReleaseCheck};
use async_trait::async_trait;
use bw_cow::storage::clone_directory_cow;
use chrono::Utc;
use rusqlite::Connection;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Target backend for [`DryRunRollbackCheck`].
#[derive(Debug, Clone)]
pub enum DryRunTarget {
    /// Single SQLite database file (cloned in isolation with its `-wal`/`-shm` sidecars only).
    SqliteFile(PathBuf),
    /// Dedicated `bw-cow` branch data directory containing `db_filename`.
    CowDirectory {
        /// Dedicated branch directory safe to CoW-clone as a unit.
        data_dir: PathBuf,
        /// SQLite filename inside `data_dir`.
        db_filename: String,
    },
    /// Live PostgreSQL server dry-run inside an automatically rolled-back transaction.
    Postgres {
        /// PostgreSQL connection URI (verified TLS enforced for remote hosts).
        uri: String,
        /// Target schema namespace (default `"public"`).
        schema: String,
    },
}

/// Automated Check 3: live forward + rollback schema-hash roundtrip proof.
#[derive(Debug, Clone)]
pub struct DryRunRollbackCheck {
    /// Target database or CoW branch directory to verify against.
    pub target: DryRunTarget,
    /// Require `rollback_sql` to be non-empty and restore exact `pre_release_schema_hash`.
    pub verify_rollback: bool,
}

impl DryRunRollbackCheck {
    /// Creates a dry-run check isolating a single SQLite file (and its `-wal`/`-shm` sidecars).
    pub fn for_sqlite_file(db_path: &Path, verify_rollback: bool) -> Self {
        Self {
            target: DryRunTarget::SqliteFile(db_path.to_path_buf()),
            verify_rollback,
        }
    }

    /// Creates a dry-run check cloning a dedicated `bw-cow` branch data directory.
    pub fn for_cow_dir(
        data_dir: &Path,
        db_filename: impl Into<String>,
        verify_rollback: bool,
    ) -> Self {
        Self {
            target: DryRunTarget::CowDirectory {
                data_dir: data_dir.to_path_buf(),
                db_filename: db_filename.into(),
            },
            verify_rollback,
        }
    }

    /// Creates a live PostgreSQL transactional dry-run check (always rolled back via `ROLLBACK`).
    pub fn for_postgres(
        uri: impl Into<String>,
        schema: impl Into<String>,
        verify_rollback: bool,
    ) -> Self {
        Self {
            target: DryRunTarget::Postgres {
                uri: uri.into(),
                schema: schema.into(),
            },
            verify_rollback,
        }
    }
}

#[async_trait]
impl ReleaseCheck for DryRunRollbackCheck {
    fn name(&self) -> &'static str {
        "dry_run_rollback"
    }

    async fn run(
        &self,
        forward_sql: &str,
        rollback_sql: &str,
        base_schema_hash: &str,
    ) -> GitResult<CheckReport> {
        match &self.target {
            DryRunTarget::Postgres { uri, schema } => {
                self.run_postgres(uri, schema, forward_sql, rollback_sql, base_schema_hash)
                    .await
            }
            DryRunTarget::SqliteFile(_) | DryRunTarget::CowDirectory { .. } => {
                let me = self.clone();
                let fwd = forward_sql.to_string();
                let rb = rollback_sql.to_string();
                let expected_base = base_schema_hash.to_string();
                tokio::task::spawn_blocking(move || me.run_sqlite_sync(&fwd, &rb, &expected_base))
                    .await
                    .map_err(|e| GitError::InvalidConfig(format!("dry_run join failed: {e}")))?
            }
        }
    }
}

impl DryRunRollbackCheck {
    fn run_sqlite_sync(
        &self,
        forward_sql: &str,
        rollback_sql: &str,
        expected_base_hash: &str,
    ) -> GitResult<CheckReport> {
        let started = Instant::now();
        let mut findings = Vec::new();

        let tmp =
            tempfile::tempdir().map_err(|e| GitError::io("create ephemeral dry-run dir", e))?;

        let clone_db = match &self.target {
            DryRunTarget::SqliteFile(src_file) => {
                match clone_sqlite_file_isolated(src_file, tmp.path()) {
                    Ok(p) => p,
                    Err(e) => {
                        findings.push(CheckFinding {
                            code: "DRY_RUN_CLONE_FAILED".to_string(),
                            severity: FindingSeverity::Error,
                            target: src_file.display().to_string(),
                            message: format!("failed to isolate SQLite file for dry-run: {e}"),
                        });
                        return Ok(finish_report(self.name(), started, findings));
                    }
                }
            }
            DryRunTarget::CowDirectory {
                data_dir,
                db_filename,
            } => {
                let clone_dir = tmp.path().join("cow-dry-run");
                if let Err(e) = clone_directory_cow(data_dir, &clone_dir, &[]) {
                    findings.push(CheckFinding {
                        code: "DRY_RUN_COW_CLONE_FAILED".to_string(),
                        severity: FindingSeverity::Error,
                        target: data_dir.display().to_string(),
                        message: format!("failed to create ephemeral bw-cow clone: {e}"),
                    });
                    return Ok(finish_report(self.name(), started, findings));
                }
                clone_dir.join(db_filename)
            }
            DryRunTarget::Postgres { .. } => {
                return Err(GitError::InvalidConfig(
                    "run_sqlite_sync invoked for postgres target".to_string(),
                ));
            }
        };

        let conn = match Connection::open(&clone_db) {
            Ok(c) => c,
            Err(e) => {
                findings.push(CheckFinding {
                    code: "DRY_RUN_DB_OPEN_FAILED".to_string(),
                    severity: FindingSeverity::Error,
                    target: clone_db.display().to_string(),
                    message: format!("failed opening cloned database: {e}"),
                });
                return Ok(finish_report(self.name(), started, findings));
            }
        };

        // Enforce foreign-key constraints during dry-run so broken FK DDL fails immediately.
        if let Err(e) = conn.execute_batch("PRAGMA foreign_keys = ON;") {
            findings.push(CheckFinding {
                code: "DRY_RUN_PRAGMA_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: clone_db.display().to_string(),
                message: format!("failed enabling PRAGMA foreign_keys = ON: {e}"),
            });
            return Ok(finish_report(self.name(), started, findings));
        }

        let pre_hash = compute_schema_hash(&introspect_sqlite_conn(&conn)?);
        if !expected_base_hash.is_empty() && pre_hash != expected_base_hash {
            findings.push(CheckFinding {
                code: "DRY_RUN_BASE_HASH_MISMATCH".to_string(),
                severity: FindingSeverity::Error,
                target: clone_db
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("target.sqlite")
                    .to_string(),
                message: format!(
                    "target clone base schema hash '{pre_hash}' does not match release base hash '{expected_base_hash}'"
                ),
            });
        }

        // Step 1: Execute forward_sql on the isolated clone.
        if let Err(e) = conn.execute_batch(forward_sql) {
            findings.push(CheckFinding {
                code: "DRY_RUN_FORWARD_SQL_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: "forward_sql".to_string(),
                message: format!("forward_sql failed on isolated clone: {e}"),
            });
            return Ok(finish_report(self.name(), started, findings));
        }

        // Verify foreign-key integrity after forward DDL.
        if let Ok(mut fk_stmt) = conn.prepare("PRAGMA foreign_key_check;") {
            if let Ok(mut rows) = fk_stmt.query([]) {
                if let Ok(Some(_)) = rows.next() {
                    findings.push(CheckFinding {
                        code: "DRY_RUN_FOREIGN_KEY_VIOLATION".to_string(),
                        severity: FindingSeverity::Error,
                        target: "forward_sql".to_string(),
                        message: "forward_sql left foreign-key integrity violations".to_string(),
                    });
                }
            }
        }

        // Step 2: Execute rollback_sql and assert exact pre-release schema_hash match.
        if self.verify_rollback {
            if rollback_sql.trim().is_empty() {
                findings.push(CheckFinding {
                    code: "DRY_RUN_ROLLBACK_MISSING".to_string(),
                    severity: FindingSeverity::Error,
                    target: "rollback_sql".to_string(),
                    message: "rollback_sql is empty; rollback roundtrip cannot be verified"
                        .to_string(),
                });
            } else if let Err(e) = conn.execute_batch(rollback_sql) {
                findings.push(CheckFinding {
                    code: "DRY_RUN_ROLLBACK_SQL_FAILED".to_string(),
                    severity: FindingSeverity::Error,
                    target: "rollback_sql".to_string(),
                    message: format!("rollback_sql failed on isolated clone: {e}"),
                });
            } else {
                let post_rb_hash = compute_schema_hash(&introspect_sqlite_conn(&conn)?);
                if post_rb_hash != pre_hash {
                    findings.push(CheckFinding {
                        code: "DRY_RUN_ROLLBACK_HASH_DRIFT".to_string(),
                        severity: FindingSeverity::Error,
                        target: "rollback_sql".to_string(),
                        message: format!(
                            "post-rollback schema_hash '{post_rb_hash}' does not match exact pre-release schema_hash '{pre_hash}'"
                        ),
                    });
                }
            }
        }

        Ok(finish_report(self.name(), started, findings))
    }

    async fn run_postgres(
        &self,
        uri: &str,
        schema: &str,
        forward_sql: &str,
        rollback_sql: &str,
        expected_base_hash: &str,
    ) -> GitResult<CheckReport> {
        let started = Instant::now();
        let mut findings = Vec::new();
        let statements = split_sql_statements(forward_sql);
        if statements
            .iter()
            .any(|s| requires_non_transactional_exec(s))
        {
            findings.push(CheckFinding {
                code: "DRY_RUN_PG_CONCURRENT_SKIPPED".to_string(),
                severity: FindingSeverity::Warning,
                target: "postgres".to_string(),
                message: "forward_sql contains CONCURRENTLY statements which cannot run inside a rolled-back transaction; test against an isolated CoW branch".to_string(),
            });
            return Ok(finish_report(self.name(), started, findings));
        }

        let client = match connect_postgres(uri, "dry-run postgres").await {
            Ok(c) => c,
            Err(e) => {
                findings.push(CheckFinding {
                    code: "DRY_RUN_PG_CONNECT_FAILED".to_string(),
                    severity: FindingSeverity::Error,
                    target: "postgres".to_string(),
                    message: e.to_string(),
                });
                return Ok(finish_report(self.name(), started, findings));
            }
        };

        let pre_hash = compute_schema_hash(&introspect_postgres_client(&client, schema).await?);
        if !expected_base_hash.is_empty() && pre_hash != expected_base_hash {
            findings.push(CheckFinding {
                code: "DRY_RUN_BASE_HASH_MISMATCH".to_string(),
                severity: FindingSeverity::Error,
                target: schema.to_string(),
                message: format!(
                    "target postgres base schema hash '{pre_hash}' does not match release base hash '{expected_base_hash}'"
                ),
            });
        }

        if let Err(e) = client
            .batch_execute("BEGIN; SET LOCAL lock_timeout = '2000ms'; SET LOCAL statement_timeout = '10000ms';")
            .await
        {
            findings.push(CheckFinding {
                code: "DRY_RUN_PG_BEGIN_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: "postgres".to_string(),
                message: format!("failed starting dry-run transaction: {e}"),
            });
            return Ok(finish_report(self.name(), started, findings));
        }

        if let Err(e) = client.batch_execute(forward_sql).await {
            let _ = client.batch_execute("ROLLBACK;").await;
            findings.push(CheckFinding {
                code: "DRY_RUN_FORWARD_SQL_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: "forward_sql".to_string(),
                message: format!("forward_sql failed in postgres dry-run transaction: {e}"),
            });
            return Ok(finish_report(self.name(), started, findings));
        }

        if self.verify_rollback {
            if rollback_sql.trim().is_empty() {
                findings.push(CheckFinding {
                    code: "DRY_RUN_ROLLBACK_MISSING".to_string(),
                    severity: FindingSeverity::Error,
                    target: "rollback_sql".to_string(),
                    message: "rollback_sql is empty; rollback roundtrip cannot be verified"
                        .to_string(),
                });
            } else if let Err(e) = client.batch_execute(rollback_sql).await {
                findings.push(CheckFinding {
                    code: "DRY_RUN_ROLLBACK_SQL_FAILED".to_string(),
                    severity: FindingSeverity::Error,
                    target: "rollback_sql".to_string(),
                    message: format!("rollback_sql failed in postgres dry-run transaction: {e}"),
                });
            } else {
                let post_rb_hash =
                    compute_schema_hash(&introspect_postgres_client(&client, schema).await?);
                if post_rb_hash != pre_hash {
                    findings.push(CheckFinding {
                        code: "DRY_RUN_ROLLBACK_HASH_DRIFT".to_string(),
                        severity: FindingSeverity::Error,
                        target: "rollback_sql".to_string(),
                        message: format!(
                            "post-rollback schema_hash '{post_rb_hash}' does not match pre-release schema_hash '{pre_hash}'"
                        ),
                    });
                }
            }
        }

        let _ = client.batch_execute("ROLLBACK;").await;
        Ok(finish_report(self.name(), started, findings))
    }
}

/// Isolates a single SQLite file (+ `-wal` and `-shm` sidecars if present) into `dst_dir`
/// using OS CoW reflink/clonefile when available and falling back to file copy.
/// Never touches unrelated sibling files in the source file's parent directory.
pub(crate) fn clone_sqlite_file_isolated(src_file: &Path, dst_dir: &Path) -> GitResult<PathBuf> {
    if !src_file.is_file() {
        return Err(GitError::NotFound {
            kind: "sqlite_database",
            id: src_file.display().to_string(),
        });
    }
    let file_name = src_file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            GitError::InvalidConfig(format!(
                "invalid SQLite database filename: {}",
                src_file.display()
            ))
        })?;
    fs::create_dir_all(dst_dir)
        .map_err(|e| GitError::io(format!("create {}", dst_dir.display()), e))?;

    let dst_file = dst_dir.join(file_name);
    cow_copy_single_file(src_file, &dst_file)?;

    // Also copy SQLite WAL/SHM sidecars if present so uncommitted WAL pages are preserved.
    let src_str = src_file.to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar_src = PathBuf::from(format!("{src_str}{suffix}"));
        if sidecar_src.is_file() {
            let sidecar_dst = dst_dir.join(format!("{file_name}{suffix}"));
            cow_copy_single_file(&sidecar_src, &sidecar_dst)?;
        }
    }

    Ok(dst_file)
}

fn cow_copy_single_file(src: &Path, dst: &Path) -> GitResult<()> {
    // Attempt native OS CoW file clone first, then fall back to standard copy.
    #[cfg(target_os = "linux")]
    {
        if matches!(
            bw_cow::storage::reflink::ReflinkBackend.clone_file_native(src, dst),
            Ok(true)
        ) {
            return Ok(());
        }
    }
    #[cfg(target_os = "macos")]
    {
        if matches!(
            bw_cow::storage::apfs::ApfsBackend.clone_file_native(src, dst),
            Ok(true)
        ) {
            return Ok(());
        }
    }
    fs::copy(src, dst)
        .map_err(|e| GitError::io(format!("copy {} -> {}", src.display(), dst.display()), e))?;
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use bw_cow::storage::CowStorageBackend;

fn finish_report(name: &str, started: Instant, findings: Vec<CheckFinding>) -> CheckReport {
    let status = if findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Error)
    {
        CheckStatus::Failed
    } else if findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Warning)
    {
        CheckStatus::Warning
    } else {
        CheckStatus::Passed
    };
    CheckReport {
        check_name: name.to_string(),
        status,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
        findings,
        completed_at: Utc::now(),
    }
}
