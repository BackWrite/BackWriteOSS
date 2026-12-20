// SPDX-License-Identifier: Apache-2.0

//! Check 4 — Shadow Query Regression Check (`checks/shadow.rs`).
//!
//! Supports both isolated SQLite file clones (never cloning unrelated sibling files in `/tmp`)
//! and live PostgreSQL transactional shadow replay (`BEGIN ... ROLLBACK`). Captures baseline
//! query plans (`EXPLAIN QUERY PLAN` / `EXPLAIN (FORMAT JSON)`), applies `forward_sql`,
//! replays every single-statement query shape (rejecting multi-statement smuggling), and
//! catches broken queries or severe index-to-table-scan regressions.

use crate::capture::split_sql_statements;
use crate::checks::dry_run::clone_sqlite_file_isolated;
use crate::error::{GitError, GitResult};
use crate::pg_conn::connect_postgres;
use crate::traits::{CheckFinding, CheckReport, CheckStatus, FindingSeverity, ReleaseCheck};
use async_trait::async_trait;
use chrono::Utc;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Recorded production read/write query shape replayed during Check 4.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowQueryShape {
    /// Human-readable query identifier (e.g., `"get_active_user_by_email"`).
    pub name: String,
    /// Single parameter-safe SQL statement to test on the migrated clone.
    pub sql: String,
}

/// Target database backend for [`ShadowQueryCheck`].
#[derive(Debug, Clone)]
pub enum ShadowTarget {
    /// Isolated copy of a single SQLite database file.
    SqliteFile(PathBuf),
    /// Live PostgreSQL server replayed inside an automatically rolled-back transaction.
    Postgres(String),
}

/// Automated Check 4: replays recorded production query shapes and catches plan regressions.
#[derive(Debug, Clone)]
pub struct ShadowQueryCheck {
    /// Target database backend.
    pub target: ShadowTarget,
    /// Recorded production query shapes to replay.
    pub queries: Vec<ShadowQueryShape>,
}

impl ShadowQueryCheck {
    /// Creates a shadow check isolating a single SQLite file with `queries`.
    pub fn for_sqlite_file(db_path: &Path, queries: Vec<ShadowQueryShape>) -> Self {
        Self {
            target: ShadowTarget::SqliteFile(db_path.to_path_buf()),
            queries,
        }
    }

    /// Creates a live transactional PostgreSQL shadow query check (always rolled back).
    pub fn for_postgres(uri: impl Into<String>, queries: Vec<ShadowQueryShape>) -> Self {
        Self {
            target: ShadowTarget::Postgres(uri.into()),
            queries,
        }
    }
}

#[async_trait]
impl ReleaseCheck for ShadowQueryCheck {
    fn name(&self) -> &'static str {
        "shadow_query"
    }

    async fn run(
        &self,
        forward_sql: &str,
        _rollback_sql: &str,
        _base_schema_hash: &str,
    ) -> GitResult<CheckReport> {
        if self.queries.is_empty() {
            return Ok(CheckReport {
                check_name: self.name().to_string(),
                status: CheckStatus::Skipped,
                duration_ms: 0,
                findings: vec![CheckFinding {
                    code: "SHADOW_NO_RECORDED_QUERIES".to_string(),
                    severity: FindingSeverity::Info,
                    target: "shadow_query".to_string(),
                    message: "no shadow query shapes configured; skipped".to_string(),
                }],
                completed_at: Utc::now(),
            });
        }

        match &self.target {
            ShadowTarget::Postgres(uri) => self.run_postgres(uri, forward_sql).await,
            ShadowTarget::SqliteFile(_) => {
                let me = self.clone();
                let fwd = forward_sql.to_string();
                tokio::task::spawn_blocking(move || me.run_sqlite_sync(&fwd))
                    .await
                    .map_err(|e| GitError::InvalidConfig(format!("shadow join failed: {e}")))?
            }
        }
    }
}

impl ShadowQueryCheck {
    fn run_sqlite_sync(&self, forward_sql: &str) -> GitResult<CheckReport> {
        let started = Instant::now();
        let mut findings = Vec::new();
        let tmp = tempfile::tempdir().map_err(|e| GitError::io("create shadow clone dir", e))?;

        let ShadowTarget::SqliteFile(ref src_file) = self.target else {
            return Err(GitError::InvalidConfig(
                "run_sqlite_sync called for non-SQLite target".to_string(),
            ));
        };

        let clone_db = match clone_sqlite_file_isolated(src_file, tmp.path()) {
            Ok(p) => p,
            Err(e) => {
                findings.push(CheckFinding {
                    code: "SHADOW_CLONE_FAILED".to_string(),
                    severity: FindingSeverity::Error,
                    target: src_file.display().to_string(),
                    message: format!("failed isolating target SQLite file for shadow replay: {e}"),
                });
                return Ok(build_shadow_report(self.name(), started, findings));
            }
        };

        let conn = Connection::open(&clone_db)
            .map_err(|e| GitError::storage("open shadow clone db", e))?;
        let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");

        // Validate every query shape is strictly a single statement (blocks savepoint breakout smuggling).
        let mut valid_queries = Vec::with_capacity(self.queries.len());
        for q in &self.queries {
            let stmts = split_sql_statements(&q.sql);
            if stmts.len() != 1 {
                findings.push(CheckFinding {
                    code: "SHADOW_MULTI_STATEMENT_REJECTED".to_string(),
                    severity: FindingSeverity::Error,
                    target: q.name.clone(),
                    message: format!(
                        "shadow query '{}' must contain exactly 1 SQL statement (found {})",
                        q.name,
                        stmts.len()
                    ),
                });
                continue;
            }
            valid_queries.push((q.name.clone(), stmts[0].clone()));
        }

        // 1. Capture baseline EXPLAIN QUERY PLAN scan behavior before migration.
        let mut baseline_indexed: Vec<(String, String, bool)> =
            Vec::with_capacity(valid_queries.len());
        for (name, stmt_sql) in valid_queries {
            let plan = explain_sqlite_plan(&conn, &stmt_sql).unwrap_or_default();
            let used_search = plan.to_ascii_uppercase().contains("SEARCH ");
            baseline_indexed.push((name, stmt_sql, used_search));
        }

        // 2. Apply forward_sql on the isolated clone.
        if let Err(e) = conn.execute_batch(forward_sql) {
            findings.push(CheckFinding {
                code: "SHADOW_MIGRATION_APPLY_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: "forward_sql".to_string(),
                message: format!("forward_sql failed on shadow clone: {e}"),
            });
            return Ok(build_shadow_report(self.name(), started, findings));
        }

        // 3. Replay every single-statement query shape & inspect EXPLAIN QUERY PLAN regressions.
        for (name, stmt_sql, was_indexed) in baseline_indexed {
            let upper_start = stmt_sql.trim_start().to_ascii_uppercase();
            let is_read = upper_start.starts_with("SELECT ") || upper_start.starts_with("WITH ");

            let exec_res = if is_read {
                conn.prepare(&stmt_sql).and_then(|mut stmt| {
                    let mut rows = stmt.query([])?;
                    let _ = rows.next()?;
                    Ok(())
                })
            } else {
                conn.execute_batch(&format!(
                    "SAVEPOINT bw_shadow_q; {stmt_sql}; ROLLBACK TO bw_shadow_q; RELEASE bw_shadow_q;"
                ))
            };

            if let Err(e) = exec_res {
                findings.push(CheckFinding {
                    code: "SHADOW_QUERY_BROKEN".to_string(),
                    severity: FindingSeverity::Error,
                    target: name.clone(),
                    message: format!("recorded query '{name}' broke after migration: {e}"),
                });
                continue;
            }

            if was_indexed {
                if let Ok(post_plan) = explain_sqlite_plan(&conn, &stmt_sql) {
                    let upper = post_plan.to_ascii_uppercase();
                    if upper.contains("SCAN ") && !upper.contains("SEARCH ") {
                        findings.push(CheckFinding {
                            code: "SHADOW_EXPLAIN_REGRESSION".to_string(),
                            severity: FindingSeverity::Error,
                            target: name.clone(),
                            message: format!(
                                "query '{name}' regressed from indexed SEARCH to full-table SCAN after migration ({post_plan})"
                            ),
                        });
                    }
                }
            }
        }

        Ok(build_shadow_report(self.name(), started, findings))
    }

    async fn run_postgres(&self, uri: &str, forward_sql: &str) -> GitResult<CheckReport> {
        let started = Instant::now();
        let mut findings = Vec::new();
        let client = match connect_postgres(uri, "shadow-query postgres").await {
            Ok(c) => c,
            Err(e) => {
                findings.push(CheckFinding {
                    code: "SHADOW_PG_CONNECT_FAILED".to_string(),
                    severity: FindingSeverity::Error,
                    target: "postgres".to_string(),
                    message: e.to_string(),
                });
                return Ok(build_shadow_report(self.name(), started, findings));
            }
        };

        let mut baseline = Vec::new();
        for q in &self.queries {
            let stmts = split_sql_statements(&q.sql);
            if stmts.len() != 1 {
                findings.push(CheckFinding {
                    code: "SHADOW_MULTI_STATEMENT_REJECTED".to_string(),
                    severity: FindingSeverity::Error,
                    target: q.name.clone(),
                    message: format!(
                        "shadow query '{}' must contain exactly 1 SQL statement (found {})",
                        q.name,
                        stmts.len()
                    ),
                });
                continue;
            }
            let stmt_sql = stmts[0].clone();
            let pre_plan = explain_postgres_plan(&client, &stmt_sql)
                .await
                .unwrap_or_default();
            let used_index = pre_plan.contains("Index Scan")
                || pre_plan.contains("Index Only Scan")
                || pre_plan.contains("Bitmap Index Scan");
            baseline.push((q.name.clone(), stmt_sql, used_index));
        }

        if let Err(e) = client
            .batch_execute("BEGIN; SET LOCAL lock_timeout = '2000ms'; SET LOCAL statement_timeout = '10000ms';")
            .await
        {
            findings.push(CheckFinding {
                code: "SHADOW_PG_BEGIN_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: "postgres".to_string(),
                message: format!("failed starting shadow transaction: {e}"),
            });
            return Ok(build_shadow_report(self.name(), started, findings));
        }

        if let Err(e) = client.batch_execute(forward_sql).await {
            let _ = client.batch_execute("ROLLBACK;").await;
            findings.push(CheckFinding {
                code: "SHADOW_MIGRATION_APPLY_FAILED".to_string(),
                severity: FindingSeverity::Error,
                target: "forward_sql".to_string(),
                message: format!("forward_sql failed in postgres shadow transaction: {e}"),
            });
            return Ok(build_shadow_report(self.name(), started, findings));
        }

        for (name, stmt_sql, was_indexed) in baseline {
            let exec_res = client
                .batch_execute(&format!(
                    "SAVEPOINT bw_shadow_q; {stmt_sql}; ROLLBACK TO SAVEPOINT bw_shadow_q; RELEASE SAVEPOINT bw_shadow_q;"
                ))
                .await;
            if let Err(e) = exec_res {
                let _ = client
                    .batch_execute(
                        "ROLLBACK TO SAVEPOINT bw_shadow_q; RELEASE SAVEPOINT bw_shadow_q;",
                    )
                    .await;
                findings.push(CheckFinding {
                    code: "SHADOW_QUERY_BROKEN".to_string(),
                    severity: FindingSeverity::Error,
                    target: name.clone(),
                    message: format!("recorded query '{name}' broke after migration: {e}"),
                });
                continue;
            }

            if was_indexed {
                if let Ok(post_plan) = explain_postgres_plan(&client, &stmt_sql).await {
                    let has_index = post_plan.contains("Index Scan")
                        || post_plan.contains("Index Only Scan")
                        || post_plan.contains("Bitmap Index Scan");
                    if post_plan.contains("Seq Scan") && !has_index {
                        findings.push(CheckFinding {
                            code: "SHADOW_EXPLAIN_REGRESSION".to_string(),
                            severity: FindingSeverity::Error,
                            target: name.clone(),
                            message: format!(
                                "query '{name}' regressed from Index Scan to Seq Scan after migration"
                            ),
                        });
                    }
                }
            }
        }

        let _ = client.batch_execute("ROLLBACK;").await;
        Ok(build_shadow_report(self.name(), started, findings))
    }
}

fn explain_sqlite_plan(conn: &Connection, sql: &str) -> rusqlite::Result<String> {
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))?;
    let iter = stmt.query_map([], |r| r.get::<_, String>(3))?;
    let mut parts = Vec::new();
    for item in iter {
        parts.push(item?);
    }
    Ok(parts.join(" | "))
}

async fn explain_postgres_plan(
    client: &tokio_postgres::Client,
    sql: &str,
) -> Result<String, String> {
    let rows = client
        .query(&format!("EXPLAIN (FORMAT JSON) {sql}"), &[])
        .await
        .map_err(|e| e.to_string())?;
    let mut parts = Vec::new();
    for row in rows {
        if let Ok(val) = row.try_get::<_, String>(0) {
            parts.push(val);
        }
    }
    Ok(parts.join("\n"))
}

fn build_shadow_report(name: &str, started: Instant, findings: Vec<CheckFinding>) -> CheckReport {
    let status = if findings
        .iter()
        .any(|f| f.severity == FindingSeverity::Error)
    {
        CheckStatus::Failed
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
