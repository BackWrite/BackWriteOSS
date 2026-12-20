// SPDX-License-Identifier: Apache-2.0

//! Shadow Query Replayer executing read-only captured workloads against a target branch
//! database to verify latency (`p50`/`p95`), error rate, and row-count stability before promotion.

use crate::error::{HarnessError, HarnessResult};
use bw_gateway::{parse_and_guard_sql, SqlDialect, StatementKind};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Instant;

/// Single query replay result within a shadow workload run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowQueryOutcome {
    /// Original SQL query string.
    pub sql: String,
    /// `true` if query executed cleanly without error.
    pub ok: bool,
    /// Number of rows returned.
    pub row_count: usize,
    /// Wall-clock duration in microseconds.
    pub duration_us: u64,
    /// Error message (if `ok == false`).
    pub error: Option<String>,
}

/// Summary report returned by [`replay_sqlite_shadow_workload`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowReplayReport {
    /// Total queries evaluated.
    pub total_queries: usize,
    /// Queries succeeding cleanly.
    pub passed: usize,
    /// Queries failing or rejected by read-only guardrails.
    pub failed: usize,
    /// Median latency in microseconds.
    pub p50_us: u64,
    /// 95th-percentile latency in microseconds.
    pub p95_us: u64,
    /// Per-query detailed outcomes.
    pub outcomes: Vec<ShadowQueryOutcome>,
}

/// Replays a list of read-only SQL queries against a SQLite branch database opened in
/// `SQLITE_OPEN_READ_ONLY` mode, refusing any mutating/DDL statements via `bw-gateway`'s AST parser.
///
/// # Errors
/// Returns [`HarnessError::InvalidInput`] if `queries` is empty, or [`HarnessError::Storage`]
/// if the target SQLite file cannot be opened.
pub fn replay_sqlite_shadow_workload(
    db_path: &Path,
    queries: &[String],
) -> HarnessResult<ShadowReplayReport> {
    if queries.is_empty() {
        return Err(HarnessError::InvalidInput(
            "shadow replay requires at least one SQL query".into(),
        ));
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;

    let mut outcomes = Vec::with_capacity(queries.len());
    let mut durations = Vec::with_capacity(queries.len());
    let mut passed = 0usize;
    let mut failed = 0usize;

    for sql in queries {
        let start = Instant::now();
        let parsed = match parse_and_guard_sql(sql, SqlDialect::Sqlite, false) {
            Ok(p) => p,
            Err(err) => {
                failed += 1;
                let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                durations.push(us);
                outcomes.push(ShadowQueryOutcome {
                    sql: sql.clone(),
                    ok: false,
                    row_count: 0,
                    duration_us: us,
                    error: Some(format!("AST guardrail rejected query: {err}")),
                });
                continue;
            }
        };
        if !matches!(
            parsed.kind,
            StatementKind::Select | StatementKind::Explain | StatementKind::Show
        ) {
            failed += 1;
            let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
            durations.push(us);
            outcomes.push(ShadowQueryOutcome {
                sql: sql.clone(),
                ok: false,
                row_count: 0,
                duration_us: us,
                error: Some("shadow replay permits read-only queries only".into()),
            });
            continue;
        }
        match run_readonly_count(&conn, sql) {
            Ok(row_count) => {
                passed += 1;
                let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                durations.push(us);
                outcomes.push(ShadowQueryOutcome {
                    sql: sql.clone(),
                    ok: true,
                    row_count,
                    duration_us: us,
                    error: None,
                });
            }
            Err(err) => {
                failed += 1;
                let us = u64::try_from(start.elapsed().as_micros()).unwrap_or(0);
                durations.push(us);
                outcomes.push(ShadowQueryOutcome {
                    sql: sql.clone(),
                    ok: false,
                    row_count: 0,
                    duration_us: us,
                    error: Some(err.to_string()),
                });
            }
        }
    }

    durations.sort_unstable();
    let p50_us = percentile(&durations, 50);
    let p95_us = percentile(&durations, 95);
    Ok(ShadowReplayReport {
        total_queries: queries.len(),
        passed,
        failed,
        p50_us,
        p95_us,
        outcomes,
    })
}

fn run_readonly_count(conn: &Connection, sql: &str) -> Result<usize, rusqlite::Error> {
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    let mut count = 0usize;
    while rows.next()?.is_some() {
        count += 1;
    }
    Ok(count)
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}
