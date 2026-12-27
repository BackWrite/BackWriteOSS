// SPDX-License-Identifier: Apache-2.0

//! Embedded query proxy for SQLite (`3.53/3.54/3.55`) and DuckDB (`1.4/1.5/2.0`)
//! enforcing AST guardrails, `ATTACH` blocking, `PRAGMA` allowlists, 7-layer
//! permissions, `SELECT *` expansion, `LIMIT` caps, RLS `WHERE` injection,
//! `INSERT`/`UPDATE` PII encryption, blind-index lookups, `DRY_RUN` rollback,
//! safe schema reflection, and error-message PII scrubbing.

use crate::ast_guard::StatementKind;
use crate::audit::{AuditQueryInput, GatewayTraceEvent, TraceStage};
use crate::auth::SessionContext;
use crate::crypto::{filter_introspection_rows, scrub_error_message, ColumnPolicy};
use crate::error::{GatewayError, GatewayResult};
use crate::policy::{EnforcementOutcome, PolicyEvaluator, TargetEnvironment};
use crate::wire::{elapsed_us, GatewayPipeline, ResultAuditCtx};
use bw_engine::catalog::EngineKind;
use chrono::Utc;
use rusqlite::{types::ValueRef, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// Structured response returned when executing SQL through the embedded gateway proxy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayQueryResult {
    /// Unique trace correlation identifier (`tr-...`).
    pub trace_id: String,
    /// Enforcement outcome (`ALLOW`, `ALLOW_MASKED`, `DRY_RUN`).
    pub outcome: EnforcementOutcome,
    /// Rewrites applied by the AST guardrail engine.
    pub rewrites_applied: Vec<String>,
    /// Visible column names (with `DENY_HIDDEN` columns stripped).
    pub columns: Vec<String>,
    /// Masked/decrypted result rows.
    pub rows: Vec<Vec<Option<String>>>,
    /// Number of affected rows for DML statements (`0` when rolled back by `DRY_RUN`).
    pub rows_affected: u64,
    /// Columns masked, encrypted, or stripped.
    pub columns_masked: Vec<String>,
    /// Whether this query ran inside a rolled-back `DRY_RUN` transaction.
    pub dry_run: bool,
    /// End-to-end execution latency in microseconds.
    pub latency_us: u64,
}

/// Safe view of one foreign-key relationship.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SafeForeignKeyInfo {
    /// Source column on the reflected table.
    pub from_column: String,
    /// Referenced table name.
    pub to_table: String,
    /// Referenced column name.
    pub to_column: String,
}

/// Safe view of one table index.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SafeIndexInfo {
    /// Index name.
    pub name: String,
    /// Whether the index enforces uniqueness.
    pub unique: bool,
    /// Indexed column names in index order.
    pub columns: Vec<String>,
    /// SQLite index origin (`c`, `u`, or `pk`).
    pub origin: String,
}

/// Safe schema reflection entry returned by `schema_reflect_safe` (hiding `DENY_HIDDEN` columns).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeTableSchema {
    /// Table name.
    pub table: String,
    /// Visible columns with their declared type and effective [`ColumnPolicy`].
    pub columns: Vec<SafeColumnInfo>,
    /// Registered indexes reported by SQLite.
    #[serde(default)]
    pub indexes: Vec<SafeIndexInfo>,
    /// Foreign-key relationships reported by SQLite.
    #[serde(default)]
    pub foreign_keys: Vec<SafeForeignKeyInfo>,
    /// Row count on the reflected branch database.
    #[serde(default)]
    pub row_count: u64,
}

/// Safe column metadata entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeColumnInfo {
    /// Column name.
    pub name: String,
    /// SQLite/SQL column type string.
    pub data_type: String,
    /// Effective Layer 4 PII policy for this session.
    pub policy: ColumnPolicy,
    /// Whether this column is part of the primary key.
    #[serde(default)]
    pub primary_key: bool,
    /// Whether the column is declared NOT NULL.
    #[serde(default)]
    pub not_null: bool,
    /// Declared default expression, when present.
    #[serde(default)]
    pub default_value: Option<String>,
    /// Whether a single-column unique index covers this column.
    #[serde(default)]
    pub unique: bool,
}

/// Executes a SQL query against a local SQLite branch file (`main.sqlite`) through
/// the complete `bw-gateway` pipeline (Parse -> Policy -> Rewrite -> Execute -> Mask -> Audit).
///
/// # Errors
/// Returns [`GatewayError`] on guardrail rejection, policy denial, rate limit, or SQLite error
/// (with all SQLite error messages scrubbed of any leaked PII).
pub fn execute_sqlite_through_gateway(
    pipeline: &GatewayPipeline,
    db_path: &Path,
    session: &SessionContext,
    branch_id: &str,
    environment: TargetEnvironment,
    raw_sql: &str,
) -> GatewayResult<GatewayQueryResult> {
    if raw_sql
        .to_ascii_lowercase()
        .contains("pragma")
        && raw_sql.to_ascii_lowercase().contains("busy_timeout")
    {
        return Err(GatewayError::SqlGuardrailRejected(
            "PRAGMA busy_timeout overrides are blocked by Backwrite timeout policy".to_string(),
        ));
    }

    let conn = Connection::open(db_path)
        .map_err(|e| GatewayError::storage(format!("open {}", db_path.display()), e))?;
    let _ = conn.busy_timeout(std::time::Duration::from_millis(
        pipeline.config.guardrails.lock_timeout_ms.max(100),
    ));
    let schema_map = introspect_sqlite_table_columns(&conn)?;

    let prep = pipeline.prepare_sql(
        session,
        branch_id,
        EngineKind::Sqlite,
        environment,
        raw_sql,
        &schema_map,
    )?;

    // Install wall-clock interrupt watchdog (`sqlite3_interrupt` via `InterruptHandle`) so runaway
    // Cartesian joins or infinite recursive CTEs abort deterministically at `statement_timeout_ms`
    // with zero per-opcode overhead on fast queries.
    let _timeout_guard = if pipeline.config.guardrails.statement_timeout_ms > 0 {
        let handle = conn.get_interrupt_handle();
        let timeout = std::time::Duration::from_millis(pipeline.config.guardrails.statement_timeout_ms);
        let state = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let bg_state = std::sync::Arc::clone(&state);
        let thread = std::thread::spawn(move || {
            let (lock, cvar) = &*bg_state;
            let done = lock.lock().unwrap_or_else(|e| e.into_inner());
            let (done, _) = cvar
                .wait_timeout_while(done, timeout, |finished| !*finished)
                .unwrap_or_else(|e| e.into_inner());
            if !*done {
                handle.interrupt();
            }
        });
        Some(SqliteInterruptGuard {
            state,
            thread: Some(thread),
        })
    } else {
        None
    };

    let is_dry_run = prep.decision.outcome == EnforcementOutcome::DryRun;
    // Strip the outer `BEGIN; ...; ROLLBACK;` when executing via rusqlite transaction API
    // so we can capture `changes()` cleanly before rolling back.
    let exec_sql = if is_dry_run {
        prep.rewritten
            .sql
            .strip_prefix("BEGIN; ")
            .and_then(|s| s.strip_suffix("; ROLLBACK;"))
            .unwrap_or(&prep.rewritten.sql)
            .to_string()
    } else {
        prep.rewritten.sql.clone()
    };

    pipeline.audit.emit_trace(GatewayTraceEvent {
        trace_id: prep.trace_id.clone(),
        stage: TraceStage::Execute,
        agent_id: session.agent_id.clone(),
        branch_id: branch_id.to_string(),
        engine: EngineKind::Sqlite,
        outcome: prep.decision.outcome,
        detail: format!(
            "executing {:?} on sqlite (dry_run={is_dry_run})",
            prep.parsed.kind
        ),
        latency_us: elapsed_us(prep.started),
        timestamp: Utc::now(),
    });

    if matches!(
        prep.parsed.kind,
        StatementKind::Select
            | StatementKind::Explain
            | StatementKind::Pragma
            | StatementKind::Show
    ) {
        let mut stmt = conn
            .prepare(&exec_sql)
            .map_err(|e| GatewayError::WireProtocol {
                protocol: "sqlite",
                detail: scrub_error_message(&e.to_string()),
            })?;
        let col_names: Vec<String> = stmt
            .column_names()
            .iter()
            .map(|c| (*c).to_string())
            .collect();
        let col_count = col_names.len();

        let mut raw_rows: Vec<Vec<Option<String>>> = Vec::new();
        let mut rows = stmt.query([]).map_err(|e| GatewayError::WireProtocol {
            protocol: "sqlite",
            detail: scrub_error_message(&e.to_string()),
        })?;
        while let Some(r) = rows.next().map_err(|e| GatewayError::WireProtocol {
            protocol: "sqlite",
            detail: scrub_error_message(&e.to_string()),
        })? {
            let mut vals = Vec::with_capacity(col_count);
            for i in 0..col_count {
                let s = match r.get_ref(i).unwrap_or(ValueRef::Null) {
                    ValueRef::Null => None,
                    ValueRef::Integer(v) => Some(v.to_string()),
                    ValueRef::Real(v) => Some(v.to_string()),
                    ValueRef::Text(b) => Some(String::from_utf8_lossy(b).into_owned()),
                    ValueRef::Blob(b) => Some(format!("0x{}", hex::encode(b))),
                };
                vals.push(s);
            }
            raw_rows.push(vals);
        }

        // Filter DENY_HIDDEN rows out of `PRAGMA table_info(...)` introspection queries.
        if prep.parsed.is_introspection && prep.parsed.kind == StatementKind::Pragma {
            let hidden = prep.rules.hidden_columns();
            let tbl_hint = extract_pragma_table_name(&prep.parsed.normalized_sql);
            let as_strings: Vec<Vec<String>> = raw_rows
                .into_iter()
                .map(|r| r.into_iter().map(|c| c.unwrap_or_default()).collect())
                .collect();
            let filtered = filter_introspection_rows(as_strings, tbl_hint.as_deref(), 1, &hidden);
            raw_rows = filtered
                .into_iter()
                .map(|r| r.into_iter().map(Some).collect())
                .collect();
        }

        let transformed = pipeline.transform_and_audit_result(
            &ResultAuditCtx {
                prep: &prep,
                session,
                branch_id,
                engine: EngineKind::Sqlite,
                raw_sql,
            },
            col_names,
            raw_rows,
        )?;

        return Ok(GatewayQueryResult {
            trace_id: prep.trace_id,
            outcome: prep.decision.outcome,
            rewrites_applied: prep.rewritten.rewrites_applied,
            columns: transformed.columns,
            rows: transformed.rows,
            rows_affected: 0,
            columns_masked: transformed.columns_masked,
            dry_run: is_dry_run,
            latency_us: elapsed_us(prep.started),
        });
    }

    // Write / DDL execution (with real BEGIN ... ROLLBACK when `dry_run` is active).
    let rows_affected = if is_dry_run {
        conn.execute_batch("BEGIN")
            .map_err(|e| GatewayError::storage("begin dry_run tx", e))?;
        let res = conn.execute(&exec_sql, []);
        let _ = conn.execute_batch("ROLLBACK");
        match res {
            Ok(n) => u64::try_from(n).unwrap_or(0),
            Err(e) => {
                return Err(GatewayError::WireProtocol {
                    protocol: "sqlite",
                    detail: scrub_error_message(&e.to_string()),
                });
            }
        }
    } else {
        let n = conn
            .execute(&exec_sql, [])
            .map_err(|e| GatewayError::WireProtocol {
                protocol: "sqlite",
                detail: scrub_error_message(&e.to_string()),
            })?;
        u64::try_from(n).unwrap_or(0)
    };

    let lat = elapsed_us(prep.started);
    pipeline.audit.record_query(&AuditQueryInput {
        trace_id: &prep.trace_id,
        agent_id: &session.agent_id,
        role: session.role,
        branch_id,
        engine: EngineKind::Sqlite,
        raw_sql,
        tables_touched: &prep.parsed.tables,
        columns_masked: &[],
        rows_returned: rows_affected,
        outcome: prep.decision.outcome,
        latency_us: lat,
    })?;
    pipeline.audit.emit_trace(GatewayTraceEvent {
        trace_id: prep.trace_id.clone(),
        stage: TraceStage::Respond,
        agent_id: session.agent_id.clone(),
        branch_id: branch_id.to_string(),
        engine: EngineKind::Sqlite,
        outcome: prep.decision.outcome,
        detail: format!("dml rows_affected={rows_affected} dry_run={is_dry_run}"),
        latency_us: lat,
        timestamp: Utc::now(),
    });

    Ok(GatewayQueryResult {
        trace_id: prep.trace_id,
        outcome: prep.decision.outcome,
        rewrites_applied: prep.rewritten.rewrites_applied,
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected,
        columns_masked: Vec::new(),
        dry_run: is_dry_run,
        latency_us: lat,
    })
}

/// Reflects SQLite schema metadata cleanly while stripping all `DENY_HIDDEN` columns
/// for `session` (`schema_reflect_safe` MCP tool).
///
/// # Errors
/// Returns [`GatewayError::Storage`] if opening or inspecting SQLite fails.
pub fn reflect_sqlite_schema_safe(
    pipeline: &GatewayPipeline,
    db_path: &Path,
    session: &SessionContext,
) -> GatewayResult<Vec<SafeTableSchema>> {
    let conn = Connection::open(db_path)
        .map_err(|e| GatewayError::storage(format!("open {}", db_path.display()), e))?;
    let rules = pipeline
        .policy
        .resolve_ruleset(&session.agent_id, session.role);

    let mut tbl_stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .map_err(|e| GatewayError::storage("list sqlite tables", e))?;
    let table_names: Vec<String> = tbl_stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| GatewayError::storage("query sqlite tables", e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| GatewayError::storage("decode sqlite table name", e))?;

    let quote_ident = |value: &str| value.replace('"', "\"\"");
    let mut out = Vec::new();
    for table in table_names {
        let q = format!("PRAGMA table_info(\"{}\")", quote_ident(&table));
        let mut col_stmt = conn
            .prepare(&q)
            .map_err(|e| GatewayError::storage(format!("pragma table_info({table})"), e))?;
        let cols_iter = col_stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)? != 0,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, i64>(5)? != 0,
                ))
            })
            .map_err(|e| GatewayError::storage(format!("read columns of {table}"), e))?;
        let mut raw_columns = Vec::new();
        for item in cols_iter {
            let entry =
                item.map_err(|e| GatewayError::storage(format!("decode column of {table}"), e))?;
            raw_columns.push(entry);
        }

        let mut indexes = Vec::new();
        let index_list_q = format!("PRAGMA index_list(\"{}\")", quote_ident(&table));
        if let Ok(mut index_stmt) = conn.prepare(&index_list_q) {
            let index_rows = index_stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? != 0,
                        r.get::<_, String>(3).unwrap_or_else(|_| "c".to_string()),
                    ))
                })
                .map_err(|e| GatewayError::storage(format!("read indexes of {table}"), e))?;
            for row in index_rows {
                let (name, unique, origin) =
                    row.map_err(|e| GatewayError::storage(format!("decode index of {table}"), e))?;
                let info_q = format!("PRAGMA index_info(\"{}\")", quote_ident(&name));
                let mut columns = Vec::new();
                if let Ok(mut info_stmt) = conn.prepare(&info_q) {
                    if let Ok(info_rows) =
                        info_stmt.query_map([], |r| r.get::<_, Option<String>>(2))
                    {
                        for column in info_rows.flatten().flatten() {
                            columns.push(column);
                        }
                    }
                }
                if !columns.is_empty() {
                    indexes.push(SafeIndexInfo {
                        name,
                        unique,
                        columns,
                        origin,
                    });
                }
            }
        }

        let mut foreign_keys = Vec::new();
        let fk_q = format!("PRAGMA foreign_key_list(\"{}\")", quote_ident(&table));
        if let Ok(mut fk_stmt) = conn.prepare(&fk_q) {
            if let Ok(fk_rows) = fk_stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            }) {
                for row in fk_rows.flatten() {
                    let (to_table, from_column, to_column) = row;
                    foreign_keys.push(SafeForeignKeyInfo {
                        from_column,
                        to_table,
                        to_column: to_column.unwrap_or_else(|| "id".to_string()),
                    });
                }
            }
        }

        let mut visible = Vec::new();
        for (name, data_type, not_null, default_value, primary_key) in raw_columns {
            let pol = rules.column_policy(Some(&table), &name);
            if pol == ColumnPolicy::DenyHidden {
                continue;
            }
            let unique = indexes
                .iter()
                .any(|index| index.unique && index.columns.len() == 1 && index.columns[0] == name);
            visible.push(SafeColumnInfo {
                name,
                data_type,
                policy: pol,
                primary_key,
                not_null,
                default_value,
                unique,
            });
        }
        let count_q = format!("SELECT COUNT(*) FROM \"{}\"", quote_ident(&table));
        let row_count = conn
            .query_row(&count_q, [], |r| r.get::<_, i64>(0))
            .unwrap_or(0)
            .max(0) as u64;
        out.push(SafeTableSchema {
            table,
            columns: visible,
            indexes,
            foreign_keys,
            row_count,
        });
    }
    Ok(out)
}

fn introspect_sqlite_table_columns(
    conn: &Connection,
) -> GatewayResult<HashMap<String, Vec<String>>> {
    let mut map = HashMap::new();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        .map_err(|e| GatewayError::storage("introspect tables", e))?;
    let tables: Vec<String> = stmt
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| GatewayError::storage("query tables", e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| GatewayError::storage("decode introspect table name", e))?;

    for tbl in tables {
        let q = format!("PRAGMA table_info(\"{}\")", tbl.replace('"', "\"\""));
        let mut cstmt = conn
            .prepare(&q)
            .map_err(|e| GatewayError::storage(format!("prepare table_info({tbl})"), e))?;
        let cols: Vec<String> = cstmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| GatewayError::storage(format!("query table_info({tbl})"), e))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| GatewayError::storage(format!("decode table_info({tbl})"), e))?;
        map.insert(tbl.to_ascii_lowercase(), cols);
    }
    Ok(map)
}

pub fn extract_pragma_table_name(sql: &str) -> Option<String> {
    let open = sql.find('(')?;
    let close = sql[open + 1..].find(')')?;
    let inner = sql[open + 1..open + 1 + close]
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner.to_string())
    }
}

/// Executes a SQL query against a local DuckDB branch file (`main.duckdb`) through
/// the complete `bw-gateway` pipeline (`Parse -> Policy -> Rewrite -> Execute -> Mask -> Audit`)
/// using the cached `duckdb` CLI in JSON output mode.
///
/// # Errors
/// Returns [`GatewayError`] on guardrail rejection, policy denial, missing DuckDB binary,
/// or query failure (with all error messages scrubbed of PII).
#[allow(clippy::too_many_arguments)]
pub fn execute_duckdb_through_gateway(
    pipeline: &GatewayPipeline,
    bw_home: &Path,
    db_path: &Path,
    session: &SessionContext,
    branch_id: &str,
    environment: TargetEnvironment,
    duckdb_version: &str,
    raw_sql: &str,
) -> GatewayResult<GatewayQueryResult> {
    let schema_map = pipeline.get_branch_schema(branch_id);
    let prep = pipeline.prepare_sql(
        session,
        branch_id,
        EngineKind::Duckdb,
        environment,
        raw_sql,
        &schema_map,
    )?;

    let duck_bin = find_cached_duckdb_cli(bw_home, duckdb_version).ok_or_else(|| {
        GatewayError::WireProtocol {
            protocol: "duckdb",
            detail: format!(
                "no cached `duckdb` {duckdb_version} CLI binary installed under ~/.backwrite/engines/duckdb/"
            ),
        }
    })?;

    let is_dry_run = prep.decision.outcome == EnforcementOutcome::DryRun;
    let out = std::process::Command::new(&duck_bin)
        .arg(db_path)
        .arg("-json")
        .arg("-c")
        .arg(&prep.rewritten.sql)
        .output()
        .map_err(|e| GatewayError::io("execute duckdb cli", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(GatewayError::WireProtocol {
            protocol: "duckdb",
            detail: scrub_error_message(stderr.trim()),
        });
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut columns: Vec<String> = Vec::new();
    let mut raw_rows: Vec<Vec<Option<String>>> = Vec::new();
    if let Ok(arr) =
        serde_json::from_str::<Vec<serde_json::Map<String, serde_json::Value>>>(stdout.trim())
    {
        if let Some(first) = arr.first() {
            columns = first.keys().cloned().collect();
        }
        for obj in arr {
            let mut row = Vec::with_capacity(columns.len());
            for c in &columns {
                let cell = match obj.get(c) {
                    None | Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(s)) => Some(s.clone()),
                    Some(other) => Some(other.to_string()),
                };
                row.push(cell);
            }
            raw_rows.push(row);
        }
    }

    let transformed = pipeline.transform_and_audit_result(
        &ResultAuditCtx {
            prep: &prep,
            session,
            branch_id,
            engine: EngineKind::Duckdb,
            raw_sql,
        },
        columns,
        raw_rows,
    )?;

    Ok(GatewayQueryResult {
        trace_id: prep.trace_id,
        outcome: prep.decision.outcome,
        rewrites_applied: prep.rewritten.rewrites_applied,
        columns: transformed.columns,
        rows: transformed.rows,
        rows_affected: 0,
        columns_masked: transformed.columns_masked,
        dry_run: is_dry_run,
        latency_us: elapsed_us(prep.started),
    })
}

fn find_cached_duckdb_cli(bw_home: &Path, version: &str) -> Option<std::path::PathBuf> {
    if version.is_empty()
        || version.contains('/')
        || version.contains('\\')
        || version.contains("..")
    {
        return None;
    }
    let candidate = bw_home
        .join("engines")
        .join("duckdb")
        .join(version)
        .join("bin")
        .join("duckdb");
    candidate.is_file().then_some(candidate)
}

struct SqliteInterruptGuard {
    state: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for SqliteInterruptGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut done) = lock.lock() {
            *done = true;
            cvar.notify_one();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}
