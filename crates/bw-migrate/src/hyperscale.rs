// SPDX-License-Identifier: Apache-2.0

//! Phase 9 — AST-Backed Hyperscale & Trillion-Row / Petabyte-Scale Architecture (`9.1`–`9.6`).
//!
//! - **9.1 Massive Schema Scaling:** Top-K progressive schema discovery, shard/partition
//!   name folding (`events_2026_01..12`, `tenant_0001..5000`), and 1–2 hop FK graph retrieval.
//! - **9.2 Trillion-Row Wire Guards (AST-backed):** Extracts real table references, `WHERE`
//!   column identifiers, `OFFSET` literals, and `COUNT(*)`/`DISTINCT` projections via
//!   `sqlparser` so comments and string literals can never bypass partition/shard key checks.
//! - **9.3 Sharded & Distributed Routing:** `EXPLAIN` partition-pruning verification,
//!   cross-shard fan-out guard, and hot-OLTP vs. cold-lakehouse routing.
//! - **9.4 Petabyte Thin Branching:** Safe PostgreSQL 18 `pg_restore_relation_stats` injection.
//! - **9.5 High-Volume Migrations:** AST-backed `>10 GB` / `>10M rows` metadata-only DDL guard,
//!   WAL/`0o600` replication-lag-aware adaptive backfill controller, and lock-free partition lifecycle SQL.
//! - **9.6 Bulk Export Offloading:** Redirects large LLM/MCP exports to S3/GCS/R2 Parquet handles.

use crate::schema_ops::TableSchema;
use chrono::Utc;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sqlparser::ast::{
    AlterColumnOperation, AlterTableOperation, Expr, LimitClause, Query, SelectItem, SetExpr,
    Statement, TableFactor, Value,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::path::Path;

// ============================================================================
// 9.1 Massive Schema Scaling (10,000+ Tables)
// ============================================================================

/// Collapses repetitive date-partitioned (`events_2026_01`) or tenant-sharded (`tenant_0042`)
/// table names into compact logical patterns so MCP tools never overflow LLM context windows.
pub fn fold_sharded_tables(table_names: &[String]) -> BTreeMap<String, usize> {
    let mut folded: BTreeMap<String, usize> = BTreeMap::new();
    for name in table_names {
        let pattern = normalize_shard_pattern(name);
        *folded.entry(pattern).or_insert(0) += 1;
    }
    folded
}

fn normalize_shard_pattern(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut chars = name.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            let mut digits = 1usize;
            while chars.peek().is_some_and(char::is_ascii_digit) {
                chars.next();
                digits += 1;
            }
            if digits >= 2 {
                out.push_str("<N>");
            } else {
                out.push(c);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Progressive token-scored schema discovery returning only the top `k` most relevant tables.
pub fn discover_relevant_tables(
    tables: &[TableSchema],
    query: &str,
    top_k: usize,
) -> Vec<String> {
    let terms: Vec<String> = query
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| s.len() >= 2)
        .map(|s| s.to_ascii_lowercase())
        .collect();
    if terms.is_empty() {
        return tables.iter().take(top_k).map(|t| t.name.clone()).collect();
    }

    let mut scored: Vec<(usize, String)> = tables
        .iter()
        .filter_map(|t| {
            let t_lower = t.name.to_ascii_lowercase();
            let mut score = 0usize;
            for term in &terms {
                if t_lower == *term {
                    score += 10;
                } else if t_lower.contains(term) {
                    score += 5;
                }
                for col in &t.columns {
                    if col.name.to_ascii_lowercase().contains(term) {
                        score += 2;
                    }
                }
            }
            (score > 0).then(|| (score, t.name.clone()))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().take(top_k).map(|(_, n)| n).collect()
}

/// Walks foreign-key relationships up to `max_hops` (1–2 hops) from `root_table` to build
/// a minimal graph-scoped context for AI agents.
pub fn graph_scoped_context(
    tables: &[TableSchema],
    root_table: &str,
    max_hops: usize,
) -> Vec<String> {
    let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for t in tables {
        let from = t.name.to_ascii_lowercase();
        for fk in &t.foreign_keys {
            let to = fk
                .split('(')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !to.is_empty() {
                adj.entry(from.clone()).or_default().insert(to.clone());
                adj.entry(to).or_default().insert(from.clone());
            }
        }
    }

    let start = root_table.to_ascii_lowercase();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(start.clone());
    queue.push_back((start, 0usize));

    let mut result = Vec::new();
    while let Some((node, depth)) = queue.pop_front() {
        result.push(node.clone());
        if depth >= max_hops {
            continue;
        }
        if let Some(neighbors) = adj.get(&node) {
            for nb in neighbors {
                if visited.insert(nb.clone()) {
                    queue.push_back((nb.clone(), depth + 1));
                }
            }
        }
    }
    result
}

// ============================================================================
// 9.2 AST-Backed Trillion-Row Guards & 9.3 Sharded / Hot-Cold Routing
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HyperscaleTablePolicy {
    pub table_name: String,
    pub partition_key: Option<String>,
    pub shard_key: Option<String>,
    pub max_offset: u64,
    pub approx_count_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HyperscaleVerdict {
    Allow,
    Deny { reason: String, rewrite_hint: Option<String> },
    InterceptApprox { suggested_sql: String },
}

/// Evaluates a SQL query against trillion-row table guardrails using real `sqlparser` AST
/// inspection (immune to comment or string-literal spoofing like `'WHERE event_date = 1'`).
pub fn guard_hyperscale_sql(sql: &str, policy: &HyperscaleTablePolicy) -> HyperscaleVerdict {
    let stmts = match Parser::parse_sql(&PostgreSqlDialect {}, sql) {
        Ok(s) => s,
        Err(e) => {
            return HyperscaleVerdict::Deny {
                reason: format!("hyperscale SQL failed AST parsing (fail-closed): {e}"),
                rewrite_hint: None,
            };
        }
    };

    let target_lower = policy.table_name.to_ascii_lowercase();
    for stmt in &stmts {
        let Statement::Query(query) = stmt else {
            continue;
        };
        let mut tables = HashSet::new();
        let mut where_cols = HashSet::new();
        let mut has_unscoped_count = false;
        let mut max_offset_seen = 0u64;

        inspect_query_ast(
            query,
            &mut tables,
            &mut where_cols,
            &mut has_unscoped_count,
            &mut max_offset_seen,
        );

        let touches_target = tables.iter().any(|t| {
            t == &target_lower || t.rsplit('.').next() == Some(target_lower.as_str())
        });
        if !touches_target {
            continue;
        }

        // 1. Deep OFFSET guard -> enforce keyset pagination
        if max_offset_seen > policy.max_offset {
            return HyperscaleVerdict::Deny {
                reason: format!(
                    "deep OFFSET {max_offset_seen} exceeds max_offset={} on trillion-row table '{}'",
                    policy.max_offset, policy.table_name
                ),
                rewrite_hint: Some(format!(
                    "Use keyset pagination: SELECT ... FROM {} WHERE id > $last_id ORDER BY id LIMIT 500",
                    policy.table_name
                )),
            };
        }

        // 2. Fast approximate analytics intercept for un-scoped COUNT(*)
        if policy.approx_count_only && has_unscoped_count && where_cols.is_empty() {
            return HyperscaleVerdict::InterceptApprox {
                suggested_sql: format!(
                    "SELECT reltuples::bigint AS approx_rows FROM pg_class WHERE relname = '{}'",
                    policy.table_name
                ),
            };
        }

        // 3. Mandatory partition-key & shard-key enforcement against REAL AST WHERE columns
        if let Some(pk) = &policy.partition_key {
            if !where_cols.contains(&pk.to_ascii_lowercase()) {
                return HyperscaleVerdict::Deny {
                    reason: format!(
                        "query on '{}' omitted mandatory partition key '{}' in WHERE clause",
                        policy.table_name, pk
                    ),
                    rewrite_hint: Some(format!("Add `WHERE {pk} >= NOW() - INTERVAL '7 days'`")),
                };
            }
        }
        if let Some(sk) = &policy.shard_key {
            if !where_cols.contains(&sk.to_ascii_lowercase()) {
                return HyperscaleVerdict::Deny {
                    reason: format!(
                        "cross-shard scatter-gather denied on '{}': missing shard key '{}' in WHERE clause",
                        policy.table_name, sk
                    ),
                    rewrite_hint: Some(format!("Add `AND {sk} = '<tenant_id>'` to target a single shard")),
                };
            }
        }
    }

    HyperscaleVerdict::Allow
}

fn inspect_query_ast(
    query: &Query,
    tables: &mut HashSet<String>,
    where_cols: &mut HashSet<String>,
    has_unscoped_count: &mut bool,
    max_offset: &mut u64,
) {
    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            inspect_query_ast(&cte.query, tables, where_cols, has_unscoped_count, max_offset);
        }
    }
    if let Some(LimitClause::LimitOffset {
        offset: Some(off), ..
    }) = &query.limit_clause
    {
        if let Expr::Value(v) = &off.value {
            if let Value::Number(num_str, _) = &v.value {
                if let Ok(n) = num_str.parse::<u64>() {
                    *max_offset = (*max_offset).max(n);
                }
            }
        }
    }
    if let SetExpr::Select(sel) = query.body.as_ref() {
        for twj in &sel.from {
            collect_table_factor(&twj.relation, tables, where_cols, has_unscoped_count, max_offset);
            for join in &twj.joins {
                collect_table_factor(&join.relation, tables, where_cols, has_unscoped_count, max_offset);
            }
        }
        if let Some(w) = &sel.selection {
            collect_expr_cols(w, where_cols);
        }
        if sel.selection.is_none() {
            for item in &sel.projection {
                if let SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } = item
                {
                    if expr.to_string().to_ascii_uppercase().contains("COUNT(*)") {
                        *has_unscoped_count = true;
                    }
                }
            }
        }
    }
}

fn collect_table_factor(
    tf: &TableFactor,
    tables: &mut HashSet<String>,
    where_cols: &mut HashSet<String>,
    has_unscoped_count: &mut bool,
    max_offset: &mut u64,
) {
    match tf {
        TableFactor::Table { name, .. } => {
            tables.insert(name.to_string().replace('"', "").to_ascii_lowercase());
        }
        TableFactor::Derived { subquery, .. } => {
            inspect_query_ast(subquery, tables, where_cols, has_unscoped_count, max_offset);
        }
        TableFactor::NestedJoin { table_with_joins, .. } => {
            collect_table_factor(
                &table_with_joins.relation,
                tables,
                where_cols,
                has_unscoped_count,
                max_offset,
            );
        }
        _ => {}
    }
}

fn collect_expr_cols(expr: &Expr, cols: &mut HashSet<String>) {
    match expr {
        Expr::Identifier(id) => {
            cols.insert(id.value.to_ascii_lowercase());
        }
        Expr::CompoundIdentifier(ids) => {
            if let Some(last) = ids.last() {
                cols.insert(last.value.to_ascii_lowercase());
            }
        }
        Expr::BinaryOp { left, right, .. } => {
            collect_expr_cols(left, cols);
            collect_expr_cols(right, cols);
        }
        Expr::Nested(inner) | Expr::UnaryOp { expr: inner, .. } => collect_expr_cols(inner, cols),
        Expr::Between {
            expr: e, low, high, ..
        } => {
            collect_expr_cols(e, cols);
            collect_expr_cols(low, cols);
            collect_expr_cols(high, cols);
        }
        _ => {}
    }
}

/// Verifies from `EXPLAIN` output that partition pruning actually eliminated partitions
/// on a multi-TB partitioned table.
pub fn verify_explain_partition_pruning(
    explain_text: &str,
    total_partitions: usize,
) -> Result<(), String> {
    if total_partitions <= 1 {
        return Ok(());
    }
    let scanned = explain_text
        .lines()
        .filter(|l| l.contains("Seq Scan on ") || l.contains("Index Scan using "))
        .count();
    if scanned >= total_partitions {
        return Err(format!(
            "partition pruning failed: EXPLAIN scans {scanned}/{total_partitions} partitions"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageTier {
    HotOltpReplica,
    ColdLakehouse,
}

/// Routes recent operational queries to hot OLTP replicas and historical/analytical
/// scans (e.g., `INTERVAL '365 days'`, `GROUP BY`, `Parquet`/`Iceberg`) to the cold lakehouse.
pub fn route_hot_cold_tier(sql: &str) -> StorageTier {
    let upper = sql.to_ascii_uppercase();
    if upper.contains("GROUP BY ")
        || upper.contains("INTERVAL '90 DAY")
        || upper.contains("INTERVAL '365 DAY")
        || upper.contains("INTERVAL '1 YEAR")
        || upper.contains("PARQUET")
        || upper.contains("ICEBERG")
    {
        StorageTier::ColdLakehouse
    } else {
        StorageTier::HotOltpReplica
    }
}

// ============================================================================
// 9.4 PG18 Stats-Injected Branching, 9.5 Adaptive Backfills & 9.6 Bulk Offload
// ============================================================================

fn validate_sql_ident(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
    {
        return Err(format!("invalid SQL identifier '{raw}'"));
    }
    Ok(trimmed.to_string())
}

/// Generates safe PostgreSQL 18 `pg_catalog.pg_restore_relation_stats` SQL for a
/// schema-only branch so `EXPLAIN` plans match multi-TB production without copying data
/// or mutating `pg_class` directly (safe on managed RDS/Cloud SQL/Neon).
pub fn render_stats_injected_branch_sql(
    table: &str,
    reltuples: f64,
    relpages: i64,
) -> Result<String, String> {
    let safe_table = validate_sql_ident(table)?;
    Ok(format!(
        "SELECT pg_catalog.pg_restore_relation_stats('relation', '{safe_table}'::regclass, 'relpages', {relpages}::integer, 'reltuples', {reltuples:.0}::real);"
    ))
}

/// AST-backed high-volume DDL guard: blocks table-rewriting DDL on tables exceeding
/// `max_table_bytes` (e.g. 10 GiB) or `max_rows` (10M).
pub fn guard_high_volume_ddl(
    sql: &str,
    table_bytes: u64,
    row_count: u64,
    max_table_bytes: u64,
    max_rows: u64,
) -> Result<(), String> {
    if table_bytes < max_table_bytes && row_count < max_rows {
        return Ok(());
    }
    let stmts = Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .map_err(|e| format!("high-volume DDL parse failed (fail-closed): {e}"))?;
    for stmt in &stmts {
        match stmt {
            Statement::CreateIndex(ci) if !ci.concurrently => {
                return Err(format!(
                    "high-volume DDL blocked: non-concurrent CREATE INDEX on table ({table_bytes} B, {row_count} rows)"
                ));
            }
            Statement::AlterTable(alter) => {
                for op in &alter.operations {
                    if matches!(
                        op,
                        AlterTableOperation::AlterColumn {
                            op: AlterColumnOperation::SetDataType { .. }
                                | AlterColumnOperation::SetNotNull,
                            ..
                        }
                    ) {
                        return Err(format!(
                            "high-volume DDL blocked: table-rewriting/full-scan ALTER TABLE on ({table_bytes} B, {row_count} rows)"
                        ));
                    }
                }
            }
            _ => {
                let upper = stmt.to_string().to_ascii_uppercase();
                if upper.contains("VACUUM FULL") || upper.starts_with("CLUSTER ") {
                    return Err(format!(
                        "high-volume DDL blocked: exclusive-lock rewrite '{upper}' on ({table_bytes} B, {row_count} rows)"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Generates lock-free partition lifecycle SQL: create upcoming monthly partition,
/// detach cold partition `CONCURRENTLY`, and archive cold partition to Parquet.
pub fn plan_partition_lifecycle(
    parent_table: &str,
    new_part_name: &str,
    from_date: &str,
    to_date: &str,
    cold_part_name: &str,
    archive_uri: &str,
) -> Result<Vec<String>, String> {
    let parent = validate_sql_ident(parent_table)?;
    let new_part = validate_sql_ident(new_part_name)?;
    let cold_part = validate_sql_ident(cold_part_name)?;
    let safe_uri = archive_uri.replace('\'', "''");
    Ok(vec![
        format!(
            "CREATE TABLE IF NOT EXISTS {new_part} PARTITION OF {parent} FOR VALUES FROM ('{from_date}') TO ('{to_date}');"
        ),
        format!(
            "ALTER TABLE {parent} DETACH PARTITION {cold_part} CONCURRENTLY;"
        ),
        format!(
            "COPY (SELECT * FROM {cold_part}) TO '{safe_uri}' (FORMAT PARQUET);"
        ),
    ])
}

/// Adaptive, replication-lag-aware backfill controller with WAL/`0o600` durable SQLite checkpoints.
pub struct AdaptiveBackfillController {
    conn: Connection,
    pub current_batch_size: u64,
    pub min_batch_size: u64,
    pub max_batch_size: u64,
    pub max_replica_lag_ms: u64,
}

impl AdaptiveBackfillController {
    pub fn open(db_path: &Path, max_replica_lag_ms: u64) -> rusqlite::Result<Self> {
        let conn = Connection::open(db_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600));
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS backfill_checkpoints (
                job_id TEXT PRIMARY KEY,
                last_pk INTEGER NOT NULL,
                rows_processed INTEGER NOT NULL,
                status TEXT NOT NULL DEFAULT 'running',
                updated_at TEXT NOT NULL
            );",
        )?;
        Ok(Self {
            conn,
            current_batch_size: 2_000,
            min_batch_size: 500,
            max_batch_size: 10_000,
            max_replica_lag_ms,
        })
    }

    /// Returns `true` if backfill should pause due to replica lag, and adapts batch size.
    pub fn observe_replica_lag(&mut self, lag_ms: u64) -> bool {
        if lag_ms > self.max_replica_lag_ms {
            self.current_batch_size = (self.current_batch_size / 2).max(self.min_batch_size);
            true
        } else if lag_ms < self.max_replica_lag_ms / 4 {
            self.current_batch_size = (self.current_batch_size + 500).min(self.max_batch_size);
            false
        } else {
            false
        }
    }

    pub fn save_checkpoint(
        &self,
        job_id: &str,
        last_pk: i64,
        rows_processed: i64,
    ) -> rusqlite::Result<()> {
        let now = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO backfill_checkpoints (job_id, last_pk, rows_processed, status, updated_at)
             VALUES (?1, ?2, ?3, 'running', ?4)
             ON CONFLICT(job_id) DO UPDATE SET
               last_pk = excluded.last_pk,
               rows_processed = excluded.rows_processed,
               updated_at = excluded.updated_at",
            params![job_id, last_pk, rows_processed, now],
        )?;
        Ok(())
    }

    pub fn load_checkpoint(&self, job_id: &str) -> rusqlite::Result<Option<(i64, i64)>> {
        let mut stmt = self.conn.prepare(
            "SELECT last_pk, rows_processed FROM backfill_checkpoints WHERE job_id = ?1",
        )?;
        let mut rows = stmt.query(params![job_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some((row.get(0)?, row.get(1)?)))
        } else {
            Ok(None)
        }
    }
}

/// 9.6 Bulk Export Offloading: redirects large exports (`> max_inline_rows`) out of LLM/MCP
/// JSON responses directly to Parquet in S3/GCS/R2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BulkExportPlan {
    pub offload: bool,
    pub export_sql: Option<String>,
    pub object_uri: Option<String>,
}

pub fn plan_bulk_export_offload(
    sql: &str,
    estimated_rows: u64,
    max_inline_rows: u64,
    bucket_prefix: &str,
    export_id: &str,
) -> BulkExportPlan {
    if estimated_rows <= max_inline_rows {
        return BulkExportPlan {
            offload: false,
            export_sql: None,
            object_uri: None,
        };
    }
    let uri = format!(
        "{}/{export_id}.parquet",
        bucket_prefix.trim_end_matches('/')
    );
    let clean_sql = sql.trim().trim_end_matches(';');
    BulkExportPlan {
        offload: true,
        export_sql: Some(format!("COPY ({clean_sql}) TO '{uri}' (FORMAT PARQUET);")),
        object_uri: Some(uri),
    }
}
