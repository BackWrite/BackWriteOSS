// SPDX-License-Identifier: Apache-2.0
//! Engine-aware migration ledger, pre-flight checks, CoW dry-run, drift detection,
//! snapshot-backed apply/rollback, and audit integration.

use crate::{ApiError, DaemonState};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use bw_cow::{CowManager, CreateBranchOptions};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct MigrationDoc {
    #[serde(default)]
    revisions: Vec<Revision>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Revision {
    id: String,
    version: String,
    name: String,
    created_at: String,
    actor: String,
    engine: String,
    engine_version: String,
    format: String,
    up: String,
    #[serde(default)]
    down: String,
    checksum: String,
    status: String,
    #[serde(default)]
    runtime_ms: u64,
    #[serde(default)]
    applied_at: Option<String>,
    #[serde(default)]
    applied_branch: Option<String>,
    #[serde(default)]
    snapshot_id: Option<String>,
    #[serde(default)]
    schema_hash: Option<String>,
    #[serde(default)]
    schema_snapshot: Option<String>,
    #[serde(default)]
    log: Vec<Value>,
    #[serde(default)]
    dry_run: Option<Value>,
    #[serde(default)]
    rollback_log: Vec<Value>,
    /// Per-branch application state. The top-level status fields are kept as a
    /// legacy mirror of the most recent action for older ledgers.
    #[serde(default)]
    branch_states: BTreeMap<String, BranchRevisionState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BranchRevisionState {
    #[serde(default)]
    status: String,
    #[serde(default)]
    runtime_ms: u64,
    #[serde(default)]
    applied_at: Option<String>,
    #[serde(default)]
    snapshot_id: Option<String>,
    #[serde(default)]
    schema_hash: Option<String>,
    #[serde(default)]
    schema_snapshot: Option<String>,
    #[serde(default)]
    log: Vec<Value>,
    #[serde(default)]
    dry_run: Option<Value>,
    #[serde(default)]
    rollback_log: Vec<Value>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ListQuery {
    instance: Option<String>,
    branch: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreatePayload {
    instance: Option<String>,
    branch: Option<String>,
    name: Option<String>,
    format: Option<String>,
    up: String,
    #[serde(default)]
    down: String,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActionPayload {
    instance: Option<String>,
    branch: Option<String>,
    #[serde(default)]
    acknowledge: bool,
}

fn state_status(state: &BranchRevisionState) -> &str {
    if state.status.is_empty() {
        "pending"
    } else {
        state.status.as_str()
    }
}

/// Returns the effective state of a revision on one branch. Older ledgers have
/// no per-branch map, so their top-level applied fields are treated as belonging
/// to `applied_branch` (default `main`).
fn effective_state(revision: &Revision, branch: &str) -> BranchRevisionState {
    if let Some(state) = revision.branch_states.get(branch) {
        let mut state = state.clone();
        if state.status.is_empty() {
            state.status = "pending".to_string();
        }
        return state;
    }
    let legacy_branch = revision.applied_branch.as_deref().unwrap_or("main");
    if state_status(&BranchRevisionState {
        status: revision.status.clone(),
        ..Default::default()
    }) != "pending"
        && legacy_branch == branch
    {
        BranchRevisionState {
            status: revision.status.clone(),
            runtime_ms: revision.runtime_ms,
            applied_at: revision.applied_at.clone(),
            snapshot_id: revision.snapshot_id.clone(),
            schema_hash: revision.schema_hash.clone(),
            schema_snapshot: revision.schema_snapshot.clone(),
            log: revision.log.clone(),
            dry_run: revision.dry_run.clone(),
            rollback_log: revision.rollback_log.clone(),
        }
    } else {
        BranchRevisionState {
            status: "pending".to_string(),
            ..Default::default()
        }
    }
}

fn branch_state_mut<'a>(revision: &'a mut Revision, branch: &str) -> &'a mut BranchRevisionState {
    let seed = effective_state(revision, branch);
    revision
        .branch_states
        .entry(branch.to_string())
        .or_insert(seed)
}

fn sync_legacy_fields(revision: &mut Revision, branch: &str, state: &BranchRevisionState) {
    revision.status = state_status(state).to_string();
    revision.runtime_ms = state.runtime_ms;
    revision.applied_at = state.applied_at.clone();
    revision.applied_branch = if state_status(state) == "pending" {
        None
    } else {
        Some(branch.to_string())
    };
    revision.snapshot_id = state.snapshot_id.clone();
    revision.schema_hash = state.schema_hash.clone();
    revision.schema_snapshot = state.schema_snapshot.clone();
    revision.log = state.log.clone();
    revision.dry_run = state.dry_run.clone();
    revision.rollback_log = state.rollback_log.clone();
}

fn hash_text(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

fn ledger_path(state: &DaemonState, instance: &str) -> PathBuf {
    state
        .bw_home
        .join("state")
        .join("migrations")
        .join(format!("{instance}.json"))
}

fn load_doc(state: &DaemonState, instance: &str) -> Result<MigrationDoc, ApiError> {
    let path = ledger_path(state, instance);
    if !path.exists() {
        return Ok(MigrationDoc::default());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| ApiError::Internal(format!("read migration ledger: {e}")))?;
    serde_json::from_str(&raw)
        .map_err(|e| ApiError::Internal(format!("parse migration ledger: {e}")))
}

fn save_doc(state: &DaemonState, instance: &str, doc: &MigrationDoc) -> Result<(), ApiError> {
    let path = ledger_path(state, instance);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| ApiError::Internal(format!("create migration ledger dir: {e}")))?;
    }
    let temp = path.with_extension("json.tmp");
    let body = serde_json::to_string_pretty(doc)
        .map_err(|e| ApiError::Internal(format!("encode migration ledger: {e}")))?;
    fs::write(&temp, body.as_bytes())
        .map_err(|e| ApiError::Internal(format!("write migration ledger: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&temp, &path)
        .map_err(|e| ApiError::Internal(format!("save migration ledger: {e}")))?;
    Ok(())
}

fn format_for_engine(engine: &str) -> &'static str {
    match engine {
        "mongodb" => "json",
        "valkey" => "manifest",
        _ => "sql",
    }
}

fn can_acknowledge(state: &DaemonState, headers: &HeaderMap) -> bool {
    match state.auth_context(headers) {
        Ok(context) => {
            matches!(context.principal.account_role.as_str(), "owner" | "admin")
                || context.principal.username == "local-dev"
        }
        Err(_) => false,
    }
}

fn load_engine_info(
    state: &DaemonState,
    instance: &str,
) -> Result<(String, String, u16), ApiError> {
    let cfg = bw_engine::supervisor::load_instance_config(&state.bw_home, instance)
        .map_err(crate::map_engine_error)?;
    Ok((cfg.engine.as_str().to_string(), cfg.version, cfg.port))
}

fn text_of(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn add_risk(risks: &mut Vec<Value>, severity: &str, code: &str, title: &str, message: &str) {
    risks.push(json!({
        "severity": severity,
        "code": code,
        "title": title,
        "message": message
    }));
}

/// Per-engine migration pre-flight checks. Blocking findings need explicit owner/admin
/// acknowledgement before apply or dry-run.
pub(crate) fn preflight_risks(engine: &str, content: &str) -> Vec<Value> {
    let upper = content.to_ascii_uppercase();
    let lower = content.to_ascii_lowercase();
    let mut risks = Vec::new();
    let pii_columns = [
        "email",
        "phone",
        "ssn",
        "password",
        "secret",
        "token",
        "credit_card",
    ];
    let identifier_tokens: Vec<&str> = lower
        .split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_')
        .filter(|token| !token.is_empty())
        .collect();
    for column in pii_columns {
        let suffixed = format!("_{column}");
        let prefixed = format!("{column}_");
        let token_match = identifier_tokens.iter().any(|token| {
            *token == column || token.ends_with(&suffixed) || token.starts_with(&prefixed)
        });
        if token_match
            || lower.contains(&format!("add column {column}"))
            || lower.contains(&format!("add column \"{column}\""))
            || lower.contains(&format!("\"{column}\""))
            || lower.contains(&format!(" {column} "))
        {
            add_risk(
                &mut risks,
                "warn",
                "pii_column",
                "Sensitive column touched",
                &format!("Column pattern '{column}' appears in this migration. Add a bw-mask / column policy before agents read it."),
            );
        }
    }
    if lower.contains("drop table")
        || lower.contains("drop database")
        || lower.contains("truncate")
        || lower.contains("alter table") && lower.contains("drop column")
        || lower.contains("drop_collections")
    {
        add_risk(
            &mut risks,
            "block",
            "destructive_drop",
            "Destructive drop or truncate",
            "This migration removes data or schema objects. An owner or admin must acknowledge it explicitly.",
        );
    }
    if (lower.contains("delete from") || lower.contains("update ")) && !lower.contains(" where ") {
        add_risk(
            &mut risks,
            "block",
            "unfiltered_mutation",
            "Mutation without WHERE",
            "Add a WHERE clause, or explicitly acknowledge this full-table change as owner/admin.",
        );
    }
    match engine {
        "postgres" | "postgresql" => {
            if upper.contains("ALTER TABLE")
                && (upper.contains("ACCESS EXCLUSIVE") || upper.contains("SET NOT NULL"))
            {
                add_risk(
                    &mut risks,
                    "warn",
                    "pg_lock_exclusive",
                    "ACCESS EXCLUSIVE lock risk",
                    "ALTER TABLE can lock reads and writes. Keep the transaction short.",
                );
            }
            if upper.contains("ADD COLUMN")
                && upper.contains("NOT NULL")
                && !upper.contains("DEFAULT")
            {
                add_risk(&mut risks, "warn", "pg_not_null_rewrite", "NOT NULL table rewrite risk", "Adding NOT NULL without a default scans and rewrites the table on older rows. Provide a default or backfill first.");
            }
            if upper.contains("CREATE INDEX") && !upper.contains("CONCURRENTLY") {
                add_risk(&mut risks, "warn", "pg_index_lock", "CREATE INDEX lock risk", "CREATE INDEX blocks writes while it builds. Use CREATE INDEX CONCURRENTLY outside a transaction.");
            }
            if upper.contains("CONCURRENTLY") {
                add_risk(&mut risks, "info", "pg_non_txn", "Non-transactional DDL", "CREATE INDEX CONCURRENTLY cannot run inside a transaction. Backwrite stores a pre-apply snapshot fallback.");
            }
            if upper.contains("ROW LEVEL SECURITY") || upper.contains("CREATE POLICY") {
                add_risk(&mut risks, "info", "pg_rls", "RLS / policy drift", "Row-level security or policy changes affect all gateway roles. Re-check Policy & Controls after apply.");
            }
        }
        "mysql" | "mariadb" => {
            if upper.contains("ALTER TABLE")
                || upper.contains("CREATE TABLE")
                || upper.contains("DROP ")
            {
                add_risk(&mut risks, "warn", "implicit_commit", "Implicit DDL commit", "MySQL/MariaDB commits DDL immediately and cannot roll back a DDL script mid-way. Backwrite creates a snapshot before apply for rollback.");
            }
            if upper.contains("ALTER TABLE")
                && (upper.contains("ALGORITHM=COPY")
                    || upper.contains("ALGORITHM = COPY")
                    || !upper.contains("ALGORITHM"))
            {
                add_risk(&mut risks, "warn", "table_copy", "Table rebuild / COPY risk", "An ALTER without ALGORITHM=INSTANT may copy the full table and block writes. Preview exact table-copy risk before apply.");
            }
            if upper.contains("ADD CONSTRAINT") && upper.contains("FOREIGN KEY") {
                add_risk(&mut risks, "info", "fk_order", "Foreign-key constraint order", "Verify parent tables exist and FK constraint order is valid; MySQL/MariaDB validates existing rows.");
            }
        }
        "sqlite" => {
            if upper.contains("ALTER COLUMN")
                || upper.contains("MODIFY COLUMN")
                || upper.contains("ADD CONSTRAINT")
                || upper.contains("ALTER TABLE") && upper.contains("DROP CONSTRAINT")
            {
                add_risk(&mut risks, "block", "sqlite_copy_table", "Unsupported ALTER needs copy-table dance", "SQLite cannot ALTER COLUMN, MODIFY COLUMN or add/drop constraints directly. Rebuild with CREATE TABLE new -> INSERT SELECT -> DROP old -> RENAME -> rebuild indexes.");
            }
            if upper.contains("PRAGMA") || upper.contains("WAL") {
                add_risk(&mut risks, "info", "sqlite_pragma", "PRAGMA / WAL check", "Review PRAGMA foreign_keys and journal_mode=WAL behavior for the target branch.");
            }
        }
        "duckdb" => {
            if upper.contains("READ_PARQUET")
                || upper.contains("READ_CSV")
                || upper.contains("ATTACH ")
                || lower.contains(".parquet")
                || lower.contains(".csv")
            {
                add_risk(&mut risks, "warn", "duckdb_external_file", "External file reference", "DuckDB reads external Parquet/CSV files outside the database. Backwrite snapshots cannot capture these files; copy or attach them first.");
            }
            if upper.contains("ALTER COLUMN")
                || upper.contains("CAST(")
                || upper.contains("CREATE TABLE") && upper.contains(" AS ")
            {
                add_risk(&mut risks, "warn", "duckdb_cast_or_ctas", "Columnar cast / CTAS risk", "Check column type casting and estimate memory or temp spill for large CTAS rewrites.");
            }
        }
        "clickhouse" => {
            if upper.contains("ALTER TABLE")
                && (upper.contains(" UPDATE ")
                    || upper.contains(" DELETE ")
                    || upper.contains("UPDATE ")
                    || upper.contains("DELETE "))
            {
                add_risk(&mut risks, "warn", "ch_async_mutation", "Async mutation", "ClickHouse runs UPDATE/DELETE as background mutations. Track system.mutations until done. Rollback uses branch/backup restore, not down SQL.");
            }
            if upper.contains("MODIFY ORDER BY")
                || upper.contains("MODIFY PARTITION BY")
                || upper.contains("ORDER BY") && upper.contains("ALTER TABLE")
            {
                add_risk(&mut risks, "block", "ch_key_immutable", "ORDER BY / partition key change", "MergeTree ORDER BY and partition keys are immutable for existing data. Create a new table and swap instead.");
            }
            if upper.contains("TTL ") {
                add_risk(&mut risks, "info", "ch_ttl", "TTL change", "TTL changes are applied on background merges and are irreversible without a restore.");
            }
            if upper.contains("MATERIALIZED VIEW") || upper.contains("DROP ") {
                add_risk(&mut risks, "info", "ch_mv_merge", "Materialized view / MergeTree compatibility", "Verify MergeTree engine compatibility and downstream materialized views before apply.");
            }
        }
        "mongodb" => {
            if lower.contains("jsonSchema".to_ascii_lowercase().as_str())
                || lower.contains("validator")
            {
                add_risk(&mut risks, "info", "mongo_validator_diff", "Collection validator diff", "Review $jsonSchema validation changes; existing documents are not re-validated unless you run validation.");
            }
            if lower.contains("createindex") || lower.contains("indexes") {
                add_risk(&mut risks, "warn", "mongo_index_build", "Index build impact", "Index builds consume I/O and memory. Prefer background builds on large collections and preview batch size.");
            }
            if lower.contains("updatemany") || lower.contains("insert") {
                add_risk(&mut risks, "warn", "mongo_backfill", "Document backfill", "Large document backfills are not transactional. Tune batch size and rely on the pre-apply snapshot for restore.");
            }
        }
        "valkey" => {
            if lower.contains("flushall") || lower.contains("flushdb") || lower.contains("shutdown")
            {
                add_risk(&mut risks, "block", "valkey_destructive", "Destructive keyspace command", "FLUSHALL, FLUSHDB and SHUTDOWN destroy data. Requires owner/admin acknowledgement.");
            }
            if lower.contains("rename_prefix") || lower.contains("rename") {
                add_risk(&mut risks, "info", "valkey_prefix", "Key-prefix rename preview", "Prefix renames touch keys one by one. Review sample key count and pause writers during the rename.");
            }
            if lower.contains("expire") || lower.contains("ttl") {
                add_risk(&mut risks, "info", "valkey_ttl", "TTL policy change", "Review which keys receive a new TTL. Keys can expire sooner than clients expect.");
            }
            if lower.contains("acl") {
                add_risk(
                    &mut risks,
                    "warn",
                    "valkey_acl",
                    "ACL rule diff",
                    "ACL changes can revoke or widen client access immediately.",
                );
            }
            if lower.contains("save") || lower.contains("rdb") || lower.contains("aof") {
                add_risk(
                    &mut risks,
                    "info",
                    "valkey_persistence",
                    "RDB / AOF persistence impact",
                    "Create a pre-change RDB snapshot and check persistence/eviction settings.",
                );
            }
        }
        _ => {}
    }
    risks
}

fn blocking(risks: &[Value]) -> bool {
    risks
        .iter()
        .any(|risk| text_of(risk, "severity") == "block")
}

fn select_branch(
    cow: &CowManager,
    instance: &str,
    requested: Option<&str>,
) -> Result<String, ApiError> {
    let branches = cow.list_branches(instance)?;
    if let Some(name) = requested.map(str::trim).filter(|name| !name.is_empty()) {
        if branches.iter().any(|b| b.name == name) {
            return Ok(name.to_string());
        }
    }
    if branches.iter().any(|b| b.name == "main") {
        return Ok("main".to_string());
    }
    Ok(branches
        .first()
        .map(|b| b.name.clone())
        .unwrap_or_else(|| "main".to_string()))
}

async fn sql_text(
    cow: &CowManager,
    instance: &str,
    branch: &str,
    sql: &str,
) -> Result<String, ApiError> {
    let result = cow.exec_branch_sql(instance, branch, sql).await?;
    let mut out = String::new();
    if !result.columns.is_empty() {
        out.push_str(&result.columns.join("\t"));
        out.push('\n');
    }
    for row in result.rows {
        out.push_str(&row.join("\t"));
        out.push('\n');
    }
    Ok(out)
}

async fn schema_manifest(
    cow: &CowManager,
    state: &DaemonState,
    instance: &str,
    branch: &str,
    engine: &str,
) -> Result<String, ApiError> {
    let inspect = cow.inspect_branch(instance, branch)?;
    let port = inspect.branch.port;
    match engine {
        "sqlite" => {
            sql_text(
                cow,
                instance,
                branch,
                "SELECT type, name, COALESCE(sql,'') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
            )
            .await
        }
        "postgres" | "postgresql" => {
            let columns = sql_text(
                cow,
                instance,
                branch,
                "SELECT table_schema, table_name, column_name, data_type, is_nullable, COALESCE(column_default,'') FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog','information_schema') ORDER BY table_schema, table_name, ordinal_position",
            )
            .await?;
            let indexes = sql_text(
                cow,
                instance,
                branch,
                "SELECT schemaname, tablename, indexname, indexdef FROM pg_indexes WHERE schemaname NOT IN ('pg_catalog','information_schema') ORDER BY schemaname, tablename, indexname",
            )
            .await
            .unwrap_or_default();
            Ok(format!("{columns}\n{indexes}"))
        }
        "mysql" | "mariadb" => {
            sql_text(
                cow,
                instance,
                branch,
                "SELECT table_schema, table_name, column_name, column_type, is_nullable, COALESCE(column_default,'') FROM information_schema.columns WHERE table_schema NOT IN ('mysql','information_schema','performance_schema','sys') ORDER BY table_schema, table_name, ordinal_position",
            )
            .await
        }
        "duckdb" => {
            sql_text(
                cow,
                instance,
                branch,
                "SELECT table_schema, table_name, column_name, data_type, is_nullable FROM information_schema.columns ORDER BY table_schema, table_name, ordinal_position",
            )
            .await
        }
        "clickhouse" => {
            sql_text(
                cow,
                instance,
                branch,
                "SELECT database, table, name, type FROM system.columns WHERE database NOT IN ('system','INFORMATION_SCHEMA','information_schema') ORDER BY database, table, position",
            )
            .await
        }
        "mongodb" => bw_cow::importer::engines::mongodb_fingerprint(port)
            .await
            .map_err(ApiError::from),
        "valkey" => bw_cow::importer::engines::valkey_fingerprint(port)
            .await
            .map_err(ApiError::from),
        _ => {
            let _ = state;
            Ok(String::new())
        }
    }
}

async fn live_hash(
    cow: &CowManager,
    state: &DaemonState,
    instance: &str,
    branch: &str,
    engine: &str,
) -> Result<(String, String), ApiError> {
    let manifest = schema_manifest(cow, state, instance, branch, engine).await?;
    Ok((hash_text(&manifest), manifest))
}

async fn execute_content(
    cow: &CowManager,
    instance: &str,
    branch: &str,
    engine: &str,
    port: u16,
    content: &str,
) -> Result<(Vec<Value>, u64, u64), ApiError> {
    let mut log = Vec::new();
    let mut rows_affected = 0u64;
    let started_all = Instant::now();
    match engine {
        "mongodb" => {
            let steps = bw_cow::importer::engines::execute_mongodb_manifest(port, content)
                .await
                .map_err(ApiError::from)?;
            let elapsed = u64::try_from(started_all.elapsed().as_millis()).unwrap_or(u64::MAX);
            for step in steps {
                log.push(
                    json!({"statement": step, "ok": true, "duration_ms": 0, "detail": "applied"}),
                );
                rows_affected += 1;
            }
            log.push(json!({"statement": "manifest", "ok": true, "duration_ms": elapsed, "detail": "MongoDB manifest complete"}));
            return Ok((log, rows_affected, elapsed));
        }
        "valkey" => {
            let steps = bw_cow::importer::engines::execute_valkey_manifest(port, content)
                .await
                .map_err(ApiError::from)?;
            let elapsed = u64::try_from(started_all.elapsed().as_millis()).unwrap_or(u64::MAX);
            for step in steps {
                log.push(
                    json!({"statement": step, "ok": true, "duration_ms": 0, "detail": "applied"}),
                );
                rows_affected += 1;
            }
            log.push(json!({"statement": "manifest", "ok": true, "duration_ms": elapsed, "detail": "Valkey manifest complete"}));
            return Ok((log, rows_affected, elapsed));
        }
        _ => {}
    }
    let statements = bw_gateway::split_sql_statements(content)?;
    if statements.is_empty() {
        return Err(ApiError::BadRequest(
            "migration content has no SQL statement".into(),
        ));
    }
    for statement in statements {
        let started = Instant::now();
        match cow.exec_branch_sql(instance, branch, &statement).await {
            Ok(result) => {
                let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                rows_affected = rows_affected.saturating_add(result.rows_affected);
                log.push(json!({
                    "statement": statement,
                    "ok": true,
                    "duration_ms": elapsed,
                    "detail": format!("rows affected: {}", result.rows_affected),
                }));
            }
            Err(error) => {
                let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                log.push(json!({
                    "statement": statement,
                    "ok": false,
                    "duration_ms": elapsed,
                    "detail": error.to_string(),
                }));
                return Err(ApiError::BadRequest(format!(
                    "Migration failed at statement: {} | Detail: {error}",
                    statement
                )));
            }
        }
    }
    let elapsed = u64::try_from(started_all.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok((log, rows_affected, elapsed))
}

pub(crate) async fn list(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let (engine, version, _port) = load_engine_info(&state, &instance)?;
    let selected_branch = select_branch(&cow, &instance, q.branch.as_deref())?;
    let mut doc = load_doc(&state, &instance)?;
    let branches: Vec<Value> = cow
        .list_branches(&instance)?
        .into_iter()
        .map(|b| json!({"name": b.name, "state": b.state, "engine": b.engine}))
        .collect();
    let (live_hash_value, live_manifest, live_error) =
        match live_hash(&cow, &state, &instance, &selected_branch, &engine).await {
            Ok((hash, manifest)) => (hash, manifest, String::new()),
            Err(error) => (String::new(), String::new(), error.to_string()),
        };
    let latest_applied = doc.revisions.iter().rev().find_map(|r| {
        let state = effective_state(r, &selected_branch);
        if state_status(&state) == "applied" && state.schema_hash.is_some() {
            Some((
                state.schema_hash.unwrap_or_default(),
                state.schema_snapshot.unwrap_or_default(),
            ))
        } else {
            None
        }
    });
    let expected_hash = latest_applied
        .as_ref()
        .map(|(hash, _)| hash.clone())
        .unwrap_or_default();
    let expected_snapshot = latest_applied
        .map(|(_, snapshot)| snapshot)
        .unwrap_or_default();
    let drifted = !expected_hash.is_empty()
        && !live_hash_value.is_empty()
        && expected_hash != live_hash_value;
    let repair_diff = if drifted {
        generate_diff(&expected_snapshot, &live_manifest)
    } else {
        String::new()
    };
    for revision in doc.revisions.iter_mut() {
        if revision.engine.is_empty() {
            revision.engine = engine.clone();
        }
        if revision.engine_version.is_empty() {
            revision.engine_version = version.clone();
        }
    }
    let count_on_branch = |wanted: &[&str]| {
        doc.revisions
            .iter()
            .filter(|revision| {
                let state = effective_state(revision, &selected_branch);
                wanted.contains(&state_status(&state))
            })
            .count()
    };
    let summary = json!({
        "applied": count_on_branch(&["applied"]),
        "pending": count_on_branch(&["pending", "failed"]),
        "drifted": if drifted { 1 } else { 0 },
        "failed": count_on_branch(&["failed"]),
        "locked": count_on_branch(&["locked"]),
        "rolled_back": count_on_branch(&["rolled_back"]),
    });
    let revisions: Vec<Value> = doc
        .revisions
        .iter()
        .map(|r| {
            let state = effective_state(r, &selected_branch);
            let status = state_status(&state);
            let mut value = serde_json::to_value(r).unwrap_or(Value::Null);
            value["status"] = json!(status);
            value["runtime_ms"] = json!(state.runtime_ms);
            value["applied_at"] = json!(state.applied_at);
            value["applied_branch"] = if status == "pending" {
                Value::Null
            } else {
                json!(selected_branch)
            };
            value["snapshot_id"] = json!(state.snapshot_id);
            value["schema_hash"] = json!(state.schema_hash);
            value["log"] = json!(state.log);
            value["dry_run"] = json!(state.dry_run);
            value["rollback_log"] = json!(state.rollback_log);
            if let Some(object) = value.as_object_mut() {
                object.remove("branch_states");
                object.remove("schema_snapshot");
            }
            let risks = preflight_risks(&engine, &r.up);
            value["preflight"] = json!({
                "risks": risks,
                "blocking": blocking(&preflight_risks(&engine, &r.up)),
                "engine": engine,
            });
            value
        })
        .collect();
    Ok(Json(json!({
        "instance": instance,
        "engine": engine,
        "engine_version": version,
        "branch": selected_branch,
        "branches": branches,
        "revisions": revisions,
        "summary": summary,
        "drift": {
            "drifted": drifted,
            "live_hash": live_hash_value,
            "expected_hash": expected_hash,
            "repair_diff": repair_diff,
            "live_error": live_error,
        },
        "default_format": format_for_engine(&engine),
    })))
}

fn generate_diff(expected: &str, live: &str) -> String {
    let expected_lines: Vec<&str> = expected.lines().collect();
    let live_lines: Vec<&str> = live.lines().collect();
    let expected_set: HashSet<&str> = expected_lines.iter().copied().collect();
    let live_set: HashSet<&str> = live_lines.iter().copied().collect();
    let mut out = String::from("-- Backwrite drift repair diff\n");
    for line in &expected_lines {
        if !live_set.contains(line) {
            out.push_str(&format!("- {line}\n"));
        }
    }
    for line in &live_lines {
        if !expected_set.contains(line) {
            out.push_str(&format!("+ {line}\n"));
        }
    }
    if out.lines().count() <= 1 {
        out.push_str("-- Schema checksum differs. Inspect live schema in Table Studio or Schema Visualizer.\n");
    }
    out
}

pub(crate) async fn create(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<CreatePayload>,
) -> Result<(axum::http::StatusCode, Json<Value>), ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(p.instance.as_deref());
    let (engine, version, _port) = load_engine_info(&state, &instance)?;
    let branch = select_branch(&cow, &instance, p.branch.as_deref())?;
    if p.up.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "migration up script or spec is required".into(),
        ));
    }
    let format = p
        .format
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| format_for_engine(&engine).to_string());
    let actor = state.actor_label(&headers);
    let mut doc = load_doc(&state, &instance)?;
    let next_number = doc.revisions.len() + 1;
    let version_id = format!("{next_number:04}");
    let id = format!(
        "mig-{version_id}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..6]
    );
    let name = p
        .name
        .clone()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| format!("revision-{version_id}"));
    let checksum = hash_text(&format!("{format}\n{}\n{}", p.up, p.down));
    let revision = Revision {
        id: id.clone(),
        version: version_id.clone(),
        name: name.clone(),
        created_at: Utc::now().to_rfc3339(),
        actor: actor.clone(),
        engine: engine.clone(),
        engine_version: version.clone(),
        format,
        up: p.up.clone(),
        down: p.down.clone(),
        checksum: checksum.clone(),
        status: "pending".to_string(),
        runtime_ms: 0,
        applied_at: None,
        applied_branch: None,
        snapshot_id: None,
        schema_hash: None,
        schema_snapshot: None,
        log: Vec::new(),
        dry_run: None,
        rollback_log: Vec::new(),
        branch_states: BTreeMap::new(),
    };
    doc.revisions.push(revision.clone());
    save_doc(&state, &instance, &doc)?;
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "migration:create",
        &format!("{instance}:{branch}/{id}"),
        "allow",
        &format!(
            "revision={} checksum={} engine={} version={} branch={}",
            version_id, checksum, engine, version, branch
        ),
    );
    Ok((
        axum::http::StatusCode::CREATED,
        Json(json!({"revision": revision, "instance": instance, "branch": branch})),
    ))
}

fn find_revision_mut<'a>(
    doc: &'a mut MigrationDoc,
    id: &str,
) -> Result<&'a mut Revision, ApiError> {
    doc.revisions
        .iter_mut()
        .find(|r| r.id == id || r.version == id)
        .ok_or_else(|| ApiError::NotFound(format!("migration '{id}' not found")))
}

fn load_revision(
    state: &DaemonState,
    instance: &str,
    id: &str,
) -> Result<(MigrationDoc, Revision), ApiError> {
    let doc = load_doc(state, instance)?;
    let revision = doc
        .revisions
        .iter()
        .find(|r| r.id == id || r.version == id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("migration '{id}' not found")))?;
    Ok((doc, revision))
}

pub(crate) async fn preflight(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<ActionPayload>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(p.instance.as_deref());
    let (engine, version, _) = load_engine_info(&state, &instance)?;
    let branch = select_branch(&cow, &instance, p.branch.as_deref())?;
    let (_, revision) = load_revision(&state, &instance, &id)?;
    let risks = preflight_risks(&engine, &revision.up);
    let (live_hash_value, _) = live_hash(&cow, &state, &instance, &branch, &engine).await?;
    Ok(Json(json!({
        "revision_id": revision.id,
        "engine": engine,
        "engine_version": version,
        "branch": branch,
        "risks": risks,
        "blocking": blocking(&risks),
        "requires_owner_ack": blocking(&risks),
        "live_hash": live_hash_value,
        "snapshot_fallback": true,
    })))
}

pub(crate) async fn dry_run(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<ActionPayload>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(p.instance.as_deref());
    let (engine, version, port) = load_engine_info(&state, &instance)?;
    let branch = select_branch(&cow, &instance, p.branch.as_deref())?;
    let actor = state.actor_label(&headers);
    let mut doc = load_doc(&state, &instance)?;
    let targets: Vec<Revision> = if id == "pending" {
        doc.revisions
            .iter()
            .filter(|r| {
                let state = effective_state(r, &branch);
                matches!(state_status(&state), "pending" | "failed")
            })
            .cloned()
            .collect()
    } else {
        vec![load_revision(&state, &instance, &id)?.1]
    };
    if targets.is_empty() {
        return Err(ApiError::BadRequest(
            "no pending migrations to dry-run".into(),
        ));
    }
    let mut risks = Vec::new();
    for revision in &targets {
        for risk in preflight_risks(&engine, &revision.up) {
            if !risks.contains(&risk) {
                risks.push(risk);
            }
        }
    }
    if blocking(&risks) {
        if !p.acknowledge {
            return Err(ApiError::Forbidden(
                "unsafe migration blocked by pre-flight guardrails. Review the risks and acknowledge as owner/admin.".into(),
            ));
        }
        if !can_acknowledge(&state, &headers) {
            return Err(ApiError::Forbidden(
                "only an owner or admin can acknowledge destructive migration operations".into(),
            ));
        }
    }
    let temp_branch = format!(
        "mig-dry-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let mut opts = CreateBranchOptions::from_main(instance.clone(), temp_branch.clone());
    opts.parent = branch.clone();
    opts.ttl_minutes = Some(15);
    let started = Instant::now();
    let created = cow.create_branch(&opts).await?;
    if let Err(error) = cow.wake_branch(&instance, &created.name).await {
        let _ = cow.delete_branch(&instance, &created.name, true).await;
        return Err(error.into());
    }
    let mut total_rows = 0u64;
    let mut log = Vec::new();
    let mut failed = None;
    for revision in &targets {
        match execute_content(&cow, &instance, &created.name, &engine, port, &revision.up).await {
            Ok((entries, rows, duration)) => {
                total_rows = total_rows.saturating_add(rows);
                log.push(json!({
                    "revision_id": revision.id,
                    "version": revision.version,
                    "duration_ms": duration,
                    "rows_affected": rows,
                    "ok": true,
                    "statements": entries,
                }));
            }
            Err(error) => {
                log.push(
                    json!({"revision_id": revision.id, "ok": false, "error": error.to_string()}),
                );
                failed = Some(error);
                break;
            }
        }
    }
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let diff = cow
        .diff_branches_live(&instance, &branch, &created.name)
        .await
        .ok()
        .and_then(|value| serde_json::to_value(value).ok())
        .unwrap_or(Value::Null);
    let _ = cow.delete_branch(&instance, &created.name, true).await;
    let report = json!({
        "ok": failed.is_none(),
        "dry_run_branch": created.name,
        "discarded": true,
        "duration_ms": duration_ms,
        "rows_affected": total_rows,
        "risks": risks,
        "blocking": blocking(&risks),
        "log": log,
        "diff": diff,
        "engine": engine,
        "engine_version": version,
        "target_branch": branch,
        "revisions": targets.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
    });
    for revision in doc.revisions.iter_mut() {
        if targets.iter().any(|target| target.id == revision.id) {
            let state = branch_state_mut(revision, &branch);
            state.dry_run = Some(report.clone());
        }
    }
    save_doc(&state, &instance, &doc)?;
    let audit_outcome = if failed.is_some() { "fail" } else { "allow" };
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "migration:dry_run",
        &format!("{instance}:{branch}/{id}"),
        audit_outcome,
        &format!(
            "engine={}, version={}, revisions={}, duration_ms={}, rows={}, co_w_branch={}",
            engine,
            version,
            targets.len(),
            duration_ms,
            total_rows,
            created.name
        ),
    );
    if let Some(error) = failed {
        return Err(error);
    }
    Ok(Json(report))
}

pub(crate) async fn apply(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<ActionPayload>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(p.instance.as_deref());
    let (engine, version, port) = load_engine_info(&state, &instance)?;
    let branch = select_branch(&cow, &instance, p.branch.as_deref())?;
    let actor = state.actor_label(&headers);
    let mut doc = load_doc(&state, &instance)?;
    let revision = doc
        .revisions
        .iter()
        .find(|r| r.id == id || r.version == id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("migration '{id}' not found")))?;
    if revision.engine != engine {
        return Err(ApiError::BadRequest(format!(
            "migration '{}' was created for engine '{}', but the selected database is '{}'",
            revision.id, revision.engine, engine
        )));
    }
    let risks = preflight_risks(&engine, &revision.up);
    if blocking(&risks) {
        if !p.acknowledge {
            return Err(ApiError::Forbidden(
                "unsafe migration blocked by pre-flight guardrails. Review the risks and acknowledge as owner/admin.".into(),
            ));
        }
        if !can_acknowledge(&state, &headers) {
            return Err(ApiError::Forbidden(
                "only an owner or admin can acknowledge destructive migration operations".into(),
            ));
        }
    }
    let snapshot = cow
        .create_snapshot(
            &instance,
            &branch,
            Some(format!("pre-migration-{}", revision.id)),
            None,
        )
        .await?;
    let snapshot_id = snapshot.snapshot_id.clone();
    let started = Instant::now();
    let exec_result = execute_content(&cow, &instance, &branch, &engine, port, &revision.up).await;
    let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    match exec_result {
        Ok((log, rows_affected, duration_ms)) => {
            let (schema_hash, schema_snapshot) =
                live_hash(&cow, &state, &instance, &branch, &engine).await?;
            let stored = find_revision_mut(&mut doc, &revision.id)?;
            let updated = {
                let state = branch_state_mut(stored, &branch);
                state.status = "applied".to_string();
                state.runtime_ms = duration_ms;
                state.applied_at = Some(Utc::now().to_rfc3339());
                state.snapshot_id = Some(snapshot_id.clone());
                state.schema_hash = Some(schema_hash.clone());
                state.schema_snapshot = Some(schema_snapshot);
                state.log = log.clone();
                state.rollback_log.clear();
                state.clone()
            };
            sync_legacy_fields(stored, &branch, &updated);
            save_doc(&state, &instance, &doc)?;
            state.record_audit_event(
                &cow,
                &instance,
                &actor,
                "migration:apply",
                &format!("{instance}:{branch}/{}", revision.id),
                "allow",
                &format!(
                    "revision={} checksum={} engine={} version={} snapshot={} duration_ms={} rows={} acknowledged={}",
                    revision.version,
                    revision.checksum,
                    engine,
                    version,
                    snapshot_id,
                    duration_ms,
                    rows_affected,
                    p.acknowledge
                ),
            );
            Ok(Json(json!({
                "revision_id": revision.id,
                "status": "applied",
                "branch": branch,
                "engine": engine,
                "engine_version": version,
                "snapshot_id": snapshot_id,
                "runtime_ms": duration_ms,
                "elapsed_ms": elapsed,
                "rows_affected": rows_affected,
                "schema_hash": schema_hash,
                "log": log,
                "risks": risks,
            })))
        }
        Err(error) => {
            let stored = find_revision_mut(&mut doc, &revision.id)?;
            let updated = {
                let state = branch_state_mut(stored, &branch);
                state.status = "failed".to_string();
                state.runtime_ms = elapsed;
                state.applied_at = Some(Utc::now().to_rfc3339());
                state.snapshot_id = Some(snapshot_id.clone());
                state.schema_hash = None;
                state.schema_snapshot = None;
                state.log =
                    vec![json!({"ok": false, "detail": error.to_string(), "duration_ms": elapsed})];
                state.rollback_log.clear();
                state.clone()
            };
            sync_legacy_fields(stored, &branch, &updated);
            save_doc(&state, &instance, &doc)?;
            state.record_audit_event(
                &cow,
                &instance,
                &actor,
                "migration:apply",
                &format!("{instance}:{branch}/{}", revision.id),
                "fail",
                &format!(
                    "revision={} checksum={} engine={} version={} snapshot={} error={}",
                    revision.version, revision.checksum, engine, version, snapshot_id, error
                ),
            );
            Err(ApiError::BadRequest(format!(
                "Migration failed. Pre-apply snapshot {snapshot_id} is available for restore. Detail: {error}"
            )))
        }
    }
}

pub(crate) async fn rollback(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<ActionPayload>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(p.instance.as_deref());
    let (engine, version, port) = load_engine_info(&state, &instance)?;
    let branch = select_branch(&cow, &instance, p.branch.as_deref())?;
    let actor = state.actor_label(&headers);
    let mut doc = load_doc(&state, &instance)?;
    let revision = doc
        .revisions
        .iter()
        .find(|r| r.id == id || r.version == id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("migration '{id}' not found")))?;
    let audit_target = format!("{instance}:{branch}/{}", revision.id);
    let branch_state = effective_state(&revision, &branch);
    let current_status = state_status(&branch_state).to_string();
    if current_status != "applied" {
        return Err(ApiError::Conflict(format!(
            "migration '{}' is not applied on branch '{}' (status: {}). Select the branch where it was applied.",
            revision.id, branch, current_status
        )));
    }
    let down = revision.down.trim().to_string();
    let mut log = Vec::new();
    if !down.is_empty() && engine != "clickhouse" {
        let (entries, rows, duration) =
            execute_content(&cow, &instance, &branch, &engine, port, &down).await?;
        log = entries;
        let stored = find_revision_mut(&mut doc, &revision.id)?;
        let updated = {
            let state = branch_state_mut(stored, &branch);
            state.status = "rolled_back".to_string();
            state.rollback_log = log.clone();
            state.clone()
        };
        sync_legacy_fields(stored, &branch, &updated);
        save_doc(&state, &instance, &doc)?;
        state.record_audit_event(
            &cow,
            &instance,
            &actor,
            "migration:rollback",
            &audit_target,
            "allow",
            &format!(
                "revision={} checksum={} engine={} version={} method=down duration_ms={} rows={}",
                revision.version, revision.checksum, engine, version, duration, rows
            ),
        );
        return Ok(Json(json!({
            "revision_id": revision.id,
            "status": "rolled_back",
            "method": "down_script",
            "rows_affected": rows,
            "runtime_ms": duration,
            "log": log,
        })));
    }
    if let Some(snapshot_id) = branch_state.snapshot_id.clone() {
        if branch != "main" {
            let restored = cow
                .reset_branch(&instance, &branch, Some(snapshot_id.as_str()))
                .await?;
            let stored = find_revision_mut(&mut doc, &revision.id)?;
            let updated = {
                let state = branch_state_mut(stored, &branch);
                state.status = "rolled_back".to_string();
                state.rollback_log = vec![
                    json!({"statement": format!("reset branch {branch} to snapshot {snapshot_id}"), "ok": true}),
                ];
                state.clone()
            };
            sync_legacy_fields(stored, &branch, &updated);
            save_doc(&state, &instance, &doc)?;
            state.record_audit_event(
                &cow,
                &instance,
                &actor,
                "migration:rollback",
                &audit_target,
                "allow",
                &format!(
                    "revision={} checksum={} engine={} version={} method=snapshot snapshot={} branch={}",
                    revision.version, revision.checksum, engine, version, snapshot_id, restored.name
                ),
            );
            return Ok(Json(json!({
                "revision_id": revision.id,
                "status": "rolled_back",
                "method": "snapshot_restore",
                "snapshot_id": snapshot_id,
                "branch": restored.name,
            })));
        }
        state.record_audit_event(
            &cow,
            &instance,
            &actor,
            "migration:rollback",
            &audit_target,
            "deny",
            &format!(
                "revision={} checksum={} engine={} version={} snapshot={} main branch needs Snapshot & PITR restore",
                revision.version, revision.checksum, engine, version, snapshot_id
            ),
        );
        return Err(ApiError::Conflict(format!(
            "This migration has no down script and runs on main. Restore pre-apply snapshot {snapshot_id} from Snapshots & PITR (fork restore or in-place restore)."
        )));
    }
    if engine == "clickhouse" {
        state.record_audit_event(
            &cow,
            &instance,
            &actor,
            "migration:rollback",
            &audit_target,
            "deny",
            &format!(
                "revision={} checksum={} engine={} version={} no snapshot recorded",
                revision.version, revision.checksum, engine, version
            ),
        );
        return Err(ApiError::Conflict(
            "ClickHouse mutations are irreversible with down SQL. Apply again on a fresh CoW branch or restore a snapshot.".into(),
        ));
    }
    let _ = (log, p.acknowledge);
    Err(ApiError::Conflict(
        "This migration has no down script and no pre-apply snapshot. Add a down script or create a snapshot first.".into(),
    ))
}

pub(crate) async fn repair_diff(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(p): Json<ActionPayload>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(p.instance.as_deref());
    let (engine, version, _) = load_engine_info(&state, &instance)?;
    let branch = select_branch(&cow, &instance, p.branch.as_deref())?;
    let actor = state.actor_label(&headers);
    let doc = load_doc(&state, &instance)?;
    let latest_applied = doc.revisions.iter().rev().find_map(|r| {
        let state = effective_state(r, &branch);
        if state_status(&state) == "applied" && state.schema_hash.is_some() {
            Some((
                state.schema_hash.unwrap_or_default(),
                state.schema_snapshot.unwrap_or_default(),
            ))
        } else {
            None
        }
    });
    let (live_hash_value, live_manifest) =
        live_hash(&cow, &state, &instance, &branch, &engine).await?;
    let expected_hash = latest_applied
        .as_ref()
        .map(|(hash, _)| hash.clone())
        .unwrap_or_default();
    let expected_snapshot = latest_applied
        .map(|(_, snapshot)| snapshot)
        .unwrap_or_default();
    let drifted = !expected_hash.is_empty() && expected_hash != live_hash_value;
    let diff = generate_diff(&expected_snapshot, &live_manifest);
    let repair_sql = format!(
        "{diff}\n-- Drift override generated for engine={engine} version={version} branch={branch}\n-- Expected hash: {expected_hash}\n-- Live hash: {live_hash_value}\n"
    );
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "migration:drift_repair",
        &format!("{instance}:{branch}"),
        if drifted { "override" } else { "allow" },
        &format!(
            "engine={} version={} expected_hash={} live_hash={} drifted={}",
            engine, version, expected_hash, live_hash_value, drifted
        ),
    );
    Ok(Json(json!({
        "drifted": drifted,
        "expected_hash": expected_hash,
        "live_hash": live_hash_value,
        "diff": diff,
        "repair_sql": repair_sql,
        "engine": engine,
        "engine_version": version,
        "branch": branch,
    })))
}
