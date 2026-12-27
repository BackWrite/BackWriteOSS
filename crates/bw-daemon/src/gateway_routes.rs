// SPDX-License-Identifier: Apache-2.0

//! HTTP & WebSocket handlers exposing `bw-gateway` through `bw-daemon`:
//! - `GET  /v1/gateway/status`
//! - `POST /v1/gateway/query`
//! - `POST /v1/gateway/schema`
//! - `POST /v1/gateway/pii-preview`
//! - `POST /v1/gateway/tokens`
//! - `GET  /v1/policies`
//! - `PUT  /v1/policies/{agent_id}`
//! - `POST /v1/policies/check`
//! - `GET  /v1/gateway/audit`
//! - `GET  /v1/audit/ws` (live `GatewayTraceEvent` Canvas WebSocket stream)

use crate::{ApiError, DaemonState};
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use bw_cow::{BranchAssignedRole, BranchPiiMode, BranchSafetyPolicy};
use bw_engine::catalog::EngineKind;
use bw_gateway::{
    execute_sqlite_through_gateway, extract_pragma_table_name, filter_introspection_rows,
    mask_read_format, parse_and_guard_sql, reflect_sqlite_schema_safe, rewrite_sql, AuditFilter,
    ColumnPolicy, DbSchemaAction, EnforcementOutcome, GatewayPolicyEngine, GatewayRole,
    PiiTransformer, PolicyEvaluator, PolicyRequest, PolicyRuleSet, RowScope, SessionContext,
    SqlDialect, StatementKind, TableAction, TargetEnvironment,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Deserialize)]
pub(crate) struct GatewayQueryPayload {
    instance: Option<String>,
    #[serde(default = "default_branch")]
    branch: String,
    sql: String,
    #[serde(default = "default_agent")]
    agent_id: String,
    role: Option<String>,
    tenant_id: Option<String>,
    environment: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SafeSchemaPayload {
    instance: Option<String>,
    #[serde(default = "default_branch")]
    branch: String,
    #[serde(default = "default_agent")]
    agent_id: String,
    role: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PiiPreviewPayload {
    value: String,
    #[serde(default = "default_column")]
    column: String,
    #[serde(default = "default_table")]
    table: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MintTokenPayload {
    agent_id: String,
    role: Option<String>,
    tenant_id: Option<String>,
    branch_scope: Option<String>,
    #[serde(default = "default_ttl_sec")]
    ttl_sec: u64,
    #[serde(default)]
    jwt: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PolicyCheckPayload {
    #[serde(default = "default_agent")]
    agent_id: String,
    role: Option<String>,
    tenant_id: Option<String>,
    environment: Option<String>,
    engine: Option<String>,
    sql: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GatewayAuditQuery {
    agent: Option<String>,
    branch: Option<String>,
    outcome: Option<String>,
    limit: Option<usize>,
}

fn default_branch() -> String {
    "main".to_string()
}

fn default_agent() -> String {
    "studio-user".to_string()
}

fn default_column() -> String {
    "email".to_string()
}

fn default_table() -> String {
    "users".to_string()
}

fn default_ttl_sec() -> u64 {
    3600
}

fn parse_gateway_role(raw: Option<&str>) -> GatewayRole {
    raw.and_then(GatewayRole::parse)
        .unwrap_or(GatewayRole::BranchDev)
}

fn parse_env(raw: Option<&str>) -> TargetEnvironment {
    raw.and_then(TargetEnvironment::parse)
        .unwrap_or(TargetEnvironment::CowBranch)
}

fn branch_role(policy: &BranchSafetyPolicy) -> GatewayRole {
    match policy.assigned_role {
        BranchAssignedRole::ReadOnly => GatewayRole::ReadOnlyAnalyst,
        BranchAssignedRole::MaskedAgent | BranchAssignedRole::ReadWrite => GatewayRole::BranchDev,
        _ => GatewayRole::BranchDev,
    }
}

fn apply_branch_policy_rules(
    mut rules: PolicyRuleSet,
    policy: &BranchSafetyPolicy,
) -> PolicyRuleSet {
    // PII protection mode.
    match policy.pii_mode {
        BranchPiiMode::Unmasked => {
            rules.column_policies.clear();
        }
        BranchPiiMode::MaskWire | BranchPiiMode::ScrubClone if rules.column_policies.is_empty() => {
            rules
                .column_policies
                .insert("email".into(), ColumnPolicy::MaskRead);
            rules
                .column_policies
                .insert("phone".into(), ColumnPolicy::MaskRead);
            rules
                .column_policies
                .insert("ssn".into(), ColumnPolicy::CiphertextOnly);
            rules
                .column_policies
                .insert("password_hash".into(), ColumnPolicy::DenyHidden);
        }
        _ => {}
    }

    // AST guardrail mode.
    match policy.ast_mode {
        bw_cow::BranchAstMode::Strict => {
            rules.allowed_table_actions.retain(|a| {
                !matches!(
                    *a,
                    TableAction::Drop
                        | TableAction::Truncate
                        | TableAction::AlterDropCol
                        | TableAction::IndexDrop
                )
            });
            rules.approval_required_actions.clear();
            rules.require_where = true;
        }
        bw_cow::BranchAstMode::Permissive => {
            rules.allowed_table_actions = vec![
                TableAction::Select,
                TableAction::Insert,
                TableAction::Update,
                TableAction::Delete,
                TableAction::Upsert,
                TableAction::Create,
                TableAction::AlterAddCol,
                TableAction::AlterDropCol,
                TableAction::Drop,
                TableAction::Truncate,
                TableAction::IndexCreate,
                TableAction::IndexDrop,
            ];
            rules.approval_required_actions.clear();
            rules.require_where = false;
        }
        _ => {}
    }

    // Assigned role restrictions apply last so read_only stays read-only even
    // when permissive AST guardrails are selected.
    if policy.assigned_role == BranchAssignedRole::ReadOnly {
        rules
            .allowed_table_actions
            .retain(|a| matches!(*a, TableAction::Select));
        rules.allowed_db_actions = vec![DbSchemaAction::DbConnect, DbSchemaAction::SchemaUsage];
        rules.row_scope = RowScope::All;
        rules.allow_bulk_export = false;
        rules.dry_run_writes = false;
        rules.explain_only = false;
    }
    rules
}

fn branch_scoped_pipeline(
    base: &bw_gateway::GatewayPipeline,
    cow: &bw_cow::CowManager,
    instance: &str,
    branch: &str,
    agent_id: &str,
    requested_role: Option<&str>,
) -> Result<(bw_gateway::GatewayPipeline, GatewayRole), ApiError> {
    let fallback_role = parse_gateway_role(requested_role);
    let Some(policy) = cow.store().get_branch_policy(instance, branch)? else {
        return Ok((base.clone(), fallback_role));
    };
    let role = branch_role(&policy);
    let mut doc = base.policy.snapshot();
    let mut rules = match doc.agents.get(agent_id).cloned() {
        Some(saved) => saved,
        None => apply_branch_policy_rules(PolicyRuleSet::for_oss_role(role), &policy),
    };
    if policy.assigned_role == BranchAssignedRole::ReadOnly {
        rules
            .allowed_table_actions
            .retain(|action| matches!(*action, TableAction::Select));
        rules.require_where = true;
    }
    doc.agents.insert(agent_id.to_string(), rules);
    let mut pipeline = base.clone();
    pipeline.policy = GatewayPolicyEngine::from_document(doc)?;
    Ok((pipeline, role))
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_branch_sql_with_policy(
    state: &DaemonState,
    cow: &bw_cow::CowManager,
    instance: &str,
    branch: &str,
    agent_id: &str,
    requested_role: Option<&str>,
    environment: Option<&str>,
    sql: &str,
) -> Result<bw_cow::SqlExecResult, ApiError> {
    let gw = state.gateway()?;
    let info = cow.inspect_branch(instance, branch)?;
    let engine = info.branch.engine;
    let (pipeline, role) = branch_scoped_pipeline(
        gw.pipeline(),
        cow,
        instance,
        branch,
        agent_id,
        requested_role,
    )?;
    let session = SessionContext {
        agent_id: agent_id.to_string(),
        role,
        tenant_id: None,
        branch_scope: Some(branch.to_string()),
        token_id: None,
        expires_at: None,
    };
    let env = parse_env(environment);
    let statements = bw_gateway::split_sql_statements(sql)?;
    let needs_sqlite_schema = engine == EngineKind::Sqlite
        && statements
            .iter()
            .any(|statement| bw_gateway::sql_has_select_star(statement).unwrap_or(false));
    let table_columns: HashMap<String, Vec<String>> = if needs_sqlite_schema {
        let db_path = PathBuf::from(&info.branch.data_dir).join("main.sqlite");
        reflect_sqlite_schema_safe(&pipeline, &db_path, &session)?
            .into_iter()
            .map(|table| {
                (
                    table.table.to_ascii_lowercase(),
                    table
                        .columns
                        .into_iter()
                        .map(|column| column.name)
                        .collect(),
                )
            })
            .collect()
    } else {
        HashMap::new()
    };
    let mut combined = bw_cow::SqlExecResult {
        columns: Vec::new(),
        rows: Vec::new(),
        rows_affected: 0,
    };
    for statement in statements {
        let prep =
            pipeline.prepare_sql(&session, branch, engine, env, &statement, &table_columns)?;
        let mut res = cow
            .exec_branch_sql(instance, branch, &prep.rewritten.sql)
            .await
            .map_err(|error| {
                ApiError::BadRequest(format!(
                    "SQL execution failed. Check the SQL syntax and table or column names. Detail: {error}"
                ))
            })?;
        if engine == EngineKind::Sqlite
            && prep.parsed.is_introspection
            && prep.parsed.kind == StatementKind::Pragma
        {
            let hidden = prep.rules.hidden_columns();
            let tbl_hint = extract_pragma_table_name(&prep.parsed.normalized_sql);
            res.rows = filter_introspection_rows(res.rows, tbl_hint.as_deref(), 1, &hidden);
        }
        let raw_columns = std::mem::take(&mut res.columns);
        let raw_rows: Vec<Vec<Option<String>>> = std::mem::take(&mut res.rows)
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .map(|value| if value == "NULL" { None } else { Some(value) })
                    .collect()
            })
            .collect();
        let transformed = pipeline.transform_and_audit_result(
            &bw_gateway::ResultAuditCtx {
                prep: &prep,
                session: &session,
                branch_id: branch,
                engine,
                raw_sql: &statement,
            },
            raw_columns,
            raw_rows,
        )?;
        if !transformed.columns.is_empty() || !transformed.rows.is_empty() {
            combined.columns = transformed.columns;
            combined.rows = transformed
                .rows
                .into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|value| value.unwrap_or_else(|| "NULL".to_string()))
                        .collect()
                })
                .collect();
        }
        combined.rows_affected = combined.rows_affected.saturating_add(res.rows_affected);
    }
    Ok(combined)
}

pub(crate) async fn gateway_status(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let pipe = gw.pipeline();
    Ok(Json(serde_json::json!({
        "status": "ok",
        "listen_addr": pipe.config.gateway.listen_addr,
        "active_key_version": pipe.crypto.active_version(),
        "tls_enabled": pipe.config.gateway.tls_enabled,
        "active_proxies": gw.list_routes(),
        "metrics": pipe.audit.metrics().snapshot_json(),
    })))
}

pub(crate) async fn gateway_query(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<GatewayQueryPayload>,
) -> Result<Json<bw_gateway::GatewayQueryResult>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let branch_info = cow.inspect_branch(&instance, &payload.branch)?;
    let engine = branch_info.branch.engine;
    if engine != EngineKind::Sqlite && engine != EngineKind::Duckdb {
        let started = std::time::Instant::now();
        let res = execute_branch_sql_with_policy(
            &state,
            &cow,
            &instance,
            &payload.branch,
            &payload.agent_id,
            payload.role.as_deref(),
            payload.environment.as_deref(),
            &payload.sql,
        )
        .await?;
        return Ok(Json(bw_gateway::GatewayQueryResult {
            trace_id: format!("exec-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]),
            outcome: EnforcementOutcome::Allow,
            rewrites_applied: Vec::new(),
            columns: res.columns,
            rows: res
                .rows
                .into_iter()
                .map(|row| {
                    row.into_iter()
                        .map(|value| if value == "NULL" { None } else { Some(value) })
                        .collect()
                })
                .collect(),
            rows_affected: res.rows_affected,
            columns_masked: Vec::new(),
            dry_run: false,
            latency_us: u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX),
        }));
    }
    let data_dir = PathBuf::from(&branch_info.branch.data_dir);
    let sqlite_path = data_dir.join("main.sqlite");
    let duckdb_path = data_dir.join("main.duckdb");
    let (pipeline, role) = branch_scoped_pipeline(
        gw.pipeline(),
        &cow,
        &instance,
        &payload.branch,
        &payload.agent_id,
        payload.role.as_deref(),
    )?;
    let session = SessionContext {
        agent_id: payload.agent_id,
        role,
        tenant_id: payload.tenant_id,
        branch_scope: Some(payload.branch.clone()),
        token_id: None,
        expires_at: None,
    };
    let env = parse_env(payload.environment.as_deref());
    if !sqlite_path.exists() && !duckdb_path.exists() {
        return Err(ApiError::BadRequest(format!(
            "branch '{}' on '{}' does not have a local SQLite or DuckDB database in {}",
            payload.branch,
            instance,
            data_dir.display()
        )));
    }
    let statements = bw_gateway::split_sql_statements(&payload.sql)?;
    let mut combined: Option<bw_gateway::GatewayQueryResult> = None;
    for statement in statements {
        let one = if sqlite_path.exists() {
            execute_sqlite_through_gateway(
                &pipeline,
                &sqlite_path,
                &session,
                &payload.branch,
                env,
                &statement,
            )?
        } else {
            bw_gateway::execute_duckdb_through_gateway(
                &pipeline,
                &state.bw_home,
                &duckdb_path,
                &session,
                &payload.branch,
                env,
                &branch_info.branch.version,
                &statement,
            )?
        };
        combined = Some(match combined {
            None => one,
            Some(mut acc) => {
                acc.rows_affected = acc.rows_affected.saturating_add(one.rows_affected);
                if !one.columns.is_empty() || !one.rows.is_empty() {
                    acc.columns = one.columns;
                    acc.rows = one.rows;
                }
                for rewrite in one.rewrites_applied {
                    if !acc.rewrites_applied.contains(&rewrite) {
                        acc.rewrites_applied.push(rewrite);
                    }
                }
                for column in one.columns_masked {
                    if !acc.columns_masked.contains(&column) {
                        acc.columns_masked.push(column);
                    }
                }
                acc.trace_id = one.trace_id;
                acc.outcome = one.outcome;
                acc.dry_run = acc.dry_run || one.dry_run;
                acc.latency_us = acc.latency_us.saturating_add(one.latency_us);
                acc
            }
        });
    }
    combined
        .map(Json)
        .ok_or_else(|| ApiError::BadRequest("empty SQL statement".into()))
}

fn quote_schema_ident(engine: EngineKind, ident: &str) -> String {
    match engine {
        EngineKind::Mysql | EngineKind::Mariadb | EngineKind::Clickhouse => {
            format!("`{}`", ident.replace('`', "``"))
        }
        _ => format!("\"{}\"", ident.replace('"', "\"\"")),
    }
}

fn qualified_schema_table(engine: EngineKind, schema: &str, table: &str) -> String {
    format!(
        "{}.{}",
        quote_schema_ident(engine, schema),
        quote_schema_ident(engine, table)
    )
}

fn schema_introspection_query(engine: EngineKind) -> Option<&'static str> {
    match engine {
        EngineKind::Postgres => Some(
            "SELECT table_schema, table_name, column_name, data_type, is_nullable, COALESCE(column_default, ''), '' FROM information_schema.columns WHERE table_schema NOT IN ('pg_catalog', 'information_schema') ORDER BY table_schema, table_name, ordinal_position",
        ),
        EngineKind::Mysql | EngineKind::Mariadb => Some(
            "SELECT table_schema, table_name, column_name, data_type, is_nullable, COALESCE(column_default, ''), column_key FROM information_schema.columns WHERE table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY table_schema, table_name, ordinal_position",
        ),
        EngineKind::Duckdb => Some(
            "SELECT table_schema, table_name, column_name, data_type, is_nullable, COALESCE(column_default, ''), '' FROM information_schema.columns WHERE table_schema NOT IN ('information_schema', 'pg_catalog') ORDER BY table_schema, table_name, ordinal_position",
        ),
        EngineKind::Clickhouse => Some(
            "SELECT database, table, name, type, 'YES', '', '' FROM system.columns WHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema') ORDER BY database, table, position",
        ),
        _ => None,
    }
}

fn build_schema_entries_from_introspection_rows(
    rows: Vec<Vec<String>>,
    rules: &bw_gateway::PolicyRuleSet,
) -> Vec<(String, String, bw_gateway::SafeTableSchema)> {
    let mut tables: Vec<(String, String, bw_gateway::SafeTableSchema)> = Vec::new();
    for row in rows {
        if row.len() < 6 {
            continue;
        }
        let schema_name = row[0].clone();
        let table_name = row[1].clone();
        let column_name = row[2].clone();
        if table_name.is_empty() || column_name.is_empty() {
            continue;
        }
        let policy = rules.column_policy(Some(&table_name), &column_name);
        if policy == ColumnPolicy::DenyHidden {
            continue;
        }
        let is_nullable = row[4].eq_ignore_ascii_case("YES");
        let column_key = row.get(6).map(String::as_str).unwrap_or("");
        let col = bw_gateway::SafeColumnInfo {
            name: column_name,
            data_type: row[3].clone(),
            policy,
            primary_key: column_key.eq_ignore_ascii_case("PRI"),
            not_null: !is_nullable,
            default_value: Some(row[5].clone()).filter(|value| !value.is_empty()),
            unique: column_key.eq_ignore_ascii_case("UNI"),
        };
        if let Some((_, _, table)) = tables
            .iter_mut()
            .find(|(schema, name, _)| schema == &schema_name && name == &table_name)
        {
            table.columns.push(col);
        } else {
            let qualified = if schema_name.is_empty() {
                table_name.clone()
            } else {
                format!("{schema_name}.{table_name}")
            };
            tables.push((
                schema_name,
                table_name,
                bw_gateway::SafeTableSchema {
                    table: qualified,
                    columns: vec![col],
                    indexes: Vec::new(),
                    foreign_keys: Vec::new(),
                    row_count: 0,
                },
            ));
        }
    }
    tables
}

#[cfg(test)]
fn build_schema_from_introspection_rows(
    rows: Vec<Vec<String>>,
    rules: &bw_gateway::PolicyRuleSet,
) -> Vec<bw_gateway::SafeTableSchema> {
    build_schema_entries_from_introspection_rows(rows, rules)
        .into_iter()
        .map(|(_, _, table)| table)
        .collect()
}

fn schema_foreign_keys_query(engine: EngineKind) -> Option<&'static str> {
    match engine {
        EngineKind::Postgres => Some(
            "SELECT tc.table_schema, tc.table_name, kcu.column_name, ccu.table_schema, ccu.table_name, ccu.column_name FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage kcu ON tc.constraint_name = kcu.constraint_name AND tc.table_schema = kcu.table_schema JOIN information_schema.constraint_column_usage ccu ON ccu.constraint_name = tc.constraint_name AND ccu.table_schema = tc.table_schema WHERE tc.constraint_type = 'FOREIGN KEY' ORDER BY tc.table_schema, tc.table_name, kcu.ordinal_position",
        ),
        EngineKind::Mysql | EngineKind::Mariadb => Some(
            "SELECT table_schema, table_name, column_name, referenced_table_schema, referenced_table_name, referenced_column_name FROM information_schema.key_column_usage WHERE referenced_table_name IS NOT NULL AND table_schema NOT IN ('mysql', 'information_schema', 'performance_schema', 'sys') ORDER BY table_schema, table_name, ordinal_position",
        ),
        _ => None,
    }
}

async fn reflect_sql_engine_schema_safe(
    cow: &bw_cow::CowManager,
    instance: &str,
    branch: &str,
    engine: EngineKind,
    rules: &bw_gateway::PolicyRuleSet,
) -> Result<Vec<bw_gateway::SafeTableSchema>, ApiError> {
    let query = schema_introspection_query(engine).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "schema reflection is not supported for engine '{}'",
            engine.as_str()
        ))
    })?;
    let res = cow.exec_branch_sql(instance, branch, query).await?;
    let mut tables = build_schema_entries_from_introspection_rows(res.rows, rules);
    if let Some(fk_query) = schema_foreign_keys_query(engine) {
        if let Ok(fk_rows) = cow.exec_branch_sql(instance, branch, fk_query).await {
            for row in fk_rows.rows {
                if row.len() < 6 {
                    continue;
                }
                let from_schema = &row[0];
                let from_table = &row[1];
                let to_qualified = if row[3].is_empty() {
                    row[4].clone()
                } else {
                    format!("{}.{}", row[3], row[4])
                };
                if let Some((_, _, table)) = tables
                    .iter_mut()
                    .find(|(schema, table, _)| schema == from_schema && table == from_table)
                {
                    table.foreign_keys.push(bw_gateway::SafeForeignKeyInfo {
                        from_column: row[2].clone(),
                        to_table: to_qualified,
                        to_column: row[5].clone(),
                    });
                }
            }
        }
    }
    for (schema_name, table_name, table) in &mut tables {
        let qualified = qualified_schema_table(engine, schema_name, table_name);
        if let Ok(count) = cow
            .exec_branch_sql(
                instance,
                branch,
                &format!("SELECT COUNT(*) FROM {qualified}"),
            )
            .await
        {
            if let Some(value) = count.rows.first().and_then(|row| row.first()) {
                table.row_count = value.trim().parse::<u64>().unwrap_or(0);
            }
        }
    }
    Ok(tables.into_iter().map(|(_, _, table)| table).collect())
}

pub(crate) async fn gateway_schema_safe(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<SafeSchemaPayload>,
) -> Result<Json<Vec<bw_gateway::SafeTableSchema>>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let branch_info = cow.inspect_branch(&instance, &payload.branch)?;
    let db_path = PathBuf::from(&branch_info.branch.data_dir).join("main.sqlite");
    let (pipeline, role) = branch_scoped_pipeline(
        gw.pipeline(),
        &cow,
        &instance,
        &payload.branch,
        &payload.agent_id,
        payload.role.as_deref(),
    )?;
    let session = SessionContext {
        agent_id: payload.agent_id,
        role,
        tenant_id: None,
        branch_scope: Some(payload.branch.clone()),
        token_id: None,
        expires_at: None,
    };
    let engine = branch_info.branch.engine;
    let schema = if engine == EngineKind::Sqlite {
        reflect_sqlite_schema_safe(&pipeline, &db_path, &session)?
    } else {
        let rules = pipeline
            .policy
            .resolve_ruleset(&session.agent_id, session.role);
        reflect_sql_engine_schema_safe(&cow, &instance, &payload.branch, engine, &rules).await?
    };
    Ok(Json(schema))
}

pub(crate) async fn gateway_pii_preview(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<PiiPreviewPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let crypto = &gw.pipeline().crypto;
    let aad = format!("{}.{}", payload.table, payload.column);
    let encrypted = crypto.encrypt_field(&payload.value, &aad)?;
    let blind_index = crypto.blind_index(&payload.value)?;
    let domain_bidx = crypto.domain_blind_index(&payload.value).ok();
    let masked = mask_read_format(&payload.value, &payload.column);
    let synthetic = crypto.synthetic_swap(&payload.value, &payload.column)?;
    Ok(Json(serde_json::json!({
        "aad": aad,
        "key_version": crypto.active_version(),
        "encrypted": encrypted,
        "blind_index": blind_index,
        "domain_blind_index": domain_bidx,
        "mask_read": masked,
        "synthetic_swap": synthetic,
    })))
}

pub(crate) async fn gateway_mint_token(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<MintTokenPayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let role = parse_gateway_role(payload.role.as_deref());
    if payload.jwt {
        let jwt = gw.pipeline().auth.mint_test_jwt(
            &payload.agent_id,
            role,
            payload.tenant_id.clone(),
            payload.ttl_sec,
        )?;
        return Ok((
            StatusCode::CREATED,
            Json(serde_json::json!({
                "kind": "local_jwt",
                "agent_id": payload.agent_id,
                "role": role.as_str(),
                "tenant_id": payload.tenant_id,
                "jwt": jwt,
            })),
        ));
    }
    let issued = gw.pipeline().auth.issue_proxy_token(
        payload.agent_id,
        role,
        payload.tenant_id,
        payload.branch_scope,
        payload.ttl_sec,
    )?;
    let val = serde_json::to_value(issued).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(val)))
}

pub(crate) async fn list_policies(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<bw_gateway::PolicyDocument>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    Ok(Json(gw.pipeline().policy.snapshot()))
}

fn persist_policy_document(
    state: &DaemonState,
    doc: &bw_gateway::PolicyDocument,
) -> Result<(), ApiError> {
    let state_dir = state.home().join("state");
    fs::create_dir_all(&state_dir)
        .map_err(|error| ApiError::Internal(format!("create state directory: {error}")))?;
    let path = state_dir.join("policies.json");
    let temp = state_dir.join("policies.json.tmp");
    let body = serde_json::to_string_pretty(doc)
        .map_err(|error| ApiError::Internal(format!("encode policy document: {error}")))?;
    fs::write(&temp, body.as_bytes())
        .map_err(|error| ApiError::Internal(format!("write policy document: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&temp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&temp, &path)
        .map_err(|error| ApiError::Internal(format!("save policy document: {error}")))?;
    Ok(())
}

pub(crate) async fn put_agent_policy(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
    Json(rules): Json<PolicyRuleSet>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    gw.pipeline().policy.upsert_agent_policy(&agent_id, rules)?;
    let doc = gw.pipeline().policy.snapshot();
    persist_policy_document(&state, &doc)?;
    Ok(Json(serde_json::json!({
        "updated": true,
        "agent_id": agent_id,
        "persisted": true,
    })))
}

pub(crate) async fn delete_agent_policy(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(agent_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let removed = gw.pipeline().policy.remove_agent_policy(&agent_id)?;
    let doc = gw.pipeline().policy.snapshot();
    persist_policy_document(&state, &doc)?;
    Ok(Json(serde_json::json!({
        "removed": removed,
        "agent_id": agent_id,
    })))
}

pub(crate) async fn check_policy(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<PolicyCheckPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let pipe = gw.pipeline();
    let role = parse_gateway_role(payload.role.as_deref());
    let env = parse_env(payload.environment.as_deref());
    let engine = payload
        .engine
        .as_deref()
        .and_then(EngineKind::parse)
        .unwrap_or(EngineKind::Postgres);

    let parsed = parse_and_guard_sql(
        &payload.sql,
        SqlDialect::from_engine(engine),
        pipe.config.guardrails.block_dangerous_functions,
    )?;
    let rules = pipe.policy.resolve_ruleset(&payload.agent_id, role);
    let decision = pipe.policy.evaluate(&PolicyRequest {
        agent_id: payload.agent_id.clone(),
        role,
        environment: env,
        db_action: parsed.db_action,
        table_action: parsed.table_action,
        tables: parsed.tables.clone(),
        columns: parsed.columns.clone(),
        data_plane: parsed.data_plane,
        is_write: parsed.is_write,
    });
    let session = SessionContext {
        agent_id: payload.agent_id,
        role,
        tenant_id: payload.tenant_id,
        branch_scope: None,
        token_id: None,
        expires_at: None,
    };
    let rewritten = if matches!(
        decision.outcome,
        EnforcementOutcome::Allow | EnforcementOutcome::AllowMasked | EnforcementOutcome::DryRun
    ) {
        rewrite_sql(
            &parsed,
            &rules,
            &session,
            &pipe.crypto,
            &HashMap::new(),
            decision.outcome == EnforcementOutcome::DryRun,
        )
        .ok()
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "decision": decision,
        "parsed": parsed,
        "rewritten": rewritten,
    })))
}

pub(crate) async fn tail_gateway_audit(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<GatewayAuditQuery>,
) -> Result<Json<Vec<bw_gateway::GatewayAuditRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let outcome = q
        .outcome
        .as_deref()
        .and_then(|s| match s.to_ascii_uppercase().as_str() {
            "ALLOW" => Some(EnforcementOutcome::Allow),
            "ALLOW_MASKED" => Some(EnforcementOutcome::AllowMasked),
            "DRY_RUN" => Some(EnforcementOutcome::DryRun),
            "REQUIRE_APPROVAL" => Some(EnforcementOutcome::RequireApproval),
            "DENY" => Some(EnforcementOutcome::Deny),
            _ => None,
        });
    let records = gw.pipeline().audit.tail(&AuditFilter {
        agent_id: q.agent,
        branch_id: q.branch,
        outcome,
        limit: q.limit.unwrap_or(50),
    })?;
    Ok(Json(records))
}

pub(crate) async fn ws_audit_traces(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let recent = gw.pipeline().audit.tail(&AuditFilter {
        limit: 10,
        ..AuditFilter::default()
    })?;
    let rx = gw.pipeline().audit.subscribe_traces();
    Ok(ws.on_upgrade(move |socket| serve_audit_ws(socket, recent, rx)))
}

async fn serve_audit_ws(
    mut socket: WebSocket,
    recent: Vec<bw_gateway::GatewayAuditRecord>,
    mut rx: tokio::sync::broadcast::Receiver<bw_gateway::GatewayTraceEvent>,
) {
    for rec in recent.into_iter().rev() {
        let data = match serde_json::to_string(&rec) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize recent audit WS record");
                continue;
            }
        };
        if socket.send(Message::Text(data.into())).await.is_err() {
            return;
        }
    }
    while let Ok(ev) = rx.recv().await {
        let data = match serde_json::to_string(&ev) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize live audit WS event");
                continue;
            }
        };
        if socket.send(Message::Text(data.into())).await.is_err() {
            return;
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct GatewayStopPayload {
    branch: String,
}

pub(crate) async fn gateway_proxy_stop(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<GatewayStopPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let server = state.gateway()?;
    let stopped = server.stop_proxy_and_wait(&payload.branch).await?;
    Ok(Json(
        serde_json::json!({"branch":payload.branch,"stopped":stopped}),
    ))
}

#[derive(Deserialize, Default)]
pub(crate) struct GatewayRevokePayload {
    token_id: Option<String>,
    agent_id: Option<String>,
    tunnel_id: Option<String>,
    #[serde(default)]
    all: bool,
}

/// Rejects agent proxy tokens (`bw_tok_*`) on human-only control endpoints (HITL approve/reject & revoke).
fn require_human_operator(headers: &HeaderMap) -> Result<(), ApiError> {
    let raw_auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let x_tok = headers
        .get("x-backwrite-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if raw_auth.contains("bw_tok_") || x_tok.contains("bw_tok_") {
        return Err(ApiError::Unauthorized(
            "agent proxy tokens are forbidden on human-only HITL/kill-switch endpoints".into(),
        ));
    }
    Ok(())
}

/// `POST /v1/gateway/revoke` — instant active-socket kill-switch & token/agent revocation (human/admin only).
pub(crate) async fn gateway_revoke(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<GatewayRevokePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    require_human_operator(&headers)?;
    let actor = state.actor_label(&headers);
    let gw = state.gateway()?;
    let mut killed = 0usize;
    if let Some(ref tok) = payload.token_id {
        let _ = gw.pipeline().auth.revoke_token(tok);
        killed += gw.pipeline().conn_tracker.revoke_token(tok);
    }
    if let Some(ref agent) = payload.agent_id {
        let _ = gw.pipeline().policy.remove_agent_policy(agent);
        killed += gw.pipeline().conn_tracker.revoke_agent(agent);
    }
    if let Some(ref tunnel) = payload.tunnel_id {
        killed += gw.pipeline().conn_tracker.revoke_tunnel(tunnel);
    }
    if payload.all {
        killed += gw.pipeline().conn_tracker.set_emergency_paused(true);
    }
    let _ = gw
        .pipeline()
        .audit
        .record_query(&bw_gateway::AuditQueryInput {
            trace_id: &format!("rev-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            agent_id: &actor,
            role: GatewayRole::Admin,
            branch_id: "control-plane",
            engine: EngineKind::Postgres,
            raw_sql: &format!(
                "GATEWAY_REVOKE killed={killed} all={} agent={:?} token={:?} tunnel={:?}",
                payload.all, payload.agent_id, payload.token_id, payload.tunnel_id
            ),
            tables_touched: &[],
            columns_masked: &[],
            rows_returned: killed as u64,
            outcome: EnforcementOutcome::Allow,
            latency_us: 0,
        });
    Ok(Json(serde_json::json!({
        "revoked": true,
        "actor": actor,
        "active_connections_killed": killed,
        "emergency_paused": gw.pipeline().conn_tracker.is_emergency_paused(),
    })))
}

#[derive(Deserialize, Default)]
pub(crate) struct HitlResolvePayload {
    note: Option<String>,
}

/// `GET /v1/gateway/approvals` — lists pending HITL approval requests.
pub(crate) async fn list_hitl_approvals(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let pending = gw.pipeline().hitl.list(true, 100)?;
    Ok(Json(serde_json::json!({ "approvals": pending })))
}

/// `POST /v1/gateway/approvals/{id}/approve` — approves a held HITL request (human/admin only, no self-approval).
pub(crate) async fn approve_hitl_request(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<HitlResolvePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    require_human_operator(&headers)?;
    let gw = state.gateway()?;
    // Always use verified authenticated human operator identity (never client-supplied spoofable `decided_by`).
    let actor = state.actor_label(&headers);
    let res = gw
        .pipeline()
        .hitl
        .approve(&id, &actor, payload.note.as_deref())?;
    let _ = gw
        .pipeline()
        .audit
        .record_query(&bw_gateway::AuditQueryInput {
            trace_id: &format!("hitl-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            agent_id: &actor,
            role: GatewayRole::Admin,
            branch_id: "hitl",
            engine: EngineKind::Postgres,
            raw_sql: &format!("HITL_APPROVE id={id} approved_by={actor}"),
            tables_touched: &[],
            columns_masked: &[],
            rows_returned: 0,
            outcome: EnforcementOutcome::Allow,
            latency_us: 0,
        });
    Ok(Json(
        serde_json::json!({ "resolution": res, "approved_by": actor }),
    ))
}

/// `POST /v1/gateway/approvals/{id}/reject` — rejects a held HITL request (human/admin only).
pub(crate) async fn reject_hitl_request(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<HitlResolvePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    require_human_operator(&headers)?;
    let gw = state.gateway()?;
    let actor = state.actor_label(&headers);
    let res = gw
        .pipeline()
        .hitl
        .reject(&id, &actor, payload.note.as_deref())?;
    let _ = gw
        .pipeline()
        .audit
        .record_query(&bw_gateway::AuditQueryInput {
            trace_id: &format!("hitl-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            agent_id: &actor,
            role: GatewayRole::Admin,
            branch_id: "hitl",
            engine: EngineKind::Postgres,
            raw_sql: &format!("HITL_REJECT id={id} rejected_by={actor}"),
            tables_touched: &[],
            columns_masked: &[],
            rows_returned: 0,
            outcome: EnforcementOutcome::Deny,
            latency_us: 0,
        });
    Ok(Json(
        serde_json::json!({ "resolution": res, "rejected_by": actor }),
    ))
}

/// `GET /v1/gateway/audit/risk-report` — generates an Observe-mode risk report from audit history.
pub(crate) async fn audit_risk_report(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let report = gw.pipeline().audit.generate_risk_report()?;
    Ok(Json(
        serde_json::to_value(report).map_err(|e| ApiError::Internal(e.to_string()))?,
    ))
}

/// `GET /v1/gateway/audit/verify` — verifies the cryptographic SHA-256 + Ed25519 audit hash chain.
pub(crate) async fn audit_verify_chain(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let gw = state.gateway()?;
    let report = gw.pipeline().audit.verify_chain()?;
    Ok(Json(
        serde_json::to_value(report).map_err(|e| ApiError::Internal(e.to_string()))?,
    ))
}

#[derive(Deserialize)]
pub(crate) struct DbaExplainPayload {
    #[serde(default = "default_pg_engine")]
    pub engine: String,
    pub plan: String,
}

fn default_pg_engine() -> String {
    "postgres".into()
}

/// `POST /v1/gateway/dba/explain` — analyzes an EXPLAIN JSON/text plan for blast-radius & rewrites.
pub(crate) async fn dba_explain(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<DbaExplainPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let engine = match payload.engine.trim().to_ascii_lowercase().as_str() {
        "mysql" | "mariadb" => bw_migrate::explain::ExplainEngine::Mysql,
        "clickhouse" => bw_migrate::explain::ExplainEngine::Clickhouse,
        "duckdb" => bw_migrate::explain::ExplainEngine::Duckdb,
        "mongodb" | "mongo" => bw_migrate::explain::ExplainEngine::Mongodb,
        "bigquery" | "bq" => bw_migrate::explain::ExplainEngine::BigQuery,
        _ => bw_migrate::explain::ExplainEngine::Postgres,
    };
    let analysis = bw_migrate::explain::analyze_explain(engine, &payload.plan);
    Ok(Json(
        serde_json::to_value(analysis).map_err(|e| ApiError::Internal(e.to_string()))?,
    ))
}

#[derive(Deserialize)]
pub(crate) struct DbaLintLocksPayload {
    pub sql: String,
    #[serde(default)]
    pub emit_down: bool,
}

/// `POST /v1/gateway/dba/lint-locks` — AST-backed zero-downtime migration lock linter.
pub(crate) async fn dba_lint_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<DbaLintLocksPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let findings = bw_migrate::lock_linter::lint_migration_locks(&payload.sql);
    let down = payload
        .emit_down
        .then(|| bw_migrate::lock_linter::generate_down_migration(&payload.sql));
    Ok(Json(serde_json::json!({
        "findings": findings,
        "down_migration": down,
    })))
}

#[derive(Deserialize)]
pub(crate) struct DbaSchemaDiscoverPayload {
    pub tables: Vec<bw_migrate::schema_ops::TableSchema>,
    pub query: String,
    #[serde(default = "default_top_k")]
    pub top_k: usize,
}

fn default_top_k() -> usize {
    10
}

/// `POST /v1/gateway/dba/schema-discover` — top-K progressive schema discovery + shard folding.
pub(crate) async fn dba_schema_discover(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<DbaSchemaDiscoverPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let relevant = bw_migrate::hyperscale::discover_relevant_tables(
        &payload.tables,
        &payload.query,
        payload.top_k.clamp(1, 50),
    );
    let names: Vec<String> = payload.tables.iter().map(|t| t.name.clone()).collect();
    let folded = bw_migrate::hyperscale::fold_sharded_tables(&names);
    Ok(Json(serde_json::json!({
        "relevant_tables": relevant,
        "folded_patterns": folded,
    })))
}

#[derive(Deserialize)]
pub(crate) struct DbaVerifyLedgerPayload {
    pub entries: Vec<bw_migrate::perf_verify::LedgerEntry>,
}

/// `POST /v1/gateway/dba/verify-ledger` — checks double-entry ledger balance & idempotency invariants.
pub(crate) async fn dba_verify_ledger(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<DbaVerifyLedgerPayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let report = bw_migrate::perf_verify::verify_ledger_invariants(&payload.entries);
    Ok(Json(
        serde_json::to_value(report).map_err(|e| ApiError::Internal(e.to_string()))?,
    ))
}

/// `GET /v1/gateway/engines` — lists all engines in `AdvancedEngineRegistry` with honest `proxy_status`.
pub(crate) async fn list_advanced_engines(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let reg = bw_gateway::engines::AdvancedEngineRegistry::with_all_builtins();
    let engines = reg.list_engines(None, None);
    Ok(Json(
        serde_json::json!({ "engines": engines, "count": engines.len() }),
    ))
}

/// `POST /v1/gateway/sync/mesh-peers` — authenticates NetBird or Headscale peer-identity
/// webhooks (HMAC-SHA256 via `X-Backwrite-Signature` / `X-Hub-Signature-256` when
/// `BACKWRITE_MESH_WEBHOOK_SECRET` is configured, or standard daemon auth) and syncs
/// each peer into `GatewayPolicyEngine` (`AgentAclPolicy`) with immediate revocation for
/// offline/disconnected peers.
pub(crate) async fn sync_mesh_peers(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    if let Some(secret) = state.mesh_webhook_secret() {
        let sig = headers
            .get("x-backwrite-signature")
            .or_else(|| headers.get("x-hub-signature-256"))
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !bw_connectivity::tunnels::verify_mesh_webhook_hmac(secret, &body, sig) {
            return Err(ApiError::Unauthorized(
                "invalid mesh peer webhook HMAC signature".to_string(),
            ));
        }
    } else {
        state.check_auth(&headers)?;
    }

    let webhook: bw_connectivity::tunnels::MeshPeerWebhook = serde_json::from_slice(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid mesh peer webhook JSON: {e}")))?;
    let deltas = bw_connectivity::tunnels::translate_mesh_webhook(&webhook);

    let gw = state.gateway()?;
    let pipe = gw.pipeline();
    let mut upserted = 0usize;
    let mut revoked = 0usize;
    let mut skipped_stale = 0usize;

    for delta in &deltas {
        if delta.active {
            let acl = bw_gateway::acl::AgentAclPolicy {
                agent_id: delta.agent_id.clone(),
                policy_version: delta.policy_version,
                mode: bw_gateway::acl::PolicyMode::Enforce,
                default_deny_unlisted: !delta.allowed_schemas.is_empty(),
                schemas: bw_gateway::acl::AllowDenyGlob {
                    allowed: delta.allowed_schemas.clone(),
                    denied: Vec::new(),
                },
                tables: bw_gateway::acl::ActionScopedAllowDeny {
                    read_allowed: Vec::new(),
                    write_allowed: Vec::new(),
                    ddl_allowed: Vec::new(),
                    denied: delta.blocked_tables.clone(),
                },
                collections: bw_gateway::acl::ActionScopedAllowDeny::default(),
                columns: bw_gateway::acl::ColumnAclPolicy::default(),
                block_select_star_on_restricted: true,
            };
            match pipe.policy.upsert_agent_acl(acl) {
                Ok(_) => upserted += 1,
                Err(_) => skipped_stale += 1,
            }
        } else {
            let _ = pipe.policy.remove_agent_policy(&delta.agent_id);
            let _ = pipe.conn_tracker.revoke_agent(&delta.agent_id);
            revoked += 1;
        }
    }

    Ok(Json(serde_json::json!({
        "synced": deltas.len(),
        "upserted": upserted,
        "revoked": revoked,
        "skipped_stale": skipped_stale,
        "peers": deltas,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_cow::{BranchAssignedRole, BranchAstMode, BranchPiiMode, BranchSafetyPolicy};

    #[test]
    fn strict_ast_removes_destructive_actions_and_requires_where() {
        let policy = BranchSafetyPolicy {
            ast_mode: BranchAstMode::Strict,
            ..Default::default()
        };
        let rules =
            apply_branch_policy_rules(PolicyRuleSet::for_oss_role(GatewayRole::BranchDev), &policy);
        assert!(rules.require_where);
        assert!(!rules.allowed_table_actions.contains(&TableAction::Drop));
        assert!(!rules.allowed_table_actions.contains(&TableAction::Truncate));
        assert!(!rules
            .allowed_table_actions
            .contains(&TableAction::AlterDropCol));
        assert!(!rules
            .allowed_table_actions
            .contains(&TableAction::IndexDrop));
        assert!(rules.approval_required_actions.is_empty());
    }

    #[test]
    fn permissive_ast_allows_writes_and_unmasked_clears_pii_rules() {
        let policy = BranchSafetyPolicy {
            pii_mode: BranchPiiMode::Unmasked,
            ast_mode: BranchAstMode::Permissive,
            assigned_role: BranchAssignedRole::ReadWrite,
            ..Default::default()
        };
        let rules =
            apply_branch_policy_rules(PolicyRuleSet::for_oss_role(GatewayRole::BranchDev), &policy);
        assert!(!rules.require_where);
        assert!(rules.allowed_table_actions.contains(&TableAction::Drop));
        assert!(rules.column_policies.is_empty());
    }

    #[test]
    fn read_only_role_overrides_permissive_ast_and_keeps_masking() {
        let policy = BranchSafetyPolicy {
            pii_mode: BranchPiiMode::MaskWire,
            ast_mode: BranchAstMode::Permissive,
            assigned_role: BranchAssignedRole::ReadOnly,
            ..Default::default()
        };
        let role = branch_role(&policy);
        assert_eq!(role, GatewayRole::ReadOnlyAnalyst);
        let rules = apply_branch_policy_rules(PolicyRuleSet::for_oss_role(role), &policy);
        assert_eq!(rules.allowed_table_actions, vec![TableAction::Select]);
        assert_eq!(
            rules.allowed_db_actions,
            vec![DbSchemaAction::DbConnect, DbSchemaAction::SchemaUsage]
        );
        assert_eq!(rules.row_scope, RowScope::All);
        assert_eq!(
            rules.column_policy(Some("users"), "email"),
            ColumnPolicy::MaskRead
        );
    }

    #[test]
    fn mask_wire_keeps_masking_for_masked_agents() {
        let policy = BranchSafetyPolicy {
            pii_mode: BranchPiiMode::MaskWire,
            assigned_role: BranchAssignedRole::MaskedAgent,
            ..Default::default()
        };
        let rules =
            apply_branch_policy_rules(PolicyRuleSet::for_oss_role(branch_role(&policy)), &policy);
        assert_eq!(
            rules.column_policy(Some("users"), "email"),
            ColumnPolicy::BlindIndexOnly
        );
    }

    fn assert_engine_schema_fallback(
        engine: EngineKind,
        schema_a: &str,
        schema_b: &str,
        expected_qualified: &str,
    ) {
        let mut rules = PolicyRuleSet::for_oss_role(GatewayRole::BranchDev);
        rules
            .column_policies
            .insert("password_hash".to_string(), ColumnPolicy::DenyHidden);
        let rows = vec![
            vec![
                schema_a.into(),
                "users".into(),
                "id".into(),
                "INTEGER".into(),
                "NO".into(),
                "".into(),
                "PRI".into(),
            ],
            vec![
                schema_a.into(),
                "users".into(),
                "email".into(),
                "TEXT".into(),
                "YES".into(),
                "".into(),
                "".into(),
            ],
            vec![
                schema_a.into(),
                "users".into(),
                "password_hash".into(),
                "TEXT".into(),
                "YES".into(),
                "".into(),
                "".into(),
            ],
            vec![
                schema_b.into(),
                "users".into(),
                "id".into(),
                "INTEGER".into(),
                "NO".into(),
                "".into(),
                "PRI".into(),
            ],
            vec![
                schema_b.into(),
                "users".into(),
                "name".into(),
                "TEXT".into(),
                "YES".into(),
                "".into(),
                "".into(),
            ],
        ];
        let tables = build_schema_from_introspection_rows(rows, &rules);
        assert_eq!(tables.len(), 2);
        let first = tables
            .iter()
            .find(|table| table.table == format!("{schema_a}.users"))
            .expect("first schema table");
        assert_eq!(
            first
                .columns
                .iter()
                .map(|column| column.name.as_str())
                .collect::<Vec<_>>(),
            vec!["id", "email"]
        );
        let second = tables
            .iter()
            .find(|table| table.table == format!("{schema_b}.users"))
            .expect("second schema table");
        assert_eq!(
            second
                .columns
                .iter()
                .map(|column| column.name.as_str())
                .collect::<Vec<_>>(),
            vec!["id", "name"]
        );
        assert_eq!(
            qualified_schema_table(engine, schema_a, "users"),
            expected_qualified
        );
        let query = schema_introspection_query(engine).expect("introspection query");
        if engine == EngineKind::Clickhouse {
            assert!(query.contains("system.columns"));
        } else {
            assert!(query.contains("information_schema.columns"));
        }
    }

    #[test]
    fn duckdb_schema_fallback_qualifies_schema_and_table() {
        assert_engine_schema_fallback(
            EngineKind::Duckdb,
            "main",
            "analytics",
            "\"main\".\"users\"",
        );
    }

    #[test]
    fn mysql_schema_fallback_qualifies_schema_and_table() {
        assert_engine_schema_fallback(EngineKind::Mysql, "app", "reporting", "`app`.`users`");
    }

    #[test]
    fn mariadb_schema_fallback_qualifies_schema_and_table() {
        assert_engine_schema_fallback(EngineKind::Mariadb, "app", "reporting", "`app`.`users`");
    }

    #[test]
    fn postgres_schema_fallback_qualifies_schema_and_table() {
        assert_engine_schema_fallback(
            EngineKind::Postgres,
            "public",
            "analytics",
            "\"public\".\"users\"",
        );
    }

    #[test]
    fn clickhouse_schema_fallback_qualifies_schema_and_table() {
        assert_engine_schema_fallback(
            EngineKind::Clickhouse,
            "default",
            "metrics",
            "`default`.`users`",
        );
    }
}
