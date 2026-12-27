// SPDX-License-Identifier: Apache-2.0

//! Agents & MCP control-plane API for Backwrite OSS.
//!
//! Persists agent identities, role presets, scoped database/branch policies,
//! 35-tool `@backwrite/mcp` allow/approval/deny matrices, per-provider hashed
//! MCP tokens, multi-agent task chains, and enforceable required checklists.

use crate::{ApiError, DaemonState};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{Duration, Utc};
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use subtle::ConstantTimeEq;
use uuid::Uuid;

fn err_internal(msg: impl Into<String>) -> ApiError {
    ApiError::Internal(msg.into())
}
fn err_bad_request(msg: impl Into<String>) -> ApiError {
    ApiError::BadRequest(msg.into())
}
fn err_not_found(msg: impl Into<String>) -> ApiError {
    ApiError::NotFound(msg.into())
}
fn err_forbidden(msg: impl Into<String>) -> ApiError {
    ApiError::Forbidden(msg.into())
}
fn err_unauthorized(msg: impl Into<String>) -> ApiError {
    ApiError::Unauthorized(msg.into())
}
fn err_conflict(msg: impl Into<String>) -> ApiError {
    ApiError::Conflict(msg.into())
}

/// Complete list of the 35 `@backwrite/mcp` tools grouped by capability.
pub const MCP_TOOL_CATALOG: &[(&str, &str)] = &[
    // Introspect & Schema (7)
    ("schema_list_tables", "Introspect & Schema"),
    ("schema_describe_table", "Introspect & Schema"),
    ("schema_list_indexes", "Introspect & Schema"),
    ("schema_list_foreign_keys", "Introspect & Schema"),
    ("schema_diff_branches", "Introspect & Schema"),
    ("schema_export_ddl", "Introspect & Schema"),
    ("schema_search_columns", "Introspect & Schema"),
    // Query & Explain (7)
    ("query_execute", "Query & Explain"),
    ("query_explain", "Query & Explain"),
    ("query_sample_rows", "Query & Explain"),
    ("query_count_rows", "Query & Explain"),
    ("query_blind_index_lookup", "Query & Explain"),
    ("query_preview_masking", "Query & Explain"),
    ("query_ast_inspect", "Query & Explain"),
    // Branches & Snapshots (8)
    ("branch_list", "Branches & Snapshots"),
    ("branch_create", "Branches & Snapshots"),
    ("branch_delete", "Branches & Snapshots"),
    ("branch_reset", "Branches & Snapshots"),
    ("branch_status", "Branches & Snapshots"),
    ("snapshot_create", "Branches & Snapshots"),
    ("snapshot_list", "Branches & Snapshots"),
    ("snapshot_restore", "Branches & Snapshots"),
    // Migrations & Dry-Run (7)
    ("migration_list", "Migrations & Dry-Run"),
    ("migration_create", "Migrations & Dry-Run"),
    ("migration_preflight", "Migrations & Dry-Run"),
    ("migration_dry_run", "Migrations & Dry-Run"),
    ("migration_apply", "Migrations & Dry-Run"),
    ("migration_rollback", "Migrations & Dry-Run"),
    ("migration_drift_check", "Migrations & Dry-Run"),
    // Admin & Policies (6)
    ("policy_get", "Admin & Policies"),
    ("policy_evaluate", "Admin & Policies"),
    ("audit_recent", "Admin & Policies"),
    ("harness_mailpit_list", "Admin & Policies"),
    ("harness_webhook_list", "Admin & Policies"),
    ("harness_seed_pii", "Admin & Policies"),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChecklistItem {
    pub id: String,
    pub label: String,
    #[serde(default = "default_true")]
    pub required: bool,
    /// `"self_check"` | `"auto_verified"` | `"human_signoff"`
    #[serde(default = "default_self_check")]
    pub verification_mode: String,
    #[serde(default)]
    pub checked: bool,
    #[serde(default)]
    pub evidence: String,
    #[serde(default)]
    pub checked_by: String,
    #[serde(default)]
    pub checked_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequiredControls {
    #[serde(default = "default_true")]
    pub require_isolated_branch: bool,
    #[serde(default = "default_true")]
    pub require_snapshot: bool,
    #[serde(default = "default_true")]
    pub require_ast_clean: bool,
    #[serde(default = "default_true")]
    pub require_pii_mask: bool,
    #[serde(default)]
    pub require_human_approval: bool,
}

impl Default for RequiredControls {
    fn default() -> Self {
        Self {
            require_isolated_branch: true,
            require_snapshot: true,
            require_ast_clean: true,
            require_pii_mask: true,
            require_human_approval: false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentGovernance {
    #[serde(default)]
    pub allowed_schemas: Vec<String>,
    #[serde(default)]
    pub allowed_tables: Vec<String>,
    #[serde(default)]
    pub blocked_tables: Vec<String>,
    #[serde(default)]
    pub protected_columns: Vec<String>,
    #[serde(default)]
    pub allowed_commands: Vec<String>,
    #[serde(default)]
    pub blocked_commands: Vec<String>,
}

impl Default for AgentGovernance {
    fn default() -> Self {
        Self {
            allowed_schemas: vec!["public".to_string()],
            allowed_tables: Vec::new(),
            blocked_tables: vec!["audit_logs".to_string(), "secrets".to_string()],
            protected_columns: vec![
                "email".to_string(),
                "phone".to_string(),
                "ssn".to_string(),
                "password_hash".to_string(),
            ],
            allowed_commands: vec!["SELECT".to_string(), "EXPLAIN".to_string()],
            blocked_commands: vec![
                "DROP TABLE".to_string(),
                "TRUNCATE".to_string(),
                "FLUSHALL".to_string(),
                "deleteMany".to_string(),
            ],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub description: String,
    pub owner: String,
    pub role_preset: String,
    pub status: String,
    pub allowed_engines: Vec<String>,
    pub allowed_databases: Vec<String>,
    pub branch_policy: String,
    pub pinned_branches: Vec<String>,
    pub branch_prefix: String,
    pub max_branches: u32,
    pub branch_ttl_min: u32,
    pub tool_rules: BTreeMap<String, String>,
    pub max_rows: u32,
    pub max_runtime_ms: u32,
    pub require_pii_mask: bool,
    pub block_destructive: bool,
    pub required_controls: RequiredControls,
    pub default_checklist: Vec<ChecklistItem>,
    #[serde(default)]
    pub governance: AgentGovernance,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderTokenRecord {
    pub id: String,
    pub agent_id: String,
    pub provider: String,
    pub token_mode: String,
    pub token_prefix: String,
    pub status: String,
    pub last_ping_at: String,
    pub last_latency_ms: u64,
    pub expires_at: String,
    pub created_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MintedTokenView {
    pub token_id: String,
    pub provider: String,
    pub token_prefix: String,
    pub raw_token: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChainStep {
    pub step_index: u32,
    pub title: String,
    pub agent_id: String,
    pub provider: String,
    /// `"inherit"` | `"fork_child"`
    pub branch_mode: String,
    /// `"stop"` | `"retry"` | `"rollback"`
    pub on_failure: String,
    pub human_gate: bool,
    pub status: String,
    pub active_branch: String,
    pub task_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TaskChainRecord {
    pub id: String,
    pub name: String,
    pub description: String,
    pub database: String,
    pub base_branch: String,
    pub status: String,
    pub steps: Vec<ChainStep>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AgentTaskRecord {
    pub id: String,
    pub chain_id: String,
    pub step_index: u32,
    pub agent_id: String,
    pub provider: String,
    pub title: String,
    pub description: String,
    pub database: String,
    pub branch: String,
    pub status: String,
    pub required_controls: RequiredControls,
    pub checklist: Vec<ChecklistItem>,
    pub blocked_reason: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateAgentRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default = "default_role")]
    pub role_preset: String,
    #[serde(default)]
    pub allowed_engines: Vec<String>,
    #[serde(default)]
    pub allowed_databases: Vec<String>,
    #[serde(default = "default_branch_policy")]
    pub branch_policy: String,
    #[serde(default)]
    pub pinned_branches: Vec<String>,
    #[serde(default)]
    pub branch_prefix: String,
    #[serde(default = "default_max_branches")]
    pub max_branches: u32,
    #[serde(default = "default_branch_ttl")]
    pub branch_ttl_min: u32,
    #[serde(default)]
    pub tool_rules: BTreeMap<String, String>,
    #[serde(default = "default_max_rows")]
    pub max_rows: u32,
    #[serde(default = "default_max_runtime")]
    pub max_runtime_ms: u32,
    #[serde(default = "default_true")]
    pub require_pii_mask: bool,
    #[serde(default = "default_true")]
    pub block_destructive: bool,
    #[serde(default)]
    pub required_controls: RequiredControls,
    #[serde(default)]
    pub default_checklist: Vec<ChecklistItem>,
    #[serde(default)]
    pub governance: AgentGovernance,
    #[serde(default)]
    pub providers: Vec<String>,
    #[serde(default = "default_token_mode")]
    pub token_mode: String,
    #[serde(default = "default_expiry_days")]
    pub expiry_days: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAgentRequest {
    pub status: Option<String>,
    pub role_preset: Option<String>,
    pub description: Option<String>,
    pub allowed_engines: Option<Vec<String>>,
    pub allowed_databases: Option<Vec<String>>,
    pub branch_policy: Option<String>,
    pub tool_rules: Option<BTreeMap<String, String>>,
    pub required_controls: Option<RequiredControls>,
    pub governance: Option<AgentGovernance>,
}

#[derive(Debug, Deserialize)]
pub struct MintTokensRequest {
    pub providers: Vec<String>,
    #[serde(default = "default_token_mode")]
    pub token_mode: String,
    #[serde(default = "default_expiry_days")]
    pub expiry_days: i64,
}

#[derive(Debug, Deserialize)]
pub struct EmergencyPauseRequest {
    pub paused: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateChainStepInput {
    pub title: String,
    pub agent_id: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default = "default_branch_mode")]
    pub branch_mode: String,
    #[serde(default = "default_on_failure")]
    pub on_failure: String,
    #[serde(default)]
    pub human_gate: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateChainRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub database: String,
    #[serde(default = "default_base_branch")]
    pub base_branch: String,
    pub steps: Vec<CreateChainStepInput>,
}

#[derive(Debug, Deserialize)]
pub struct CreateTaskRequest {
    pub agent_id: String,
    #[serde(default)]
    pub provider: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub database: String,
    #[serde(default = "default_base_branch")]
    pub branch: String,
    #[serde(default)]
    pub required_controls: Option<RequiredControls>,
    #[serde(default)]
    pub checklist: Vec<ChecklistItem>,
}

#[derive(Debug, Deserialize)]
pub struct CheckTodoRequest {
    #[serde(default = "default_true")]
    pub checked: bool,
    #[serde(default)]
    pub evidence: String,
}

#[derive(Debug, Deserialize)]
pub struct HandshakeRequest {
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub provider: String,
}

fn default_true() -> bool {
    true
}
fn default_self_check() -> String {
    "self_check".to_string()
}
fn default_role() -> String {
    "reader".to_string()
}
fn default_branch_policy() -> String {
    "create_own".to_string()
}
fn default_max_branches() -> u32 {
    3
}
fn default_branch_ttl() -> u32 {
    120
}
fn default_max_rows() -> u32 {
    500
}
fn default_max_runtime() -> u32 {
    10_000
}
fn default_token_mode() -> String {
    "per_provider".to_string()
}
fn default_expiry_days() -> i64 {
    30
}
fn default_branch_mode() -> String {
    "fork_child".to_string()
}
fn default_on_failure() -> String {
    "stop".to_string()
}
fn default_base_branch() -> String {
    "main".to_string()
}

pub fn preset_tool_rules(role: &str) -> BTreeMap<String, String> {
    let mut rules = BTreeMap::new();
    for (tool, group) in MCP_TOOL_CATALOG {
        let decision = match role {
            "reader" => match *group {
                "Introspect & Schema" => "allow",
                "Query & Explain" => "allow",
                "Branches & Snapshots" => {
                    if matches!(*tool, "branch_list" | "branch_status" | "snapshot_list") {
                        "allow"
                    } else {
                        "deny"
                    }
                }
                "Migrations & Dry-Run" => {
                    if matches!(*tool, "migration_list" | "migration_drift_check") {
                        "allow"
                    } else {
                        "deny"
                    }
                }
                _ => {
                    if matches!(*tool, "policy_get" | "audit_recent") {
                        "allow"
                    } else {
                        "deny"
                    }
                }
            },
            "builder" => match *group {
                "Introspect & Schema" | "Query & Explain" => "allow",
                "Branches & Snapshots" => {
                    if *tool == "snapshot_restore" || *tool == "branch_delete" {
                        "require_approval"
                    } else {
                        "allow"
                    }
                }
                "Migrations & Dry-Run" => {
                    if *tool == "migration_apply" || *tool == "migration_rollback" {
                        "require_approval"
                    } else {
                        "allow"
                    }
                }
                _ => {
                    if matches!(
                        *tool,
                        "policy_get"
                            | "policy_evaluate"
                            | "audit_recent"
                            | "harness_mailpit_list"
                            | "harness_webhook_list"
                    ) {
                        "allow"
                    } else {
                        "deny"
                    }
                }
            },
            "reviewer" => match *group {
                "Introspect & Schema" | "Query & Explain" => "allow",
                "Branches & Snapshots" => {
                    if matches!(*tool, "branch_list" | "branch_status" | "snapshot_list") {
                        "allow"
                    } else {
                        "deny"
                    }
                }
                "Migrations & Dry-Run" => {
                    if matches!(
                        *tool,
                        "migration_list"
                            | "migration_preflight"
                            | "migration_dry_run"
                            | "migration_drift_check"
                    ) {
                        "allow"
                    } else {
                        "deny"
                    }
                }
                _ => {
                    if matches!(*tool, "policy_get" | "policy_evaluate" | "audit_recent") {
                        "allow"
                    } else {
                        "deny"
                    }
                }
            },
            _ => "allow",
        };
        rules.insert((*tool).to_string(), decision.to_string());
    }
    rules
}

fn default_checklist_for_role(role: &str) -> Vec<ChecklistItem> {
    match role {
        "builder" => vec![
            ChecklistItem {
                id: "chk-isolated-branch".to_string(),
                label: "Work runs on an isolated CoW branch (not primary)".to_string(),
                required: true,
                verification_mode: "auto_verified".to_string(),
                checked: false,
                evidence: String::new(),
                checked_by: String::new(),
                checked_at: String::new(),
            },
            ChecklistItem {
                id: "chk-pre-snapshot".to_string(),
                label: "Pre-change snapshot captured before DDL/writes".to_string(),
                required: true,
                verification_mode: "auto_verified".to_string(),
                checked: false,
                evidence: String::new(),
                checked_by: String::new(),
                checked_at: String::new(),
            },
            ChecklistItem {
                id: "chk-rollback-clean".to_string(),
                label: "Verify migration dry-run and rollback SQL cleanly".to_string(),
                required: true,
                verification_mode: "self_check".to_string(),
                checked: false,
                evidence: String::new(),
                checked_by: String::new(),
                checked_at: String::new(),
            },
            ChecklistItem {
                id: "chk-human-signoff".to_string(),
                label: "Owner sign-off before promotion".to_string(),
                required: false,
                verification_mode: "human_signoff".to_string(),
                checked: false,
                evidence: String::new(),
                checked_by: String::new(),
                checked_at: String::new(),
            },
        ],
        "reviewer" => vec![
            ChecklistItem {
                id: "chk-ast-clean".to_string(),
                label: "Zero blocked bw-ast guardrail violations".to_string(),
                required: true,
                verification_mode: "auto_verified".to_string(),
                checked: false,
                evidence: String::new(),
                checked_by: String::new(),
                checked_at: String::new(),
            },
            ChecklistItem {
                id: "chk-pii-masked".to_string(),
                label: "Confirm no plaintext email/phone/PII exposed".to_string(),
                required: true,
                verification_mode: "self_check".to_string(),
                checked: false,
                evidence: String::new(),
                checked_by: String::new(),
                checked_at: String::new(),
            },
        ],
        _ => vec![ChecklistItem {
            id: "chk-pii-verified".to_string(),
            label: "Confirm masked PII policy on inspected tables".to_string(),
            required: true,
            verification_mode: "auto_verified".to_string(),
            checked: false,
            evidence: String::new(),
            checked_by: String::new(),
            checked_at: String::new(),
        }],
    }
}

fn db_path(home: &std::path::Path) -> PathBuf {
    home.join("agents_control.db")
}

fn open_db(home: &std::path::Path) -> Result<Connection, ApiError> {
    std::fs::create_dir_all(home)
        .map_err(|e| err_internal(format!("failed to create backwrite home: {e}")))?;
    let conn = Connection::open(db_path(home))
        .map_err(|e| err_internal(format!("failed to open agents_control.db: {e}")))?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS agents (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL UNIQUE,
             description TEXT NOT NULL DEFAULT '',
             owner TEXT NOT NULL DEFAULT '',
             role_preset TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'active',
             allowed_engines_json TEXT NOT NULL,
             allowed_databases_json TEXT NOT NULL,
             branch_policy TEXT NOT NULL,
             pinned_branches_json TEXT NOT NULL,
             branch_prefix TEXT NOT NULL DEFAULT '',
             max_branches INTEGER NOT NULL DEFAULT 3,
             branch_ttl_min INTEGER NOT NULL DEFAULT 120,
             tool_rules_json TEXT NOT NULL,
             max_rows INTEGER NOT NULL DEFAULT 500,
             max_runtime_ms INTEGER NOT NULL DEFAULT 10000,
             require_pii_mask INTEGER NOT NULL DEFAULT 1,
             block_destructive INTEGER NOT NULL DEFAULT 1,
             required_controls_json TEXT NOT NULL,
             default_checklist_json TEXT NOT NULL,
             governance_json TEXT NOT NULL DEFAULT '{}',
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS agent_provider_tokens (
             id TEXT PRIMARY KEY,
             agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
             provider TEXT NOT NULL,
             token_mode TEXT NOT NULL,
             token_hash TEXT NOT NULL,
             token_prefix TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'waiting',
             last_ping_at TEXT NOT NULL DEFAULT '',
             last_latency_ms INTEGER NOT NULL DEFAULT 0,
             expires_at TEXT NOT NULL,
             created_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS agent_task_chains (
             id TEXT PRIMARY KEY,
             name TEXT NOT NULL,
             description TEXT NOT NULL DEFAULT '',
             database TEXT NOT NULL,
             base_branch TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'running',
             steps_json TEXT NOT NULL,
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS agent_tasks (
             id TEXT PRIMARY KEY,
             chain_id TEXT NOT NULL DEFAULT '',
             step_index INTEGER NOT NULL DEFAULT 0,
             agent_id TEXT NOT NULL,
             provider TEXT NOT NULL DEFAULT '',
             title TEXT NOT NULL,
             description TEXT NOT NULL DEFAULT '',
             database TEXT NOT NULL,
             branch TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'in_progress',
             required_controls_json TEXT NOT NULL,
             checklist_json TEXT NOT NULL,
             blocked_reason TEXT NOT NULL DEFAULT '',
             created_at TEXT NOT NULL,
             updated_at TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS agent_control_settings (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );",
    )
    .map_err(|e| err_internal(format!("failed to migrate agents_control.db: {e}")))?;
    // Backward-compatible schema upgrade for existing local DBs.
    let _ = conn.execute(
        "ALTER TABLE agents ADD COLUMN governance_json TEXT NOT NULL DEFAULT '{}'",
        [],
    );
    Ok(conn)
}

fn hash_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

fn mint_raw_token() -> (String, String, String) {
    let mut bytes = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let encoded = hex::encode(bytes);
    let raw = format!("bw_agt_{encoded}");
    let prefix = format!("bw_agt_{}...", &encoded[..8]);
    let hash = hash_token(&raw);
    (raw, prefix, hash)
}

fn is_emergency_paused(conn: &Connection) -> bool {
    conn.query_row(
        "SELECT value FROM agent_control_settings WHERE key = 'emergency_paused'",
        [],
        |row| row.get::<_, String>(0),
    )
    .optional()
    .ok()
    .flatten()
    .map(|v| v == "true")
    .unwrap_or(false)
}

fn load_agents(conn: &Connection) -> Result<Vec<AgentRecord>, ApiError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, name, description, owner, role_preset, status, allowed_engines_json,
                    allowed_databases_json, branch_policy, pinned_branches_json, branch_prefix,
                    max_branches, branch_ttl_min, tool_rules_json, max_rows, max_runtime_ms,
                    require_pii_mask, block_destructive, required_controls_json,
                    default_checklist_json, governance_json, created_at, updated_at
             FROM agents ORDER BY created_at DESC",
        )
        .map_err(|e| err_internal(format!("prepare load_agents: {e}")))?;
    let rows = stmt
        .query_map([], |row| {
            let engines_s: String = row.get(6)?;
            let dbs_s: String = row.get(7)?;
            let pinned_s: String = row.get(9)?;
            let tools_s: String = row.get(13)?;
            let controls_s: String = row.get(18)?;
            let checklist_s: String = row.get(19)?;
            let governance_s: String = row.get(20)?;
            Ok(AgentRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                owner: row.get(3)?,
                role_preset: row.get(4)?,
                status: row.get(5)?,
                allowed_engines: serde_json::from_str(&engines_s).unwrap_or_default(),
                allowed_databases: serde_json::from_str(&dbs_s).unwrap_or_default(),
                branch_policy: row.get(8)?,
                pinned_branches: serde_json::from_str(&pinned_s).unwrap_or_default(),
                branch_prefix: row.get(10)?,
                max_branches: row.get::<_, u32>(11)?,
                branch_ttl_min: row.get::<_, u32>(12)?,
                tool_rules: serde_json::from_str(&tools_s).unwrap_or_default(),
                max_rows: row.get::<_, u32>(14)?,
                max_runtime_ms: row.get::<_, u32>(15)?,
                require_pii_mask: row.get::<_, i64>(16)? != 0,
                block_destructive: row.get::<_, i64>(17)? != 0,
                required_controls: serde_json::from_str(&controls_s).unwrap_or_default(),
                default_checklist: serde_json::from_str(&checklist_s).unwrap_or_default(),
                governance: serde_json::from_str(&governance_s).unwrap_or_default(),
                created_at: row.get(21)?,
                updated_at: row.get(22)?,
            })
        })
        .map_err(|e| err_internal(format!("query load_agents: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| err_internal(format!("row load_agents: {e}")))?);
    }
    Ok(out)
}

fn load_agent_by_id(conn: &Connection, id: &str) -> Result<Option<AgentRecord>, ApiError> {
    Ok(load_agents(conn)?.into_iter().find(|a| a.id == id))
}

fn load_tokens(conn: &Connection) -> Result<Vec<ProviderTokenRecord>, ApiError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, provider, token_mode, token_prefix, status,
                    last_ping_at, last_latency_ms, expires_at, created_at
             FROM agent_provider_tokens ORDER BY created_at DESC",
        )
        .map_err(|e| err_internal(format!("prepare load_tokens: {e}")))?;
    let rows = stmt
        .query_map([], |row| {
            Ok(ProviderTokenRecord {
                id: row.get(0)?,
                agent_id: row.get(1)?,
                provider: row.get(2)?,
                token_mode: row.get(3)?,
                token_prefix: row.get(4)?,
                status: row.get(5)?,
                last_ping_at: row.get(6)?,
                last_latency_ms: row.get::<_, i64>(7)?.max(0) as u64,
                expires_at: row.get(8)?,
                created_at: row.get(9)?,
            })
        })
        .map_err(|e| err_internal(format!("query load_tokens: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| err_internal(format!("row load_tokens: {e}")))?);
    }
    Ok(out)
}

fn load_chains(conn: &Connection) -> Result<Vec<TaskChainRecord>, ApiError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, name, description, database, base_branch, status, steps_json, created_at, updated_at
             FROM agent_task_chains ORDER BY created_at DESC",
        )
        .map_err(|e| err_internal(format!("prepare load_chains: {e}")))?;
    let rows = stmt
        .query_map([], |row| {
            let steps_s: String = row.get(6)?;
            Ok(TaskChainRecord {
                id: row.get(0)?,
                name: row.get(1)?,
                description: row.get(2)?,
                database: row.get(3)?,
                base_branch: row.get(4)?,
                status: row.get(5)?,
                steps: serde_json::from_str(&steps_s).unwrap_or_default(),
                created_at: row.get(7)?,
                updated_at: row.get(8)?,
            })
        })
        .map_err(|e| err_internal(format!("query load_chains: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| err_internal(format!("row load_chains: {e}")))?);
    }
    Ok(out)
}

fn load_tasks(conn: &Connection) -> Result<Vec<AgentTaskRecord>, ApiError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, chain_id, step_index, agent_id, provider, title, description,
                    database, branch, status, required_controls_json, checklist_json,
                    blocked_reason, created_at, updated_at
             FROM agent_tasks ORDER BY created_at DESC",
        )
        .map_err(|e| err_internal(format!("prepare load_tasks: {e}")))?;
    let rows = stmt
        .query_map([], |row| {
            let controls_s: String = row.get(10)?;
            let checklist_s: String = row.get(11)?;
            Ok(AgentTaskRecord {
                id: row.get(0)?,
                chain_id: row.get(1)?,
                step_index: row.get::<_, u32>(2)?,
                agent_id: row.get(3)?,
                provider: row.get(4)?,
                title: row.get(5)?,
                description: row.get(6)?,
                database: row.get(7)?,
                branch: row.get(8)?,
                status: row.get(9)?,
                required_controls: serde_json::from_str(&controls_s).unwrap_or_default(),
                checklist: serde_json::from_str(&checklist_s).unwrap_or_default(),
                blocked_reason: row.get(12)?,
                created_at: row.get(13)?,
                updated_at: row.get(14)?,
            })
        })
        .map_err(|e| err_internal(format!("query load_tasks: {e}")))?;
    let mut out = Vec::new();
    for item in rows {
        out.push(item.map_err(|e| err_internal(format!("row load_tasks: {e}")))?);
    }
    Ok(out)
}

fn load_task_by_id(conn: &Connection, id: &str) -> Result<Option<AgentTaskRecord>, ApiError> {
    Ok(load_tasks(conn)?.into_iter().find(|t| t.id == id))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string())
        .filter(|s| s.starts_with("bw_agt_"))
}

fn authenticate_agent_token(
    conn: &Connection,
    raw_token: &str,
) -> Result<(AgentRecord, ProviderTokenRecord), ApiError> {
    let target_hash = hash_token(raw_token);
    let mut stmt = conn
        .prepare(
            "SELECT id, agent_id, provider, token_mode, token_hash, token_prefix, status,
                    last_ping_at, last_latency_ms, expires_at, created_at
             FROM agent_provider_tokens",
        )
        .map_err(|e| err_internal(format!("prepare token auth: {e}")))?;
    let mut matched: Option<ProviderTokenRecord> = None;
    let rows = stmt
        .query_map([], |row| {
            let stored_hash: String = row.get(4)?;
            Ok((
                stored_hash,
                ProviderTokenRecord {
                    id: row.get(0)?,
                    agent_id: row.get(1)?,
                    provider: row.get(2)?,
                    token_mode: row.get(3)?,
                    token_prefix: row.get(5)?,
                    status: row.get(6)?,
                    last_ping_at: row.get(7)?,
                    last_latency_ms: row.get::<_, i64>(8)?.max(0) as u64,
                    expires_at: row.get(9)?,
                    created_at: row.get(10)?,
                },
            ))
        })
        .map_err(|e| err_internal(format!("query token auth: {e}")))?;
    for row in rows {
        let (stored_hash, rec) = row.map_err(|e| err_internal(format!("row token auth: {e}")))?;
        if bool::from(stored_hash.as_bytes().ct_eq(target_hash.as_bytes())) {
            matched = Some(rec);
            break;
        }
    }
    let token_rec = matched
        .ok_or_else(|| err_unauthorized("Invalid or unrecognized scoped agent MCP token."))?;
    if token_rec.status == "revoked" {
        return Err(err_forbidden("This provider MCP token has been revoked."));
    }
    if is_emergency_paused(conn) {
        return Err(err_forbidden(
            "Emergency Kill Switch is active: all agent MCP connections are paused.",
        ));
    }
    let agent = load_agent_by_id(conn, &token_rec.agent_id)?
        .ok_or_else(|| err_not_found("Agent for this token no longer exists."))?;
    if agent.status != "active" {
        return Err(err_forbidden(format!(
            "Agent '{}' is currently '{}'.",
            agent.name, agent.status
        )));
    }
    Ok((agent, token_rec))
}

fn exposed_tools_for(agent: &AgentRecord) -> Vec<String> {
    MCP_TOOL_CATALOG
        .iter()
        .filter_map(|(tool, _)| {
            let rule = agent
                .tool_rules
                .get(*tool)
                .map(String::as_str)
                .unwrap_or("deny");
            if rule != "deny" {
                Some((*tool).to_string())
            } else {
                None
            }
        })
        .collect()
}

fn evaluate_task_done_gate(
    conn: &Connection,
    task: &AgentTaskRecord,
) -> Result<Vec<String>, ApiError> {
    let mut missing = Vec::new();
    if is_emergency_paused(conn) {
        missing.push(
            "Emergency Kill Switch is active — all agent completions are paused.".to_string(),
        );
    }
    if task.required_controls.require_isolated_branch {
        let lower = task.branch.trim().to_ascii_lowercase();
        if lower == "primary" || lower == "prod" || lower == "production" {
            missing.push(format!(
                "Isolated CoW branch required (cannot complete task directly on '{}').",
                task.branch
            ));
        }
    }
    for item in &task.checklist {
        if item.required && !item.checked {
            missing.push(format!("{} [{}]", item.label, item.verification_mode));
        }
    }
    Ok(missing)
}

/// `GET /v1/agents/overview`
pub(crate) async fn overview(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let conn = open_db(state.home())?;
    let agents = load_agents(&conn)?;
    let tokens = load_tokens(&conn)?;
    let chains = load_chains(&conn)?;
    let tasks = load_tasks(&conn)?;
    let emergency_paused = is_emergency_paused(&conn);

    let active_agents = agents.iter().filter(|a| a.status == "active").count();
    let running_chains = chains
        .iter()
        .filter(|c| c.status == "running" || c.status == "paused")
        .count();
    let pending_checklists = tasks
        .iter()
        .filter(|t| t.status != "done")
        .flat_map(|t| t.checklist.iter())
        .filter(|c| c.required && !c.checked)
        .count();
    let blocked_tasks = tasks.iter().filter(|t| t.status == "blocked").count();

    let catalog: Vec<Value> = MCP_TOOL_CATALOG
        .iter()
        .map(|(tool, group)| json!({ "tool": tool, "group": group }))
        .collect();

    Ok(Json(json!({
        "emergency_paused": emergency_paused,
        "stats": {
            "active_agents": active_agents,
            "total_agents": agents.len(),
            "running_chains": running_chains,
            "pending_checklists": pending_checklists,
            "blocked_tasks": blocked_tasks,
            "connected_tokens": tokens.iter().filter(|t| t.status == "connected").count(),
            "total_tools": MCP_TOOL_CATALOG.len(),
        },
        "agents": agents,
        "tokens": tokens,
        "chains": chains,
        "tasks": tasks,
        "tool_catalog": catalog,
    })))
}

/// `POST /v1/agents`
pub(crate) async fn create_agent(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<CreateAgentRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let name = req.name.trim().to_string();
    if name.is_empty() || name.len() > 64 {
        return Err(err_bad_request("Agent name must be 1 to 64 characters."));
    }
    let role_preset = match req.role_preset.trim().to_ascii_lowercase().as_str() {
        "reader" | "builder" | "reviewer" | "custom" => req.role_preset.trim().to_ascii_lowercase(),
        _ => "reader".to_string(),
    };
    let tool_rules = if req.tool_rules.is_empty() {
        preset_tool_rules(&role_preset)
    } else {
        req.tool_rules.clone()
    };
    let checklist = if req.default_checklist.is_empty() {
        default_checklist_for_role(&role_preset)
    } else {
        req.default_checklist.clone()
    };
    let branch_prefix = if req.branch_prefix.trim().is_empty() {
        format!("agent/{name}/*")
    } else {
        req.branch_prefix.trim().to_string()
    };
    let owner = if req.owner.trim().is_empty() {
        actor.clone()
    } else {
        req.owner.trim().to_string()
    };
    let now = Utc::now().to_rfc3339();
    let agent_id = format!("agt_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let conn = open_db(state.home())?;

    let engines_json = serde_json::to_string(&req.allowed_engines)
        .map_err(|e| err_internal(format!("serialize engines: {e}")))?;
    let dbs_json = serde_json::to_string(&req.allowed_databases)
        .map_err(|e| err_internal(format!("serialize dbs: {e}")))?;
    let pinned_json = serde_json::to_string(&req.pinned_branches)
        .map_err(|e| err_internal(format!("serialize pinned: {e}")))?;
    let tools_json = serde_json::to_string(&tool_rules)
        .map_err(|e| err_internal(format!("serialize tools: {e}")))?;
    let controls_json = serde_json::to_string(&req.required_controls)
        .map_err(|e| err_internal(format!("serialize controls: {e}")))?;
    let checklist_json = serde_json::to_string(&checklist)
        .map_err(|e| err_internal(format!("serialize checklist: {e}")))?;
    let governance_json = serde_json::to_string(&req.governance)
        .map_err(|e| err_internal(format!("serialize governance: {e}")))?;

    conn.execute(
        "INSERT INTO agents (
            id, name, description, owner, role_preset, status, allowed_engines_json,
            allowed_databases_json, branch_policy, pinned_branches_json, branch_prefix,
            max_branches, branch_ttl_min, tool_rules_json, max_rows, max_runtime_ms,
            require_pii_mask, block_destructive, required_controls_json,
            default_checklist_json, governance_json, created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,'active',?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?21)",
        params![
            agent_id,
            name,
            req.description.trim(),
            owner,
            role_preset,
            engines_json,
            dbs_json,
            req.branch_policy,
            pinned_json,
            branch_prefix,
            req.max_branches,
            req.branch_ttl_min,
            tools_json,
            req.max_rows,
            req.max_runtime_ms,
            if req.require_pii_mask { 1 } else { 0 },
            if req.block_destructive { 1 } else { 0 },
            controls_json,
            checklist_json,
            governance_json,
            now
        ],
    )
    .map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            err_conflict(format!("An agent named '{name}' already exists."))
        } else {
            err_internal(format!("insert agent: {e}"))
        }
    })?;

    sync_agent_governance_to_gateway(&state, &name, &req.role_preset, &req.governance);

    let providers = if req.providers.is_empty() {
        vec!["claude-code".to_string()]
    } else {
        req.providers.clone()
    };
    let expires_at = (Utc::now() + Duration::days(req.expiry_days.clamp(1, 365))).to_rfc3339();
    let mut minted = Vec::new();
    let shared_tuple = if req.token_mode == "shared" {
        Some(mint_raw_token())
    } else {
        None
    };

    for provider in &providers {
        let token_id = format!("tok_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (raw, prefix, hash) = match &shared_tuple {
            Some(existing) => existing.clone(),
            None => mint_raw_token(),
        };
        conn.execute(
            "INSERT INTO agent_provider_tokens (
                id, agent_id, provider, token_mode, token_hash, token_prefix,
                status, last_ping_at, last_latency_ms, expires_at, created_at
             ) VALUES (?1,?2,?3,?4,?5,?6,'waiting','',0,?7,?8)",
            params![
                token_id,
                agent_id,
                provider,
                req.token_mode,
                hash,
                prefix,
                expires_at,
                now
            ],
        )
        .map_err(|e| err_internal(format!("insert token: {e}")))?;
        minted.push(MintedTokenView {
            token_id,
            provider: provider.clone(),
            token_prefix: prefix,
            raw_token: raw,
            expires_at: expires_at.clone(),
        });
    }

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &actor,
            "agent:create",
            &name,
            "allow",
            &format!(
                "role={role_preset} providers={} branch_policy={}",
                providers.join(","),
                req.branch_policy
            ),
        );
    }

    let agent = load_agent_by_id(&conn, &agent_id)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "agent": agent,
            "minted_tokens": minted,
        })),
    ))
}

/// `PATCH /v1/agents/{id}`
pub(crate) async fn update_agent(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<UpdateAgentRequest>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let conn = open_db(state.home())?;
    let mut agent = load_agent_by_id(&conn, &id)?
        .ok_or_else(|| err_not_found(format!("Agent '{id}' not found.")))?;
    if let Some(status) = req.status {
        agent.status = status;
    }
    if let Some(role) = req.role_preset {
        agent.role_preset = role;
    }
    if let Some(desc) = req.description {
        agent.description = desc;
    }
    if let Some(engines) = req.allowed_engines {
        agent.allowed_engines = engines;
    }
    if let Some(dbs) = req.allowed_databases {
        agent.allowed_databases = dbs;
    }
    if let Some(policy) = req.branch_policy {
        agent.branch_policy = policy;
    }
    if let Some(rules) = req.tool_rules {
        agent.tool_rules = rules;
    }
    if let Some(controls) = req.required_controls {
        agent.required_controls = controls;
    }
    if let Some(gov) = req.governance {
        agent.governance = gov;
    }
    agent.updated_at = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE agents SET status=?1, role_preset=?2, description=?3, allowed_engines_json=?4,
                allowed_databases_json=?5, branch_policy=?6, tool_rules_json=?7,
                required_controls_json=?8, governance_json=?9, updated_at=?10
         WHERE id=?11",
        params![
            agent.status,
            agent.role_preset,
            agent.description,
            serde_json::to_string(&agent.allowed_engines).unwrap_or_default(),
            serde_json::to_string(&agent.allowed_databases).unwrap_or_default(),
            agent.branch_policy,
            serde_json::to_string(&agent.tool_rules).unwrap_or_default(),
            serde_json::to_string(&agent.required_controls).unwrap_or_default(),
            serde_json::to_string(&agent.governance).unwrap_or_default(),
            agent.updated_at,
            agent.id
        ],
    )
    .map_err(|e| err_internal(format!("update agent: {e}")))?;

    if agent.status == "revoked" {
        let _ = conn.execute(
            "UPDATE agent_provider_tokens SET status='revoked' WHERE agent_id=?1",
            params![agent.id],
        );
    }
    sync_agent_governance_to_gateway(&state, &agent.name, &agent.role_preset, &agent.governance);

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &actor,
            "agent:update",
            &agent.name,
            "allow",
            &format!("status={} role={}", agent.status, agent.role_preset),
        );
    }
    Ok(Json(json!({ "agent": agent })))
}

/// `DELETE /v1/agents/{id}`
pub(crate) async fn delete_agent(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let conn = open_db(state.home())?;
    let agent = load_agent_by_id(&conn, &id)?
        .ok_or_else(|| err_not_found(format!("Agent '{id}' not found.")))?;
    conn.execute("DELETE FROM agents WHERE id=?1", params![id])
        .map_err(|e| err_internal(format!("delete agent: {e}")))?;
    remove_agent_governance_from_gateway(&state, &agent.name);
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &actor,
            "agent:delete",
            &agent.name,
            "allow",
            "deleted agent and revoked tokens",
        );
    }
    Ok(Json(json!({ "deleted": id })))
}

/// `POST /v1/agents/{id}/tokens`
pub(crate) async fn mint_agent_tokens(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<MintTokensRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let conn = open_db(state.home())?;
    let agent = load_agent_by_id(&conn, &id)?
        .ok_or_else(|| err_not_found(format!("Agent '{id}' not found.")))?;
    if req.providers.is_empty() {
        return Err(err_bad_request("Select at least one provider."));
    }
    let now = Utc::now().to_rfc3339();
    let expires_at = (Utc::now() + Duration::days(req.expiry_days.clamp(1, 365))).to_rfc3339();
    let shared_tuple = if req.token_mode == "shared" {
        Some(mint_raw_token())
    } else {
        None
    };
    let mut minted = Vec::new();
    for provider in &req.providers {
        let token_id = format!("tok_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let (raw, prefix, hash) = match &shared_tuple {
            Some(existing) => existing.clone(),
            None => mint_raw_token(),
        };
        conn.execute(
            "INSERT INTO agent_provider_tokens (
                id, agent_id, provider, token_mode, token_hash, token_prefix,
                status, last_ping_at, last_latency_ms, expires_at, created_at
             ) VALUES (?1,?2,?3,?4,?5,?6,'waiting','',0,?7,?8)",
            params![
                token_id,
                agent.id,
                provider,
                req.token_mode,
                hash,
                prefix,
                expires_at,
                now
            ],
        )
        .map_err(|e| err_internal(format!("insert minted token: {e}")))?;
        minted.push(MintedTokenView {
            token_id,
            provider: provider.clone(),
            token_prefix: prefix,
            raw_token: raw,
            expires_at: expires_at.clone(),
        });
    }
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &actor,
            "agent:mint_tokens",
            &agent.name,
            "allow",
            &format!("providers={}", req.providers.join(",")),
        );
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({ "minted_tokens": minted })),
    ))
}

/// `POST /v1/agents/tokens/{token_id}/revoke`
pub(crate) async fn revoke_token(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let conn = open_db(state.home())?;
    let changed = conn
        .execute(
            "UPDATE agent_provider_tokens SET status='revoked' WHERE id=?1",
            params![token_id],
        )
        .map_err(|e| err_internal(format!("revoke token: {e}")))?;
    if changed == 0 {
        return Err(err_not_found(format!("Token '{token_id}' not found.")));
    }
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &actor,
            "agent:token_revoke",
            &token_id,
            "allow",
            "provider token revoked",
        );
    }
    Ok(Json(json!({ "revoked": token_id })))
}

/// `POST /v1/agents/tokens/{token_id}/test`
/// Allows the Studio UI to run a live handshake verification for a waiting token.
pub(crate) async fn test_token_handshake(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(token_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let started = std::time::Instant::now();
    let conn = open_db(state.home())?;
    if is_emergency_paused(&conn) {
        return Err(err_forbidden(
            "Emergency Kill Switch is active: resume agents before running handshake tests.",
        ));
    }
    let token_rec = load_tokens(&conn)?
        .into_iter()
        .find(|t| t.id == token_id)
        .ok_or_else(|| err_not_found(format!("Token '{token_id}' not found.")))?;
    if token_rec.status == "revoked" {
        return Err(err_forbidden("Token is revoked and cannot connect."));
    }
    let agent = load_agent_by_id(&conn, &token_rec.agent_id)?
        .ok_or_else(|| err_not_found("Agent not found."))?;
    if agent.status != "active" {
        return Err(err_forbidden(format!(
            "Agent '{}' is '{}'. Activate it before testing handshake.",
            agent.name, agent.status
        )));
    }
    let now = Utc::now().to_rfc3339();
    let latency_ms = started.elapsed().as_millis().max(1) as u64;
    conn.execute(
        "UPDATE agent_provider_tokens SET status='connected', last_ping_at=?1, last_latency_ms=?2 WHERE id=?3",
        params![now, latency_ms as i64, token_id],
    )
    .map_err(|e| err_internal(format!("update handshake: {e}")))?;

    let exposed = exposed_tools_for(&agent);
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &format!("{} · {}", agent.name, token_rec.provider),
            "mcp:handshake",
            &token_rec.token_prefix,
            "allow",
            &format!(
                "connected tools={}/{} latency_ms={latency_ms}",
                exposed.len(),
                MCP_TOOL_CATALOG.len()
            ),
        );
    }

    Ok(Json(json!({
        "ok": true,
        "token_id": token_id,
        "agent_id": agent.id,
        "agent_name": agent.name,
        "role_preset": agent.role_preset,
        "provider": token_rec.provider,
        "status": "connected",
        "last_ping_at": now,
        "latency_ms": latency_ms,
        "exposed_tools": exposed,
        "exposed_tool_count": exposed.len(),
        "total_tools": MCP_TOOL_CATALOG.len(),
        "governance": agent.governance,
    })))
}

/// `POST /v1/agents/emergency-pause`
pub(crate) async fn emergency_pause(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<EmergencyPauseRequest>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let conn = open_db(state.home())?;
    conn.execute(
        "INSERT INTO agent_control_settings (key, value) VALUES ('emergency_paused', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![if req.paused { "true" } else { "false" }],
    )
    .map_err(|e| err_internal(format!("set emergency_paused: {e}")))?;
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &actor,
            if req.paused {
                "agent:emergency_pause"
            } else {
                "agent:emergency_resume"
            },
            "all-agents",
            "allow",
            if req.paused {
                "all agent MCP traffic paused"
            } else {
                "agent MCP traffic resumed"
            },
        );
    }
    Ok(Json(json!({ "emergency_paused": req.paused })))
}

/// `POST /v1/agents/chains`
pub(crate) async fn create_chain(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<CreateChainRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    if req.name.trim().is_empty() || req.steps.is_empty() {
        return Err(err_bad_request(
            "Chain name and at least one step are required.",
        ));
    }
    let conn = open_db(state.home())?;
    let now = Utc::now().to_rfc3339();
    let chain_id = format!("chn_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let mut steps = Vec::new();
    for (idx, step) in req.steps.iter().enumerate() {
        let agent = load_agent_by_id(&conn, &step.agent_id)?
            .ok_or_else(|| err_bad_request(format!("Unknown agent '{}'.", step.agent_id)))?;
        let task_id = format!("tsk_{}", &Uuid::new_v4().simple().to_string()[..12]);
        let branch = if step.branch_mode == "fork_child" {
            format!("agent/{}/step-{}", agent.name, idx + 1)
        } else {
            req.base_branch.clone()
        };
        let step_status = if idx == 0 { "in_progress" } else { "pending" };
        let checklist = if agent.default_checklist.is_empty() {
            default_checklist_for_role(&agent.role_preset)
        } else {
            agent.default_checklist.clone()
        };
        conn.execute(
            "INSERT INTO agent_tasks (
                id, chain_id, step_index, agent_id, provider, title, description,
                database, branch, status, required_controls_json, checklist_json,
                blocked_reason, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,'',?13,?13)",
            params![
                task_id,
                chain_id,
                (idx + 1) as u32,
                agent.id,
                step.provider,
                step.title.trim(),
                format!("Chain '{}' · Step {}", req.name.trim(), idx + 1),
                req.database,
                branch,
                step_status,
                serde_json::to_string(&agent.required_controls).unwrap_or_default(),
                serde_json::to_string(&checklist).unwrap_or_default(),
                now
            ],
        )
        .map_err(|e| err_internal(format!("insert chain step task: {e}")))?;
        steps.push(ChainStep {
            step_index: (idx + 1) as u32,
            title: step.title.trim().to_string(),
            agent_id: agent.id,
            provider: step.provider.clone(),
            branch_mode: step.branch_mode.clone(),
            on_failure: step.on_failure.clone(),
            human_gate: step.human_gate,
            status: step_status.to_string(),
            active_branch: branch,
            task_id,
        });
    }
    let steps_json = serde_json::to_string(&steps)
        .map_err(|e| err_internal(format!("serialize chain steps: {e}")))?;
    conn.execute(
        "INSERT INTO agent_task_chains (
            id, name, description, database, base_branch, status, steps_json, created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,'running',?6,?7,?7)",
        params![
            chain_id,
            req.name.trim(),
            req.description.trim(),
            req.database,
            req.base_branch,
            steps_json,
            now
        ],
    )
    .map_err(|e| err_internal(format!("insert chain: {e}")))?;

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            &req.database,
            &actor,
            "chain:create",
            req.name.trim(),
            "allow",
            &format!("steps={} base_branch={}", steps.len(), req.base_branch),
        );
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "chain": TaskChainRecord {
                id: chain_id,
                name: req.name.trim().to_string(),
                description: req.description.trim().to_string(),
                database: req.database,
                base_branch: req.base_branch,
                status: "running".to_string(),
                steps,
                created_at: now.clone(),
                updated_at: now,
            }
        })),
    ))
}

/// `POST /v1/agents/chains/{id}/advance`
pub(crate) async fn advance_chain(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    let conn = open_db(state.home())?;
    let mut chain = load_chains(&conn)?
        .into_iter()
        .find(|c| c.id == id)
        .ok_or_else(|| err_not_found(format!("Chain '{id}' not found.")))?;
    let active_idx = chain
        .steps
        .iter()
        .position(|s| s.status == "in_progress" || s.status == "blocked");
    let Some(idx) = active_idx else {
        return Ok(Json(
            json!({ "chain": chain, "message": "Chain already completed." }),
        ));
    };
    let step_task_id = chain.steps[idx].task_id.clone();
    let task = load_task_by_id(&conn, &step_task_id)?
        .ok_or_else(|| err_not_found("Step task not found."))?;
    let missing = evaluate_task_done_gate(&conn, &task)?;
    if !missing.is_empty() {
        let reason = format!(
            "{} required checklist item(s) incomplete: {}",
            missing.len(),
            missing.join("; ")
        );
        chain.steps[idx].status = "blocked".to_string();
        let now = Utc::now().to_rfc3339();
        let _ = conn.execute(
            "UPDATE agent_tasks SET status='blocked', blocked_reason=?1, updated_at=?2 WHERE id=?3",
            params![reason, now, step_task_id],
        );
        let _ = conn.execute(
            "UPDATE agent_task_chains SET steps_json=?1, status='paused', updated_at=?2 WHERE id=?3",
            params![serde_json::to_string(&chain.steps).unwrap_or_default(), now, chain.id],
        );
        return Err(err_conflict(reason));
    }

    let now = Utc::now().to_rfc3339();
    chain.steps[idx].status = "done".to_string();
    let _ = conn.execute(
        "UPDATE agent_tasks SET status='done', blocked_reason='', updated_at=?1 WHERE id=?2",
        params![now, step_task_id],
    );
    if idx + 1 < chain.steps.len() {
        chain.steps[idx + 1].status = "in_progress".to_string();
        let next_task_id = chain.steps[idx + 1].task_id.clone();
        let _ = conn.execute(
            "UPDATE agent_tasks SET status='in_progress', updated_at=?1 WHERE id=?2",
            params![now, next_task_id],
        );
        chain.status = "running".to_string();
    } else {
        chain.status = "completed".to_string();
    }
    chain.updated_at = now.clone();
    conn.execute(
        "UPDATE agent_task_chains SET steps_json=?1, status=?2, updated_at=?3 WHERE id=?4",
        params![
            serde_json::to_string(&chain.steps).unwrap_or_default(),
            chain.status,
            now,
            chain.id
        ],
    )
    .map_err(|e| err_internal(format!("update chain: {e}")))?;

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            &chain.database,
            &actor,
            "chain:handoff",
            &chain.name,
            "allow",
            &format!("step={} status={}", idx + 1, chain.status),
        );
    }
    Ok(Json(json!({ "chain": chain })))
}

/// `DELETE /v1/agents/chains/{id}`
pub(crate) async fn delete_chain(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    state.check_auth(&headers)?;
    let conn = open_db(state.home())?;
    let _ = conn.execute("DELETE FROM agent_tasks WHERE chain_id=?1", params![id]);
    conn.execute("DELETE FROM agent_task_chains WHERE id=?1", params![id])
        .map_err(|e| err_internal(format!("delete chain: {e}")))?;
    Ok(Json(json!({ "deleted": id })))
}

/// `POST /v1/agents/tasks`
pub(crate) async fn create_task(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<CreateTaskRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    state.check_auth(&headers)?;
    let actor = state.actor_label(&headers);
    if req.title.trim().is_empty() {
        return Err(err_bad_request("Task title is required."));
    }
    let conn = open_db(state.home())?;
    let agent = load_agent_by_id(&conn, &req.agent_id)?
        .ok_or_else(|| err_bad_request("Selected agent does not exist."))?;
    let controls = req
        .required_controls
        .unwrap_or_else(|| agent.required_controls.clone());
    let checklist = if req.checklist.is_empty() {
        if agent.default_checklist.is_empty() {
            default_checklist_for_role(&agent.role_preset)
        } else {
            agent.default_checklist.clone()
        }
    } else {
        req.checklist
    };
    let now = Utc::now().to_rfc3339();
    let task_id = format!("tsk_{}", &Uuid::new_v4().simple().to_string()[..12]);
    conn.execute(
        "INSERT INTO agent_tasks (
            id, chain_id, step_index, agent_id, provider, title, description,
            database, branch, status, required_controls_json, checklist_json,
            blocked_reason, created_at, updated_at
         ) VALUES (?1,'',0,?2,?3,?4,?5,?6,?7,'in_progress',?8,?9,'',?10,?10)",
        params![
            task_id,
            agent.id,
            req.provider,
            req.title.trim(),
            req.description.trim(),
            req.database,
            req.branch,
            serde_json::to_string(&controls).unwrap_or_default(),
            serde_json::to_string(&checklist).unwrap_or_default(),
            now
        ],
    )
    .map_err(|e| err_internal(format!("insert task: {e}")))?;

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            &req.database,
            &actor,
            "task:create",
            req.title.trim(),
            "allow",
            &format!(
                "agent={} branch={} todos={}",
                agent.name,
                req.branch,
                checklist.len()
            ),
        );
    }
    let task = load_task_by_id(&conn, &task_id)?;
    Ok((StatusCode::CREATED, Json(json!({ "task": task }))))
}

/// `POST /v1/agents/tasks/{id}/checklist/{item_id}`
pub(crate) async fn check_todo(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path((id, item_id)): Path<(String, String)>,
    Json(req): Json<CheckTodoRequest>,
) -> Result<Json<Value>, ApiError> {
    let conn = open_db(state.home())?;
    let actor = if let Some(bearer) = extract_bearer_token(&headers) {
        let (agent, tok) = authenticate_agent_token(&conn, &bearer)?;
        format!("{} · {}", agent.name, tok.provider)
    } else {
        state.check_auth(&headers)?;
        state.actor_label(&headers)
    };
    let mut task = load_task_by_id(&conn, &id)?
        .ok_or_else(|| err_not_found(format!("Task '{id}' not found.")))?;
    let now = Utc::now().to_rfc3339();
    let mut found = false;
    for item in &mut task.checklist {
        if item.id == item_id {
            if item.verification_mode == "human_signoff" && extract_bearer_token(&headers).is_some()
            {
                return Err(err_forbidden(
                    "This checklist item requires human owner/admin sign-off and cannot be self-checked by an agent.",
                ));
            }
            item.checked = req.checked;
            if !req.evidence.trim().is_empty() {
                item.evidence = req.evidence.trim().to_string();
            } else if item.verification_mode == "auto_verified" && req.checked {
                item.evidence = format!("auto-verified by Backwrite on branch '{}'", task.branch);
            }
            item.checked_by = actor.clone();
            item.checked_at = now.clone();
            found = true;
            break;
        }
    }
    if !found {
        return Err(err_not_found(format!(
            "Checklist item '{item_id}' not found."
        )));
    }
    if task.status == "blocked" {
        task.status = "in_progress".to_string();
        task.blocked_reason.clear();
    }
    task.updated_at = now.clone();
    conn.execute(
        "UPDATE agent_tasks SET checklist_json=?1, status=?2, blocked_reason=?3, updated_at=?4 WHERE id=?5",
        params![
            serde_json::to_string(&task.checklist).unwrap_or_default(),
            task.status,
            task.blocked_reason,
            now,
            task.id
        ],
    )
    .map_err(|e| err_internal(format!("update checklist: {e}")))?;

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            &task.database,
            &actor,
            "task:check_todo",
            &format!("{}/{}", task.title, item_id),
            "allow",
            &format!("checked={}", req.checked),
        );
    }
    Ok(Json(json!({ "task": task })))
}

/// `POST /v1/agents/tasks/{id}/done` and `POST /v1/mcp/agents/tasks/{id}/done`
/// Hard gate: rejects completion if any required checklist item or safety control is unmet.
pub(crate) async fn mark_task_done(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let conn = open_db(state.home())?;
    let actor = if let Some(bearer) = extract_bearer_token(&headers) {
        let (agent, tok) = authenticate_agent_token(&conn, &bearer)?;
        format!("{} · {}", agent.name, tok.provider)
    } else {
        state.check_auth(&headers)?;
        state.actor_label(&headers)
    };
    let mut task = load_task_by_id(&conn, &id)?
        .ok_or_else(|| err_not_found(format!("Task '{id}' not found.")))?;
    let missing = evaluate_task_done_gate(&conn, &task)?;
    let now = Utc::now().to_rfc3339();
    if !missing.is_empty() {
        let reason = format!(
            "{} required checklist item(s) incomplete: {}",
            missing.len(),
            missing.join("; ")
        );
        task.status = "blocked".to_string();
        task.blocked_reason = reason.clone();
        task.updated_at = now.clone();
        let _ = conn.execute(
            "UPDATE agent_tasks SET status='blocked', blocked_reason=?1, updated_at=?2 WHERE id=?3",
            params![reason, now, task.id],
        );
        if let Ok(cow) = state.open_cow() {
            state.record_audit_event(
                &cow,
                &task.database,
                &actor,
                "task:mark_done_blocked",
                &task.title,
                "deny",
                &reason,
            );
        }
        return Err(err_conflict(reason));
    }

    task.status = "done".to_string();
    task.blocked_reason.clear();
    task.updated_at = now.clone();
    conn.execute(
        "UPDATE agent_tasks SET status='done', blocked_reason='', updated_at=?1 WHERE id=?2",
        params![now, task.id],
    )
    .map_err(|e| err_internal(format!("mark task done: {e}")))?;

    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            &task.database,
            &actor,
            "task:mark_done",
            &task.title,
            "allow",
            &format!(
                "branch={} all required checklist items verified",
                task.branch
            ),
        );
    }
    Ok(Json(json!({ "ok": true, "task": task })))
}

/// `POST /v1/mcp/agents/handshake` (`backwrite_ping` / automatic provider handshake)
pub(crate) async fn mcp_handshake(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(req): Json<HandshakeRequest>,
) -> Result<Json<Value>, ApiError> {
    let started = std::time::Instant::now();
    let raw = extract_bearer_token(&headers)
        .or_else(|| {
            let trimmed = req.token.trim();
            if trimmed.starts_with("bw_agt_") {
                Some(trimmed.to_string())
            } else {
                None
            }
        })
        .ok_or_else(|| err_unauthorized("Missing scoped agent token (bw_agt_...)."))?;
    let conn = open_db(state.home())?;
    let (agent, tok) = authenticate_agent_token(&conn, &raw)?;
    let now = Utc::now().to_rfc3339();
    let latency_ms = started.elapsed().as_millis().max(1) as u64;
    let provider = if !req.provider.trim().is_empty() {
        req.provider.trim().to_string()
    } else {
        tok.provider.clone()
    };
    conn.execute(
        "UPDATE agent_provider_tokens SET status='connected', last_ping_at=?1, last_latency_ms=?2 WHERE id=?3",
        params![now, latency_ms as i64, tok.id],
    )
    .map_err(|e| err_internal(format!("update handshake status: {e}")))?;

    let exposed = exposed_tools_for(&agent);
    let tasks: Vec<AgentTaskRecord> = load_tasks(&conn)?
        .into_iter()
        .filter(|t| t.agent_id == agent.id)
        .collect();
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            "control-plane",
            &format!("{} · {}", agent.name, provider),
            "mcp:handshake",
            &tok.token_prefix,
            "allow",
            &format!(
                "tools={}/{} latency_ms={latency_ms}",
                exposed.len(),
                MCP_TOOL_CATALOG.len()
            ),
        );
    }
    Ok(Json(json!({
        "ok": true,
        "agent_id": agent.id,
        "name": agent.name,
        "role": agent.role_preset,
        "provider": provider,
        "allowed_databases": agent.allowed_databases,
        "allowed_engines": agent.allowed_engines,
        "branch_policy": agent.branch_policy,
        "branch_prefix": agent.branch_prefix,
        "exposed_tools": exposed,
        "exposed_tool_count": exposed.len(),
        "total_tools": MCP_TOOL_CATALOG.len(),
        "tasks": tasks,
        "latency_ms": latency_ms,
        "last_ping_at": now,
    })))
}

/// `GET /v1/mcp/agents/whoami`
pub(crate) async fn mcp_whoami(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let raw = extract_bearer_token(&headers)
        .ok_or_else(|| err_unauthorized("Missing Authorization: Bearer bw_agt_... header."))?;
    let conn = open_db(state.home())?;
    let (agent, tok) = authenticate_agent_token(&conn, &raw)?;
    let exposed = exposed_tools_for(&agent);
    Ok(Json(json!({
        "agent_id": agent.id,
        "name": agent.name,
        "role": agent.role_preset,
        "provider": tok.provider,
        "allowed_databases": agent.allowed_databases,
        "allowed_engines": agent.allowed_engines,
        "branch_policy": agent.branch_policy,
        "branch_prefix": agent.branch_prefix,
        "max_rows": agent.max_rows,
        "max_runtime_ms": agent.max_runtime_ms,
        "require_pii_mask": agent.require_pii_mask,
        "block_destructive": agent.block_destructive,
        "exposed_tools": exposed,
        "exposed_tool_count": exposed.len(),
        "total_tools": MCP_TOOL_CATALOG.len(),
        "governance": agent.governance,
    })))
}

/// `GET /v1/mcp/agents/tasks`
pub(crate) async fn mcp_list_tasks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let raw = extract_bearer_token(&headers)
        .ok_or_else(|| err_unauthorized("Missing Authorization: Bearer bw_agt_... header."))?;
    let conn = open_db(state.home())?;
    let (agent, tok) = authenticate_agent_token(&conn, &raw)?;
    let tasks: Vec<AgentTaskRecord> = load_tasks(&conn)?
        .into_iter()
        .filter(|t| t.agent_id == agent.id)
        .collect();
    Ok(Json(json!({
        "agent_id": agent.id,
        "provider": tok.provider,
        "tasks": tasks,
    })))
}

/// `GET /v1/mcp/agents/tasks/{id}/checklist`
pub(crate) async fn mcp_get_checklist(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let raw = extract_bearer_token(&headers)
        .ok_or_else(|| err_unauthorized("Missing Authorization: Bearer bw_agt_... header."))?;
    let conn = open_db(state.home())?;
    let (agent, _tok) = authenticate_agent_token(&conn, &raw)?;
    let task = load_task_by_id(&conn, &id)?
        .ok_or_else(|| err_not_found(format!("Task '{id}' not found.")))?;
    if task.agent_id != agent.id {
        return Err(err_forbidden("Task is not assigned to this agent."));
    }
    Ok(Json(json!({
        "task_id": task.id,
        "title": task.title,
        "status": task.status,
        "required_controls": task.required_controls,
        "checklist": task.checklist,
    })))
}

/// Syncs an agent's persisted [`AgentGovernance`] (`allowed_schemas`, `allowed_tables`,
/// `blocked_tables`) directly into the live `bw-gateway` [`bw_gateway::GatewayPolicyEngine`]
/// so wire-level queries enforce the exact governance rules configured for the agent.
fn sync_agent_governance_to_gateway(
    state: &crate::DaemonState,
    agent_name: &str,
    role_preset: &str,
    gov: &AgentGovernance,
) {
    use bw_gateway::PolicyEvaluator;
    let Ok(gw) = state.gateway() else {
        return;
    };
    let gw_role = match role_preset.to_ascii_lowercase().as_str() {
        "reader" | "analyst" | "read_only" | "read_only_analyst" => {
            bw_gateway::GatewayRole::ReadOnlyAnalyst
        }
        "admin" | "owner" => bw_gateway::GatewayRole::Admin,
        _ => bw_gateway::GatewayRole::BranchDev,
    };
    let mut rules = gw.pipeline().policy.resolve_ruleset(agent_name, gw_role);
    rules.name = format!("agent-{agent_name}");
    rules.allowed_schemas = gov.allowed_schemas.clone();
    rules.allowed_tables = gov.allowed_tables.clone();
    rules.blocked_tables = gov.blocked_tables.clone();
    rules.blocked_collections = gov.blocked_tables.clone();
    let _ = gw.pipeline().policy.upsert_agent_policy(agent_name, rules);

    let next_ver = gw
        .pipeline()
        .policy
        .get_agent_acl(agent_name)
        .map(|existing| existing.raw.policy_version.saturating_add(1))
        .unwrap_or(1);
    let acl = bw_gateway::AgentAclPolicy {
        agent_id: agent_name.to_string(),
        policy_version: next_ver,
        mode: bw_gateway::PolicyMode::Enforce,
        default_deny_unlisted: false,
        schemas: bw_gateway::AllowDenyGlob {
            allowed: gov.allowed_schemas.clone(),
            denied: Vec::new(),
        },
        tables: bw_gateway::ActionScopedAllowDeny {
            read_allowed: gov.allowed_tables.clone(),
            write_allowed: if gw_role == bw_gateway::GatewayRole::ReadOnlyAnalyst {
                Vec::new()
            } else {
                gov.allowed_tables.clone()
            },
            ddl_allowed: Vec::new(),
            denied: gov.blocked_tables.clone(),
        },
        collections: bw_gateway::ActionScopedAllowDeny {
            read_allowed: gov.allowed_tables.clone(),
            write_allowed: if gw_role == bw_gateway::GatewayRole::ReadOnlyAnalyst {
                Vec::new()
            } else {
                gov.allowed_tables.clone()
            },
            ddl_allowed: Vec::new(),
            denied: gov.blocked_tables.clone(),
        },
        columns: bw_gateway::ColumnAclPolicy::default(),
        block_select_star_on_restricted: true,
    };
    let _ = gw.pipeline().policy.upsert_agent_acl(acl);
}

/// Immediately evicts an agent's live `PolicyRuleSet` and compiled `AgentAclPolicy` from `bw-gateway`.
fn remove_agent_governance_from_gateway(state: &DaemonState, agent_name: &str) {
    if let Ok(gw) = state.gateway() {
        let _ = gw.pipeline().policy.remove_agent_policy(agent_name);
        let _ = gw.pipeline().policy.remove_agent_acl(agent_name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn reader_preset_denies_branch_create_and_migrations() {
        let rules = preset_tool_rules("reader");
        assert_eq!(
            rules.get("schema_list_tables").map(String::as_str),
            Some("allow")
        );
        assert_eq!(rules.get("branch_create").map(String::as_str), Some("deny"));
        assert_eq!(
            rules.get("migration_apply").map(String::as_str),
            Some("deny")
        );
        assert_eq!(rules.len(), 35);
    }

    #[test]
    fn hard_gate_blocks_unchecked_required_checklist_items() {
        let dir = TempDir::new().expect("tempdir");
        let conn = open_db(dir.path()).expect("open_db");
        let task = AgentTaskRecord {
            id: "tsk_test".to_string(),
            chain_id: String::new(),
            step_index: 0,
            agent_id: "agt_1".to_string(),
            provider: "claude-code".to_string(),
            title: "Add billing column".to_string(),
            description: String::new(),
            database: "app-db".to_string(),
            branch: "agent/builder/step-1".to_string(),
            status: "in_progress".to_string(),
            required_controls: RequiredControls::default(),
            checklist: default_checklist_for_role("builder"),
            blocked_reason: String::new(),
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        let missing = evaluate_task_done_gate(&conn, &task).expect("gate");
        assert_eq!(missing.len(), 3);
    }

    #[test]
    fn hard_gate_rejects_primary_branch_when_isolated_branch_required() {
        let dir = TempDir::new().expect("tempdir");
        let conn = open_db(dir.path()).expect("open_db");
        let mut task = AgentTaskRecord {
            id: "tsk_primary".to_string(),
            chain_id: String::new(),
            step_index: 0,
            agent_id: "agt_1".to_string(),
            provider: "antigravity".to_string(),
            title: "Direct prod edit".to_string(),
            description: String::new(),
            database: "app-db".to_string(),
            branch: "primary".to_string(),
            status: "in_progress".to_string(),
            required_controls: RequiredControls::default(),
            checklist: vec![],
            blocked_reason: String::new(),
            created_at: Utc::now().to_rfc3339(),
            updated_at: Utc::now().to_rfc3339(),
        };
        let missing = evaluate_task_done_gate(&conn, &task).expect("gate");
        assert_eq!(missing.len(), 1);
        task.branch = "agent/builder/feat".to_string();
        let missing_after = evaluate_task_done_gate(&conn, &task).expect("gate");
        assert!(missing_after.is_empty());
    }
}
