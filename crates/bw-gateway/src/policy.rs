// SPDX-License-Identifier: Apache-2.0

//! 7-Layer Permissions & Policy Engine supporting declarative JSON/YAML policy
//! definitions, schema validation, hot-reload, built-in OSS roles (`ReadOnlyAnalyst`,
//! `BranchDev`, `Admin`), manual column PII rules, Row-Level Security scopes, and
//! deterministic enforcement outcomes.

use crate::auth::GatewayRole;
use crate::crypto::ColumnPolicy;
use crate::error::{GatewayError, GatewayResult};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};

/// Layer 1: Target database environment classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TargetEnvironment {
    /// Production database (`DENY` by default for AI agents).
    Prod,
    /// Isolated Copy-on-Write branch (`env:cow_branch`).
    CowBranch,
    /// Masked/reconstructed staging branch (`env:reconstruct_masked`).
    ReconstructMasked,
}

impl TargetEnvironment {
    /// Parses a CLI or API environment string (`prod`, `cow_branch`, `reconstruct_masked`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prod" | "env:prod" | "production" => Some(Self::Prod),
            "cow_branch" | "env:cow_branch" | "branch" => Some(Self::CowBranch),
            "reconstruct_masked" | "env:reconstruct_masked" | "masked" => {
                Some(Self::ReconstructMasked)
            }
            _ => None,
        }
    }

    /// Returns the canonical `env:*` label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prod => "env:prod",
            Self::CowBranch => "env:cow_branch",
            Self::ReconstructMasked => "env:reconstruct_masked",
        }
    }
}

/// Layer 2: Database and schema management privileges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DbSchemaAction {
    /// Connect to database.
    DbConnect,
    /// Create a new database.
    DbCreate,
    /// Drop a database.
    DbDrop,
    /// Use an existing schema.
    SchemaUsage,
    /// Create a new schema.
    SchemaCreate,
    /// Alter a schema.
    SchemaAlter,
    /// Drop a schema.
    SchemaDrop,
}

/// Layer 3: Table-level DML & DDL operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TableAction {
    /// `SELECT` query.
    Select,
    /// `INSERT` rows.
    Insert,
    /// `UPDATE` rows.
    Update,
    /// `DELETE` rows.
    Delete,
    /// `INSERT ... ON CONFLICT DO UPDATE` / `REPLACE`.
    Upsert,
    /// `CREATE TABLE` / `CREATE VIEW`.
    Create,
    /// `ALTER TABLE ... ADD COLUMN`.
    AlterAddCol,
    /// `ALTER TABLE ... DROP COLUMN`.
    AlterDropCol,
    /// `DROP TABLE` / `DROP VIEW`.
    Drop,
    /// `TRUNCATE TABLE`.
    Truncate,
    /// `CREATE INDEX`.
    IndexCreate,
    /// `DROP INDEX`.
    IndexDrop,
}

/// Layer 5: Row-Level Security (RLS) predicate scope injected into SQL queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RowScope {
    /// No additional RLS predicate injected.
    All,
    /// Restrict rows to `tenant_id = '<session.tenant_id>'`.
    TenantScoped,
    /// Restrict rows to `agent_id = '<session.agent_id>'`.
    AgentOwned,
    /// Restrict rows to `is_synthetic = true`.
    SyntheticOnly,
    /// Exclude protected rows (`is_protected = false`).
    ExcludeProtected,
}

/// Layer 6: Query & data-plane capability flags evaluated before execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DataPlaneAction {
    /// Standard SQL query execution.
    QueryExecute,
    /// `EXPLAIN` only (no mutation).
    ExplainOnly,
    /// Bulk export (`COPY ... TO STDOUT`, `SELECT ... INTO OUTFILE`).
    BulkExport,
    /// Read from CDC WAL/binlog stream.
    CdcRead,
    /// Publish/write to CDC stream.
    CdcWrite,
    /// Execute `pgvector` similarity search.
    VectorSearch,
}

/// Layer 7: Deterministic enforcement outcome returned by the policy engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum EnforcementOutcome {
    /// Execute query cleanly as authorized.
    Allow,
    /// Execute query with wire-level PII masking, encryption, or blind-index rewriting.
    AllowMasked,
    /// Execute inside `BEGIN; ...; ROLLBACK;` returning plan/affected count without committing.
    DryRun,
    /// Pause execution awaiting human approval (`[ENT]` approval gate).
    RequireApproval,
    /// Reject immediately and log audit event.
    Deny,
}

/// Declarative per-role or per-agent policy document (loadable from JSON or YAML).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRuleSet {
    /// Human-readable rule set name (e.g., `"oss-default"`, `"claude-code"`).
    pub name: String,
    /// Allowed target environments.
    pub allowed_environments: Vec<TargetEnvironment>,
    /// Allowed Layer 2 database/schema actions.
    pub allowed_db_actions: Vec<DbSchemaAction>,
    /// Optional schema allowlist (when non-empty, only listed schemas are permitted).
    #[serde(default)]
    pub allowed_schemas: Vec<String>,
    /// Schema denylist (always blocked even if in `allowed_schemas`, e.g., `"auth"`, `"pg_catalog"`).
    #[serde(default)]
    pub denied_schemas: Vec<String>,
    /// Optional table allowlist (when non-empty, only listed tables/views are permitted).
    #[serde(default)]
    pub allowed_tables: Vec<String>,
    /// Table denylist (always blocked, e.g., `"kyc_documents"`, `"secrets"`, `"auth.users"`).
    #[serde(default)]
    pub blocked_tables: Vec<String>,
    /// Optional NoSQL collection allowlist (e.g., MongoDB / Firestore collections).
    #[serde(default)]
    pub allowed_collections: Vec<String>,
    /// NoSQL collection denylist (always blocked).
    #[serde(default)]
    pub blocked_collections: Vec<String>,
    /// Explicitly blocked column/field names (always rejected if projected or mutated).
    #[serde(default)]
    pub blocked_columns: Vec<String>,
    /// Allowed Layer 3 table DML/DDL actions.
    pub allowed_table_actions: Vec<TableAction>,
    /// Actions that trigger `REQUIRE_APPROVAL` instead of immediate allow/deny.
    pub approval_required_actions: Vec<TableAction>,
    /// Layer 4 column rules keyed by `"table.column"` or `"column"` (case-insensitive).
    pub column_policies: HashMap<String, ColumnPolicy>,
    /// Layer 5 Row-Level Security scope applied to `SELECT`/`UPDATE`/`DELETE`.
    pub row_scope: RowScope,
    /// Layer 6 maximum rows returned per query.
    pub max_rows: u64,
    /// Layer 6 require non-tautological `WHERE` clause on `UPDATE`/`DELETE`.
    pub require_where: bool,
    /// Layer 6 block sequential scans above estimated row cap.
    pub block_seq_scan: bool,
    /// Layer 6 allow `COPY ... TO STDOUT` / bulk exports.
    pub allow_bulk_export: bool,
    /// Layer 6 force `DRY_RUN` rollback execution for write statements.
    pub dry_run_writes: bool,
    /// Layer 6 restrict session strictly to `EXPLAIN` queries.
    pub explain_only: bool,
    /// Layer 6 allow CDC read/write and vector search.
    pub allow_cdc_read: bool,
    /// Layer 6 allow CDC write.
    pub allow_cdc_write: bool,
    /// Layer 6 allow `pgvector` search.
    pub allow_vector_search: bool,
}

impl Default for PolicyRuleSet {
    fn default() -> Self {
        Self::for_oss_role(GatewayRole::BranchDev)
    }
}

impl PolicyRuleSet {
    /// Returns the built-in OSS default policy for a [`GatewayRole`].
    pub fn for_oss_role(role: GatewayRole) -> Self {
        let mut default_pii = HashMap::new();
        match role {
            GatewayRole::ReadOnlyAnalyst => {
                default_pii.insert("email".into(), ColumnPolicy::MaskRead);
                default_pii.insert("phone".into(), ColumnPolicy::MaskRead);
                default_pii.insert("ssn".into(), ColumnPolicy::DenyHidden);
                default_pii.insert("password_hash".into(), ColumnPolicy::DenyHidden);
                Self {
                    name: "oss-read-only-analyst".to_string(),
                    allowed_environments: vec![
                        TargetEnvironment::CowBranch,
                        TargetEnvironment::ReconstructMasked,
                    ],
                    allowed_db_actions: vec![
                        DbSchemaAction::DbConnect,
                        DbSchemaAction::SchemaUsage,
                    ],
                    allowed_schemas: vec![],
                    denied_schemas: vec![],
                    allowed_tables: vec![],
                    blocked_tables: vec![],
                    allowed_collections: vec![],
                    blocked_collections: vec![],
                    blocked_columns: vec![],
                    allowed_table_actions: vec![TableAction::Select],
                    approval_required_actions: vec![],
                    column_policies: default_pii,
                    row_scope: RowScope::ExcludeProtected,
                    max_rows: 1000,
                    require_where: true,
                    block_seq_scan: true,
                    allow_bulk_export: false,
                    dry_run_writes: false,
                    explain_only: false,
                    allow_cdc_read: true,
                    allow_cdc_write: false,
                    allow_vector_search: true,
                }
            }
            GatewayRole::BranchDev => {
                default_pii.insert("email".into(), ColumnPolicy::BlindIndexOnly);
                default_pii.insert("phone".into(), ColumnPolicy::MaskRead);
                default_pii.insert("ssn".into(), ColumnPolicy::CiphertextOnly);
                default_pii.insert("password_hash".into(), ColumnPolicy::DenyHidden);
                Self {
                    name: "oss-branch-dev".to_string(),
                    allowed_environments: vec![
                        TargetEnvironment::CowBranch,
                        TargetEnvironment::ReconstructMasked,
                    ],
                    allowed_db_actions: vec![
                        DbSchemaAction::DbConnect,
                        DbSchemaAction::SchemaUsage,
                        DbSchemaAction::SchemaCreate,
                    ],
                    allowed_schemas: vec![],
                    denied_schemas: vec![],
                    allowed_tables: vec![],
                    blocked_tables: vec![],
                    allowed_collections: vec![],
                    blocked_collections: vec![],
                    blocked_columns: vec![],
                    allowed_table_actions: vec![
                        TableAction::Select,
                        TableAction::Insert,
                        TableAction::Update,
                        TableAction::Delete,
                        TableAction::Upsert,
                        TableAction::Create,
                        TableAction::AlterAddCol,
                        TableAction::IndexCreate,
                    ],
                    approval_required_actions: vec![
                        TableAction::Drop,
                        TableAction::Truncate,
                        TableAction::AlterDropCol,
                    ],
                    column_policies: default_pii,
                    row_scope: RowScope::All,
                    max_rows: 1000,
                    require_where: true,
                    block_seq_scan: true,
                    allow_bulk_export: false,
                    dry_run_writes: false,
                    explain_only: false,
                    allow_cdc_read: true,
                    allow_cdc_write: false,
                    allow_vector_search: true,
                }
            }
            GatewayRole::MigrationProposer => {
                let mut rules = Self::for_oss_role(GatewayRole::BranchDev);
                rules.name = "oss-migration-proposer".to_string();
                rules.dry_run_writes = true;
                rules.allowed_table_actions = vec![
                    TableAction::Select,
                    TableAction::Create,
                    TableAction::AlterAddCol,
                    TableAction::IndexCreate,
                ];
                rules.approval_required_actions = vec![
                    TableAction::AlterDropCol,
                    TableAction::Drop,
                    TableAction::Truncate,
                    TableAction::IndexDrop,
                ];
                rules
            }
            GatewayRole::OpsResponder => {
                let mut rules = Self::for_oss_role(GatewayRole::ReadOnlyAnalyst);
                rules.name = "oss-ops-responder".to_string();
                rules.max_rows = 500;
                rules.allow_cdc_read = true;
                rules
            }
            GatewayRole::Admin => Self {
                name: "oss-admin".to_string(),
                allowed_environments: vec![
                    TargetEnvironment::Prod,
                    TargetEnvironment::CowBranch,
                    TargetEnvironment::ReconstructMasked,
                ],
                allowed_db_actions: vec![
                    DbSchemaAction::DbConnect,
                    DbSchemaAction::DbCreate,
                    DbSchemaAction::DbDrop,
                    DbSchemaAction::SchemaUsage,
                    DbSchemaAction::SchemaCreate,
                    DbSchemaAction::SchemaAlter,
                    DbSchemaAction::SchemaDrop,
                ],
                allowed_schemas: vec![],
                denied_schemas: vec![],
                allowed_tables: vec![],
                blocked_tables: vec![],
                allowed_collections: vec![],
                blocked_collections: vec![],
                blocked_columns: vec![],
                allowed_table_actions: vec![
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
                ],
                approval_required_actions: vec![],
                column_policies: default_pii,
                row_scope: RowScope::All,
                max_rows: 100_000,
                require_where: false,
                block_seq_scan: false,
                allow_bulk_export: true,
                dry_run_writes: false,
                explain_only: false,
                allow_cdc_read: true,
                allow_cdc_write: true,
                allow_vector_search: true,
            },
        }
    }

    /// Resolves the effective [`ColumnPolicy`] for `(table, column)`, preferring an
    /// exact `"table.column"` match over a global `"column"` match.
    pub fn column_policy(&self, table: Option<&str>, column: &str) -> ColumnPolicy {
        let col_lc = column.to_ascii_lowercase();
        if let Some(tbl) = table {
            let qualified = format!("{}.{col_lc}", tbl.to_ascii_lowercase());
            if let Some(p) = self.column_policies.get(&qualified) {
                return *p;
            }
        }
        self.column_policies
            .get(&col_lc)
            .copied()
            .unwrap_or(ColumnPolicy::AllowPlaintext)
    }

    /// Returns the set of all lowercase column names / `table.column` keys marked `DENY_HIDDEN`.
    pub fn hidden_columns(&self) -> HashSet<String> {
        self.column_policies
            .iter()
            .filter(|(_, p)| **p == ColumnPolicy::DenyHidden)
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect()
    }

    /// Validates declarative policy invariants before loading or hot-reloading.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] on invalid policy rules.
    pub fn validate(&self) -> GatewayResult<()> {
        if self.name.trim().is_empty() {
            return Err(GatewayError::InvalidConfig(
                "policy.name must not be empty".to_string(),
            ));
        }
        if self.allowed_environments.is_empty() {
            return Err(GatewayError::InvalidConfig(format!(
                "policy '{}' must declare at least one allowed_environment",
                self.name
            )));
        }
        if self.max_rows == 0 {
            return Err(GatewayError::InvalidConfig(format!(
                "policy '{}' max_rows must be >= 1",
                self.name
            )));
        }
        Ok(())
    }
}

/// Complete declarative policy file containing default role rules and optional agent overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyDocument {
    /// Per-role baseline policies (`"read_only_analyst"`, `"branch_dev"`, `"admin"`).
    pub roles: HashMap<String, PolicyRuleSet>,
    /// Optional per-agent overrides keyed by `agent_id` (e.g., `"claude-code"`).
    pub agents: HashMap<String, PolicyRuleSet>,
}

impl PolicyDocument {
    /// Parses a JSON or YAML declarative policy file and validates every rule set.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] or [`GatewayError::Io`].
    pub fn load_from_path(path: &Path) -> GatewayResult<Self> {
        let raw = fs::read_to_string(path)
            .map_err(|e| GatewayError::io(format!("read policy {}", path.display()), e))?;
        let is_yaml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"));
        let doc = if is_yaml {
            serde_yaml::from_str::<Self>(&raw).map_err(|e| {
                GatewayError::InvalidConfig(format!("parse YAML policy {}: {e}", path.display()))
            })?
        } else {
            serde_json::from_str::<Self>(&raw).map_err(|e| {
                GatewayError::InvalidConfig(format!("parse JSON policy {}: {e}", path.display()))
            })?
        };
        doc.validate()?;
        Ok(doc)
    }

    /// Validates every role and agent policy inside this document.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] on any invalid rule set.
    pub fn validate(&self) -> GatewayResult<()> {
        for rule in self.roles.values() {
            rule.validate()?;
        }
        for rule in self.agents.values() {
            rule.validate()?;
        }
        Ok(())
    }
}

/// Evaluation input spanning all 7 layers of the gateway permissions matrix.
#[derive(Debug, Clone)]
pub struct PolicyRequest {
    /// Authenticated agent identifier.
    pub agent_id: String,
    /// Effective gateway role.
    pub role: GatewayRole,
    /// Layer 1: Target environment.
    pub environment: TargetEnvironment,
    /// Layer 2: Optional DB/schema action.
    pub db_action: Option<DbSchemaAction>,
    /// Layer 3: Table DML/DDL action.
    pub table_action: Option<TableAction>,
    /// Target table names referenced by the query.
    pub tables: Vec<String>,
    /// Target column names referenced by the query (empty when `SELECT *`).
    pub columns: Vec<String>,
    /// Layer 6: Data-plane action.
    pub data_plane: DataPlaneAction,
    /// Whether the statement is a write (`INSERT`, `UPDATE`, `DELETE`, DDL).
    pub is_write: bool,
}

/// Complete 7-layer decision detailing the winning outcome, blocking layer, and column policies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyDecision {
    /// Final Layer 7 enforcement outcome.
    pub outcome: EnforcementOutcome,
    /// Name of the layer that decided (`"environment"`, `"table"`, `"column"`, `"data_plane"`, `"all_layers"`).
    pub decided_by_layer: &'static str,
    /// Human-readable explanation safe for audit logs and agent responses.
    pub reason: String,
    /// Effective Layer 5 Row-Level Security scope to inject.
    pub row_scope: RowScope,
    /// Effective Layer 6 max rows cap.
    pub max_rows: u64,
    /// Whether `WHERE` clause is required for DML.
    pub require_where: bool,
    /// Whether `EXPLAIN` sequential scans must be checked.
    pub block_seq_scan: bool,
    /// Resolved Layer 4 column policies for referenced columns.
    pub effective_columns: HashMap<String, ColumnPolicy>,
}

/// Pluggable 7-layer policy evaluator trait.
pub trait PolicyEvaluator: Send + Sync {
    /// Evaluates `req` across all 7 layers in strict order.
    fn evaluate(&self, req: &PolicyRequest) -> PolicyDecision;

    /// Returns the effective [`PolicyRuleSet`] for `(agent_id, role)`.
    fn resolve_ruleset(&self, agent_id: &str, role: GatewayRole) -> PolicyRuleSet;
}

/// Hot-reloadable 7-layer permissions engine implementing [`PolicyEvaluator`].
#[derive(Clone, Default)]
pub struct GatewayPolicyEngine {
    doc: Arc<RwLock<PolicyDocument>>,
    acl_store: crate::acl::CompiledAclStore,
    require_synced_acl: Arc<std::sync::atomic::AtomicBool>,
}

impl std::fmt::Debug for GatewayPolicyEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayPolicyEngine").finish()
    }
}

impl GatewayPolicyEngine {
    /// Creates a new [`GatewayPolicyEngine`] with default built-in OSS roles.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new [`GatewayPolicyEngine`] initialized from a validated [`PolicyDocument`].
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if validation fails.
    pub fn from_document(doc: PolicyDocument) -> GatewayResult<Self> {
        doc.validate()?;
        Ok(Self {
            doc: Arc::new(RwLock::new(doc)),
            acl_store: crate::acl::CompiledAclStore::default(),
            require_synced_acl: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Enables or disables fail-closed mode when an `agent_id` has no synced [`crate::acl::AgentAclPolicy`].
    pub fn set_require_synced_acl(&self, enabled: bool) {
        self.require_synced_acl
            .store(enabled, std::sync::atomic::Ordering::Release);
    }

    /// Returns agent IDs whose compiled ACL policy has exceeded `ttl_sec` since last sync.
    pub fn stale_acl_agents(&self, ttl_sec: i64) -> Vec<String> {
        self.acl_store.stale_agents(ttl_sec)
    }

    /// Hot-reloads the active policy document atomically from a JSON/YAML file.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] or [`GatewayError::Io`].
    pub fn reload_from_path(&self, path: &Path) -> GatewayResult<()> {
        let next = PolicyDocument::load_from_path(path)?;
        let mut guard = self
            .doc
            .write()
            .map_err(|_| GatewayError::InvalidConfig("policy lock poisoned".to_string()))?;
        *guard = next;
        Ok(())
    }

    /// Upserts a validated per-agent policy override at runtime (`PUT /v1/policies/:agent_id`).
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if the rule set fails validation.
    pub fn upsert_agent_policy(
        &self,
        agent_id: impl Into<String>,
        rules: PolicyRuleSet,
    ) -> GatewayResult<()> {
        rules.validate()?;
        let mut guard = self
            .doc
            .write()
            .map_err(|_| GatewayError::InvalidConfig("policy lock poisoned".to_string()))?;
        guard.agents.insert(agent_id.into(), rules);
        Ok(())
    }

    /// Removes a per-agent override and falls back to the role policy.
    pub fn remove_agent_policy(&self, agent_id: &str) -> GatewayResult<bool> {
        let mut guard = self
            .doc
            .write()
            .map_err(|_| GatewayError::InvalidConfig("policy lock poisoned".to_string()))?;
        let removed_doc = guard.agents.remove(agent_id).is_some();
        let removed_acl = self.acl_store.remove(agent_id);
        Ok(removed_doc || removed_acl)
    }

    /// Atomically compiles, validates, and swaps a pre-compiled [`crate::acl::AgentAclPolicy`]
    /// with monotonic `policy_version` protection (`stale` updates are rejected).
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if any glob pattern is malformed or version is stale.
    pub fn upsert_agent_acl(
        &self,
        policy: crate::acl::AgentAclPolicy,
    ) -> GatewayResult<std::sync::Arc<crate::acl::CompiledAgentPolicy>> {
        self.acl_store.upsert(policy)
    }

    /// Removes the compiled [`crate::acl::AgentAclPolicy`] for `agent_id`.
    pub fn remove_agent_acl(&self, agent_id: &str) -> bool {
        self.acl_store.remove(agent_id)
    }

    /// Returns the currently active compiled [`crate::acl::CompiledAgentPolicy`] for `agent_id`.
    pub fn get_agent_acl(
        &self,
        agent_id: &str,
    ) -> Option<std::sync::Arc<crate::acl::CompiledAgentPolicy>> {
        self.acl_store.get(agent_id)
    }

    /// Returns a snapshot clone of the active [`PolicyDocument`].
    pub fn snapshot(&self) -> PolicyDocument {
        self.doc.read().map(|g| g.clone()).unwrap_or_default()
    }
}

impl PolicyEvaluator for GatewayPolicyEngine {
    fn resolve_ruleset(&self, agent_id: &str, role: GatewayRole) -> PolicyRuleSet {
        if let Ok(guard) = self.doc.read() {
            if let Some(agent_rules) = guard.agents.get(agent_id) {
                return agent_rules.clone();
            }
            if let Some(role_rules) = guard.roles.get(role.as_str()) {
                return role_rules.clone();
            }
        }
        PolicyRuleSet::for_oss_role(role)
    }

    fn evaluate(&self, req: &PolicyRequest) -> PolicyDecision {
        let rules = self.resolve_ruleset(&req.agent_id, req.role);
        let deny = |layer: &'static str, reason: String| PolicyDecision {
            outcome: EnforcementOutcome::Deny,
            decided_by_layer: layer,
            reason,
            row_scope: rules.row_scope,
            max_rows: rules.max_rows,
            require_where: rules.require_where,
            block_seq_scan: rules.block_seq_scan,
            effective_columns: HashMap::new(),
        };

        // ── Layer 1: Environment ─────────────────────────────────────────────
        if !rules.allowed_environments.contains(&req.environment) {
            return deny(
                "environment",
                format!(
                    "agent '{}' (role={}) is not permitted on {}",
                    req.agent_id,
                    req.role.as_str(),
                    req.environment.as_str()
                ),
            );
        }

        // ── Layer 2: Database & Schema ───────────────────────────────────────
        if let Some(db_act) = req.db_action {
            if !rules.allowed_db_actions.contains(&db_act) {
                return deny(
                    "database_schema",
                    format!(
                        "db/schema action '{db_act:?}' denied for role '{}'",
                        req.role.as_str()
                    ),
                );
            }
        }

        // Enforce schema, table, and collection allowlists / denylists.
        if let Some((layer, reason)) = enforce_object_acls(&rules, &req.tables, &req.columns) {
            return deny(layer, reason);
        }

        // Enforce pre-compiled lock-free AgentAclPolicy (action-scoped tables & collections,
        // allowed_columns default-deny, nested path globs, SELECT * guard, Observe/Enforce).
        let mut acl_requires_masking = false;
        if let Some(compiled_acl) = self.acl_store.get(&req.agent_id) {
            let op_kind = match req.table_action {
                Some(
                    TableAction::Create
                    | TableAction::AlterAddCol
                    | TableAction::AlterDropCol
                    | TableAction::Drop
                    | TableAction::Truncate
                    | TableAction::IndexCreate
                    | TableAction::IndexDrop,
                ) => crate::acl::AclOpKind::Ddl,
                _ if req.is_write => crate::acl::AclOpKind::Write,
                _ => crate::acl::AclOpKind::Read,
            };
            let has_select_star = req.columns.is_empty()
                && !req.is_write
                && matches!(req.table_action, Some(TableAction::Select));
            let eval_targets: &[bool] = if compiled_acl.has_collection_rules() {
                &[false, true]
            } else {
                &[false]
            };
            for &is_collection in eval_targets {
                let acl_dec = compiled_acl.evaluate(&crate::acl::AclEvalRequest {
                    op: op_kind,
                    objects: req.tables.clone(),
                    columns: req.columns.clone(),
                    has_select_star,
                    is_collection,
                });
                match acl_dec.action {
                    crate::acl::AclAction::Deny => {
                        return deny(
                            "agent_acl",
                            format!("[{}] {}", acl_dec.rule_id, acl_dec.reason),
                        );
                    }
                    crate::acl::AclAction::ObserveOnly => {
                        tracing::warn!(
                            agent_id = %req.agent_id,
                            rule_id = acl_dec.rule_id,
                            matched_pattern = ?acl_dec.matched_pattern,
                            canonical_pointer = %acl_dec.canonical_pointer,
                            policy_version = acl_dec.policy_version,
                            reason = %acl_dec.reason,
                            "ACL observe-mode violation detected"
                        );
                    }
                    crate::acl::AclAction::Allow => {}
                }
            }
            acl_requires_masking = compiled_acl.requires_masking(&req.columns);
        } else if self
            .require_synced_acl
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return deny(
                "agent_acl",
                format!(
                    "agent '{}' has no synced ACL policy (fail-closed mode enabled)",
                    req.agent_id
                ),
            );
        }

        // ── Layer 3: Table (DML/DDL) ─────────────────────────────────────────
        if let Some(tbl_act) = req.table_action {
            if rules.approval_required_actions.contains(&tbl_act) {
                return PolicyDecision {
                    outcome: EnforcementOutcome::RequireApproval,
                    decided_by_layer: "table",
                    reason: format!(
                        "destructive table action '{tbl_act:?}' requires human approval"
                    ),
                    row_scope: rules.row_scope,
                    max_rows: rules.max_rows,
                    require_where: rules.require_where,
                    block_seq_scan: rules.block_seq_scan,
                    effective_columns: HashMap::new(),
                };
            }
            if !rules.allowed_table_actions.contains(&tbl_act) {
                return deny(
                    "table",
                    format!(
                        "table action '{tbl_act:?}' denied for role '{}'",
                        req.role.as_str()
                    ),
                );
            }
        }

        // ── Layer 4: Column ──────────────────────────────────────────────────
        let primary_table = req.tables.first().map(String::as_str);
        let mut effective_columns = HashMap::new();
        let mut needs_masking = acl_requires_masking;
        for col in &req.columns {
            let pol = rules.column_policy(primary_table, col);
            if req.is_write && matches!(pol, ColumnPolicy::ReadOnly | ColumnPolicy::DenyHidden) {
                return deny(
                    "column",
                    format!("write to protected column '{col}' ({pol:?}) denied"),
                );
            }
            if matches!(
                pol,
                ColumnPolicy::MaskRead
                    | ColumnPolicy::CiphertextOnly
                    | ColumnPolicy::BlindIndexOnly
                    | ColumnPolicy::SyntheticSwap
                    | ColumnPolicy::DenyHidden
            ) {
                needs_masking = true;
            }
            effective_columns.insert(col.to_ascii_lowercase(), pol);
        }
        // If any PII column policy exists on the rule set and SELECT * is used (columns empty),
        // signal ALLOW_MASKED so wire proxies always inspect/mask returned columns.
        if req.columns.is_empty() && !rules.column_policies.is_empty() {
            needs_masking = true;
        }

        // ── Layer 6: Query & Data-Plane Actions ──────────────────────────────
        if rules.explain_only && req.data_plane != DataPlaneAction::ExplainOnly {
            return deny(
                "data_plane",
                "session policy restricts execution to EXPLAIN-only mode".to_string(),
            );
        }
        match req.data_plane {
            DataPlaneAction::BulkExport if !rules.allow_bulk_export => {
                return deny(
                    "data_plane",
                    "bulk export (COPY TO STDOUT / OUTFILE) is blocked by policy".to_string(),
                );
            }
            DataPlaneAction::CdcRead if !rules.allow_cdc_read => {
                return deny("data_plane", "CDC stream read denied by policy".to_string());
            }
            DataPlaneAction::CdcWrite if !rules.allow_cdc_write => {
                return deny(
                    "data_plane",
                    "CDC stream write denied by policy".to_string(),
                );
            }
            DataPlaneAction::VectorSearch if !rules.allow_vector_search => {
                return deny(
                    "data_plane",
                    "pgvector similarity search denied by policy".to_string(),
                );
            }
            _ => {}
        }

        // ── Layer 7: Enforcement Outcome ─────────────────────────────────────
        if req.is_write && rules.dry_run_writes {
            return PolicyDecision {
                outcome: EnforcementOutcome::DryRun,
                decided_by_layer: "data_plane",
                reason: "policy requires DRY_RUN rollback execution for write statements"
                    .to_string(),
                row_scope: rules.row_scope,
                max_rows: rules.max_rows,
                require_where: rules.require_where,
                block_seq_scan: rules.block_seq_scan,
                effective_columns,
            };
        }

        let outcome = if needs_masking {
            EnforcementOutcome::AllowMasked
        } else {
            EnforcementOutcome::Allow
        };

        PolicyDecision {
            outcome,
            decided_by_layer: "all_layers",
            reason: "permitted across all 7 gateway policy layers".to_string(),
            row_scope: rules.row_scope,
            max_rows: rules.max_rows,
            require_where: rules.require_where,
            block_seq_scan: rules.block_seq_scan,
            effective_columns,
        }
    }
}

/// Enforces schema, table, collection, and column allowlists / denylists (denylist wins).
fn enforce_object_acls(
    rules: &PolicyRuleSet,
    tables: &[String],
    columns: &[String],
) -> Option<(&'static str, String)> {
    let matches_any = |list: &[String], candidate: &str| -> bool {
        let c = candidate.to_ascii_lowercase();
        list.iter().any(|entry| {
            let e = entry.trim().to_ascii_lowercase();
            if let Some(prefix) = e.strip_suffix(".*") {
                c == prefix || c.starts_with(&format!("{prefix}."))
            } else {
                e == c
            }
        })
    };

    for raw_obj in tables {
        let obj = raw_obj
            .trim()
            .trim_matches('"')
            .trim_matches('`')
            .to_ascii_lowercase();
        if obj.is_empty() {
            continue;
        }
        let (schema_opt, bare_table) = match obj.split_once('.') {
            Some((s, t)) => (Some(s), t),
            None => (None, obj.as_str()),
        };

        // 0. Implicit system-catalog protection (default-deny even when allowed_schemas is unset)
        const SYS_CATALOG_DENY: &[&str] = &[
            "pg_authid",
            "pg_shadow",
            "pg_roles",
            "pg_user",
            "pg_catalog.pg_authid",
            "pg_catalog.pg_shadow",
            "pg_catalog.pg_roles",
            "pg_catalog.pg_user",
            "mysql.user",
            "mysql.global_priv",
            "mysql.db",
            "admin.system.*",
            "config.*",
        ];
        let is_sys_catalog = SYS_CATALOG_DENY.iter().any(|pat| {
            if let Some(prefix) = pat.strip_suffix(".*") {
                obj == prefix || obj.starts_with(&format!("{prefix}."))
            } else {
                obj == *pat || bare_table == *pat
            }
        });
        if is_sys_catalog {
            return Some((
                "database_schema",
                format!("system catalog '{obj}' is protected by default-deny policy"),
            ));
        }

        // 1. Schema denylist / allowlist
        if let Some(schema) = schema_opt {
            if matches_any(&rules.denied_schemas, schema) {
                return Some((
                    "database_schema",
                    format!("schema '{schema}' is explicitly denied by policy"),
                ));
            }
            if !rules.allowed_schemas.is_empty() && !matches_any(&rules.allowed_schemas, schema) {
                return Some((
                    "database_schema",
                    format!("schema '{schema}' is not in allowed_schemas"),
                ));
            }
        }

        // 2. Table / Collection denylist (denylist always wins)
        if matches_any(&rules.blocked_tables, &obj) || matches_any(&rules.blocked_tables, bare_table)
        {
            return Some((
                "table",
                format!("table '{obj}' is explicitly blocked by policy"),
            ));
        }
        if matches_any(&rules.blocked_collections, &obj)
            || matches_any(&rules.blocked_collections, bare_table)
        {
            return Some((
                "table",
                format!("collection '{obj}' is explicitly blocked by policy"),
            ));
        }

        // 3. Table / Collection allowlist (when non-empty)
        if !rules.allowed_tables.is_empty()
            && !matches_any(&rules.allowed_tables, &obj)
            && !matches_any(&rules.allowed_tables, bare_table)
        {
            return Some(("table", format!("table '{obj}' is not in allowed_tables")));
        }
        if !rules.allowed_collections.is_empty()
            && !matches_any(&rules.allowed_collections, &obj)
            && !matches_any(&rules.allowed_collections, bare_table)
        {
            return Some((
                "table",
                format!("collection '{obj}' is not in allowed_collections"),
            ));
        }
    }

    // 4. Explicit blocked_columns enforcement
    for raw_col in columns {
        let col = raw_col
            .trim()
            .trim_matches('"')
            .trim_matches('`')
            .to_ascii_lowercase();
        if col.is_empty() {
            continue;
        }
        let bare_col = col.rsplit('.').next().unwrap_or(&col);
        if matches_any(&rules.blocked_columns, &col)
            || matches_any(&rules.blocked_columns, bare_col)
        {
            return Some((
                "column",
                format!("column '{col}' is explicitly blocked by policy"),
            ));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_layer_matrix_blocks_prod_for_agents_and_enforces_approval_and_masking() {
        let engine = GatewayPolicyEngine::new();

        // Layer 1: Agents are denied on env:prod by default.
        let prod_req = PolicyRequest {
            agent_id: "claude-code".into(),
            role: GatewayRole::BranchDev,
            environment: TargetEnvironment::Prod,
            db_action: Some(DbSchemaAction::DbConnect),
            table_action: Some(TableAction::Select),
            tables: vec!["users".into()],
            columns: vec!["email".into()],
            data_plane: DataPlaneAction::QueryExecute,
            is_write: false,
        };
        let d = engine.evaluate(&prod_req);
        assert_eq!(d.outcome, EnforcementOutcome::Deny);
        assert_eq!(d.decided_by_layer, "environment");

        // Layer 3: Destructive DROP TABLE on branch triggers REQUIRE_APPROVAL for BranchDev.
        let drop_req = PolicyRequest {
            environment: TargetEnvironment::CowBranch,
            table_action: Some(TableAction::Drop),
            is_write: true,
            ..prod_req.clone()
        };
        assert_eq!(
            engine.evaluate(&drop_req).outcome,
            EnforcementOutcome::RequireApproval
        );

        // Layer 4: Selecting PII column on CoW branch returns ALLOW_MASKED with BlindIndexOnly.
        let branch_read = PolicyRequest {
            environment: TargetEnvironment::CowBranch,
            table_action: Some(TableAction::Select),
            ..prod_req.clone()
        };
        let d_read = engine.evaluate(&branch_read);
        assert_eq!(d_read.outcome, EnforcementOutcome::AllowMasked);
        assert_eq!(
            d_read.effective_columns.get("email"),
            Some(&ColumnPolicy::BlindIndexOnly)
        );

        // Layer 6: Bulk export blocked for BranchDev, allowed for Admin.
        let bulk = PolicyRequest {
            environment: TargetEnvironment::CowBranch,
            data_plane: DataPlaneAction::BulkExport,
            ..prod_req
        };
        assert_eq!(engine.evaluate(&bulk).outcome, EnforcementOutcome::Deny);
        let admin_bulk = PolicyRequest {
            role: GatewayRole::Admin,
            ..bulk
        };
        assert_eq!(
            engine.evaluate(&admin_bulk).outcome,
            EnforcementOutcome::Allow
        );
    }

    #[test]
    fn loads_and_validates_yaml_and_json_policy_documents() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let yaml_path = tmp.path().join("policy.yaml");
        fs::write(
            &yaml_path,
            r#"
agents:
  codex-sandbox:
    name: codex-dryrun
    allowed_environments: [cow_branch]
    allowed_db_actions: [db_connect, schema_usage]
    allowed_table_actions: [select, update]
    dry_run_writes: true
    max_rows: 250
    column_policies:
      users.email: MASK_READ
"#,
        )
        .expect("write yaml");

        let engine = GatewayPolicyEngine::new();
        engine.reload_from_path(&yaml_path).expect("reload yaml");
        let d = engine.evaluate(&PolicyRequest {
            agent_id: "codex-sandbox".into(),
            role: GatewayRole::BranchDev,
            environment: TargetEnvironment::CowBranch,
            db_action: None,
            table_action: Some(TableAction::Update),
            tables: vec!["users".into()],
            columns: vec!["name".into()],
            data_plane: DataPlaneAction::QueryExecute,
            is_write: true,
        });
        assert_eq!(d.outcome, EnforcementOutcome::DryRun);
        assert_eq!(d.max_rows, 250);
    }
}
