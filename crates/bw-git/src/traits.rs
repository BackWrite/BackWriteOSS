// SPDX-License-Identifier: Apache-2.0

//! Core traits and canonical schema / diff / check / promotion models for `bw-git`.

use crate::error::GitResult;
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Column definition extracted from a live database catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// Column name.
    pub name: String,
    /// Normalized SQL data type (e.g., `"TEXT"`, `"INTEGER"`, `"VARCHAR(255)"`).
    pub data_type: String,
    /// Whether `NULL` values are permitted.
    pub nullable: bool,
    /// Optional default expression.
    pub default_expr: Option<String>,
    /// `true` if part of the table's primary key.
    pub primary_key: bool,
}

/// Foreign key constraint extracted from a live database catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignKeyDef {
    /// Constraint name (or synthesized deterministic name for SQLite).
    pub name: String,
    /// Local referencing columns in order.
    pub columns: Vec<String>,
    /// Referenced target table.
    pub ref_table: String,
    /// Referenced target columns in order.
    pub ref_columns: Vec<String>,
    /// `ON DELETE` action (e.g., `"NO ACTION"`, `"CASCADE"`).
    pub on_delete: String,
}

/// Index definition extracted from a live database catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexDef {
    /// Index name.
    pub name: String,
    /// Owning table name.
    pub table: String,
    /// Indexed column names in order.
    pub columns: Vec<String>,
    /// Whether this index enforces uniqueness.
    pub unique: bool,
    /// Optional canonical `CREATE INDEX ...` DDL.
    pub definition_sql: Option<String>,
}

/// Table schema extracted from a live database catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSchema {
    /// Schema namespace (e.g., `"public"` or `"main"`).
    pub schema: String,
    /// Table name.
    pub name: String,
    /// Ordered columns.
    pub columns: Vec<ColumnDef>,
    /// Secondary and unique indexes.
    pub indexes: Vec<IndexDef>,
    /// Foreign key constraints.
    pub foreign_keys: Vec<ForeignKeyDef>,
}

/// View definition extracted from a live database catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewDef {
    /// Schema namespace.
    pub schema: String,
    /// View name.
    pub name: String,
    /// Canonical `CREATE VIEW ...` or `SELECT ...` body.
    pub definition_sql: String,
}

/// Trigger definition extracted from a live database catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerDef {
    /// Trigger name.
    pub name: String,
    /// Target table name.
    pub table: String,
    /// Canonical `CREATE TRIGGER ...` DDL.
    pub definition_sql: String,
}

/// Row-Level Security policy definition (PostgreSQL `pg_policies`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RlsPolicyDef {
    /// Policy name.
    pub name: String,
    /// Owning table name.
    pub table: String,
    /// Command scope (`ALL`, `SELECT`, `INSERT`, `UPDATE`, `DELETE`).
    pub command: String,
    /// Optional `USING (...)` predicate.
    pub using_expr: Option<String>,
    /// Optional `WITH CHECK (...)` predicate.
    pub with_check_expr: Option<String>,
}

/// Stored function or procedure definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionDef {
    /// Schema namespace.
    pub schema: String,
    /// Function name and signature.
    pub signature: String,
    /// Canonical body or `CREATE FUNCTION` DDL.
    pub definition_sql: String,
}

/// Canonical database schema AST extracted from a live branch or target database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaAst {
    /// Database engine family (`sqlite`, `postgres`, `mysql`, etc.).
    pub engine: EngineKind,
    /// Tables keyed canonically by `schema.table` (or `table` for SQLite).
    pub tables: BTreeMap<String, TableSchema>,
    /// Views keyed by canonical name.
    pub views: BTreeMap<String, ViewDef>,
    /// Triggers keyed by canonical name.
    pub triggers: BTreeMap<String, TriggerDef>,
    /// Row-Level Security policies keyed by `table.policy`.
    pub rls_policies: BTreeMap<String, RlsPolicyDef>,
    /// Stored functions keyed by `schema.signature`.
    pub functions: BTreeMap<String, FunctionDef>,
}

impl SchemaAst {
    /// Constructs an empty schema AST for `engine`.
    pub fn empty(engine: EngineKind) -> Self {
        Self {
            engine,
            tables: BTreeMap::new(),
            views: BTreeMap::new(),
            triggers: BTreeMap::new(),
            rls_policies: BTreeMap::new(),
            functions: BTreeMap::new(),
        }
    }
}

/// Single line inside a structured green/red unified diff hunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HunkLineKind {
    /// Unchanged context line.
    Context,
    /// Added line (`+`, rendered green in ANSI CLI).
    Added,
    /// Removed line (`-`, rendered red in ANSI CLI).
    Removed,
}

/// One line inside a [`DiffHunk`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HunkLine {
    /// Change polarity (`context`, `added`, `removed`).
    pub kind: HunkLineKind,
    /// SQL or schema text content.
    pub text: String,
}

/// Structured diff hunk serialized to JSON for Studio UI and formatted to ANSI for CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffHunk {
    /// Target database object identifier (e.g., `"table:users"`, `"index:idx_users_email"`).
    pub object: String,
    /// High-level change summary (e.g., `"ADD COLUMN"`, `"CREATE TABLE"`, `"DROP COLUMN"`).
    pub header: String,
    /// Whether this hunk represents an irreversible operation.
    pub irreversible: bool,
    /// Ordered added/removed/context lines.
    pub lines: Vec<HunkLine>,
}

/// Complete DDL diff produced by comparing `base_schema` against `branch_schema`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaDiff {
    /// Deterministic SHA-256 hash of `base_schema`.
    pub base_schema_hash: String,
    /// Deterministic SHA-256 hash of `branch_schema`.
    pub target_schema_hash: String,
    /// Ordered forward DDL statements (`CREATE TABLE`, `ALTER TABLE`, `CREATE INDEX`, etc.).
    pub forward_statements: Vec<String>,
    /// Matching inverse rollback DDL statements (empty for irreversible steps unless overridden).
    pub rollback_statements: Vec<String>,
    /// Human-readable descriptions of any irreversible operations (`DROP TABLE`, `DROP COLUMN`, etc.).
    pub irreversible_operations: Vec<String>,
    /// Names of newly added or modified columns `(table, column)` for PII check inspection.
    pub touched_columns: Vec<(String, String)>,
    /// Structured green/red unified diff hunks.
    pub hunks: Vec<DiffHunk>,
}

impl SchemaDiff {
    /// Returns `true` when base and target schemas are canonically identical.
    pub fn is_empty(&self) -> bool {
        self.forward_statements.is_empty()
    }

    /// Joins `forward_statements` into a single newline-delimited SQL migration script.
    pub fn forward_sql(&self) -> String {
        self.forward_statements.join("\n")
    }

    /// Joins `rollback_statements` into a single newline-delimited rollback SQL script.
    pub fn rollback_sql(&self) -> String {
        self.rollback_statements.join("\n")
    }
}

/// Row-level delta captured from an explicitly allowlisted seed/reference table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedRowDelta {
    /// Primary key value string identifying the changed row.
    pub primary_key: String,
    /// Forward SQL statement (`INSERT`, `UPDATE`, or `DELETE`).
    pub forward_sql: String,
    /// Matching inverse rollback SQL statement.
    pub rollback_sql: String,
}

/// Complete seed/reference-table diff for one allowlisted lookup table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedTableDiff {
    /// Allowlisted lookup table name.
    pub table: String,
    /// Ordered row deltas.
    pub deltas: Vec<SeedRowDelta>,
    /// Structured diff hunk for UI/CLI display.
    pub hunk: DiffHunk,
}

/// Outcome status of a single automated release CI check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CheckStatus {
    /// Check passed with zero blocking findings.
    Passed,
    /// Check passed with non-blocking warnings.
    Warning,
    /// Check failed and blocks release promotion.
    Failed,
    /// Check was intentionally skipped by configuration.
    Skipped,
}

/// Severity of a diagnostic finding emitted by a [`ReleaseCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    /// Informational note.
    Info,
    /// Non-blocking warning.
    Warning,
    /// Blocking error failing the check.
    Error,
}

/// Individual diagnostic item reported by a [`ReleaseCheck`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFinding {
    /// Short machine-readable rule code (e.g., `"LOCK_ACCESS_EXCLUSIVE"`, `"PII_UNMASKED_COLUMN"`).
    pub code: String,
    /// Finding severity.
    pub severity: FindingSeverity,
    /// Target object or SQL statement excerpt.
    pub target: String,
    /// Actionable remediation guidance.
    pub message: String,
}

/// Result returned by executing one [`ReleaseCheck`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    /// Canonical check slug (`lock_risk`, `pii_policy`, `dry_run_rollback`, `shadow_query`).
    pub check_name: String,
    /// Overall check status.
    pub status: CheckStatus,
    /// Elapsed check execution time in milliseconds.
    pub duration_ms: u64,
    /// Structured findings.
    pub findings: Vec<CheckFinding>,
    /// Completion timestamp (UTC).
    pub completed_at: DateTime<Utc>,
}

/// Target database connector descriptor for real-time promotion and 1-click rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PromotionTarget {
    /// Apply directly to a local Backwrite `main` branch managed by `bw-engine`/`bw-cow`.
    LocalMain {
        /// Instance name.
        instance: String,
        /// Target SQLite/data path or local port.
        target_path_or_uri: String,
        /// Database engine family.
        engine: EngineKind,
    },
    /// Apply to an external PostgreSQL vendor (`supabase`, `neon`, `rds`, `cloudsql`, `on_prem`).
    ExternalPostgres {
        /// Vendor display label.
        vendor: String,
        /// Connection URI (credentials redacted in logs and receipts).
        uri: String,
    },
}

/// Receipt recorded after promoting or rolling back a release against a target database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionReceipt {
    /// Release identifier.
    pub release_id: String,
    /// Promoted changeset identifier.
    pub changeset_id: String,
    /// Target description (credentials redacted).
    pub target_label: String,
    /// Direction (`"PROMOTE"` or `"ROLLBACK"`).
    pub direction: String,
    /// Number of SQL statements executed.
    pub statements_applied: usize,
    /// Resulting live target schema hash verified after apply.
    pub post_schema_hash: String,
    /// SHA-256 checksum of executed SQL payload.
    pub sql_checksum: String,
    /// Actor who initiated promotion/rollback.
    pub applied_by: String,
    /// Completion timestamp (UTC).
    pub applied_at: DateTime<Utc>,
}

/// Trait implemented by database catalog introspectors (SQLite, PostgreSQL, etc.).
#[async_trait]
pub trait SchemaIntrospector: Send + Sync {
    /// Extracts a canonical [`SchemaAst`] from the live database.
    ///
    /// # Errors
    /// Returns [`crate::error::GitError::Introspection`] on connection or catalog query errors.
    async fn introspect(&self) -> GitResult<SchemaAst>;
}

/// Trait implemented by schema diff generators.
pub trait DiffEngine: Send + Sync {
    /// Compares `base` against `target` and synthesizes ordered forward & rollback DDL.
    ///
    /// # Errors
    /// Returns [`crate::error::GitError`] on unsupported or invalid schema transitions.
    fn diff_schemas(&self, base: &SchemaAst, target: &SchemaAst) -> GitResult<SchemaDiff>;
}

/// Trait implemented by each of the 4 automated release DB CI checks.
#[async_trait]
pub trait ReleaseCheck: Send + Sync {
    /// Canonical check slug (`lock_risk`, `pii_policy`, `dry_run_rollback`, `shadow_query`).
    fn name(&self) -> &'static str;

    /// Executes the check against the proposed forward & rollback SQL scripts.
    ///
    /// # Errors
    /// Returns [`crate::error::GitError`] if the check runner itself encountered an operational failure.
    async fn run(
        &self,
        forward_sql: &str,
        rollback_sql: &str,
        base_schema_hash: &str,
    ) -> GitResult<CheckReport>;
}

/// Trait implemented by local and external vendor promotion connectors.
#[async_trait]
pub trait VendorPromoter: Send + Sync {
    /// Applies `forward_sql` to `target` with drift guard, lock/statement timeouts, and ledger tracking.
    ///
    /// # Errors
    /// Returns [`crate::error::GitError::TargetSchemaDrift`] or execution errors on failure.
    async fn promote(
        &self,
        release_id: &str,
        changeset_id: &str,
        expected_base_hash: &str,
        forward_sql: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt>;

    /// Executes verified `rollback_sql` against `target` and records the rollback in `_backwrite_migrations`.
    ///
    /// # Errors
    /// Returns [`crate::error::GitError`] on rollback execution failure.
    async fn rollback(
        &self,
        release_id: &str,
        changeset_id: &str,
        rollback_sql: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt>;
}
