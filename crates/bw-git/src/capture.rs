// SPDX-License-Identifier: Apache-2.0

//! Pending database change capture area (`pending_changes` table in `changes.sqlite`).
//!
//! Supports capturing live branch DDL diffs (`--ddl`), explicit SQL migration files (`--sql`),
//! and allowlisted seed/reference table row deltas (`--table`), while detecting post-capture
//! schema drift and allowing manual `rollback_sql` overrides before saving a changeset.

use crate::config::ChangesConfig;
use crate::diff::{diff_sqlite_seed_table, DefaultDiffEngine};
use crate::error::{GitError, GitResult};
use crate::traits::{DiffEngine, DiffHunk, SchemaAst};
use crate::{open_hardened_changes_sqlite, parse_rfc3339_strict, validate_branch_name};
use bw_engine::catalog::EngineKind;
use bw_gateway::ast_guard::{parse_and_guard_sql, SqlDialect, StatementKind};
use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Origin kind of a captured pending change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureKind {
    /// Auto-synthesized DDL diff between base and branch schema catalogs.
    Ddl,
    /// Explicit `.sql` migration file captured by path.
    SqlFile,
    /// Scoped row deltas from an allowlisted seed/reference table.
    SeedTable,
}

impl CaptureKind {
    /// Canonical lowercase database representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ddl => "ddl",
            Self::SqlFile => "sql_file",
            Self::SeedTable => "seed_table",
        }
    }

    /// Strictly parses a persisted capture kind string, failing closed on corruption.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ddl" => Some(Self::Ddl),
            "sql_file" => Some(Self::SqlFile),
            "seed_table" => Some(Self::SeedTable),
            _ => None,
        }
    }
}

/// One captured pending database change persisted in `pending_changes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingChangeRecord {
    /// Collision-free UUIDv4 identifier (`chg-<uuid>`).
    pub change_id: String,
    /// Owning branch name or identifier.
    pub branch_id: String,
    /// Capture source (`ddl`, `sql_file`, or `seed_table`).
    pub kind: CaptureKind,
    /// Human-readable label (e.g., `"ddl:main..feat/auth"`, `"file:001_init.sql"`, `"seed:plans"`).
    pub label: String,
    /// Forward SQL statements to apply.
    pub forward_sql: String,
    /// Matching rollback SQL statements (synthesized or manually overridden).
    pub rollback_sql: String,
    /// Schema hash of the base schema at capture time.
    pub base_schema_hash: String,
    /// Schema hash of the live branch at capture time (checked for drift at save time).
    pub captured_schema_hash: String,
    /// Any irreversible DDL operations flagged during capture.
    pub irreversible_ops: Vec<String>,
    /// Newly added or altered `(table, column)` pairs.
    pub touched_columns: Vec<(String, String)>,
    /// Structured green/red diff hunks for Studio UI / CLI display.
    pub hunks: Vec<DiffHunk>,
    /// Capture timestamp (UTC).
    pub captured_at: DateTime<Utc>,
}

/// Snapshot of captured pending changes and live schema drift status for a branch.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingStatus {
    /// Target branch name.
    pub branch_id: String,
    /// All currently captured pending changes in capture order.
    pub captured: Vec<PendingChangeRecord>,
    /// `true` when the live branch schema hash differs from the most recent DDL capture hash.
    pub drift_detected: bool,
    /// Most recent captured branch schema hash, if any.
    pub captured_schema_hash: Option<String>,
    /// Current live branch schema hash supplied by caller, if any.
    pub live_schema_hash: Option<String>,
}

/// Options for capturing an explicit SQL migration file (`capture --sql <file>`).
#[derive(Debug, Clone)]
pub struct SqlFileCaptureOpts<'a> {
    /// Owning branch name.
    pub branch_id: &'a str,
    /// Engine family used to select the SQL dialect parser.
    pub engine: EngineKind,
    /// Path to forward `.sql` file.
    pub forward_file: &'a Path,
    /// Optional path to explicit rollback `.sql` file.
    pub rollback_file: Option<&'a Path>,
    /// Base schema hash at capture time.
    pub base_schema_hash: &'a str,
    /// Current live branch schema hash.
    pub live_schema_hash: &'a str,
    /// Permit irreversible DDL without rollback SQL when `true`.
    pub allow_irreversible: bool,
}

/// Persistent SQLite pending-change capture store (`pending_changes` table).
#[derive(Debug, Clone)]
pub struct PendingChangeStore {
    db_path: PathBuf,
    config: ChangesConfig,
}

impl PendingChangeStore {
    /// Creates a pending-change store bound to an initialized `changes.sqlite` path.
    pub fn new(db_path: PathBuf, config: ChangesConfig) -> Self {
        Self { db_path, config }
    }

    /// Captures DDL differences between `base_schema` and `branch_schema` for `branch_id`.
    ///
    /// Rejects irreversible DDL (`DROP TABLE`, `DROP COLUMN`, narrowing `ALTER TYPE`) unless
    /// `allow_irreversible` is `true` (or `config.allow_irreversible_ddl` is `true`) OR
    /// `custom_rollback_sql` is explicitly provided.
    ///
    /// # Errors
    /// Returns [`GitError::IrreversibleDdl`], [`GitError::NothingCaptured`], or [`GitError::Storage`].
    pub fn capture_ddl(
        &self,
        branch_id: &str,
        base_schema: &SchemaAst,
        branch_schema: &SchemaAst,
        allow_irreversible: bool,
        custom_rollback_sql: Option<&str>,
    ) -> GitResult<PendingChangeRecord> {
        validate_branch_name(branch_id)?;
        let diff = DefaultDiffEngine.diff_schemas(base_schema, branch_schema)?;
        if diff.is_empty() {
            return Err(GitError::NothingCaptured {
                branch: branch_id.to_string(),
            });
        }

        let rollback_sql = custom_rollback_sql
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| diff.rollback_sql());

        let has_custom_rollback = custom_rollback_sql
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
        if !diff.irreversible_operations.is_empty()
            && !allow_irreversible
            && !self.config.allow_irreversible_ddl
            && !has_custom_rollback
        {
            return Err(GitError::IrreversibleDdl {
                operations: diff.irreversible_operations.join(", "),
            });
        }

        let rec = PendingChangeRecord {
            change_id: format!("chg-{}", Uuid::new_v4()),
            branch_id: branch_id.to_string(),
            kind: CaptureKind::Ddl,
            label: format!("ddl:{branch_id}"),
            forward_sql: diff.forward_sql(),
            rollback_sql,
            base_schema_hash: diff.base_schema_hash,
            captured_schema_hash: diff.target_schema_hash,
            irreversible_ops: diff.irreversible_operations,
            touched_columns: diff.touched_columns,
            hunks: diff.hunks,
            captured_at: Utc::now(),
        };

        self.insert_pending(&rec, true)?;
        Ok(rec)
    }

    /// Captures an explicit `.sql` migration file after validating each statement with
    /// `bw-gateway`'s offline 6-dialect SQL parser.
    ///
    /// # Errors
    /// Returns [`GitError::Io`], [`GitError::InvalidSql`], [`GitError::MissingRollbackSql`], or [`GitError::Storage`].
    pub fn capture_sql_file(
        &self,
        opts: &SqlFileCaptureOpts<'_>,
    ) -> GitResult<PendingChangeRecord> {
        validate_branch_name(opts.branch_id)?;
        let forward_raw = fs::read_to_string(opts.forward_file).map_err(|e| {
            GitError::io(
                format!("read forward SQL {}", opts.forward_file.display()),
                e,
            )
        })?;
        let forward_trimmed = forward_raw.trim();
        if forward_trimmed.is_empty() {
            return Err(GitError::InvalidSql {
                context: opts.forward_file.display().to_string(),
                detail: "SQL file is empty".to_string(),
            });
        }

        let rollback_sql = match opts.rollback_file {
            Some(path) => fs::read_to_string(path)
                .map_err(|e| GitError::io(format!("read rollback SQL {}", path.display()), e))?
                .trim()
                .to_string(),
            None => String::new(),
        };

        let dialect = SqlDialect::from_engine(opts.engine);
        let mut irreversible_ops = Vec::new();
        for stmt in split_sql_statements(forward_trimmed) {
            let parsed =
                parse_and_guard_sql(&stmt, dialect, true).map_err(|e| GitError::InvalidSql {
                    context: opts.forward_file.display().to_string(),
                    detail: e.to_string(),
                })?;
            let is_irreversible_stmt =
                matches!(parsed.kind, StatementKind::Drop | StatementKind::Truncate)
                    || stmt.to_ascii_uppercase().contains("DROP COLUMN");
            if is_irreversible_stmt {
                irreversible_ops.push(stmt.chars().take(80).collect::<String>());
            }
        }

        if !irreversible_ops.is_empty()
            && !opts.allow_irreversible
            && !self.config.allow_irreversible_ddl
            && rollback_sql.is_empty()
        {
            return Err(GitError::IrreversibleDdl {
                operations: irreversible_ops.join("; "),
            });
        }
        if self.config.require_rollback_sql && rollback_sql.is_empty() && !opts.allow_irreversible {
            return Err(GitError::MissingRollbackSql {
                branch: opts.branch_id.to_string(),
            });
        }

        let file_label = opts
            .forward_file
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("migration.sql");
        let rec = PendingChangeRecord {
            change_id: format!("chg-{}", Uuid::new_v4()),
            branch_id: opts.branch_id.to_string(),
            kind: CaptureKind::SqlFile,
            label: format!("file:{file_label}"),
            forward_sql: forward_trimmed.to_string(),
            rollback_sql,
            base_schema_hash: opts.base_schema_hash.to_string(),
            captured_schema_hash: opts.live_schema_hash.to_string(),
            irreversible_ops,
            touched_columns: Vec::new(),
            hunks: Vec::new(),
            captured_at: Utc::now(),
        };
        self.insert_pending(&rec, false)?;
        Ok(rec)
    }

    /// Captures scoped row deltas from one explicitly allowlisted seed/reference SQLite table.
    ///
    /// # Errors
    /// Returns [`GitError::SeedTableBlocked`], [`GitError::NothingCaptured`], or [`GitError::Storage`].
    pub fn capture_seed_table(
        &self,
        branch_id: &str,
        base_db: &Path,
        branch_db: &Path,
        table: &str,
        base_schema_hash: &str,
        live_schema_hash: &str,
    ) -> GitResult<PendingChangeRecord> {
        validate_branch_name(branch_id)?;
        let seed_diff = diff_sqlite_seed_table(base_db, branch_db, table, &self.config)?;
        if seed_diff.deltas.is_empty() {
            return Err(GitError::NothingCaptured {
                branch: branch_id.to_string(),
            });
        }

        let forward_sql = seed_diff
            .deltas
            .iter()
            .map(|d| d.forward_sql.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let rollback_sql = seed_diff
            .deltas
            .iter()
            .rev()
            .map(|d| d.rollback_sql.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        let rec = PendingChangeRecord {
            change_id: format!("chg-{}", Uuid::new_v4()),
            branch_id: branch_id.to_string(),
            kind: CaptureKind::SeedTable,
            label: format!("seed:{}", seed_diff.table),
            forward_sql,
            rollback_sql,
            base_schema_hash: base_schema_hash.to_string(),
            captured_schema_hash: live_schema_hash.to_string(),
            irreversible_ops: Vec::new(),
            touched_columns: Vec::new(),
            hunks: vec![seed_diff.hunk],
            captured_at: Utc::now(),
        };
        self.insert_pending(&rec, false)?;
        Ok(rec)
    }

    /// Overrides the synthesized `rollback_sql` for a specific captured change before saving.
    ///
    /// # Errors
    /// Returns [`GitError::NotFound`] if `change_id` does not exist on `branch_id`.
    pub fn override_rollback_sql(
        &self,
        branch_id: &str,
        change_id: &str,
        custom_rollback_sql: &str,
    ) -> GitResult<PendingChangeRecord> {
        validate_branch_name(branch_id)?;
        let trimmed = custom_rollback_sql.trim();
        if trimmed.is_empty() {
            return Err(GitError::MissingRollbackSql {
                branch: branch_id.to_string(),
            });
        }
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin override_rollback tx", e))?;
        let changed = tx
            .execute(
                "UPDATE pending_changes
                 SET rollback_sql = ?1
                 WHERE change_id = ?2 AND branch_id = ?3",
                params![trimmed, change_id, branch_id],
            )
            .map_err(|e| GitError::storage("update pending rollback_sql", e))?;
        if changed == 0 {
            return Err(GitError::NotFound {
                kind: "pending_change",
                id: change_id.to_string(),
            });
        }
        let updated = tx
            .query_row(
                Self::SELECT_BY_ID_SQL,
                params![change_id],
                parse_pending_row,
            )
            .map_err(|e| GitError::storage("reload updated pending change", e))?;
        tx.commit()
            .map_err(|e| GitError::storage("commit override_rollback tx", e))?;
        Ok(updated)
    }

    /// Returns captured pending changes for `branch_id` and detects post-capture schema drift.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite or corrupt-row decode failure.
    pub fn pending_status(
        &self,
        branch_id: &str,
        live_schema_hash: Option<&str>,
    ) -> GitResult<PendingStatus> {
        validate_branch_name(branch_id)?;
        let captured = self.list_pending(branch_id)?;
        let captured_hash = captured
            .iter()
            .rev()
            .find(|c| !c.captured_schema_hash.is_empty())
            .map(|c| c.captured_schema_hash.clone());
        let drift_detected = match (&captured_hash, live_schema_hash) {
            (Some(cap), Some(live)) => cap != live,
            _ => false,
        };
        Ok(PendingStatus {
            branch_id: branch_id.to_string(),
            captured,
            drift_detected,
            captured_schema_hash: captured_hash,
            live_schema_hash: live_schema_hash.map(ToString::to_string),
        })
    }

    /// Lists all captured pending changes for `branch_id` in chronological capture order.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite or corrupt-row decode failure.
    pub fn list_pending(&self, branch_id: &str) -> GitResult<Vec<PendingChangeRecord>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let mut stmt = conn
            .prepare(Self::SELECT_BY_BRANCH_SQL)
            .map_err(|e| GitError::storage("prepare list_pending", e))?;
        let iter = stmt
            .query_map(params![branch_id], parse_pending_row)
            .map_err(|e| GitError::storage("query list_pending", e))?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode pending_change row", e))
    }

    /// Clears a single pending change or all captured pending changes on `branch_id`.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn clear(&self, branch_id: &str, change_id: Option<&str>) -> GitResult<usize> {
        validate_branch_name(branch_id)?;
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin clear_pending tx", e))?;
        let removed = match change_id {
            Some(cid) => tx
                .execute(
                    "DELETE FROM pending_changes WHERE branch_id = ?1 AND change_id = ?2",
                    params![branch_id, cid],
                )
                .map_err(|e| GitError::storage("delete one pending_change", e))?,
            None => tx
                .execute(
                    "DELETE FROM pending_changes WHERE branch_id = ?1",
                    params![branch_id],
                )
                .map_err(|e| GitError::storage("clear branch pending_changes", e))?,
        };
        tx.commit()
            .map_err(|e| GitError::storage("commit clear_pending tx", e))?;
        Ok(removed)
    }

    /// Resets the capture area for `branch_id` (equivalent to `clear(branch_id, None)`).
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn reset(&self, branch_id: &str) -> GitResult<usize> {
        self.clear(branch_id, None)
    }

    /// Writes saved pending changes back to `branch_id` in one transaction.
    ///
    /// Restored rows keep their original `change_id`, base schema hash and
    /// captured schema hash, so a later commit checks drift exactly as it did
    /// before the stash was taken. A row that already exists keeps the stored
    /// value and is not overwritten.
    ///
    /// # Errors
    /// Returns [`GitError::InvalidConfig`] for an empty branch, and
    /// [`GitError::Storage`] when the transaction or an insert fails.
    pub fn restore(&self, branch_id: &str, records: &[PendingChangeRecord]) -> GitResult<usize> {
        self.restore_rows(branch_id, records, None)
    }

    /// Restores saved pending changes and deletes the stash in one transaction.
    ///
    /// Either both happen or neither does, so a stash cannot restore twice.
    ///
    /// # Errors
    /// Returns [`GitError::InvalidConfig`] for an empty branch, and
    /// [`GitError::Storage`] when the transaction or an insert fails.
    pub fn restore_and_drop_stash(
        &self,
        branch_id: &str,
        records: &[PendingChangeRecord],
        stash_id: &str,
    ) -> GitResult<usize> {
        self.restore_rows(branch_id, records, Some(stash_id))
    }

    fn restore_rows(
        &self,
        branch_id: &str,
        records: &[PendingChangeRecord],
        drop_stash: Option<&str>,
    ) -> GitResult<usize> {
        validate_branch_name(branch_id)?;
        if records.is_empty() && drop_stash.is_none() {
            return Ok(0);
        }
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin restore tx", e))?;
        let mut restored = 0_usize;
        for rec in records {
            let irrev_json = serde_json::to_string(&rec.irreversible_ops)
                .map_err(|e| GitError::serialization("encode irreversible_ops", e))?;
            let cols_json = serde_json::to_string(&rec.touched_columns)
                .map_err(|e| GitError::serialization("encode touched_columns", e))?;
            let hunks_json = serde_json::to_string(&rec.hunks)
                .map_err(|e| GitError::serialization("encode diff hunks", e))?;
            restored += tx
                .execute(
                    "INSERT INTO pending_changes (
                         change_id, branch_id, kind, label, forward_sql, rollback_sql,
                         base_schema_hash, captured_schema_hash, irreversible_ops_json,
                         touched_columns_json, hunks_json, captured_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     ON CONFLICT(change_id) DO NOTHING",
                    params![
                        rec.change_id,
                        branch_id,
                        rec.kind.as_str(),
                        rec.label,
                        rec.forward_sql,
                        rec.rollback_sql,
                        rec.base_schema_hash,
                        rec.captured_schema_hash,
                        irrev_json,
                        cols_json,
                        hunks_json,
                        rec.captured_at.to_rfc3339(),
                    ],
                )
                .map_err(|e| GitError::storage("restore pending_change", e))?;
        }
        if let Some(stash_id) = drop_stash {
            tx.execute(
                "DELETE FROM changeset_stashes WHERE stash_id = ?1",
                params![stash_id],
            )
            .map_err(|e| GitError::storage("delete stash", e))?;
        }
        tx.commit()
            .map_err(|e| GitError::storage("commit restore tx", e))?;
        Ok(restored)
    }

    fn insert_pending(&self, rec: &PendingChangeRecord, replace_ddl: bool) -> GitResult<()> {
        let irrev_json = serde_json::to_string(&rec.irreversible_ops)
            .map_err(|e| GitError::serialization("encode irreversible_ops", e))?;
        let cols_json = serde_json::to_string(&rec.touched_columns)
            .map_err(|e| GitError::serialization("encode touched_columns", e))?;
        let hunks_json = serde_json::to_string(&rec.hunks)
            .map_err(|e| GitError::serialization("encode diff hunks", e))?;

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin capture tx", e))?;

        if replace_ddl {
            tx.execute(
                "DELETE FROM pending_changes WHERE branch_id = ?1 AND kind = 'ddl'",
                params![rec.branch_id],
            )
            .map_err(|e| GitError::storage("replace prior ddl capture", e))?;
        } else {
            // Avoid duplicate captures of the exact same label on the same branch.
            let _ = tx
                .query_row(
                    "SELECT change_id FROM pending_changes WHERE branch_id = ?1 AND label = ?2",
                    params![rec.branch_id, rec.label],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| GitError::storage("check duplicate capture label", e))?
                .map(|old_id| {
                    tx.execute(
                        "DELETE FROM pending_changes WHERE change_id = ?1",
                        params![old_id],
                    )
                })
                .transpose()
                .map_err(|e| GitError::storage("replace prior capture label", e))?;
        }

        tx.execute(
            "INSERT INTO pending_changes (
                 change_id, branch_id, kind, label, forward_sql, rollback_sql,
                 base_schema_hash, captured_schema_hash, irreversible_ops_json,
                 touched_columns_json, hunks_json, captured_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                rec.change_id,
                rec.branch_id,
                rec.kind.as_str(),
                rec.label,
                rec.forward_sql,
                rec.rollback_sql,
                rec.base_schema_hash,
                rec.captured_schema_hash,
                irrev_json,
                cols_json,
                hunks_json,
                rec.captured_at.to_rfc3339(),
            ],
        )
        .map_err(|e| GitError::storage("insert pending_change", e))?;
        tx.commit()
            .map_err(|e| GitError::storage("commit capture tx", e))?;
        Ok(())
    }

    const SELECT_BY_BRANCH_SQL: &'static str =
        "SELECT change_id, branch_id, kind, label, forward_sql, rollback_sql,
                base_schema_hash, captured_schema_hash, irreversible_ops_json,
                touched_columns_json, hunks_json, captured_at
         FROM pending_changes
         WHERE branch_id = ?1
         ORDER BY captured_at ASC, change_id ASC";

    const SELECT_BY_ID_SQL: &'static str =
        "SELECT change_id, branch_id, kind, label, forward_sql, rollback_sql,
                base_schema_hash, captured_schema_hash, irreversible_ops_json,
                touched_columns_json, hunks_json, captured_at
         FROM pending_changes
         WHERE change_id = ?1";
}

/// Splits a SQL script into individual non-empty statements while respecting single-quoted
/// literals and `--` line comments.
pub fn split_sql_statements(sql: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut chars = sql.chars().peekable();
    let mut in_single_quote = false;

    while let Some(ch) = chars.next() {
        if !in_single_quote && ch == '-' && chars.peek() == Some(&'-') {
            for next_c in chars.by_ref() {
                if next_c == '\n' {
                    break;
                }
            }
            continue;
        }
        if ch == '\'' {
            if in_single_quote && chars.peek() == Some(&'\'') {
                current.push('\'');
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
                continue;
            }
            in_single_quote = !in_single_quote;
            current.push(ch);
            continue;
        }
        if !in_single_quote && ch == ';' {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
            current.clear();
            continue;
        }
        current.push(ch);
    }
    let tail = current.trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

pub(crate) fn parse_pending_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PendingChangeRecord> {
    let kind_raw: String = r.get(2)?;
    let kind = CaptureKind::parse_strict(&kind_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            format!("invalid capture kind '{kind_raw}'").into(),
        )
    })?;
    let irrev_raw: String = r.get(8)?;
    let irreversible_ops: Vec<String> = serde_json::from_str(&irrev_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(8, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let cols_raw: String = r.get(9)?;
    let touched_columns: Vec<(String, String)> = serde_json::from_str(&cols_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let hunks_raw: String = r.get(10)?;
    let hunks: Vec<DiffHunk> = serde_json::from_str(&hunks_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(10, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let ts_raw: String = r.get(11)?;
    Ok(PendingChangeRecord {
        change_id: r.get(0)?,
        branch_id: r.get(1)?,
        kind,
        label: r.get(3)?,
        forward_sql: r.get(4)?,
        rollback_sql: r.get(5)?,
        base_schema_hash: r.get(6)?,
        captured_schema_hash: r.get(7)?,
        irreversible_ops,
        touched_columns,
        hunks,
        captured_at: parse_rfc3339_strict(&ts_raw, 11)?,
    })
}
