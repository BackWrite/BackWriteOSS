// SPDX-License-Identifier: Apache-2.0

//! Immutable content-addressed Changeset DAG (`changesets`, `branch_refs`, `changeset_tags`).
//!
//! Every saved changeset computes an immutable `SHA-256` `changeset_id` over its parent
//! changeset ID, canonical `schema_hash`, `forward_sql`, `rollback_sql`, author identity,
//! and UTC timestamp inside an atomic SQLite `IMMEDIATE` transaction.

use crate::capture::parse_pending_row;
use crate::config::ChangesConfig;
use crate::error::{GitError, GitResult};
use crate::{open_hardened_changes_sqlite, parse_rfc3339_strict, validate_branch_name};
use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// Actor category recorded on every immutable changeset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorType {
    /// Human developer or DBA (e.g., `alice@acme.com`).
    Human,
    /// AI coding or ops agent (e.g., `claude-code`, `cursor`, `codex`, `grok`).
    Agent,
}

impl AuthorType {
    /// Canonical lowercase representation stored in SQLite.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
        }
    }

    /// Strictly parses a persisted author type string, failing closed on invalid data.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "human" => Some(Self::Human),
            "agent" => Some(Self::Agent),
            _ => None,
        }
    }

    /// Infers `Agent` vs `Human` from common agent IDs when caller does not specify explicitly.
    pub fn infer_from_id(author_id: &str) -> Self {
        let lc = author_id.trim().to_ascii_lowercase();
        if lc.contains("claude")
            || lc.contains("cursor")
            || lc.contains("codex")
            || lc.contains("grok")
            || lc.contains("agent")
            || lc.contains("bot")
        {
            Self::Agent
        } else {
            Self::Human
        }
    }
}

/// Immutable content-addressed database changeset persisted in `changesets`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangesetRecord {
    /// Immutable 64-hex SHA-256 content-addressed changeset identifier.
    pub changeset_id: String,
    /// Owning branch name or identifier.
    pub branch_id: String,
    /// Parent changeset ID on this branch (`None` for root changeset).
    pub parent_changeset_id: Option<String>,
    /// Optional second parent changeset ID when merging or applying across branches.
    pub merge_parent_id: Option<String>,
    /// Author category (`human` or `agent`).
    pub author_type: AuthorType,
    /// Author identifier (`claude-code`, `cursor`, `alice@acme.com`, etc.).
    pub author_id: String,
    /// Human-readable changeset summary message.
    pub message: String,
    /// Ordered forward migration SQL.
    pub forward_sql: String,
    /// Matching rollback SQL.
    pub rollback_sql: String,
    /// Canonical SHA-256 base schema hash before applying this changeset (used for pre-flight drift guard).
    pub base_schema_hash: String,
    /// Canonical SHA-256 schema hash after applying this changeset.
    pub schema_hash: String,
    /// Immutable UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Named tag pointing to an immutable changeset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangesetTag {
    /// Tag name (e.g., `"v1.0.0"`, `"pre-billing-migration"`).
    pub name: String,
    /// Target immutable `changeset_id`.
    pub changeset_id: String,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Request payload for saving captured pending changes into an immutable changeset.
#[derive(Debug, Clone)]
pub struct SaveChangesetRequest {
    /// Target branch holding captured pending changes.
    pub branch_id: String,
    /// Author category (`human` or `agent`).
    pub author_type: AuthorType,
    /// Author identifier.
    pub author_id: String,
    /// Changeset summary message.
    pub message: String,
    /// Optional live branch schema hash; if provided, verified against captured hash to prevent drift.
    pub live_schema_hash: Option<String>,
    /// Allow saving even if rollback SQL is empty (overrides `changes.require_rollback_sql`).
    pub allow_irreversible: bool,
}

/// Filter parameters for querying changeset history (`backwrite change history`).
#[derive(Debug, Clone, Default)]
pub struct HistoryFilter {
    /// Optional branch filter.
    pub branch_id: Option<String>,
    /// Optional exact author ID filter.
    pub author_id: Option<String>,
    /// Optional author type filter (`human` or `agent`).
    pub author_type: Option<AuthorType>,
    /// Maximum records to return (default `50`, capped at `500`).
    pub limit: usize,
}

/// Canonical fields hashed to produce an immutable SHA-256 `changeset_id`.
#[derive(Debug, Clone, Copy)]
pub struct ChangesetHashInput<'a> {
    /// Parent changeset ID on the branch, if any.
    pub parent_id: Option<&'a str>,
    /// Optional merge or cherry-pick source changeset ID.
    pub merge_parent_id: Option<&'a str>,
    /// Canonical schema hash after applying the changeset.
    pub schema_hash: &'a str,
    /// Ordered forward SQL statements.
    pub forward_sql: &'a str,
    /// Matching rollback SQL statements.
    pub rollback_sql: &'a str,
    /// Author category (`human` or `agent`).
    pub author_type: AuthorType,
    /// Author identifier.
    pub author_id: &'a str,
    /// RFC 3339 UTC creation timestamp.
    pub created_at_rfc3339: &'a str,
}

/// Computes the deterministic content-addressed SHA-256 `changeset_id`.
pub fn compute_changeset_id(input: &ChangesetHashInput<'_>) -> String {
    let mut h = Sha256::new();
    for part in [
        "bw-changeset-v1",
        input.parent_id.unwrap_or(""),
        input.merge_parent_id.unwrap_or(""),
        input.schema_hash,
        input.forward_sql,
        input.rollback_sql,
        input.author_type.as_str(),
        input.author_id,
        input.created_at_rfc3339,
    ] {
        let len = u64::try_from(part.len()).unwrap_or(u64::MAX);
        h.update(len.to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

/// Persistent SQLite changeset DAG store (`changesets`, `branch_refs`, `changeset_tags`).
#[derive(Debug, Clone)]
pub struct ChangesetStore {
    db_path: PathBuf,
    config: ChangesConfig,
}

impl ChangesetStore {
    /// Creates a changeset store bound to an initialized `changes.sqlite` path.
    pub fn new(db_path: PathBuf, config: ChangesConfig) -> Self {
        Self { db_path, config }
    }

    /// Atomically saves all captured pending changes on `req.branch_id` into one immutable
    /// SHA-256 changeset, advances `branch_refs`, and clears `pending_changes`.
    ///
    /// # Errors
    /// Returns [`GitError::NothingCaptured`], [`GitError::CaptureDrift`],
    /// [`GitError::MissingRollbackSql`], or [`GitError::Storage`].
    pub fn save_changeset(&self, req: &SaveChangesetRequest) -> GitResult<ChangesetRecord> {
        validate_branch_name(&req.branch_id)?;
        let author_id = req.author_id.trim();
        let message = req.message.trim();
        if author_id.is_empty() || author_id.len() > 128 {
            return Err(GitError::InvalidConfig(
                "author_id must be 1..=128 non-whitespace characters".to_string(),
            ));
        }
        if message.is_empty() || message.len() > 2048 {
            return Err(GitError::InvalidConfig(
                "changeset message must be 1..=2048 characters".to_string(),
            ));
        }

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin save_changeset tx", e))?;

        let pending = {
            let mut stmt = tx
                .prepare(
                    "SELECT change_id, branch_id, kind, label, forward_sql, rollback_sql,
                            base_schema_hash, captured_schema_hash, irreversible_ops_json,
                            touched_columns_json, hunks_json, captured_at
                     FROM pending_changes
                     WHERE branch_id = ?1
                     ORDER BY captured_at ASC, change_id ASC",
                )
                .map_err(|e| GitError::storage("prepare read pending in save_changeset", e))?;
            let iter = stmt
                .query_map(params![req.branch_id], parse_pending_row)
                .map_err(|e| GitError::storage("query pending in save_changeset", e))?;
            iter.collect::<Result<Vec<_>, _>>()
                .map_err(|e| GitError::storage("decode pending in save_changeset", e))?
        };

        if pending.is_empty() {
            return Err(GitError::NothingCaptured {
                branch: req.branch_id.clone(),
            });
        }

        let base_schema_hash = pending
            .iter()
            .find(|p| !p.base_schema_hash.is_empty())
            .map(|p| p.base_schema_hash.clone())
            .unwrap_or_default();
        let captured_hash = pending
            .iter()
            .rev()
            .find(|p| !p.captured_schema_hash.is_empty())
            .map(|p| p.captured_schema_hash.clone())
            .unwrap_or_default();

        if let Some(ref live_hash) = req.live_schema_hash {
            if !captured_hash.is_empty() && &captured_hash != live_hash {
                return Err(GitError::CaptureDrift {
                    branch: req.branch_id.clone(),
                    captured_hash,
                    live_hash: live_hash.clone(),
                });
            }
        }

        let forward_sql = pending
            .iter()
            .map(|p| p.forward_sql.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        let rollback_sql = pending
            .iter()
            .rev()
            .map(|p| p.rollback_sql.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");

        if self.config.require_rollback_sql
            && rollback_sql.is_empty()
            && !req.allow_irreversible
            && !self.config.allow_irreversible_ddl
        {
            return Err(GitError::MissingRollbackSql {
                branch: req.branch_id.clone(),
            });
        }

        let parent_id: Option<String> = tx
            .query_row(
                "SELECT head_changeset_id FROM branch_refs WHERE branch_id = ?1",
                params![req.branch_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GitError::storage("lookup branch head", e))?;

        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let changeset_id = compute_changeset_id(&ChangesetHashInput {
            parent_id: parent_id.as_deref(),
            merge_parent_id: None,
            schema_hash: &captured_hash,
            forward_sql: &forward_sql,
            rollback_sql: &rollback_sql,
            author_type: req.author_type,
            author_id,
            created_at_rfc3339: &now_rfc,
        });

        let rec = ChangesetRecord {
            changeset_id: changeset_id.clone(),
            branch_id: req.branch_id.clone(),
            parent_changeset_id: parent_id,
            merge_parent_id: None,
            author_type: req.author_type,
            author_id: author_id.to_string(),
            message: message.to_string(),
            forward_sql,
            rollback_sql,
            base_schema_hash,
            schema_hash: captured_hash,
            created_at: now,
        };

        insert_changeset_in_tx(&tx, &rec)?;
        tx.execute(
            "DELETE FROM pending_changes WHERE branch_id = ?1",
            params![req.branch_id],
        )
        .map_err(|e| GitError::storage("clear pending after save", e))?;

        tx.commit()
            .map_err(|e| GitError::storage("commit save_changeset tx", e))?;
        Ok(rec)
    }

    /// Returns the current head `changeset_id` for `branch_id`, if any.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn head(&self, branch_id: &str) -> GitResult<Option<String>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        conn.query_row(
            "SELECT head_changeset_id FROM branch_refs WHERE branch_id = ?1",
            params![branch_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| GitError::storage("lookup branch_refs head", e))
    }

    /// Lists immutable changesets matching `filter`, newest first.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite or corrupt-row decode failure.
    pub fn history(&self, filter: &HistoryFilter) -> GitResult<Vec<ChangesetRecord>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let limit = if filter.limit == 0 {
            50
        } else {
            filter.limit.min(500)
        };
        let lim_i64 = i64::try_from(limit).unwrap_or(50);
        let author_type_opt = filter.author_type.map(AuthorType::as_str);

        let mut stmt = conn
            .prepare(
                "SELECT changeset_id, branch_id, parent_changeset_id, merge_parent_id,
                        author_type, author_id, message, forward_sql, rollback_sql,
                        base_schema_hash, schema_hash, created_at
                 FROM changesets
                 WHERE (?1 IS NULL OR branch_id = ?1)
                   AND (?2 IS NULL OR author_id = ?2)
                   AND (?3 IS NULL OR author_type = ?3)
                 ORDER BY created_at DESC, rowid DESC
                 LIMIT ?4",
            )
            .map_err(|e| GitError::storage("prepare changeset history", e))?;
        let iter = stmt
            .query_map(
                params![filter.branch_id, filter.author_id, author_type_opt, lim_i64],
                parse_changeset_row,
            )
            .map_err(|e| GitError::storage("query changeset history", e))?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode changeset row", e))
    }

    /// Inspects a single changeset by full 64-hex ID, tag name, or unique `>= 8`-char prefix.
    ///
    /// # Errors
    /// Returns [`GitError::NotFound`] or [`GitError::AmbiguousPrefix`].
    pub fn inspect(&self, id_or_prefix: &str) -> GitResult<ChangesetRecord> {
        let needle = id_or_prefix.trim();
        if needle.is_empty() {
            return Err(GitError::NotFound {
                kind: "changeset",
                id: String::new(),
            });
        }
        let conn = open_hardened_changes_sqlite(&self.db_path)?;

        // 1. Exact changeset_id match.
        if let Some(exact) = conn
            .query_row(Self::SELECT_BY_ID_SQL, params![needle], parse_changeset_row)
            .optional()
            .map_err(|e| GitError::storage("inspect exact changeset", e))?
        {
            return Ok(exact);
        }

        // 2. Named tag resolution.
        if let Some(tagged_id) = conn
            .query_row(
                "SELECT changeset_id FROM changeset_tags WHERE name = ?1",
                params![needle],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| GitError::storage("resolve changeset tag", e))?
        {
            if let Some(rec) = conn
                .query_row(
                    Self::SELECT_BY_ID_SQL,
                    params![tagged_id],
                    parse_changeset_row,
                )
                .optional()
                .map_err(|e| GitError::storage("load tagged changeset", e))?
            {
                return Ok(rec);
            }
        }

        // 3. Unique hex prefix match (>= 8 chars).
        if needle.len() >= 8 && needle.chars().all(|c| c.is_ascii_hexdigit()) {
            let pattern = format!("{}%", needle.to_ascii_lowercase());
            let mut stmt = conn
                .prepare(
                    "SELECT changeset_id, branch_id, parent_changeset_id, merge_parent_id,
                            author_type, author_id, message, forward_sql, rollback_sql,
                            base_schema_hash, schema_hash, created_at
                     FROM changesets
                     WHERE changeset_id LIKE ?1
                     LIMIT 3",
                )
                .map_err(|e| GitError::storage("prepare prefix inspect", e))?;
            let matches: Vec<ChangesetRecord> = stmt
                .query_map(params![pattern], parse_changeset_row)
                .map_err(|e| GitError::storage("query prefix inspect", e))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| GitError::storage("decode prefix inspect", e))?;
            match matches.len() {
                1 => {
                    if let Some(first) = matches.into_iter().next() {
                        return Ok(first);
                    }
                }
                n if n > 1 => {
                    return Err(GitError::AmbiguousPrefix {
                        prefix: needle.to_string(),
                        matches: n,
                    });
                }
                _ => {}
            }
        }

        Err(GitError::NotFound {
            kind: "changeset",
            id: needle.to_string(),
        })
    }

    /// Creates a named tag pointing to an existing changeset.
    ///
    /// # Errors
    /// Returns [`GitError::NotFound`] if the changeset does not exist or [`GitError::StateConflict`] if the tag already exists.
    pub fn tag(&self, tag_name: &str, changeset_id: &str) -> GitResult<ChangesetTag> {
        validate_branch_name(tag_name)?;
        let target = self.inspect(changeset_id)?;
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin tag tx", e))?;
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO changeset_tags (name, changeset_id, created_at)
                 VALUES (?1, ?2, ?3)",
                params![tag_name, target.changeset_id, now.to_rfc3339()],
            )
            .map_err(|e| GitError::storage("insert changeset tag", e))?;
        if inserted == 0 {
            return Err(GitError::StateConflict {
                action: format!("tag:{tag_name}"),
                reason: format!("tag '{tag_name}' already exists"),
            });
        }
        tx.commit()
            .map_err(|e| GitError::storage("commit tag tx", e))?;
        Ok(ChangesetTag {
            name: tag_name.to_string(),
            changeset_id: target.changeset_id,
            created_at: now,
        })
    }

    /// Lists all named changeset tags alphabetically.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn list_tags(&self) -> GitResult<Vec<ChangesetTag>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let mut stmt = conn
            .prepare("SELECT name, changeset_id, created_at FROM changeset_tags ORDER BY name ASC")
            .map_err(|e| GitError::storage("prepare list_tags", e))?;
        let iter = stmt
            .query_map([], |r| {
                let ts_raw: String = r.get(2)?;
                Ok(ChangesetTag {
                    name: r.get(0)?,
                    changeset_id: r.get(1)?,
                    created_at: parse_rfc3339_strict(&ts_raw, 2)?,
                })
            })
            .map_err(|e| GitError::storage("query list_tags", e))?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode tag row", e))
    }

    /// Cherry-picks an existing changeset onto `target_branch` as a new chained changeset
    /// preserving `merge_parent_id = Some(source.changeset_id)`.
    ///
    /// # Errors
    /// Returns [`GitError::NotFound`] or [`GitError::Storage`].
    pub fn apply_changeset(
        &self,
        source_id_or_prefix: &str,
        target_branch: &str,
        author_type: AuthorType,
        author_id: &str,
    ) -> GitResult<ChangesetRecord> {
        validate_branch_name(target_branch)?;
        let source = self.inspect(source_id_or_prefix)?;
        let author = author_id.trim();
        if author.is_empty() || author.len() > 128 {
            return Err(GitError::InvalidConfig(
                "author_id must be 1..=128 non-whitespace characters".to_string(),
            ));
        }

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin apply_changeset tx", e))?;

        let parent_id: Option<String> = tx
            .query_row(
                "SELECT head_changeset_id FROM branch_refs WHERE branch_id = ?1",
                params![target_branch],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GitError::storage("lookup target head", e))?;

        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let new_id = compute_changeset_id(&ChangesetHashInput {
            parent_id: parent_id.as_deref(),
            merge_parent_id: Some(&source.changeset_id),
            schema_hash: &source.schema_hash,
            forward_sql: &source.forward_sql,
            rollback_sql: &source.rollback_sql,
            author_type,
            author_id: author,
            created_at_rfc3339: &now_rfc,
        });

        let rec = ChangesetRecord {
            changeset_id: new_id,
            branch_id: target_branch.to_string(),
            parent_changeset_id: parent_id,
            merge_parent_id: Some(source.changeset_id.clone()),
            author_type,
            author_id: author.to_string(),
            message: format!(
                "apply {}: {}",
                &source.changeset_id[..12.min(source.changeset_id.len())],
                source.message
            ),
            forward_sql: source.forward_sql,
            rollback_sql: source.rollback_sql,
            base_schema_hash: source.base_schema_hash,
            schema_hash: source.schema_hash,
            created_at: now,
        };
        insert_changeset_in_tx(&tx, &rec)?;
        tx.commit()
            .map_err(|e| GitError::storage("commit apply_changeset tx", e))?;
        Ok(rec)
    }

    const SELECT_BY_ID_SQL: &'static str =
        "SELECT changeset_id, branch_id, parent_changeset_id, merge_parent_id,
                author_type, author_id, message, forward_sql, rollback_sql,
                base_schema_hash, schema_hash, created_at
         FROM changesets
         WHERE changeset_id = ?1";
}

fn insert_changeset_in_tx(tx: &rusqlite::Transaction<'_>, rec: &ChangesetRecord) -> GitResult<()> {
    let ts_rfc = rec.created_at.to_rfc3339();
    tx.execute(
        "INSERT INTO changesets (
             changeset_id, branch_id, parent_changeset_id, merge_parent_id,
             author_type, author_id, message, forward_sql, rollback_sql,
             base_schema_hash, schema_hash, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            rec.changeset_id,
            rec.branch_id,
            rec.parent_changeset_id,
            rec.merge_parent_id,
            rec.author_type.as_str(),
            rec.author_id,
            rec.message,
            rec.forward_sql,
            rec.rollback_sql,
            rec.base_schema_hash,
            rec.schema_hash,
            ts_rfc,
        ],
    )
    .map_err(|e| GitError::storage("insert changeset row", e))?;

    tx.execute(
        "INSERT INTO branch_refs (branch_id, head_changeset_id, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(branch_id) DO UPDATE SET
             head_changeset_id = excluded.head_changeset_id,
             updated_at = excluded.updated_at",
        params![rec.branch_id, rec.changeset_id, ts_rfc],
    )
    .map_err(|e| GitError::storage("advance branch_refs", e))?;
    Ok(())
}

fn parse_changeset_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ChangesetRecord> {
    let at_raw: String = r.get(4)?;
    let author_type = AuthorType::parse_strict(&at_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            format!("invalid persisted author_type '{at_raw}'").into(),
        )
    })?;
    let ts_raw: String = r.get(11)?;
    Ok(ChangesetRecord {
        changeset_id: r.get(0)?,
        branch_id: r.get(1)?,
        parent_changeset_id: r.get(2)?,
        merge_parent_id: r.get(3)?,
        author_type,
        author_id: r.get(5)?,
        message: r.get(6)?,
        forward_sql: r.get(7)?,
        rollback_sql: r.get(8)?,
        base_schema_hash: r.get(9)?,
        schema_hash: r.get(10)?,
        created_at: parse_rfc3339_strict(&ts_raw, 11)?,
    })
}
