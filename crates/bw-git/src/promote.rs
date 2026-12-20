// SPDX-License-Identifier: Apache-2.0

//! Real-time vendor promotion and 1-click rollback (`promote.rs`).
//!
//! Supports both local Backwrite `main` databases ([`LocalSqlitePromoter`]) and external
//! PostgreSQL vendors — Supabase, Neon, AWS RDS, Google Cloud SQL, and on-prem Postgres
//! ([`ExternalPostgresPromoter`]).
//!
//! Every promotion enforces:
//! 1. **Pre-flight drift guard:** compares live target `schema_hash` against the release's
//!    `base_schema_hash` and aborts with [`GitError::TargetSchemaDrift`] if drifted.
//! 2. **Bounded timeouts:** injects `SET LOCAL lock_timeout` and `SET LOCAL statement_timeout`
//!    (PostgreSQL) or `PRAGMA busy_timeout` (SQLite).
//! 3. **Safe transactional apply + non-transactional `CONCURRENTLY` step runner** with
//!    `_backwrite_migrations` target ledger tracking (`release_id`, `changeset_id`,
//!    `applied_by`, `applied_at`, `checksum`, `direction`).
//! 4. **1-click rollback:** executes verified `rollback_sql`, verifies restored `schema_hash`,
//!    and records a `ROLLBACK` entry in `_backwrite_migrations`.

use crate::capture::split_sql_statements;
use crate::changeset::ChangesetStore;
use crate::config::ReleasesConfig;
use crate::diff::{compute_schema_hash, introspect_sqlite_conn, PostgresIntrospector};
use crate::error::{GitError, GitResult};
use crate::release::{ReleaseRecord, ReleaseStore};
use crate::traits::{PromotionReceipt, SchemaIntrospector, VendorPromoter};
use async_trait::async_trait;
use chrono::Utc;
use rusqlite::{params, Connection, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use url::Url;

/// Computes the lowercase hex SHA-256 checksum of a migration SQL payload.
pub fn compute_sql_checksum(sql: &str) -> String {
    hex::encode(Sha256::digest(sql.trim().as_bytes()))
}

/// Redacts credentials embedded in a database URI (`postgres://user:secret@host/db`).
pub fn redact_target_uri(uri: &str) -> String {
    if let Ok(mut parsed) = Url::parse(uri.trim()) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
        return parsed.to_string();
    }
    uri.to_string()
}

/// Returns `true` if a SQL statement requires non-transactional execution in PostgreSQL
/// (e.g., `CREATE INDEX CONCURRENTLY`, `DROP INDEX CONCURRENTLY`, `ALTER TYPE ... ADD VALUE`).
pub fn requires_non_transactional_exec(stmt: &str) -> bool {
    let upper = stmt
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_uppercase();
    upper.contains(" CONCURRENTLY ")
        || upper.starts_with("VACUUM ")
        || (upper.starts_with("ALTER TYPE ") && upper.contains(" ADD VALUE "))
}

/// Target promoter applying releases transactionally to a local SQLite `main` database.
#[derive(Debug, Clone)]
pub struct LocalSqlitePromoter {
    db_path: PathBuf,
    target_label: String,
    lock_timeout_ms: u64,
    fence: Option<crate::fencing::MutationFence>,
}

impl LocalSqlitePromoter {
    /// Creates a promoter targeting a local SQLite database file.
    pub fn new(
        db_path: impl Into<PathBuf>,
        target_label: impl Into<String>,
        lock_timeout_ms: u64,
    ) -> Self {
        Self {
            db_path: db_path.into(),
            target_label: target_label.into(),
            lock_timeout_ms: lock_timeout_ms.max(100),
            fence: None,
        }
    }

    pub fn with_fence(mut self, fence: crate::fencing::MutationFence) -> Self {
        self.fence = Some(fence);
        self
    }

    fn ensure_ledger_table(conn: &Connection) -> GitResult<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS _backwrite_migrations (
                 id            INTEGER PRIMARY KEY AUTOINCREMENT,
                 release_id    TEXT NOT NULL,
                 changeset_id  TEXT NOT NULL,
                 direction     TEXT NOT NULL CHECK (direction IN ('PROMOTE', 'ROLLBACK')),
                 checksum      TEXT NOT NULL,
                 applied_by    TEXT NOT NULL,
                 applied_at    TEXT NOT NULL
             );",
        )
        .map_err(|e| GitError::storage("init target _backwrite_migrations", e))?;
        Ok(())
    }

    fn apply_sync(
        &self,
        release_id: &str,
        changeset_id: &str,
        expected_base_hash: Option<&str>,
        sql: &str,
        direction: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt> {
        let statements = split_sql_statements(sql);
        if statements.is_empty() {
            return Err(GitError::InvalidSql {
                context: format!("{direction}:{release_id}"),
                detail: "SQL payload contains zero executable statements".to_string(),
            });
        }

        let mut conn = Connection::open(&self.db_path)
            .map_err(|e| GitError::storage(format!("open target {}", self.db_path.display()), e))?;
        conn.busy_timeout(std::time::Duration::from_millis(self.lock_timeout_ms))
            .map_err(|e| GitError::storage("set target busy_timeout", e))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin target promote tx", e))?;
        let fence = match &self.fence {
            Some(fence) => Some(fence.clone()),
            None => crate::fencing::fence_from_environment()?,
        };
        crate::fencing::validate_mutation(&tx, fence.as_ref(), applied_by)?;
        Self::ensure_ledger_table(&tx)?;

        // Idempotency guard: refuse duplicate application of the same release + direction.
        let already_applied: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM _backwrite_migrations WHERE release_id = ?1 AND direction = ?2",
                params![release_id, direction],
                |r| r.get(0),
            )
            .map_err(|e| GitError::storage("check idempotency ledger", e))?;
        if already_applied > 0 {
            return Err(GitError::StateConflict {
                action: format!("{direction}:{release_id}"),
                reason: format!(
                    "release '{release_id}' was already recorded with direction '{direction}' in _backwrite_migrations on {}",
                    self.target_label
                ),
            });
        }

        // Pre-flight drift guard (for PROMOTE).
        if let Some(expected) = expected_base_hash {
            if !expected.is_empty() {
                let live_hash = compute_schema_hash(&introspect_sqlite_conn(&tx)?);
                if live_hash != expected {
                    return Err(GitError::TargetSchemaDrift {
                        target: self.target_label.clone(),
                        expected_hash: expected.to_string(),
                        actual_hash: live_hash,
                    });
                }
            }
        }

        tx.authorizer(Some(crate::fencing::authorize_migration));
        let execution = (|| -> GitResult<()> {
            for stmt in &statements {
                tx.execute_batch(&format!("{stmt};"))
                    .map_err(|e| GitError::InvalidSql {
                        context: format!("{direction} statement on {}", self.target_label),
                        detail: e.to_string(),
                    })?;
            }
            Ok(())
        })();
        tx.authorizer(
            None::<fn(rusqlite::hooks::AuthContext<'_>) -> rusqlite::hooks::Authorization>,
        );
        execution?;
        crate::fencing::validate_mutation(&tx, fence.as_ref(), applied_by)?;

        let checksum = compute_sql_checksum(sql);
        let now = Utc::now();
        tx.execute(
            "INSERT INTO _backwrite_migrations (release_id, changeset_id, direction, checksum, applied_by, applied_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                release_id,
                changeset_id,
                direction,
                checksum,
                applied_by,
                now.to_rfc3339()
            ],
        )
        .map_err(|e| GitError::storage("insert _backwrite_migrations ledger row", e))?;

        let post_schema_hash = compute_schema_hash(&introspect_sqlite_conn(&tx)?);
        crate::fencing::validate_mutation(&tx, fence.as_ref(), applied_by)?;
        tx.commit()
            .map_err(|e| GitError::storage("commit target promote tx", e))?;

        Ok(PromotionReceipt {
            release_id: release_id.to_string(),
            changeset_id: changeset_id.to_string(),
            target_label: self.target_label.clone(),
            direction: direction.to_string(),
            statements_applied: statements.len(),
            post_schema_hash,
            sql_checksum: checksum,
            applied_by: applied_by.to_string(),
            applied_at: now,
        })
    }
}

#[async_trait]
impl VendorPromoter for LocalSqlitePromoter {
    async fn promote(
        &self,
        release_id: &str,
        changeset_id: &str,
        expected_base_hash: &str,
        forward_sql: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt> {
        let me = self.clone();
        let rid = release_id.to_string();
        let cid = changeset_id.to_string();
        let exp = expected_base_hash.to_string();
        let sql = forward_sql.to_string();
        let actor = applied_by.to_string();
        tokio::task::spawn_blocking(move || {
            me.apply_sync(&rid, &cid, Some(&exp), &sql, "PROMOTE", &actor)
        })
        .await
        .map_err(|e| GitError::InvalidConfig(format!("promote join failed: {e}")))?
    }

    async fn rollback(
        &self,
        release_id: &str,
        changeset_id: &str,
        rollback_sql: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt> {
        let me = self.clone();
        let rid = release_id.to_string();
        let cid = changeset_id.to_string();
        let sql = rollback_sql.to_string();
        let actor = applied_by.to_string();
        tokio::task::spawn_blocking(move || {
            me.apply_sync(&rid, &cid, None, &sql, "ROLLBACK", &actor)
        })
        .await
        .map_err(|e| GitError::InvalidConfig(format!("rollback join failed: {e}")))?
    }
}

/// Target promoter applying releases over TCP to external PostgreSQL vendors
/// (`Supabase`, `Neon`, `AWS RDS`, `Google Cloud SQL`, or `On-Prem Postgres`).
#[derive(Debug, Clone)]
pub struct ExternalPostgresPromoter {
    vendor: String,
    uri: String,
    schema: String,
    config: ReleasesConfig,
}

impl ExternalPostgresPromoter {
    /// Creates an external PostgreSQL promoter targeting `uri`.
    pub fn new(
        vendor: impl Into<String>,
        uri: impl Into<String>,
        schema: impl Into<String>,
        config: ReleasesConfig,
    ) -> Self {
        Self {
            vendor: vendor.into(),
            uri: uri.into(),
            schema: schema.into(),
            config,
        }
    }

    async fn apply_pg(
        &self,
        release_id: &str,
        changeset_id: &str,
        expected_base_hash: Option<&str>,
        sql: &str,
        direction: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt> {
        let statements = split_sql_statements(sql);
        if statements.is_empty() {
            return Err(GitError::InvalidSql {
                context: format!("{direction}:{release_id}"),
                detail: "SQL payload contains zero executable statements".to_string(),
            });
        }

        let target_label = format!("{} ({})", self.vendor, redact_target_uri(&self.uri));

        // 1. Pre-flight live schema drift guard.
        let introspector = PostgresIntrospector::new(self.uri.clone(), self.schema.clone());
        if let Some(expected) = expected_base_hash {
            if !expected.is_empty() {
                let live_hash = compute_schema_hash(&introspector.introspect().await?);
                if live_hash != expected {
                    return Err(GitError::TargetSchemaDrift {
                        target: target_label,
                        expected_hash: expected.to_string(),
                        actual_hash: live_hash,
                    });
                }
            }
        }

        let mut client = crate::pg_conn::connect_postgres(
            &self.uri,
            &format!("promote postgres ({})", self.vendor),
        )
        .await?;

        // Ensure `_backwrite_migrations` ledger table exists on target.
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS _backwrite_migrations (
                     id            BIGSERIAL PRIMARY KEY,
                     release_id    TEXT NOT NULL,
                     changeset_id  TEXT NOT NULL,
                     direction     TEXT NOT NULL,
                     checksum      TEXT NOT NULL,
                     applied_by    TEXT NOT NULL,
                     applied_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
                 );",
            )
            .await
            .map_err(|e| GitError::InvalidSql {
                context: "init postgres _backwrite_migrations".to_string(),
                detail: e.to_string(),
            })?;

        // Idempotency guard: never re-apply a release + direction already recorded in the ledger.
        let already_applied: i64 = client
            .query_one(
                "SELECT COUNT(*) FROM _backwrite_migrations WHERE release_id = $1 AND direction = $2",
                &[&release_id, &direction],
            )
            .await
            .map_err(|e| GitError::InvalidSql {
                context: "check postgres idempotency ledger".to_string(),
                detail: e.to_string(),
            })?
            .get(0);
        if already_applied > 0 {
            return Err(GitError::StateConflict {
                action: format!("{direction}:{release_id}"),
                reason: format!(
                    "release '{release_id}' was already recorded with direction '{direction}' on {target_label}"
                ),
            });
        }

        let has_concurrent = statements
            .iter()
            .any(|s| requires_non_transactional_exec(s));
        let checksum = compute_sql_checksum(sql);
        let now = Utc::now();

        if has_concurrent {
            // Checkpointed non-transactional step runner for CONCURRENTLY statements.
            let timeout_sql = format!(
                "SET lock_timeout = '{}ms'; SET statement_timeout = '{}ms';",
                self.config.lock_timeout_ms, self.config.statement_timeout_ms
            );
            client
                .batch_execute(&timeout_sql)
                .await
                .map_err(|e| GitError::InvalidSql {
                    context: "set postgres session timeouts".to_string(),
                    detail: e.to_string(),
                })?;

            for (idx, stmt) in statements.iter().enumerate() {
                if let Err(e) = client.batch_execute(&format!("{stmt};")).await {
                    if idx > 0 {
                        let partial_dir =
                            format!("{direction}_PARTIAL_{idx}_OF_{}", statements.len());
                        let _ = client
                            .execute(
                                "INSERT INTO _backwrite_migrations (release_id, changeset_id, direction, checksum, applied_by)
                                 VALUES ($1, $2, $3, $4, $5)",
                                &[&release_id, &changeset_id, &partial_dir, &checksum, &applied_by],
                            )
                            .await;
                    }
                    return Err(GitError::InvalidSql {
                        context: format!(
                            "non-transactional step {}/{} failed on {} ({} prior step(s) applied & checkpointed)",
                            idx + 1,
                            statements.len(),
                            target_label,
                            idx
                        ),
                        detail: e.to_string(),
                    });
                }
            }
            client
                .execute(
                    "INSERT INTO _backwrite_migrations (release_id, changeset_id, direction, checksum, applied_by)
                     VALUES ($1, $2, $3, $4, $5)",
                    &[&release_id, &changeset_id, &direction, &checksum, &applied_by],
                )
                .await
                .map_err(|e| GitError::InvalidSql {
                    context: "record postgres migration ledger".to_string(),
                    detail: e.to_string(),
                })?;
        } else {
            // Safe transactional apply with `SET LOCAL lock_timeout` & `SET LOCAL statement_timeout`.
            let tx = client
                .transaction()
                .await
                .map_err(|e| GitError::InvalidSql {
                    context: "begin postgres promote tx".to_string(),
                    detail: e.to_string(),
                })?;
            let local_timeouts = format!(
                "SET LOCAL lock_timeout = '{}ms'; SET LOCAL statement_timeout = '{}ms';",
                self.config.lock_timeout_ms, self.config.statement_timeout_ms
            );
            tx.batch_execute(&local_timeouts)
                .await
                .map_err(|e| GitError::InvalidSql {
                    context: "set postgres local timeouts".to_string(),
                    detail: e.to_string(),
                })?;

            for stmt in &statements {
                tx.batch_execute(&format!("{stmt};"))
                    .await
                    .map_err(|e| GitError::InvalidSql {
                        context: format!("{direction} statement failed on {target_label}"),
                        detail: e.to_string(),
                    })?;
            }
            tx.execute(
                "INSERT INTO _backwrite_migrations (release_id, changeset_id, direction, checksum, applied_by)
                 VALUES ($1, $2, $3, $4, $5)",
                &[&release_id, &changeset_id, &direction, &checksum, &applied_by],
            )
            .await
            .map_err(|e| GitError::InvalidSql {
                context: "record postgres migration ledger".to_string(),
                detail: e.to_string(),
            })?;
            tx.commit().await.map_err(|e| GitError::InvalidSql {
                context: "commit postgres promote tx".to_string(),
                detail: e.to_string(),
            })?;
        }

        let post_schema_hash = compute_schema_hash(&introspector.introspect().await?);
        Ok(PromotionReceipt {
            release_id: release_id.to_string(),
            changeset_id: changeset_id.to_string(),
            target_label,
            direction: direction.to_string(),
            statements_applied: statements.len(),
            post_schema_hash,
            sql_checksum: checksum,
            applied_by: applied_by.to_string(),
            applied_at: now,
        })
    }
}

#[async_trait]
impl VendorPromoter for ExternalPostgresPromoter {
    async fn promote(
        &self,
        release_id: &str,
        changeset_id: &str,
        expected_base_hash: &str,
        forward_sql: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt> {
        self.apply_pg(
            release_id,
            changeset_id,
            Some(expected_base_hash),
            forward_sql,
            "PROMOTE",
            applied_by,
        )
        .await
    }

    async fn rollback(
        &self,
        release_id: &str,
        changeset_id: &str,
        rollback_sql: &str,
        applied_by: &str,
    ) -> GitResult<PromotionReceipt> {
        self.apply_pg(
            release_id,
            changeset_id,
            None,
            rollback_sql,
            "ROLLBACK",
            applied_by,
        )
        .await
    }
}

/// Promotes a `READY` release to `promoter` under an atomic exclusive `PROMOTING` lease,
/// preventing concurrent double-promotion, updating release state, and emitting outbox telemetry.
///
/// # Errors
/// Returns [`GitError::StateConflict`], [`GitError::TargetSchemaDrift`], or execution errors.
pub async fn promote_release(
    releases: &ReleaseStore,
    changesets: &ChangesetStore,
    release_id: &str,
    promoter: &dyn VendorPromoter,
    applied_by: &str,
) -> GitResult<ReleaseRecord> {
    // Atomically claim exclusive lease (`READY -> PROMOTING`) so concurrent callers fail fast.
    let rel = releases.claim_for_promotion(release_id, applied_by)?;
    let cs = match changesets.inspect(&rel.changeset_id) {
        Ok(cs) => cs,
        Err(e) => {
            let _ = releases.release_promotion_claim(release_id, &e.to_string());
            return Err(e);
        }
    };
    releases.emit_live_progress(
        release_id,
        "release.promoting",
        &format!(
            "promoting changeset {} to '{}'",
            &cs.changeset_id[..12],
            rel.target_name
        ),
    );
    let receipt = match promoter
        .promote(
            &rel.release_id,
            &cs.changeset_id,
            &rel.base_schema_hash,
            &cs.forward_sql,
            applied_by,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = releases.release_promotion_claim(release_id, &e.to_string());
            return Err(e);
        }
    };
    releases.mark_promoted(release_id, &receipt)
}

/// Rolls back a `PROMOTED` release under an atomic exclusive `ROLLING_BACK` lease using its
/// verified `rollback_sql` and updates the release ledger.
///
/// # Errors
/// Returns [`GitError::StateConflict`], [`GitError::MissingRollbackSql`], or execution errors.
pub async fn rollback_release(
    releases: &ReleaseStore,
    changesets: &ChangesetStore,
    release_id: &str,
    promoter: &dyn VendorPromoter,
    applied_by: &str,
) -> GitResult<ReleaseRecord> {
    // Atomically claim exclusive lease (`PROMOTED -> ROLLING_BACK`).
    let rel = releases.claim_for_rollback(release_id, applied_by)?;
    let cs = match changesets.inspect(&rel.changeset_id) {
        Ok(cs) => cs,
        Err(e) => {
            let _ = releases.release_rollback_claim(release_id, &e.to_string());
            return Err(e);
        }
    };
    if cs.rollback_sql.trim().is_empty() {
        let _ = releases.release_rollback_claim(release_id, "rollback_sql is empty");
        return Err(GitError::MissingRollbackSql {
            branch: rel.source_branch,
        });
    }
    releases.emit_live_progress(
        release_id,
        "release.rolling_back",
        &format!("executing rollback_sql on '{}'", rel.target_name),
    );
    let receipt = match promoter
        .rollback(
            &rel.release_id,
            &cs.changeset_id,
            &cs.rollback_sql,
            applied_by,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            let _ = releases.release_rollback_claim(release_id, &e.to_string());
            return Err(e);
        }
    };
    releases.mark_rolled_back(release_id, &receipt)
}

/// Reads recorded migration ledger entries from a local SQLite target database.
///
/// # Errors
/// Returns [`GitError::Storage`] on SQLite failure.
pub fn list_sqlite_migration_ledger(
    db_path: &Path,
) -> GitResult<Vec<(String, String, String, String)>> {
    let conn = Connection::open(db_path)
        .map_err(|e| GitError::storage(format!("open {}", db_path.display()), e))?;
    let mut stmt = conn
        .prepare(
            "SELECT release_id, changeset_id, direction, checksum
             FROM _backwrite_migrations
             ORDER BY id ASC",
        )
        .map_err(|e| GitError::storage("prepare ledger query", e))?;
    let iter = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .map_err(|e| GitError::storage("query ledger", e))?;
    iter.collect::<Result<Vec<_>, _>>()
        .map_err(|e| GitError::storage("decode ledger row", e))
}
