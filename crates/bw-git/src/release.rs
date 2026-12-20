// SPDX-License-Identifier: Apache-2.0

//! Release proposal state machine (`OPEN` -> `CHECKS_RUNNING` -> `CHECKS_FAILED` | `READY`
//! -> `PROMOTED` | `CLOSED` | `ROLLED_BACK`), line-level SQL review comments, and
//! transactional event outbox (`release_outbox`) + live SSE/WS broadcast channel.

use crate::error::{GitError, GitResult};
use crate::traits::{CheckReport, CheckStatus, PromotionReceipt};
use crate::{open_hardened_changes_sqlite, parse_rfc3339_strict, validate_branch_name};
use chrono::{DateTime, Utc};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::sync::broadcast;
use uuid::Uuid;

/// Strict lifecycle state of a database release proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReleaseState {
    /// Release created; automated checks have not completed yet.
    Open,
    /// Automated DB CI checks are currently executing.
    ChecksRunning,
    /// One or more blocking CI checks failed.
    ChecksFailed,
    /// All required CI checks passed; eligible for promotion.
    Ready,
    /// Atomic in-flight promotion lease held while applying forward SQL to the target database.
    Promoting,
    /// Successfully promoted to target database.
    Promoted,
    /// Closed without promotion.
    Closed,
    /// Atomic in-flight rollback lease held while executing verified `rollback_sql`.
    RollingBack,
    /// Previously promoted release rolled back via verified `rollback_sql`.
    RolledBack,
}

impl ReleaseState {
    /// Canonical uppercase SQLite string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "OPEN",
            Self::ChecksRunning => "CHECKS_RUNNING",
            Self::ChecksFailed => "CHECKS_FAILED",
            Self::Ready => "READY",
            Self::Promoting => "PROMOTING",
            Self::Promoted => "PROMOTED",
            Self::Closed => "CLOSED",
            Self::RollingBack => "ROLLING_BACK",
            Self::RolledBack => "ROLLED_BACK",
        }
    }

    /// Strictly parses a persisted release state, failing closed on any unknown value.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "OPEN" => Some(Self::Open),
            "CHECKS_RUNNING" => Some(Self::ChecksRunning),
            "CHECKS_FAILED" => Some(Self::ChecksFailed),
            "READY" => Some(Self::Ready),
            "PROMOTING" => Some(Self::Promoting),
            "PROMOTED" => Some(Self::Promoted),
            "CLOSED" => Some(Self::Closed),
            "ROLLING_BACK" => Some(Self::RollingBack),
            "ROLLED_BACK" => Some(Self::RolledBack),
            _ => None,
        }
    }
}

/// Persisted database release proposal linking a branch's head changeset to a target database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRecord {
    /// Collision-free UUIDv4 release identifier (`rel-<uuid>`).
    pub release_id: String,
    /// Source branch name.
    pub source_branch: String,
    /// Target database or branch name (e.g., `"main"`, `"supabase-prod"`).
    pub target_name: String,
    /// Head immutable changeset ID bundled by this release.
    pub changeset_id: String,
    /// Expected pre-promotion base schema hash (enforced by drift guard before promote).
    pub base_schema_hash: String,
    /// Human-readable release title.
    pub title: String,
    /// Detailed description or rollout notes.
    pub description: String,
    /// Author who opened the release.
    pub author_id: String,
    /// Current lifecycle state.
    pub state: ReleaseState,
    /// Most recent automated check reports.
    pub checks: Vec<CheckReport>,
    /// Promotion receipt recorded once promoted (or updated on rollback).
    pub promotion_receipt: Option<PromotionReceipt>,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Last modification timestamp (UTC).
    pub updated_at: DateTime<Utc>,
}

/// Line-level SQL review comment attached to a release proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseComment {
    /// Collision-free comment identifier (`cmt-<uuid>`).
    pub comment_id: String,
    /// Owning release identifier.
    pub release_id: String,
    /// Comment author identifier.
    pub author_id: String,
    /// Optional 1-based SQL line number in `forward_sql`.
    pub line_number: Option<u32>,
    /// Comment body (bounded `<= 4096` bytes).
    pub body: String,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
}

/// Transactional outbox event committed alongside every release/check/promote transition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseOutboxEvent {
    /// Stable collision-free event ID (`revt-<uuid>`).
    pub event_id: String,
    /// Related release identifier.
    pub release_id: String,
    /// Event slug (`release.created`, `release.checks_started`, `release.checks_finished`,
    /// `release.commented`, `release.promoted`, `release.rolled_back`, `release.closed`).
    pub event_type: String,
    /// JSON payload.
    pub payload_json: String,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Delivery timestamp once published (`None` until acknowledged).
    pub published_at: Option<DateTime<Utc>>,
}

/// Live broadcast event streamed over SSE / WebSocket to Studio UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseEvent {
    /// Stable event ID matching `release_outbox`.
    pub event_id: String,
    /// Related release identifier.
    pub release_id: String,
    /// Event kind slug.
    pub event_type: String,
    /// Human-readable progress message.
    pub detail: String,
    /// Timestamp (UTC).
    pub timestamp: DateTime<Utc>,
}

/// Request payload for opening a new database release proposal.
#[derive(Debug, Clone)]
pub struct CreateReleaseRequest {
    /// Source branch containing saved changesets.
    pub source_branch: String,
    /// Target database or branch label (e.g., `"main"`, `"supabase-prod"`).
    pub target_name: String,
    /// Head changeset ID to promote.
    pub changeset_id: String,
    /// Pre-change base schema hash verified before promotion.
    pub base_schema_hash: String,
    /// Release title (`1..=256` chars).
    pub title: String,
    /// Optional description (`<= 4096` chars).
    pub description: String,
    /// Author opening the release.
    pub author_id: String,
}

/// Persistent SQLite release state-machine store with transactional event outbox.
#[derive(Clone)]
pub struct ReleaseStore {
    db_path: PathBuf,
    events_tx: broadcast::Sender<ReleaseEvent>,
}

impl std::fmt::Debug for ReleaseStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReleaseStore")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl ReleaseStore {
    /// Creates a release store bound to an initialized `changes.sqlite` path.
    pub fn new(db_path: PathBuf) -> Self {
        let (events_tx, _) = broadcast::channel(256);
        Self { db_path, events_tx }
    }

    /// Subscribes to live [`ReleaseEvent`] updates for SSE / WebSocket streaming.
    pub fn subscribe(&self) -> broadcast::Receiver<ReleaseEvent> {
        self.events_tx.subscribe()
    }

    /// Creates a new release proposal in [`ReleaseState::Open`] atomically with a
    /// `release.created` transactional outbox event.
    ///
    /// # Errors
    /// Returns [`GitError::InvalidConfig`], [`GitError::NotFound`], or [`GitError::Storage`].
    pub fn create_release(&self, req: &CreateReleaseRequest) -> GitResult<ReleaseRecord> {
        validate_branch_name(&req.source_branch)?;
        validate_branch_name(&req.target_name)?;
        let title = req.title.trim();
        let author = req.author_id.trim();
        if title.is_empty() || title.len() > 256 {
            return Err(GitError::InvalidConfig(
                "release title must be 1..=256 characters".to_string(),
            ));
        }
        if req.description.len() > 4096 {
            return Err(GitError::InvalidConfig(
                "release description must be <= 4096 bytes".to_string(),
            ));
        }
        if author.is_empty() || author.len() > 128 {
            return Err(GitError::InvalidConfig(
                "release author_id must be 1..=128 characters".to_string(),
            ));
        }

        let now = Utc::now();
        let now_rfc = now.to_rfc3339();
        let release_id = format!("rel-{}", Uuid::new_v4());
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin create_release tx", e))?;

        let cs_base_hash: Option<String> = tx
            .query_row(
                "SELECT base_schema_hash FROM changesets WHERE changeset_id = ?1",
                params![req.changeset_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GitError::storage("verify changeset exists", e))?;
        let Some(cs_base_hash) = cs_base_hash else {
            return Err(GitError::NotFound {
                kind: "changeset",
                id: req.changeset_id.clone(),
            });
        };
        // Auto-propagate the changeset's captured base_schema_hash when caller leaves it empty
        // so the pre-flight drift guard is never silently bypassed.
        let effective_base_hash = if req.base_schema_hash.trim().is_empty() {
            cs_base_hash
        } else {
            req.base_schema_hash.trim().to_string()
        };

        tx.execute(
            "INSERT INTO releases (
                 release_id, source_branch, target_name, changeset_id, base_schema_hash,
                 title, description, author_id, state, promotion_receipt_json, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'OPEN', NULL, ?9, ?9)",
            params![
                release_id,
                req.source_branch,
                req.target_name,
                req.changeset_id,
                effective_base_hash,
                title,
                req.description,
                author,
                now_rfc,
            ],
        )
        .map_err(|e| GitError::storage("insert release row", e))?;

        let ev = insert_release_outbox_in_tx(
            &tx,
            &release_id,
            "release.created",
            &format!(
                "opened release '{}' ({} -> {})",
                title, req.source_branch, req.target_name
            ),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit create_release tx", e))?;

        self.broadcast_best_effort(ev);
        self.get_release(&release_id)
    }

    /// Atomically transitions a release into [`ReleaseState::ChecksRunning`] from `OPEN`,
    /// `CHECKS_FAILED`, or `READY`.
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] if the release is already promoted, closed, or running checks.
    pub fn mark_checks_running(&self, release_id: &str) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin mark_checks_running tx", e))?;
        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'CHECKS_RUNNING', updated_at = ?1
                 WHERE release_id = ?2 AND state IN ('OPEN', 'CHECKS_FAILED', 'READY')",
                params![now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("transition release to CHECKS_RUNNING", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("checks_start:{release_id}"),
                reason: "release not found or not in OPEN/CHECKS_FAILED/READY state".to_string(),
            });
        }
        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.checks_started",
            "automated DB CI checks started",
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit mark_checks_running tx", e))?;
        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Atomically persists check reports and transitions `CHECKS_RUNNING` -> `READY` (all
    /// checks passed/warning/skipped) or `CHECKS_FAILED` (any check failed).
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] or [`GitError::Storage`].
    pub fn record_check_results(
        &self,
        release_id: &str,
        reports: &[CheckReport],
    ) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let any_failed = reports.iter().any(|r| r.status == CheckStatus::Failed);
        let next_state = if any_failed {
            ReleaseState::ChecksFailed
        } else {
            ReleaseState::Ready
        };

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin record_check_results tx", e))?;

        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = ?1, updated_at = ?2
                 WHERE release_id = ?3 AND state = 'CHECKS_RUNNING'",
                params![next_state.as_str(), now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("transition release after checks", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("checks_finish:{release_id}"),
                reason: "release is not in CHECKS_RUNNING state".to_string(),
            });
        }

        tx.execute(
            "DELETE FROM release_checks WHERE release_id = ?1",
            params![release_id],
        )
        .map_err(|e| GitError::storage("clear prior check reports", e))?;

        for rep in reports {
            let findings_json = serde_json::to_string(&rep.findings)
                .map_err(|e| GitError::serialization("encode check findings", e))?;
            tx.execute(
                "INSERT INTO release_checks (
                     release_id, check_name, status, duration_ms, findings_json, completed_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    release_id,
                    rep.check_name,
                    check_status_to_str(rep.status),
                    i64::try_from(rep.duration_ms).unwrap_or(i64::MAX),
                    findings_json,
                    rep.completed_at.to_rfc3339(),
                ],
            )
            .map_err(|e| GitError::storage("insert release check report", e))?;
        }

        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.checks_finished",
            &format!("checks completed -> {}", next_state.as_str()),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit record_check_results tx", e))?;

        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Atomically claims an exclusive in-flight promotion lease (`READY -> PROMOTING`)
    /// inside an `IMMEDIATE` transaction so concurrent callers can never double-promote.
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] if the release is not `READY` or another promotion is in progress.
    pub fn claim_for_promotion(
        &self,
        release_id: &str,
        actor_id: &str,
    ) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin claim_for_promotion tx", e))?;

        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'PROMOTING', updated_at = ?1
                 WHERE release_id = ?2 AND state = 'READY'",
                params![now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("claim release for promotion", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("promote:{release_id}"),
                reason: "release must be in READY state and not already promoting".to_string(),
            });
        }

        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.promoting",
            &format!("claimed exclusive promotion lease for {actor_id}"),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit claim_for_promotion tx", e))?;
        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Releases an in-flight promotion lease (`PROMOTING -> READY`) when target execution
    /// fails before committing so the release can be inspected or retried safely.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn release_promotion_claim(&self, release_id: &str, reason: &str) -> GitResult<()> {
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin release_promotion_claim tx", e))?;
        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'READY', updated_at = ?1
                 WHERE release_id = ?2 AND state = 'PROMOTING'",
                params![now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("release promotion claim", e))?;
        if changed > 0 {
            let ev = insert_release_outbox_in_tx(
                &tx,
                release_id,
                "release.promote_failed",
                reason,
                now,
            )?;
            tx.commit()
                .map_err(|e| GitError::storage("commit release_promotion_claim tx", e))?;
            self.broadcast_best_effort(ev);
        } else {
            tx.commit()
                .map_err(|e| GitError::storage("commit noop release_promotion_claim tx", e))?;
        }
        Ok(())
    }

    /// Atomically claims an exclusive in-flight rollback lease (`PROMOTED -> ROLLING_BACK`)
    /// so concurrent callers can never double-rollback.
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] if the release is not `PROMOTED`.
    pub fn claim_for_rollback(&self, release_id: &str, actor_id: &str) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin claim_for_rollback tx", e))?;

        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'ROLLING_BACK', updated_at = ?1
                 WHERE release_id = ?2 AND state = 'PROMOTED'",
                params![now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("claim release for rollback", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("rollback:{release_id}"),
                reason: "only PROMOTED releases (not already rolling back) can be rolled back"
                    .to_string(),
            });
        }

        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.rolling_back",
            &format!("claimed exclusive rollback lease for {actor_id}"),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit claim_for_rollback tx", e))?;
        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Releases an in-flight rollback lease (`ROLLING_BACK -> PROMOTED`) if rollback fails.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn release_rollback_claim(&self, release_id: &str, reason: &str) -> GitResult<()> {
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin release_rollback_claim tx", e))?;
        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'PROMOTED', updated_at = ?1
                 WHERE release_id = ?2 AND state = 'ROLLING_BACK'",
                params![now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("release rollback claim", e))?;
        if changed > 0 {
            let ev = insert_release_outbox_in_tx(
                &tx,
                release_id,
                "release.rollback_failed",
                reason,
                now,
            )?;
            tx.commit()
                .map_err(|e| GitError::storage("commit release_rollback_claim tx", e))?;
            self.broadcast_best_effort(ev);
        } else {
            tx.commit()
                .map_err(|e| GitError::storage("commit noop release_rollback_claim tx", e))?;
        }
        Ok(())
    }

    /// Atomically marks a `READY` or `PROMOTING` release as `PROMOTED` with its [`PromotionReceipt`].
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] if the release is not `READY` or `PROMOTING` (preventing double promotion).
    pub fn mark_promoted(
        &self,
        release_id: &str,
        receipt: &PromotionReceipt,
    ) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let receipt_json = serde_json::to_string(receipt)
            .map_err(|e| GitError::serialization("encode promotion receipt", e))?;

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin mark_promoted tx", e))?;

        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'PROMOTED', promotion_receipt_json = ?1, updated_at = ?2
                 WHERE release_id = ?3 AND state IN ('READY', 'PROMOTING')",
                params![receipt_json, now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("transition release to PROMOTED", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("promote:{release_id}"),
                reason: "release must be in READY or PROMOTING state to finalize promotion"
                    .to_string(),
            });
        }

        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.promoted",
            &format!(
                "promoted to '{}' ({} statements applied)",
                receipt.target_label, receipt.statements_applied
            ),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit mark_promoted tx", e))?;

        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Atomically marks a `PROMOTED` or `ROLLING_BACK` release as `ROLLED_BACK` with its rollback [`PromotionReceipt`].
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] if the release is not in `PROMOTED` or `ROLLING_BACK` state.
    pub fn mark_rolled_back(
        &self,
        release_id: &str,
        receipt: &PromotionReceipt,
    ) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let receipt_json = serde_json::to_string(receipt)
            .map_err(|e| GitError::serialization("encode rollback receipt", e))?;

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin mark_rolled_back tx", e))?;

        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'ROLLED_BACK', promotion_receipt_json = ?1, updated_at = ?2
                 WHERE release_id = ?3 AND state IN ('PROMOTED', 'ROLLING_BACK')",
                params![receipt_json, now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("transition release to ROLLED_BACK", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("rollback:{release_id}"),
                reason: "only PROMOTED or ROLLING_BACK releases can finalize rollback".to_string(),
            });
        }

        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.rolled_back",
            &format!("rolled back on '{}'", receipt.target_label),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit mark_rolled_back tx", e))?;

        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Closes an unpromoted release proposal atomically.
    ///
    /// # Errors
    /// Returns [`GitError::StateConflict`] if already promoted or closed.
    pub fn close_release(&self, release_id: &str) -> GitResult<ReleaseRecord> {
        let now = Utc::now();
        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin close_release tx", e))?;
        let changed = tx
            .execute(
                "UPDATE releases
                 SET state = 'CLOSED', updated_at = ?1
                 WHERE release_id = ?2 AND state IN ('OPEN', 'CHECKS_FAILED', 'READY')",
                params![now.to_rfc3339(), release_id],
            )
            .map_err(|e| GitError::storage("close release", e))?;
        if changed == 0 {
            return Err(GitError::StateConflict {
                action: format!("close:{release_id}"),
                reason: "release not found or cannot be closed in its current state".to_string(),
            });
        }
        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.closed",
            "release closed without promotion",
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit close_release tx", e))?;
        self.broadcast_best_effort(ev);
        self.get_release(release_id)
    }

    /// Attaches a line-level SQL review comment to `release_id`.
    ///
    /// # Errors
    /// Returns [`GitError::InvalidConfig`], [`GitError::NotFound`], or [`GitError::Storage`].
    pub fn add_comment(
        &self,
        release_id: &str,
        author_id: &str,
        line_number: Option<u32>,
        body: &str,
    ) -> GitResult<ReleaseComment> {
        let author = author_id.trim();
        let body_trimmed = body.trim();
        if author.is_empty() || author.len() > 128 {
            return Err(GitError::InvalidConfig(
                "comment author_id must be 1..=128 characters".to_string(),
            ));
        }
        if body_trimmed.is_empty() || body_trimmed.len() > 4096 {
            return Err(GitError::InvalidConfig(
                "comment body must be 1..=4096 bytes".to_string(),
            ));
        }

        let now = Utc::now();
        let comment = ReleaseComment {
            comment_id: format!("cmt-{}", Uuid::new_v4()),
            release_id: release_id.to_string(),
            author_id: author.to_string(),
            line_number,
            body: body_trimmed.to_string(),
            created_at: now,
        };

        let mut conn = open_hardened_changes_sqlite(&self.db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GitError::storage("begin add_comment tx", e))?;

        let exists: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM releases WHERE release_id = ?1",
                params![release_id],
                |r| r.get(0),
            )
            .map_err(|e| GitError::storage("check release exists for comment", e))?;
        if exists == 0 {
            return Err(GitError::NotFound {
                kind: "release",
                id: release_id.to_string(),
            });
        }

        tx.execute(
            "INSERT INTO release_comments (comment_id, release_id, author_id, line_number, body, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                comment.comment_id,
                comment.release_id,
                comment.author_id,
                comment.line_number.map(i64::from),
                comment.body,
                comment.created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| GitError::storage("insert release comment", e))?;

        let ev = insert_release_outbox_in_tx(
            &tx,
            release_id,
            "release.commented",
            &format!("comment added by {author}"),
            now,
        )?;
        tx.commit()
            .map_err(|e| GitError::storage("commit add_comment tx", e))?;
        self.broadcast_best_effort(ev);
        Ok(comment)
    }

    /// Lists all review comments attached to `release_id` chronologically.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite or corrupt-row decode failure.
    pub fn list_comments(&self, release_id: &str) -> GitResult<Vec<ReleaseComment>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let mut stmt = conn
            .prepare(
                "SELECT comment_id, release_id, author_id, line_number, body, created_at
                 FROM release_comments
                 WHERE release_id = ?1
                 ORDER BY created_at ASC",
            )
            .map_err(|e| GitError::storage("prepare list_comments", e))?;
        let iter = stmt
            .query_map(params![release_id], |r| {
                let ln_opt: Option<i64> = r.get(3)?;
                let line_number = match ln_opt {
                    Some(v) => Some(u32::try_from(v).map_err(|e| {
                        rusqlite::Error::FromSqlConversionFailure(
                            3,
                            rusqlite::types::Type::Integer,
                            Box::new(e),
                        )
                    })?),
                    None => None,
                };
                let ts_raw: String = r.get(5)?;
                Ok(ReleaseComment {
                    comment_id: r.get(0)?,
                    release_id: r.get(1)?,
                    author_id: r.get(2)?,
                    line_number,
                    body: r.get(4)?,
                    created_at: parse_rfc3339_strict(&ts_raw, 5)?,
                })
            })
            .map_err(|e| GitError::storage("query list_comments", e))?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode release comment", e))
    }

    /// Loads one release proposal along with its latest persisted check reports.
    ///
    /// # Errors
    /// Returns [`GitError::NotFound`] or [`GitError::Storage`].
    pub fn get_release(&self, release_id: &str) -> GitResult<ReleaseRecord> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let mut rec = conn
            .query_row(
                Self::SELECT_BY_ID_SQL,
                params![release_id],
                parse_release_row,
            )
            .optional()
            .map_err(|e| GitError::storage("load release", e))?
            .ok_or_else(|| GitError::NotFound {
                kind: "release",
                id: release_id.to_string(),
            })?;
        rec.checks = load_checks_for_release(&conn, &rec.release_id)?;
        Ok(rec)
    }

    /// Lists release proposals optionally filtered by [`ReleaseState`], newest first.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite or corrupt-row decode failure.
    pub fn list_releases(
        &self,
        state_filter: Option<ReleaseState>,
    ) -> GitResult<Vec<ReleaseRecord>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let state_str = state_filter.map(ReleaseState::as_str);
        let mut stmt = conn
            .prepare(
                "SELECT release_id, source_branch, target_name, changeset_id, base_schema_hash,
                        title, description, author_id, state, promotion_receipt_json, created_at, updated_at
                 FROM releases
                 WHERE (?1 IS NULL OR state = ?1)
                 ORDER BY created_at DESC
                 LIMIT 200",
            )
            .map_err(|e| GitError::storage("prepare list_releases", e))?;
        let iter = stmt
            .query_map(params![state_str], parse_release_row)
            .map_err(|e| GitError::storage("query list_releases", e))?;
        let mut out = iter
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode release row", e))?;
        for rec in &mut out {
            rec.checks = load_checks_for_release(&conn, &rec.release_id)?;
        }
        Ok(out)
    }

    /// Fetches up to `limit` unpublished transactional outbox events chronologically.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn fetch_unpublished_outbox(&self, limit: usize) -> GitResult<Vec<ReleaseOutboxEvent>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let lim = i64::try_from(limit.clamp(1, 500)).unwrap_or(100);
        let mut stmt = conn
            .prepare(
                "SELECT event_id, release_id, event_type, payload_json, created_at, published_at
                 FROM release_outbox
                 WHERE published_at IS NULL
                 ORDER BY created_at ASC
                 LIMIT ?1",
            )
            .map_err(|e| GitError::storage("prepare fetch release outbox", e))?;
        let iter = stmt
            .query_map(params![lim], |r| {
                let created_raw: String = r.get(4)?;
                let pub_raw: Option<String> = r.get(5)?;
                let published_at = match pub_raw {
                    Some(ref s) => Some(parse_rfc3339_strict(s, 5)?),
                    None => None,
                };
                Ok(ReleaseOutboxEvent {
                    event_id: r.get(0)?,
                    release_id: r.get(1)?,
                    event_type: r.get(2)?,
                    payload_json: r.get(3)?,
                    created_at: parse_rfc3339_strict(&created_raw, 4)?,
                    published_at,
                })
            })
            .map_err(|e| GitError::storage("query release outbox", e))?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode release outbox", e))
    }

    /// Lists all outbox events recorded for a specific `release_id` chronologically (for SSE/WS replay).
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn list_events_for_release(&self, release_id: &str) -> GitResult<Vec<ReleaseEvent>> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let mut stmt = conn
            .prepare(
                "SELECT payload_json
                 FROM release_outbox
                 WHERE release_id = ?1
                 ORDER BY created_at ASC",
            )
            .map_err(|e| GitError::storage("prepare list_events_for_release", e))?;
        let iter = stmt
            .query_map(params![release_id], |r| {
                let raw: String = r.get(0)?;
                serde_json::from_str::<ReleaseEvent>(&raw).map_err(|e| {
                    rusqlite::Error::FromSqlConversionFailure(
                        0,
                        rusqlite::types::Type::Text,
                        Box::new(e),
                    )
                })
            })
            .map_err(|e| GitError::storage("query list_events_for_release", e))?;
        iter.collect::<Result<Vec<_>, _>>()
            .map_err(|e| GitError::storage("decode release event", e))
    }

    /// Marks an outbox event as published after confirmed delivery.
    ///
    /// # Errors
    /// Returns [`GitError::Storage`] on SQLite failure.
    pub fn mark_outbox_published(&self, event_id: &str) -> GitResult<bool> {
        let conn = open_hardened_changes_sqlite(&self.db_path)?;
        let changed = conn
            .execute(
                "UPDATE release_outbox SET published_at = ?1 WHERE event_id = ?2 AND published_at IS NULL",
                params![Utc::now().to_rfc3339(), event_id],
            )
            .map_err(|e| GitError::storage("mark release outbox published", e))?;
        Ok(changed > 0)
    }

    /// Broadcasts a live telemetry event (e.g., per-check progress) to active subscribers.
    pub fn emit_live_progress(&self, release_id: &str, event_type: &str, detail: &str) {
        let ev = ReleaseEvent {
            event_id: format!("revt-{}", Uuid::new_v4()),
            release_id: release_id.to_string(),
            event_type: event_type.to_string(),
            detail: detail.to_string(),
            timestamp: Utc::now(),
        };
        self.broadcast_best_effort(ev);
    }

    fn broadcast_best_effort(&self, ev: ReleaseEvent) {
        if let Err(e) = self.events_tx.send(ev) {
            tracing::debug!(
                event_id = %e.0.event_id,
                event_type = %e.0.event_type,
                "no active release SSE/WS listeners; event persisted in release_outbox"
            );
        }
    }

    const SELECT_BY_ID_SQL: &'static str =
        "SELECT release_id, source_branch, target_name, changeset_id, base_schema_hash,
                title, description, author_id, state, promotion_receipt_json, created_at, updated_at
         FROM releases
         WHERE release_id = ?1";
}

fn insert_release_outbox_in_tx(
    tx: &rusqlite::Transaction<'_>,
    release_id: &str,
    event_type: &str,
    detail: &str,
    now: DateTime<Utc>,
) -> GitResult<ReleaseEvent> {
    let ev = ReleaseEvent {
        event_id: format!("revt-{}", Uuid::new_v4()),
        release_id: release_id.to_string(),
        event_type: event_type.to_string(),
        detail: detail.to_string(),
        timestamp: now,
    };
    let payload_json = serde_json::to_string(&ev)
        .map_err(|e| GitError::serialization("encode release outbox event", e))?;
    tx.execute(
        "INSERT INTO release_outbox (event_id, release_id, event_type, payload_json, created_at, published_at)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL)",
        params![
            ev.event_id,
            release_id,
            event_type,
            payload_json,
            now.to_rfc3339()
        ],
    )
    .map_err(|e| GitError::storage("insert release_outbox", e))?;
    Ok(ev)
}

fn check_status_to_str(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Passed => "PASSED",
        CheckStatus::Warning => "WARNING",
        CheckStatus::Failed => "FAILED",
        CheckStatus::Skipped => "SKIPPED",
    }
}

fn check_status_parse_strict(raw: &str) -> Option<CheckStatus> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "PASSED" => Some(CheckStatus::Passed),
        "WARNING" => Some(CheckStatus::Warning),
        "FAILED" => Some(CheckStatus::Failed),
        "SKIPPED" => Some(CheckStatus::Skipped),
        _ => None,
    }
}

fn parse_release_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ReleaseRecord> {
    let state_raw: String = r.get(8)?;
    let state = ReleaseState::parse_strict(&state_raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            8,
            rusqlite::types::Type::Text,
            format!("invalid persisted release state '{state_raw}'").into(),
        )
    })?;
    let receipt_raw: Option<String> = r.get(9)?;
    let promotion_receipt = match receipt_raw {
        Some(ref s) => Some(serde_json::from_str::<PromotionReceipt>(s).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(9, rusqlite::types::Type::Text, Box::new(e))
        })?),
        None => None,
    };
    let created_raw: String = r.get(10)?;
    let updated_raw: String = r.get(11)?;
    Ok(ReleaseRecord {
        release_id: r.get(0)?,
        source_branch: r.get(1)?,
        target_name: r.get(2)?,
        changeset_id: r.get(3)?,
        base_schema_hash: r.get(4)?,
        title: r.get(5)?,
        description: r.get(6)?,
        author_id: r.get(7)?,
        state,
        checks: Vec::new(),
        promotion_receipt,
        created_at: parse_rfc3339_strict(&created_raw, 10)?,
        updated_at: parse_rfc3339_strict(&updated_raw, 11)?,
    })
}

fn load_checks_for_release(
    conn: &rusqlite::Connection,
    release_id: &str,
) -> GitResult<Vec<CheckReport>> {
    let mut stmt = conn
        .prepare(
            "SELECT check_name, status, duration_ms, findings_json, completed_at
             FROM release_checks
             WHERE release_id = ?1
             ORDER BY check_name ASC",
        )
        .map_err(|e| GitError::storage("prepare load release checks", e))?;
    let iter = stmt
        .query_map(params![release_id], |r| {
            let status_raw: String = r.get(1)?;
            let status = check_status_parse_strict(&status_raw).ok_or_else(|| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    format!("invalid check status '{status_raw}'").into(),
                )
            })?;
            let dur_i64: i64 = r.get(2)?;
            let duration_ms = u64::try_from(dur_i64).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    2,
                    rusqlite::types::Type::Integer,
                    Box::new(e),
                )
            })?;
            let findings_raw: String = r.get(3)?;
            let findings = serde_json::from_str(&findings_raw).map_err(|e| {
                rusqlite::Error::FromSqlConversionFailure(
                    3,
                    rusqlite::types::Type::Text,
                    Box::new(e),
                )
            })?;
            let ts_raw: String = r.get(4)?;
            Ok(CheckReport {
                check_name: r.get(0)?,
                status,
                duration_ms,
                findings,
                completed_at: parse_rfc3339_strict(&ts_raw, 4)?,
            })
        })
        .map_err(|e| GitError::storage("query release checks", e))?;
    iter.collect::<Result<Vec<_>, _>>()
        .map_err(|e| GitError::storage("decode release check report", e))
}
