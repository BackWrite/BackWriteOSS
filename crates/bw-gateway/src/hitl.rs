// SPDX-License-Identifier: Apache-2.0

//! Wire-Level Human-in-the-Loop (HITL) Pause & Hold Queue (`hitl_approvals`),
//! automated shadow-branch dry-run diff + inverse rollback SQL capture,
//! Slack Block Kit interactive approval cards, and constant-time HMAC-SHA256
//! signed 2-way webhook verification.

use crate::error::{GatewayError, GatewayResult};
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::oneshot;

type HmacSha256 = Hmac<Sha256>;

/// Lifecycle state of a durable HITL approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitlStatus {
    Pending,
    Approved,
    Rejected,
    TimedOut,
}

impl HitlStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::TimedOut => "timed_out",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "approved" => Self::Approved,
            "rejected" => Self::Rejected,
            "timed_out" => Self::TimedOut,
            _ => Self::Pending,
        }
    }
}

/// Shadow-branch dry-run diff & pre-change rollback metadata attached to a HITL approval.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowDryRunDiff {
    /// Exact or estimated rows affected by the intercepted write/DDL.
    pub affected_rows: u64,
    /// Human-readable schema diff summary lines.
    pub schema_changes: Vec<String>,
    /// Pre-change Copy-on-Write snapshot ID captured before committing.
    pub pre_snapshot_id: Option<String>,
    /// Auto-generated inverse DDL/DML rollback statement(s) when derivable.
    pub inverse_rollback_sql: Option<String>,
    /// Lock/breaking-change warnings surfaced to the approver.
    pub warnings: Vec<String>,
}

/// Durable HITL approval record persisted in `gateway_hitl.sqlite`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlApprovalRecord {
    pub approval_id: String,
    pub idempotency_key: String,
    pub agent_id: String,
    pub branch_id: String,
    pub engine: String,
    pub statement_sql: String,
    pub reason: String,
    pub status: HitlStatus,
    pub dry_run_diff: ShadowDryRunDiff,
    pub decided_by: Option<String>,
    pub decision_note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

/// Resolution delivered over the in-memory `oneshot` waiter channel to the paused wire socket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitlResolution {
    pub approval_id: String,
    pub status: HitlStatus,
    pub decided_by: Option<String>,
    pub note: Option<String>,
}

/// Durable SQLite + async `oneshot` HITL Pause & Hold Queue.
#[derive(Clone)]
pub struct HitlApprovalQueue {
    db_path: PathBuf,
    waiters: Arc<Mutex<HashMap<String, oneshot::Sender<HitlResolution>>>>,
}

impl std::fmt::Debug for HitlApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HitlApprovalQueue")
            .field("db_path", &self.db_path)
            .finish()
    }
}

impl HitlApprovalQueue {
    /// Opens (and initializes if needed) `<bw_home>/state/gateway_hitl.sqlite` with `0o600` perms.
    ///
    /// # Errors
    /// Returns [`GatewayError::Io`] or [`GatewayError::Storage`] on failure.
    pub fn open(bw_home: &Path) -> GatewayResult<Self> {
        let state_dir = bw_home.join("state");
        fs::create_dir_all(&state_dir)
            .map_err(|e| GatewayError::io(format!("create {}", state_dir.display()), e))?;
        let db_path = state_dir.join("gateway_hitl.sqlite");
        let queue = Self {
            db_path,
            waiters: Arc::new(Mutex::new(HashMap::new())),
        };
        let conn = queue.connect()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS hitl_approvals (
                 approval_id     TEXT PRIMARY KEY,
                 idempotency_key TEXT NOT NULL UNIQUE,
                 agent_id        TEXT NOT NULL,
                 branch_id       TEXT NOT NULL,
                 engine          TEXT NOT NULL,
                 statement_sql   TEXT NOT NULL,
                 reason          TEXT NOT NULL,
                 status          TEXT NOT NULL,
                 dry_run_json    TEXT NOT NULL,
                 decided_by      TEXT,
                 decision_note   TEXT,
                 created_at      TEXT NOT NULL,
                 decided_at      TEXT
             );
             CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_approvals(status);",
        )
        .map_err(|e| GatewayError::storage("initialize gateway_hitl.sqlite", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&queue.db_path, fs::Permissions::from_mode(0o600));
        }
        Ok(queue)
    }

    fn connect(&self) -> GatewayResult<Connection> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| GatewayError::storage(format!("open {}", self.db_path.display()), e))?;
        let _ = conn.busy_timeout(Duration::from_secs(5));
        Ok(conn)
    }

    /// Submits a pending approval request to `hitl_approvals` and returns both the durable record
    /// and a `oneshot::Receiver<HitlResolution>` that resolves when an operator approves/rejects.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] or [`GatewayError::Serialization`] on failure.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &self,
        idempotency_key: &str,
        agent_id: &str,
        branch_id: &str,
        engine: EngineKind,
        statement_sql: &str,
        reason: &str,
        mut dry_run_diff: ShadowDryRunDiff,
    ) -> GatewayResult<(HitlApprovalRecord, oneshot::Receiver<HitlResolution>)> {
        if dry_run_diff.inverse_rollback_sql.is_none() {
            dry_run_diff.inverse_rollback_sql = generate_inverse_rollback_sql(statement_sql);
        }
        let approval_id = format!("apr-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let now = Utc::now();
        let diff_json = serde_json::to_string(&dry_run_diff)
            .map_err(|e| GatewayError::serialization("encode shadow dry-run diff", e))?;

        let conn = self.connect()?;
        // Idempotency check: if an approval already exists for `idempotency_key`, return its state.
        if let Ok(existing_id) = conn.query_row(
            "SELECT approval_id FROM hitl_approvals WHERE idempotency_key = ?1",
            params![idempotency_key],
            |r| r.get::<_, String>(0),
        ) {
            if let Some(rec) = self.get(&existing_id)? {
                let (tx, rx) = oneshot::channel();
                if rec.status != HitlStatus::Pending {
                    let _ = tx.send(HitlResolution {
                        approval_id: rec.approval_id.clone(),
                        status: rec.status,
                        decided_by: rec.decided_by.clone(),
                        note: rec.decision_note.clone(),
                    });
                } else if let Ok(mut w) = self.waiters.lock() {
                    w.insert(rec.approval_id.clone(), tx);
                }
                return Ok((rec, rx));
            }
        }

        conn.execute(
            "INSERT INTO hitl_approvals (
                 approval_id, idempotency_key, agent_id, branch_id, engine,
                 statement_sql, reason, status, dry_run_json, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
            params![
                approval_id,
                idempotency_key,
                agent_id,
                branch_id,
                engine.as_str(),
                statement_sql,
                reason,
                diff_json,
                now.to_rfc3339(),
            ],
        )
        .map_err(|e| GatewayError::storage("insert hitl_approval", e))?;

        let (tx, rx) = oneshot::channel();
        if let Ok(mut w) = self.waiters.lock() {
            w.insert(approval_id.clone(), tx);
        }

        let rec = HitlApprovalRecord {
            approval_id,
            idempotency_key: idempotency_key.to_string(),
            agent_id: agent_id.to_string(),
            branch_id: branch_id.to_string(),
            engine: engine.as_str().to_string(),
            statement_sql: statement_sql.to_string(),
            reason: reason.to_string(),
            status: HitlStatus::Pending,
            dry_run_diff,
            decided_by: None,
            decision_note: None,
            created_at: now,
            decided_at: None,
        };
        Ok((rec, rx))
    }

    /// Holds an async caller up to `timeout` waiting for operator approval or rejection.
    /// Marks the durable record `timed_out` if the deadline expires.
    pub async fn wait_for_resolution(
        &self,
        approval_id: &str,
        rx: oneshot::Receiver<HitlResolution>,
        timeout: Duration,
    ) -> GatewayResult<HitlResolution> {
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(res)) => Ok(res),
            _ => {
                if let Ok(mut w) = self.waiters.lock() {
                    w.remove(approval_id);
                }
                let conn = self.connect()?;
                let _ = conn.execute(
                    "UPDATE hitl_approvals SET status = 'timed_out', decided_at = ?2
                     WHERE approval_id = ?1 AND status = 'pending'",
                    params![approval_id, Utc::now().to_rfc3339()],
                );
                Ok(HitlResolution {
                    approval_id: approval_id.to_string(),
                    status: HitlStatus::TimedOut,
                    decided_by: None,
                    note: Some(format!(
                        "approval timed out after {}s",
                        timeout.as_secs()
                    )),
                })
            }
        }
    }

    /// Approves a pending HITL request and wakes its waiting wire connection immediately.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] or [`GatewayError::InvalidConfig`] if not found/pending.
    pub fn approve(
        &self,
        approval_id: &str,
        decided_by: &str,
        note: Option<&str>,
    ) -> GatewayResult<HitlResolution> {
        self.resolve(approval_id, HitlStatus::Approved, decided_by, note)
    }

    /// Rejects a pending HITL request and wakes its waiting wire connection with a denial.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] or [`GatewayError::InvalidConfig`] if not found/pending.
    pub fn reject(
        &self,
        approval_id: &str,
        decided_by: &str,
        note: Option<&str>,
    ) -> GatewayResult<HitlResolution> {
        self.resolve(approval_id, HitlStatus::Rejected, decided_by, note)
    }

    fn resolve(
        &self,
        approval_id: &str,
        status: HitlStatus,
        decided_by: &str,
        note: Option<&str>,
    ) -> GatewayResult<HitlResolution> {
        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| GatewayError::storage("begin hitl resolve tx", e))?;
        let requester_agent: Option<String> = tx
            .query_row(
                "SELECT agent_id FROM hitl_approvals WHERE approval_id = ?1 AND status = 'pending'",
                params![approval_id],
                |r| r.get(0),
            )
            .ok();
        let Some(agent_id) = requester_agent else {
            return Err(GatewayError::InvalidConfig(format!(
                "HITL approval '{approval_id}' not found or already resolved"
            )));
        };
        if status == HitlStatus::Approved
            && decided_by.trim().eq_ignore_ascii_case(agent_id.trim())
        {
            return Err(GatewayError::AuthFailed(format!(
                "self-approval denied: agent '{agent_id}' cannot approve its own HITL request '{approval_id}'"
            )));
        }
        let updated = tx
            .execute(
                "UPDATE hitl_approvals
                 SET status = ?2, decided_by = ?3, decision_note = ?4, decided_at = ?5
                 WHERE approval_id = ?1 AND status = 'pending'",
                params![
                    approval_id,
                    status.as_str(),
                    decided_by,
                    note,
                    Utc::now().to_rfc3339(),
                ],
            )
            .map_err(|e| GatewayError::storage("resolve hitl_approval", e))?;
        tx.commit()
            .map_err(|e| GatewayError::storage("commit hitl resolve tx", e))?;
        if updated == 0 {
            return Err(GatewayError::InvalidConfig(format!(
                "HITL approval '{approval_id}' not found or already resolved"
            )));
        }
        let res = HitlResolution {
            approval_id: approval_id.to_string(),
            status,
            decided_by: Some(decided_by.to_string()),
            note: note.map(str::to_string),
        };
        if let Ok(mut w) = self.waiters.lock() {
            if let Some(tx) = w.remove(approval_id) {
                let _ = tx.send(res.clone());
            }
        }
        Ok(res)
    }

    /// Fetches one HITL approval record by `approval_id`.
    pub fn get(&self, approval_id: &str) -> GatewayResult<Option<HitlApprovalRecord>> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT approval_id, idempotency_key, agent_id, branch_id, engine,
                        statement_sql, reason, status, dry_run_json, decided_by,
                        decision_note, created_at, decided_at
                 FROM hitl_approvals WHERE approval_id = ?1",
            )
            .map_err(|e| GatewayError::storage("prepare get hitl", e))?;
        let mut rows = stmt
            .query(params![approval_id])
            .map_err(|e| GatewayError::storage("query get hitl", e))?;
        if let Some(r) = rows
            .next()
            .map_err(|e| GatewayError::storage("next get hitl", e))?
        {
            return Ok(Some(row_to_record(r)));
        }
        Ok(None)
    }

    /// Lists HITL approval records (optionally filtered to `pending` only).
    pub fn list(&self, pending_only: bool, limit: usize) -> GatewayResult<Vec<HitlApprovalRecord>> {
        let conn = self.connect()?;
        let lim = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let sql = if pending_only {
            "SELECT approval_id, idempotency_key, agent_id, branch_id, engine,
                    statement_sql, reason, status, dry_run_json, decided_by,
                    decision_note, created_at, decided_at
             FROM hitl_approvals WHERE status = 'pending' ORDER BY created_at DESC LIMIT ?1"
        } else {
            "SELECT approval_id, idempotency_key, agent_id, branch_id, engine,
                    statement_sql, reason, status, dry_run_json, decided_by,
                    decision_note, created_at, decided_at
             FROM hitl_approvals ORDER BY created_at DESC LIMIT ?1"
        };
        let mut stmt = conn
            .prepare(sql)
            .map_err(|e| GatewayError::storage("prepare list hitl", e))?;
        let rows = stmt
            .query_map(params![lim], |r| Ok(row_to_record(r)))
            .map_err(|e| GatewayError::storage("query list hitl", e))?;
        Ok(rows.filter_map(Result::ok).collect())
    }
}

fn row_to_record(r: &rusqlite::Row<'_>) -> HitlApprovalRecord {
    let diff_json: String = r.get(8).unwrap_or_default();
    let dry_run_diff: ShadowDryRunDiff = serde_json::from_str(&diff_json).unwrap_or_default();
    let created_raw: String = r.get(11).unwrap_or_default();
    let decided_raw: Option<String> = r.get(12).ok().flatten();
    HitlApprovalRecord {
        approval_id: r.get(0).unwrap_or_default(),
        idempotency_key: r.get(1).unwrap_or_default(),
        agent_id: r.get(2).unwrap_or_default(),
        branch_id: r.get(3).unwrap_or_default(),
        engine: r.get(4).unwrap_or_default(),
        statement_sql: r.get(5).unwrap_or_default(),
        reason: r.get(6).unwrap_or_default(),
        status: HitlStatus::parse(&r.get::<_, String>(7).unwrap_or_default()),
        dry_run_diff,
        decided_by: r.get(9).ok().flatten(),
        decision_note: r.get(10).ok().flatten(),
        created_at: DateTime::parse_from_rfc3339(&created_raw)
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now()),
        decided_at: decided_raw
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc)),
    }
}

/// Derives an inverse rollback DDL statement for common additive migrations
/// (`CREATE TABLE` -> `DROP TABLE IF EXISTS`, `ALTER TABLE ... ADD COLUMN` -> `DROP COLUMN`,
/// `CREATE INDEX` -> `DROP INDEX IF EXISTS`), or returns `None` when a CoW snapshot restore is required.
pub fn generate_inverse_rollback_sql(sql: &str) -> Option<String> {
    let trimmed = sql.trim().trim_end_matches(';');
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() >= 3 && tokens[0].eq_ignore_ascii_case("CREATE") {
        if tokens[1].eq_ignore_ascii_case("TABLE") {
            let name = if tokens.len() >= 6
                && tokens[2].eq_ignore_ascii_case("IF")
                && tokens[3].eq_ignore_ascii_case("NOT")
            {
                tokens[5]
            } else {
                tokens[2]
            };
            let clean = name.split('(').next().unwrap_or(name).trim();
            if !clean.is_empty() {
                return Some(format!("DROP TABLE IF EXISTS {clean};"));
            }
        }
        if tokens[1].eq_ignore_ascii_case("INDEX")
            || (tokens[1].eq_ignore_ascii_case("UNIQUE") && tokens[2].eq_ignore_ascii_case("INDEX"))
        {
            let idx_pos = if tokens[1].eq_ignore_ascii_case("UNIQUE") {
                3
            } else {
                2
            };
            let mut pos = idx_pos;
            if tokens.get(pos).is_some_and(|t| t.eq_ignore_ascii_case("CONCURRENTLY")) {
                pos += 1;
            }
            if let Some(idx_name) = tokens.get(pos) {
                return Some(format!("DROP INDEX IF EXISTS {idx_name};"));
            }
        }
    }
    if tokens.len() >= 6
        && tokens[0].eq_ignore_ascii_case("ALTER")
        && tokens[1].eq_ignore_ascii_case("TABLE")
        && tokens[3].eq_ignore_ascii_case("ADD")
    {
        let tbl = tokens[2];
        let col = if tokens[4].eq_ignore_ascii_case("COLUMN") {
            tokens.get(5).copied()
        } else {
            Some(tokens[4])
        };
        if let Some(col_name) = col {
            return Some(format!(
                "ALTER TABLE {tbl} DROP COLUMN IF EXISTS {col_name};"
            ));
        }
    }
    None
}

/// Builds a Slack Block Kit interactive approval card with Approve, Approve-Once (15m),
/// and Reject buttons, embedding the shadow-branch dry-run diff and rollback snapshot ID.
pub fn build_slack_hitl_approval_card(
    rec: &HitlApprovalRecord,
    callback_url: &str,
) -> serde_json::Value {
    let snap = rec
        .dry_run_diff
        .pre_snapshot_id
        .as_deref()
        .unwrap_or("pending-snapshot");
    let rollback = rec
        .dry_run_diff
        .inverse_rollback_sql
        .as_deref()
        .unwrap_or("Restore pre-change CoW snapshot");
    serde_json::json!({
        "callback_url": callback_url,
        "approval_id": rec.approval_id,
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": format!("Backwrite HITL Approval Required ({})", rec.approval_id)
                }
            },
            {
                "type": "section",
                "fields": [
                    { "type": "mrkdwn", "text": format!("*Agent:* `{}`", rec.agent_id) },
                    { "type": "mrkdwn", "text": format!("*Branch / Engine:* `{}` ({})", rec.branch_id, rec.engine) },
                    { "type": "mrkdwn", "text": format!("*Affected Rows (Dry-Run):* `{}`", rec.dry_run_diff.affected_rows) },
                    { "type": "mrkdwn", "text": format!("*Pre-Snapshot:* `{snap}`") }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": format!("*Statement:*\n```{}```\n*Inverse Rollback:* `{rollback}`", rec.statement_sql)
                }
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "style": "primary",
                        "text": { "type": "plain_text", "text": "Approve" },
                        "action_id": "bw_hitl_approve",
                        "value": rec.approval_id
                    },
                    {
                        "type": "button",
                        "text": { "type": "plain_text", "text": "Approve Once (15m TTL)" },
                        "action_id": "bw_hitl_approve_once_15m",
                        "value": rec.approval_id
                    },
                    {
                        "type": "button",
                        "style": "danger",
                        "text": { "type": "plain_text", "text": "Reject" },
                        "action_id": "bw_hitl_reject",
                        "value": rec.approval_id
                    }
                ]
            }
        ]
    })
}

/// Computes an HMAC-SHA256 webhook signature (`v0=<64-hex>`) over `v0:<timestamp>:<body>`
/// (compatible with Slack signing secrets and generic signed 2-way approval webhooks).
///
/// # Errors
/// Returns [`GatewayError::Crypto`] if HMAC key initialization fails.
pub fn sign_hitl_webhook_payload(
    secret: &[u8],
    timestamp: i64,
    body: &[u8],
) -> GatewayResult<String> {
    let mut mac = HmacSha256::new_from_slice(secret)
        .map_err(|e| GatewayError::Crypto(format!("init HITL webhook HMAC: {e}")))?;
    mac.update(b"v0:");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b":");
    mac.update(body);
    Ok(format!("v0={}", hex::encode(mac.finalize().into_bytes())))
}

/// Verifies an inbound 2-way approval webhook HMAC-SHA256 signature in constant time
/// (`subtle::ConstantTimeEq`) and enforces a `max_skew_sec` replay-protection window.
pub fn verify_hitl_webhook_signature(
    secret: &[u8],
    timestamp: i64,
    body: &[u8],
    signature_header: &str,
    max_skew_sec: i64,
) -> bool {
    let now = Utc::now().timestamp();
    if max_skew_sec > 0 && (now - timestamp).abs() > max_skew_sec {
        return false;
    }
    let Ok(expected) = sign_hitl_webhook_payload(secret, timestamp, body) else {
        return false;
    };
    let a = expected.as_bytes();
    let b = signature_header.trim().as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
