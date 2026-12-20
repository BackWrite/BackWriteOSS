// SPDX-License-Identifier: Apache-2.0

//! Branch-level and table-level exclusive locks backed by durable `0o600` SQLite
//! (`TransactionBehavior::Immediate`) and optional Valkey 8 RESP `SET NX EX` / Lua CAS leases.

use crate::config::MultiplayerConfig;
use crate::error::{MultiplayerError, MultiplayerResult};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use url::Url;
use uuid::Uuid;

/// Active exclusive lock lease covering a branch (whole branch or specific tables).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentLockRecord {
    /// Unique opaque ownership token (UUIDv4) used for Valkey CAS renewal/release.
    pub lock_token: String,
    /// Target database instance name.
    pub instance: String,
    /// Target branch name.
    pub branch: String,
    /// Scoped table name (`"*"` denotes a whole-branch exclusive lock).
    pub table_scope: String,
    /// Owning agent identifier (e.g. `"claude-code"`, `"cursor"`, `"codex"`).
    pub agent_id: String,
    /// Optional human-readable intent (e.g. `"migrating billing.invoices"`).
    pub intent: String,
    /// UTC timestamp when acquired.
    pub acquired_at: DateTime<Utc>,
    /// UTC timestamp when the lease expires if not renewed.
    pub expires_at: DateTime<Utc>,
    /// `true` when synchronized with a live Valkey 8 server.
    pub synced_valkey: bool,
}

/// Parameters for acquiring an exclusive branch or table lock via [`LockStore::claim`].
#[derive(Debug, Clone)]
pub struct ClaimLockRequest<'a> {
    /// Target database instance name.
    pub instance: &'a str,
    /// Target branch name.
    pub branch: &'a str,
    /// Requesting agent ID.
    pub agent_id: &'a str,
    /// Optional scoped table list (empty = whole branch `"*"`).
    pub tables: &'a [String],
    /// Human-readable intent description.
    pub intent: &'a str,
    /// Optional lease duration in seconds.
    pub ttl_sec: Option<u64>,
}

/// Parameters for atomically transferring locks between agents via [`LockStore::transfer_ownership`].
#[derive(Debug, Clone)]
pub struct TransferLockRequest<'a> {
    /// Target database instance name.
    pub instance: &'a str,
    /// Target branch name.
    pub branch: &'a str,
    /// Current owning agent ID.
    pub from_agent: &'a str,
    /// Receiving agent ID.
    pub to_agent: &'a str,
    /// Handoff intent summary.
    pub intent: &'a str,
    /// Optional lease duration in seconds.
    pub ttl_sec: Option<u64>,
}

/// Manages branch-level and table-level locks with automatic expired-lease reaping.
#[derive(Debug, Clone)]
pub struct LockStore {
    db_path: PathBuf,
}

impl LockStore {
    /// Opens or initializes the `mp_locks` table inside `db_path`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on SQLite error.
    pub fn open(db_path: PathBuf) -> MultiplayerResult<Self> {
        let store = Self { db_path };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mp_locks (
                instance TEXT NOT NULL,
                branch TEXT NOT NULL,
                table_scope TEXT NOT NULL,
                lock_token TEXT NOT NULL UNIQUE,
                agent_id TEXT NOT NULL,
                intent TEXT NOT NULL DEFAULT '',
                acquired_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (instance, branch, table_scope)
            );
            CREATE INDEX IF NOT EXISTS idx_mp_locks_expires ON mp_locks(expires_at);",
        )?;
        Ok(store)
    }

    pub(crate) fn conn(&self) -> MultiplayerResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(conn)
    }

    /// Acquires (or renews if already held by `agent_id`) an exclusive lock on `(instance, branch, tables)`.
    ///
    /// Enforces cross-scope safety:
    /// - A whole-branch lock (`"*"`) conflicts with any table lock held by another agent on the same branch.
    /// - A table lock conflicts with either a whole-branch lock (`"*"`) or the same table held by another agent.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::LockConflict`] if another agent owns an overlapping active lease.
    pub async fn claim(
        &self,
        cfg: &MultiplayerConfig,
        req: ClaimLockRequest<'_>,
    ) -> MultiplayerResult<Vec<AgentLockRecord>> {
        let ClaimLockRequest {
            instance,
            branch,
            agent_id,
            tables,
            intent,
            ttl_sec,
        } = req;
        if instance.trim().is_empty() || branch.trim().is_empty() || agent_id.trim().is_empty() {
            return Err(MultiplayerError::InvalidInput(
                "instance, branch, and agent_id are required".into(),
            ));
        }
        let lease_secs = ttl_sec.unwrap_or(cfg.default_lock_ttl_sec).max(10);
        let scopes: Vec<String> = if tables.is_empty() {
            vec!["*".to_string()]
        } else {
            tables
                .iter()
                .map(|t| t.trim().to_ascii_lowercase())
                .filter(|t| !t.is_empty())
                .collect()
        };
        if scopes.is_empty() {
            return Err(MultiplayerError::InvalidInput(
                "at least one non-empty table scope or whole-branch scope is required".into(),
            ));
        }

        let now = Utc::now();
        let now_s = now.to_rfc3339();
        let expires = now + ChronoDuration::seconds(i64::try_from(lease_secs).unwrap_or(300));
        let exp_s = expires.to_rfc3339();

        let mut acquired = Vec::with_capacity(scopes.len());
        {
            let mut conn = self.conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Reap expired leases atomically inside the same IMMEDIATE transaction.
            tx.execute(
                "DELETE FROM mp_locks WHERE expires_at <= ?1",
                params![now_s],
            )?;

            // Inspect all active locks on this (instance, branch) to check branch <-> table overlap.
            let mut stmt = tx.prepare(
                "SELECT table_scope, agent_id, expires_at, lock_token
                 FROM mp_locks WHERE instance = ?1 AND branch = ?2",
            )?;
            let existing: Vec<(String, String, String, String)> = stmt
                .query_map(params![instance, branch], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            for scope in &scopes {
                for (ex_scope, ex_agent, ex_exp, _) in &existing {
                    if ex_agent == agent_id {
                        continue;
                    }
                    let overlaps = ex_scope == "*" || scope == "*" || ex_scope == scope;
                    if overlaps {
                        return Err(MultiplayerError::LockConflict {
                            resource: format!("{instance}/{branch}::{ex_scope}"),
                            holder: ex_agent.clone(),
                            expires_at: ex_exp.clone(),
                        });
                    }
                }
            }

            for scope in &scopes {
                let token = existing
                    .iter()
                    .find(|(s, a, _, _)| s == scope && a == agent_id)
                    .map(|(_, _, _, tok)| tok.clone())
                    .unwrap_or_else(|| Uuid::new_v4().to_string());
                tx.execute(
                    "INSERT INTO mp_locks
                       (instance, branch, table_scope, lock_token, agent_id, intent, acquired_at, expires_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                     ON CONFLICT(instance, branch, table_scope) DO UPDATE SET
                       lock_token = excluded.lock_token,
                       intent = excluded.intent,
                       expires_at = excluded.expires_at",
                    params![
                        instance, branch, scope, token, agent_id, intent, now_s, exp_s
                    ],
                )?;
                acquired.push(AgentLockRecord {
                    lock_token: token,
                    instance: instance.to_string(),
                    branch: branch.to_string(),
                    table_scope: scope.clone(),
                    agent_id: agent_id.to_string(),
                    intent: intent.to_string(),
                    acquired_at: now,
                    expires_at: expires,
                    synced_valkey: false,
                });
            }
            tx.commit()?;
        }

        // Sync to live Valkey 8 if configured; roll back local leases on Valkey conflict/failure.
        if !cfg.valkey_url.trim().is_empty() {
            let timeout = Duration::from_millis(cfg.wire_timeout_ms.clamp(100, 10_000));
            let mut failed_conflict: Option<(String, String)> = None;
            for rec in &mut acquired {
                let vkey = valkey_lock_key(&rec.instance, &rec.branch, &rec.table_scope);
                match valkey_set_nx_or_renew(
                    &cfg.valkey_url,
                    &vkey,
                    &rec.lock_token,
                    lease_secs,
                    timeout,
                )
                .await
                {
                    Ok(true) => rec.synced_valkey = true,
                    Ok(false) => {
                        failed_conflict =
                            Some((rec.table_scope.clone(), "remote Valkey lock holder".into()));
                        break;
                    }
                    Err(reason) => {
                        failed_conflict = Some((
                            rec.table_scope.clone(),
                            format!("Valkey sync failed: {reason}"),
                        ));
                        break;
                    }
                }
            }
            if let Some((scope, holder)) = failed_conflict {
                self.rollback_tokens(&acquired)?;
                return Err(MultiplayerError::LockConflict {
                    resource: format!("{instance}/{branch}::{scope}"),
                    holder,
                    expires_at: exp_s,
                });
            }
        }

        Ok(acquired)
    }

    fn rollback_tokens(&self, recs: &[AgentLockRecord]) -> MultiplayerResult<()> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        for rec in recs {
            tx.execute(
                "DELETE FROM mp_locks WHERE lock_token = ?1",
                params![rec.lock_token],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Renews active locks owned by `agent_id` on `(instance, branch)`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::NotFound`] if `agent_id` holds no active lock on the branch.
    pub async fn renew(
        &self,
        cfg: &MultiplayerConfig,
        instance: &str,
        branch: &str,
        agent_id: &str,
        ttl_sec: Option<u64>,
    ) -> MultiplayerResult<Vec<AgentLockRecord>> {
        let lease_secs = ttl_sec.unwrap_or(cfg.default_lock_ttl_sec).max(10);
        let now = Utc::now();
        let now_s = now.to_rfc3339();
        let expires = now + ChronoDuration::seconds(i64::try_from(lease_secs).unwrap_or(300));
        let exp_s = expires.to_rfc3339();

        let mut updated = Vec::new();
        {
            let mut conn = self.conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM mp_locks WHERE expires_at <= ?1",
                params![now_s],
            )?;
            let count = tx.execute(
                "UPDATE mp_locks SET expires_at = ?1
                 WHERE instance = ?2 AND branch = ?3 AND agent_id = ?4",
                params![exp_s, instance, branch, agent_id],
            )?;
            if count == 0 {
                return Err(MultiplayerError::NotFound(format!(
                    "no active lock held by '{agent_id}' on '{instance}/{branch}'"
                )));
            }
            let mut stmt = tx.prepare(
                "SELECT lock_token, table_scope, intent, acquired_at, expires_at
                 FROM mp_locks WHERE instance = ?1 AND branch = ?2 AND agent_id = ?3",
            )?;
            let rows = stmt.query_map(params![instance, branch, agent_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })?;
            for item in rows {
                let (token, scope, intent, acq_s, e_s) = item?;
                updated.push(AgentLockRecord {
                    lock_token: token,
                    instance: instance.to_string(),
                    branch: branch.to_string(),
                    table_scope: scope,
                    agent_id: agent_id.to_string(),
                    intent,
                    acquired_at: parse_ts(&acq_s)?,
                    expires_at: parse_ts(&e_s)?,
                    synced_valkey: false,
                });
            }
            drop(stmt);
            tx.commit()?;
        }

        if !cfg.valkey_url.trim().is_empty() {
            let timeout = Duration::from_millis(cfg.wire_timeout_ms.clamp(100, 10_000));
            for rec in &mut updated {
                let vkey = valkey_lock_key(&rec.instance, &rec.branch, &rec.table_scope);
                if valkey_set_nx_or_renew(
                    &cfg.valkey_url,
                    &vkey,
                    &rec.lock_token,
                    lease_secs,
                    timeout,
                )
                .await
                .unwrap_or(false)
                {
                    rec.synced_valkey = true;
                }
            }
        }
        Ok(updated)
    }

    /// Releases locks on `(instance, branch)` owned by `agent_id` (or all if `agent_id` is `None`).
    ///
    /// # Errors
    /// Returns [`MultiplayerError::LockConflict`] if `agent_id` does not own an active lock held by someone else.
    pub async fn release(
        &self,
        cfg: &MultiplayerConfig,
        instance: &str,
        branch: &str,
        agent_id: Option<&str>,
    ) -> MultiplayerResult<usize> {
        let now_s = Utc::now().to_rfc3339();
        let tokens_to_del: Vec<(String, String)>;
        {
            let mut conn = self.conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM mp_locks WHERE expires_at <= ?1",
                params![now_s],
            )?;
            let mut stmt = tx.prepare(
                "SELECT table_scope, agent_id, lock_token, expires_at
                 FROM mp_locks WHERE instance = ?1 AND branch = ?2",
            )?;
            let rows: Vec<(String, String, String, String)> = stmt
                .query_map(params![instance, branch], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            let mut del = Vec::new();
            let mut other_holder: Option<(String, String, String)> = None;
            for (scope, holder, token, exp) in rows {
                if let Some(req) = agent_id {
                    if holder == req {
                        del.push((scope, token));
                    } else if other_holder.is_none() {
                        other_holder = Some((scope, holder, exp));
                    }
                } else {
                    del.push((scope, token));
                }
            }
            if del.is_empty() {
                if let Some((scope, holder, exp)) = other_holder {
                    return Err(MultiplayerError::LockConflict {
                        resource: format!("{instance}/{branch}::{scope}"),
                        holder,
                        expires_at: exp,
                    });
                }
            }
            for (_, tok) in &del {
                tx.execute("DELETE FROM mp_locks WHERE lock_token = ?1", params![tok])?;
            }
            tx.commit()?;
            tokens_to_del = del;
        }

        if !cfg.valkey_url.trim().is_empty() {
            let timeout = Duration::from_millis(cfg.wire_timeout_ms.clamp(100, 10_000));
            for (scope, tok) in &tokens_to_del {
                let vkey = valkey_lock_key(instance, branch, scope);
                let _ = valkey_cas_delete(&cfg.valkey_url, &vkey, tok, timeout).await;
            }
        }
        Ok(tokens_to_del.len())
    }

    /// Atomically transfers ownership of all active locks on `(instance, branch)` from `from_agent`
    /// to `to_agent` (or claims a whole-branch lock for `to_agent` if unheld).
    ///
    /// # Errors
    /// Returns [`MultiplayerError::LockConflict`] if a third agent owns locks on the branch.
    pub async fn transfer_ownership(
        &self,
        cfg: &MultiplayerConfig,
        req: TransferLockRequest<'_>,
    ) -> MultiplayerResult<Vec<AgentLockRecord>> {
        let TransferLockRequest {
            instance,
            branch,
            from_agent,
            to_agent,
            intent,
            ttl_sec,
        } = req;
        if to_agent.trim().is_empty() {
            return Err(MultiplayerError::InvalidInput(
                "to_agent cannot be empty".into(),
            ));
        }
        let lease_secs = ttl_sec.unwrap_or(cfg.default_lock_ttl_sec).max(10);
        let now = Utc::now();
        let now_s = now.to_rfc3339();
        let expires = now + ChronoDuration::seconds(i64::try_from(lease_secs).unwrap_or(300));
        let exp_s = expires.to_rfc3339();

        let mut transferred = Vec::new();
        {
            let mut conn = self.conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "DELETE FROM mp_locks WHERE expires_at <= ?1",
                params![now_s],
            )?;
            let mut stmt = tx.prepare(
                "SELECT table_scope, agent_id, expires_at FROM mp_locks
                 WHERE instance = ?1 AND branch = ?2",
            )?;
            let rows: Vec<(String, String, String)> = stmt
                .query_map(params![instance, branch], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(stmt);

            for (scope, holder, exp) in &rows {
                if holder != from_agent && holder != to_agent {
                    return Err(MultiplayerError::LockConflict {
                        resource: format!("{instance}/{branch}::{scope}"),
                        holder: holder.clone(),
                        expires_at: exp.clone(),
                    });
                }
            }

            if rows.is_empty() {
                let token = Uuid::new_v4().to_string();
                tx.execute(
                    "INSERT INTO mp_locks
                       (instance, branch, table_scope, lock_token, agent_id, intent, acquired_at, expires_at)
                     VALUES (?1, ?2, '*', ?3, ?4, ?5, ?6, ?7)",
                    params![instance, branch, token, to_agent, intent, now_s, exp_s],
                )?;
                transferred.push(AgentLockRecord {
                    lock_token: token,
                    instance: instance.to_string(),
                    branch: branch.to_string(),
                    table_scope: "*".to_string(),
                    agent_id: to_agent.to_string(),
                    intent: intent.to_string(),
                    acquired_at: now,
                    expires_at: expires,
                    synced_valkey: false,
                });
            } else {
                for (scope, _, _) in rows {
                    let token = Uuid::new_v4().to_string();
                    tx.execute(
                        "UPDATE mp_locks SET lock_token = ?1, agent_id = ?2, intent = ?3, expires_at = ?4
                         WHERE instance = ?5 AND branch = ?6 AND table_scope = ?7",
                        params![token, to_agent, intent, exp_s, instance, branch, scope],
                    )?;
                    transferred.push(AgentLockRecord {
                        lock_token: token,
                        instance: instance.to_string(),
                        branch: branch.to_string(),
                        table_scope: scope,
                        agent_id: to_agent.to_string(),
                        intent: intent.to_string(),
                        acquired_at: now,
                        expires_at: expires,
                        synced_valkey: false,
                    });
                }
            }
            tx.commit()?;
        }

        if !cfg.valkey_url.trim().is_empty() {
            let timeout = Duration::from_millis(cfg.wire_timeout_ms.clamp(100, 10_000));
            for rec in &mut transferred {
                let vkey = valkey_lock_key(&rec.instance, &rec.branch, &rec.table_scope);
                if valkey_force_set(&cfg.valkey_url, &vkey, &rec.lock_token, lease_secs, timeout)
                    .await
                    .is_ok()
                {
                    rec.synced_valkey = true;
                }
            }
        }
        Ok(transferred)
    }

    /// Reaps all expired lock leases and returns the number removed.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on database failure.
    pub fn reap_expired(&self) -> MultiplayerResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "DELETE FROM mp_locks WHERE expires_at <= ?1",
            params![Utc::now().to_rfc3339()],
        )?;
        tx.commit()?;
        Ok(n)
    }

    /// Lists all active (unexpired) locks, optionally filtered by `instance` and/or `branch`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on database failure.
    pub fn list_active(
        &self,
        instance: Option<&str>,
        branch: Option<&str>,
    ) -> MultiplayerResult<Vec<AgentLockRecord>> {
        let conn = self.conn()?;
        let now_s = Utc::now().to_rfc3339();
        let mut stmt = conn.prepare(
            "SELECT lock_token, instance, branch, table_scope, agent_id, intent, acquired_at, expires_at
             FROM mp_locks
             WHERE expires_at > ?1
               AND (?2 IS NULL OR instance = ?2)
               AND (?3 IS NULL OR branch = ?3)
             ORDER BY instance, branch, table_scope",
        )?;
        let rows = stmt.query_map(params![now_s, instance, branch], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (tok, inst, br, scope, agent, intent, acq_s, exp_s) = item?;
            out.push(AgentLockRecord {
                lock_token: tok,
                instance: inst,
                branch: br,
                table_scope: scope,
                agent_id: agent,
                intent,
                acquired_at: parse_ts(&acq_s)?,
                expires_at: parse_ts(&exp_s)?,
                synced_valkey: false,
            });
        }
        Ok(out)
    }

    /// Checks whether a lock exists for `(instance, branch, table_scope)` right now.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on database error.
    pub fn get_lock(
        &self,
        instance: &str,
        branch: &str,
        table_scope: &str,
    ) -> MultiplayerResult<Option<AgentLockRecord>> {
        let conn = self.conn()?;
        let row: Option<(String, String, String, String, String)> = conn
            .query_row(
                "SELECT lock_token, agent_id, intent, acquired_at, expires_at
                 FROM mp_locks
                 WHERE instance = ?1 AND branch = ?2 AND table_scope = ?3 AND expires_at > ?4",
                params![instance, branch, table_scope, Utc::now().to_rfc3339()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((tok, agent, intent, acq, exp)) => Ok(Some(AgentLockRecord {
                lock_token: tok,
                instance: instance.to_string(),
                branch: branch.to_string(),
                table_scope: table_scope.to_string(),
                agent_id: agent,
                intent,
                acquired_at: parse_ts(&acq)?,
                expires_at: parse_ts(&exp)?,
                synced_valkey: false,
            })),
        }
    }
}

fn parse_ts(raw: &str) -> MultiplayerResult<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| MultiplayerError::Store(format!("corrupt lock timestamp: {e}")))
}

fn valkey_lock_key(instance: &str, branch: &str, table_scope: &str) -> String {
    format!("bw:mp:lock:{instance}:{branch}:{table_scope}")
}

async fn valkey_set_nx_or_renew(
    url_raw: &str,
    key: &str,
    token: &str,
    ttl_sec: u64,
    timeout: Duration,
) -> Result<bool, String> {
    let addr = parse_valkey_addr(url_raw)?;
    let ttl_s = ttl_sec.to_string();
    let script = "local cur = redis.call('GET', KEYS[1]); \
                  if (not cur) or (cur == ARGV[1]) then \
                    redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2])); \
                    return 1; \
                  else return 0; end";
    let frame = encode_resp(&["EVAL", script, "1", key, token, &ttl_s]);
    let reply = valkey_roundtrip(&addr, &frame, timeout).await?;
    Ok(reply.starts_with(":1") || reply.starts_with("+OK"))
}

async fn valkey_force_set(
    url_raw: &str,
    key: &str,
    token: &str,
    ttl_sec: u64,
    timeout: Duration,
) -> Result<(), String> {
    let addr = parse_valkey_addr(url_raw)?;
    let ttl_s = ttl_sec.to_string();
    let frame = encode_resp(&["SET", key, token, "EX", &ttl_s]);
    let reply = valkey_roundtrip(&addr, &frame, timeout).await?;
    if reply.starts_with('+') || reply.starts_with(':') {
        Ok(())
    } else {
        Err(format!("unexpected Valkey SET reply: {reply}"))
    }
}

async fn valkey_cas_delete(
    url_raw: &str,
    key: &str,
    token: &str,
    timeout: Duration,
) -> Result<bool, String> {
    let addr = parse_valkey_addr(url_raw)?;
    let script = "if redis.call('GET', KEYS[1]) == ARGV[1] then \
                    return redis.call('DEL', KEYS[1]); \
                  else return 0; end";
    let frame = encode_resp(&["EVAL", script, "1", key, token]);
    let reply = valkey_roundtrip(&addr, &frame, timeout).await?;
    Ok(reply.starts_with(":1") || reply.starts_with("+OK"))
}

async fn valkey_roundtrip(addr: &str, frame: &[u8], timeout: Duration) -> Result<String, String> {
    tokio::time::timeout(timeout, async {
        let mut sock = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        sock.write_all(frame).await.map_err(|e| e.to_string())?;
        sock.flush().await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 256];
        let n = sock.read(&mut buf).await.map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&buf[..n]).to_string())
    })
    .await
    .map_err(|_| "Valkey request timed out".to_string())?
}

fn parse_valkey_addr(raw: &str) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|e| e.to_string())?;
    let host = url.host_str().ok_or_else(|| "missing host".to_string())?;
    let port = url.port().unwrap_or(6379);
    Ok(format!("{host}:{port}"))
}

fn encode_resp(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n{a}\r\n", a.len()).as_bytes());
    }
    out
}

pub(crate) fn harden_sqlite_dir_and_files(dir: &Path, db_path: &Path) -> MultiplayerResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        if db_path.exists() {
            std::fs::set_permissions(db_path, std::fs::Permissions::from_mode(0o600))?;
        }
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
            if sidecar.exists() {
                std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, db_path);
    }
    Ok(())
}
