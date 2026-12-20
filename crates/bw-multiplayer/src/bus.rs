// SPDX-License-Identifier: Apache-2.0

//! Live agent multiplayer event bus combining NATS JetStream TCP publishing,
//! in-process `tokio::sync::broadcast` subscribers (for UI/SSE/WebSockets), and
//! durable SQLite event history.

use crate::config::MultiplayerConfig;
use crate::error::{MultiplayerError, MultiplayerResult};
use bw_gateway::scrub_error_message;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::broadcast;
use url::Url;
use uuid::Uuid;

/// Structured multiplayer agent lifecycle event types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AgentEventKind {
    /// A CoW branch was created for an agent.
    BranchCreated,
    /// Schema migration or CI check passed on a branch.
    MigrationPassed,
    /// Two agents collided on a branch or table lock / schema change.
    SchemaConflict,
    /// Branch and lock ownership handed off cleanly to another agent.
    HandoffReady,
    /// Agent claimed an exclusive branch or table lock.
    LockClaimed,
    /// Agent renewed an active lock lease.
    LockRenewed,
    /// Agent released a lock.
    LockReleased,
    /// Agent published a shared encrypted memory note.
    NotePublished,
    /// Periodic presence/status update from a coding or ops agent.
    AgentStatus,
}

impl AgentEventKind {
    /// Canonical dot-separated NATS event slug (e.g., `"handoff.ready"`).
    pub fn as_slug(self) -> &'static str {
        match self {
            Self::BranchCreated => "branch.created",
            Self::MigrationPassed => "migration.passed",
            Self::SchemaConflict => "schema.conflict",
            Self::HandoffReady => "handoff.ready",
            Self::LockClaimed => "lock.claimed",
            Self::LockRenewed => "lock.renewed",
            Self::LockReleased => "lock.released",
            Self::NotePublished => "note.published",
            Self::AgentStatus => "agent.status",
        }
    }

    /// Strict fail-closed parser from slug or snake_case name.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw {
            "branch.created" | "branch_created" => Some(Self::BranchCreated),
            "migration.passed" | "migration_passed" => Some(Self::MigrationPassed),
            "schema.conflict" | "schema_conflict" => Some(Self::SchemaConflict),
            "handoff.ready" | "handoff_ready" => Some(Self::HandoffReady),
            "lock.claimed" | "lock_claimed" => Some(Self::LockClaimed),
            "lock.renewed" | "lock_renewed" => Some(Self::LockRenewed),
            "lock.released" | "lock_released" => Some(Self::LockReleased),
            "note.published" | "note_published" => Some(Self::NotePublished),
            "agent.status" | "agent_status" => Some(Self::AgentStatus),
            _ => None,
        }
    }
}

/// Broadcast event persisted in SQLite and fanned out over NATS + live subscribers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEvent {
    /// Globally unique event ID (UUIDv4).
    pub event_id: String,
    /// Event kind.
    pub kind: AgentEventKind,
    /// Target database instance.
    pub instance: String,
    /// Target branch name.
    pub branch: String,
    /// Emitting agent ID.
    pub agent_id: String,
    /// PII-scrubbed status summary.
    pub summary: String,
    /// NATS subject published to.
    pub subject: String,
    /// `true` when delivered to a live NATS server over TCP.
    pub delivered_nats: bool,
    /// UTC timestamp.
    pub timestamp: DateTime<Utc>,
}

/// Event bus persisting history in `mp_events`, publishing to NATS, and fanning out via broadcast.
#[derive(Clone)]
pub struct EventBus {
    db_path: PathBuf,
    tx: broadcast::Sender<AgentEvent>,
}

impl EventBus {
    /// Opens or initializes `mp_events` inside `db_path`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on SQLite error.
    pub fn open(db_path: PathBuf, channel_capacity: usize) -> MultiplayerResult<Self> {
        let (tx, _) = broadcast::channel(channel_capacity.max(32));
        let bus = Self { db_path, tx };
        let conn = bus.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mp_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL,
                instance TEXT NOT NULL,
                branch TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                summary TEXT NOT NULL,
                subject TEXT NOT NULL,
                delivered_nats INTEGER NOT NULL DEFAULT 0,
                timestamp TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_mp_events_branch ON mp_events(instance, branch, seq DESC);",
        )?;
        Ok(bus)
    }

    fn conn(&self) -> MultiplayerResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(conn)
    }

    /// Subscribes to live in-process [`AgentEvent`] broadcasts (for SSE/WebSockets).
    pub fn subscribe(&self) -> broadcast::Receiver<AgentEvent> {
        self.tx.subscribe()
    }

    /// Publishes an [`AgentEvent`] after scrubbing raw PII from `summary`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] if local persistence fails.
    pub async fn publish(
        &self,
        cfg: &MultiplayerConfig,
        kind: AgentEventKind,
        instance: &str,
        branch: &str,
        agent_id: &str,
        summary: &str,
    ) -> MultiplayerResult<AgentEvent> {
        let scrubbed_summary = scrub_error_message(summary);
        let subject = format!(
            "bw.mp.{}.{}.{}",
            sanitize_token(instance),
            sanitize_token(branch),
            kind.as_slug()
        );
        let event_id = Uuid::new_v4().to_string();
        let timestamp = Utc::now();
        let mut event = AgentEvent {
            event_id,
            kind,
            instance: instance.to_string(),
            branch: branch.to_string(),
            agent_id: agent_id.to_string(),
            summary: scrubbed_summary,
            subject: subject.clone(),
            delivered_nats: false,
            timestamp,
        };

        if !cfg.nats_url.trim().is_empty() {
            let timeout = Duration::from_millis(cfg.wire_timeout_ms.clamp(100, 10_000));
            if let Ok(json) = serde_json::to_string(&event) {
                event.delivered_nats =
                    nats_pub(&cfg.nats_url, &subject, &event.event_id, &json, timeout)
                        .await
                        .unwrap_or(false);
            }
        }

        {
            let mut conn = self.conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO mp_events
                   (event_id, kind, instance, branch, agent_id, summary, subject, delivered_nats, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    event.event_id,
                    event.kind.as_slug(),
                    event.instance,
                    event.branch,
                    event.agent_id,
                    event.summary,
                    event.subject,
                    i64::from(event.delivered_nats),
                    event.timestamp.to_rfc3339(),
                ],
            )?;
            tx.commit()?;
        }

        let _ = self.tx.send(event.clone());
        Ok(event)
    }

    /// Returns recent persisted events (newest first), optionally filtered by branch.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on query or strict enum decode error.
    pub fn tail(&self, branch: Option<&str>, limit: usize) -> MultiplayerResult<Vec<AgentEvent>> {
        let conn = self.conn()?;
        let cap = i64::try_from(limit.clamp(1, 500)).unwrap_or(50);
        let mut stmt = conn.prepare(
            "SELECT event_id, kind, instance, branch, agent_id, summary, subject, delivered_nats, timestamp
             FROM mp_events
             WHERE (?1 IS NULL OR branch = ?1)
             ORDER BY seq DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![branch, cap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i64>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, kind_s, inst, br, agent, summary, subject, nats_i, ts_s) = item?;
            let kind = AgentEventKind::parse_strict(&kind_s).ok_or_else(|| {
                MultiplayerError::Store(format!("unknown persisted event kind '{kind_s}'"))
            })?;
            let timestamp = DateTime::parse_from_rfc3339(&ts_s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| MultiplayerError::Store(format!("corrupt event timestamp: {e}")))?;
            out.push(AgentEvent {
                event_id: id,
                kind,
                instance: inst,
                branch: br,
                agent_id: agent,
                summary,
                subject,
                delivered_nats: nats_i != 0,
                timestamp,
            });
        }
        Ok(out)
    }
}

async fn nats_pub(
    url_raw: &str,
    subject: &str,
    msg_id: &str,
    payload: &str,
    timeout: Duration,
) -> Result<bool, String> {
    let url = Url::parse(url_raw).map_err(|e| e.to_string())?;
    let host = url.host_str().ok_or_else(|| "missing host".to_string())?;
    let port = url.port().unwrap_or(4222);
    let addr = format!("{host}:{port}");
    let headers = format!("NATS/1.0\r\nNats-Msg-Id: {msg_id}\r\n\r\n");
    let total = headers.len() + payload.len();
    let frame = format!(
        "CONNECT {{\"verbose\":false,\"pedantic\":false,\"headers\":true}}\r\n\
         HPUB {subject} {} {total}\r\n{headers}{payload}\r\nPING\r\n",
        headers.len()
    );
    tokio::time::timeout(timeout, async {
        let mut sock = TcpStream::connect(&addr).await.map_err(|e| e.to_string())?;
        sock.write_all(frame.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        sock.flush().await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 128];
        let _ = sock.read(&mut buf).await;
        Ok(true)
    })
    .await
    .map_err(|_| "NATS publish timed out".to_string())?
}

fn sanitize_token(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "default".into()
    } else {
        cleaned
    }
}
