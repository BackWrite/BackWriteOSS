// SPDX-License-Identifier: Apache-2.0

//! Backwrite Multiplayer for Coding & Ops Agents (`bw-multiplayer`):
//! - Exclusive branch-level and table-level locks backed by Valkey 8 RESP + durable `0o600` SQLite
//! - Live agent event bus (`branch.created`, `migration.passed`, `schema.conflict`, `handoff.ready`)
//!   over NATS JetStream TCP + in-process broadcast channels
//! - Shared encrypted agent memory (`AES-256-GCM` at rest, automatic PII scrubbing, vector + lexical search)
//! - Atomic branch + lock ownership handoffs between agents (`claude-code` -> `cursor` -> `codex`)

pub mod bus;
pub mod config;
pub mod error;
pub mod locks;
pub mod memory;

pub use bus::{AgentEvent, AgentEventKind, EventBus};
pub use config::MultiplayerConfig;
pub use error::{MultiplayerError, MultiplayerResult};
pub use locks::{AgentLockRecord, ClaimLockRequest, LockStore, TransferLockRequest};
pub use memory::{compute_trigram_embedding, AgentNote, AgentNoteMatch, SharedMemoryStore};

use bw_gateway::{CryptoEngine, LocalKeyProvider};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// Complete receipt returned when an agent atomically hands off a branch to another agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffReceipt {
    /// Transferred exclusive locks now owned by `to_agent`.
    pub locks: Vec<AgentLockRecord>,
    /// Shared encrypted handoff context note published for `to_agent`.
    pub note: AgentNote,
    /// Broadcast `handoff.ready` event emitted over NATS and local subscribers.
    pub event: AgentEvent,
}

/// High-level multiplayer coordinator uniting locking, event bus, and shared encrypted memory.
#[derive(Clone)]
pub struct MultiplayerHub {
    cfg: MultiplayerConfig,
    locks: LockStore,
    bus: EventBus,
    memory: SharedMemoryStore,
}

impl MultiplayerHub {
    /// Opens a persistent [`MultiplayerHub`] rooted at `bw_home` (`state/multiplayer.sqlite`).
    ///
    /// # Errors
    /// Returns [`MultiplayerError`] if directory hardening, SQLite, or keyring setup fails.
    pub fn open(bw_home: &Path, cfg: MultiplayerConfig) -> MultiplayerResult<Self> {
        let state_dir = bw_home.join("state");
        std::fs::create_dir_all(&state_dir)?;
        let db_path = state_dir.join("multiplayer.sqlite");
        let keys = Arc::new(LocalKeyProvider::load_or_create(bw_home)?);
        let crypto = Arc::new(CryptoEngine::new(keys));
        let locks = LockStore::open(db_path.clone())?;
        let bus = EventBus::open(db_path.clone(), cfg.event_channel_capacity)?;
        let memory = SharedMemoryStore::open(db_path.clone(), crypto)?;
        locks::harden_sqlite_dir_and_files(&state_dir, &db_path)?;
        Ok(Self {
            cfg,
            locks,
            bus,
            memory,
        })
    }

    /// Accesses the underlying [`LockStore`].
    pub fn locks(&self) -> &LockStore {
        &self.locks
    }

    /// Accesses the underlying [`EventBus`].
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Accesses the underlying [`SharedMemoryStore`].
    pub fn memory(&self) -> &SharedMemoryStore {
        &self.memory
    }

    /// Claims exclusive branch or table locks; automatically emits `schema.conflict` on collision
    /// and `lock.claimed` on success.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::LockConflict`] if another agent owns an overlapping lock.
    pub async fn claim_branch(
        &self,
        instance: &str,
        branch: &str,
        agent_id: &str,
        tables: &[String],
        intent: &str,
        ttl_sec: Option<u64>,
    ) -> MultiplayerResult<Vec<AgentLockRecord>> {
        match self
            .locks
            .claim(
                &self.cfg,
                ClaimLockRequest {
                    instance,
                    branch,
                    agent_id,
                    tables,
                    intent,
                    ttl_sec,
                },
            )
            .await
        {
            Ok(recs) => {
                let _ = self
                    .bus
                    .publish(
                        &self.cfg,
                        AgentEventKind::LockClaimed,
                        instance,
                        branch,
                        agent_id,
                        &format!("Claimed {} scope(s) on '{branch}': {intent}", recs.len()),
                    )
                    .await;
                Ok(recs)
            }
            Err(err @ MultiplayerError::LockConflict { .. }) => {
                let _ = self
                    .bus
                    .publish(
                        &self.cfg,
                        AgentEventKind::SchemaConflict,
                        instance,
                        branch,
                        agent_id,
                        &err.to_string(),
                    )
                    .await;
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Renews active lock leases owned by `agent_id` on `(instance, branch)`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::NotFound`] if `agent_id` has no active lease.
    pub async fn renew_branch(
        &self,
        instance: &str,
        branch: &str,
        agent_id: &str,
        ttl_sec: Option<u64>,
    ) -> MultiplayerResult<Vec<AgentLockRecord>> {
        let recs = self
            .locks
            .renew(&self.cfg, instance, branch, agent_id, ttl_sec)
            .await?;
        let _ = self
            .bus
            .publish(
                &self.cfg,
                AgentEventKind::LockRenewed,
                instance,
                branch,
                agent_id,
                &format!("Renewed {} lease(s) on '{branch}'", recs.len()),
            )
            .await;
        Ok(recs)
    }

    /// Releases locks on `(instance, branch)` owned by `agent_id`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::LockConflict`] if another agent owns the lock.
    pub async fn release_branch(
        &self,
        instance: &str,
        branch: &str,
        agent_id: Option<&str>,
    ) -> MultiplayerResult<usize> {
        let n = self
            .locks
            .release(&self.cfg, instance, branch, agent_id)
            .await?;
        if n > 0 {
            let _ = self
                .bus
                .publish(
                    &self.cfg,
                    AgentEventKind::LockReleased,
                    instance,
                    branch,
                    agent_id.unwrap_or("system"),
                    &format!("Released {n} lease(s) on '{branch}'"),
                )
                .await;
        }
        Ok(n)
    }

    /// Broadcasts a typed multiplayer status event to NATS and local subscribers.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] if local event persistence fails.
    pub async fn broadcast_status(
        &self,
        kind: AgentEventKind,
        instance: &str,
        branch: &str,
        agent_id: &str,
        summary: &str,
    ) -> MultiplayerResult<AgentEvent> {
        self.bus
            .publish(&self.cfg, kind, instance, branch, agent_id, summary)
            .await
    }

    /// Publishes an encrypted, PII-scrubbed agent memory note and emits `note.published`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError`] on validation, crypto, or store failure.
    pub async fn publish_note(
        &self,
        instance: &str,
        branch: &str,
        agent_id: &str,
        title: &str,
        body: &str,
        tags: &[String],
    ) -> MultiplayerResult<AgentNote> {
        let note = self
            .memory
            .publish_note(instance, branch, agent_id, title, body, tags)?;
        let _ = self
            .bus
            .publish(
                &self.cfg,
                AgentEventKind::NotePublished,
                instance,
                branch,
                agent_id,
                &format!("Published note '{}'", note.title),
            )
            .await;
        Ok(note)
    }

    /// Atomically transfers branch + table locks from `from_agent` to `to_agent`, writes an
    /// encrypted handoff summary note, and broadcasts `handoff.ready`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::LockConflict`] if a third agent holds locks on the branch.
    pub async fn handoff_branch(
        &self,
        instance: &str,
        branch: &str,
        from_agent: &str,
        to_agent: &str,
        summary: &str,
        ttl_sec: Option<u64>,
    ) -> MultiplayerResult<HandoffReceipt> {
        let locks = self
            .locks
            .transfer_ownership(
                &self.cfg,
                TransferLockRequest {
                    instance,
                    branch,
                    from_agent,
                    to_agent,
                    intent: summary,
                    ttl_sec,
                },
            )
            .await?;
        let note = self.memory.publish_note(
            instance,
            branch,
            from_agent,
            &format!("Handoff {from_agent} -> {to_agent}"),
            summary,
            &["handoff".to_string(), to_agent.to_string()],
        )?;
        let event = self
            .bus
            .publish(
                &self.cfg,
                AgentEventKind::HandoffReady,
                instance,
                branch,
                from_agent,
                &format!("Handed off '{branch}' to {to_agent}: {}", note.body),
            )
            .await?;
        Ok(HandoffReceipt { locks, note, event })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    #[tokio::test]
    async fn table_locks_detect_schema_conflict_and_handoff_transfers_cleanly() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let hub = MultiplayerHub::open(tmp.path(), MultiplayerConfig::default()).expect("open");

        // Claude claims table `orders`; Cursor can claim `invoices`, but NOT `orders` or whole branch `*`.
        let claude_locks = hub
            .claim_branch(
                "app-db",
                "feat/billing",
                "claude-code",
                &["orders".into()],
                "adding total_cents index",
                Some(120),
            )
            .await
            .expect("claude claim");
        assert_eq!(claude_locks.len(), 1);

        let cursor_ok = hub
            .claim_branch(
                "app-db",
                "feat/billing",
                "cursor",
                &["invoices".into()],
                "adding tax_rate column",
                Some(120),
            )
            .await
            .expect("cursor disjoint table claim");
        assert_eq!(cursor_ok.len(), 1);

        let conflict = hub
            .claim_branch(
                "app-db",
                "feat/billing",
                "cursor",
                &["orders".into()],
                "colliding migration",
                Some(120),
            )
            .await;
        assert!(matches!(
            conflict,
            Err(MultiplayerError::LockConflict { .. })
        ));

        // Conflict automatically emitted a `schema.conflict` event.
        let events = hub.bus().tail(Some("feat/billing"), 20).expect("tail");
        assert!(events
            .iter()
            .any(|e| e.kind == AgentEventKind::SchemaConflict));

        // Release Cursor's lock so Claude can hand off the branch to Codex cleanly.
        hub.release_branch("app-db", "feat/billing", Some("cursor"))
            .await
            .expect("release cursor");

        let handoff = hub
            .handoff_branch(
                "app-db",
                "feat/billing",
                "claude-code",
                "codex",
                "Verified orders index; customer alice@acme.com test failed before fix",
                Some(300),
            )
            .await
            .expect("handoff");
        assert_eq!(handoff.locks[0].agent_id, "codex");
        assert_eq!(handoff.event.kind, AgentEventKind::HandoffReady);
        // PII automatically scrubbed from shared note & broadcast!
        assert!(!handoff.note.body.contains("alice@acme.com"));
        assert!(!handoff.event.summary.contains("alice@acme.com"));

        // Verify note body is encrypted as `enc_v1:...` in SQLite on disk.
        let conn = Connection::open(tmp.path().join("state/multiplayer.sqlite")).expect("sqlite");
        let raw_enc: String = conn
            .query_row(
                "SELECT body_enc FROM mp_notes WHERE note_id = ?1",
                rusqlite::params![handoff.note.note_id],
                |r| r.get(0),
            )
            .expect("query raw enc");
        assert!(raw_enc.starts_with("enc_v"));

        // Semantic + lexical search finds the note cleanly without exposing raw PII.
        let hits = hub
            .memory()
            .search("orders index handoff", Some("app-db"), None, 5)
            .expect("search");
        assert_eq!(hits.len(), 1);
        assert!(hits[0].score > 0.2);
    }
}
