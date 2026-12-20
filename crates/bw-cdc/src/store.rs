// SPDX-License-Identifier: Apache-2.0

//! Durable `0o600` SQLite persistence for CDC stream definitions, replication
//! checkpoints, and scrubbed event logs.

use crate::capture::{CdcEvent, CdcOperation};
use crate::config::{CdcSourceEngine, CdcStreamConfig};
use crate::error::{CdcError, CdcResult};
use crate::publisher::PublishReceipt;
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Persisted replication cursor checkpoint for a CDC stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdcCheckpoint {
    /// Logical stream identifier.
    pub stream_id: String,
    /// Last durable engine coordinate (`lsn`, `gtid`, `oplog ts`, or `sqlite_seq:<N>`).
    pub coordinate: String,
    /// Total scrubbed events processed for this stream.
    pub events_processed: u64,
    /// UTC timestamp of the last checkpoint advance.
    pub updated_at: DateTime<Utc>,
}

/// Durable SQLite store (`~/.backwrite/state/cdc.sqlite`) with `0o700`/`0o600` permissions.
#[derive(Debug, Clone)]
pub struct CdcStore {
    db_path: PathBuf,
}

impl CdcStore {
    /// Opens (or creates) `state/cdc.sqlite` under `bw_home` with strict permissions and WAL mode.
    ///
    /// # Errors
    /// Returns [`CdcError::Store`] or [`CdcError::Io`] on initialization failure.
    pub fn open(bw_home: &Path) -> CdcResult<Self> {
        let state_dir = bw_home.join("state");
        std::fs::create_dir_all(&state_dir)?;
        harden_dir_perms(&state_dir)?;
        let db_path = state_dir.join("cdc.sqlite");
        let store = Self { db_path };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS cdc_streams (
                stream_id TEXT PRIMARY KEY,
                instance TEXT NOT NULL,
                branch TEXT NOT NULL,
                engine TEXT NOT NULL,
                config_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cdc_checkpoints (
                stream_id TEXT PRIMARY KEY,
                coordinate TEXT NOT NULL,
                events_processed INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cdc_events (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                stream_id TEXT NOT NULL,
                engine TEXT NOT NULL,
                instance TEXT NOT NULL,
                branch TEXT NOT NULL,
                schema_name TEXT NOT NULL,
                table_name TEXT NOT NULL,
                operation TEXT NOT NULL,
                coordinate TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                delivered_valkey INTEGER NOT NULL DEFAULT 0,
                delivered_nats INTEGER NOT NULL DEFAULT 0,
                captured_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cdc_events_stream ON cdc_events(stream_id, seq DESC);",
        )?;
        store.harden_db_files()?;
        Ok(store)
    }

    fn conn(&self) -> CdcResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(conn)
    }

    fn harden_db_files(&self) -> CdcResult<()> {
        harden_file_perms(&self.db_path)?;
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{suffix}", self.db_path.display()));
            if sidecar.exists() {
                harden_file_perms(&sidecar)?;
            }
        }
        Ok(())
    }

    /// Registers or updates a CDC stream configuration.
    ///
    /// # Errors
    /// Returns [`CdcError::InvalidConfig`] if `stream_id` is empty, or [`CdcError::Store`] on DB error.
    pub fn upsert_stream(&self, cfg: &CdcStreamConfig) -> CdcResult<()> {
        if cfg.stream_id.trim().is_empty() {
            return Err(CdcError::InvalidConfig("stream_id cannot be empty".into()));
        }
        let json = serde_json::to_string(cfg)
            .map_err(|e| CdcError::Store(format!("serialize stream config: {e}")))?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO cdc_streams (stream_id, instance, branch, engine, config_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(stream_id) DO UPDATE SET
               instance = excluded.instance,
               branch = excluded.branch,
               engine = excluded.engine,
               config_json = excluded.config_json",
            params![
                cfg.stream_id,
                cfg.instance,
                cfg.branch,
                cfg.engine.as_str(),
                json,
                Utc::now().to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        self.harden_db_files()?;
        Ok(())
    }

    /// Fetches a stream configuration by `stream_id`.
    ///
    /// # Errors
    /// Returns [`CdcError::NotFound`] if the stream is not registered.
    pub fn get_stream(&self, stream_id: &str) -> CdcResult<CdcStreamConfig> {
        let conn = self.conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT config_json FROM cdc_streams WHERE stream_id = ?1",
                params![stream_id],
                |r| r.get(0),
            )
            .optional()?;
        let json = raw.ok_or_else(|| CdcError::NotFound(format!("stream '{stream_id}'")))?;
        serde_json::from_str(&json)
            .map_err(|e| CdcError::Store(format!("corrupt stream config '{stream_id}': {e}")))
    }

    /// Lists all registered CDC streams.
    ///
    /// # Errors
    /// Returns [`CdcError::Store`] on query or decode failure.
    pub fn list_streams(&self) -> CdcResult<Vec<CdcStreamConfig>> {
        let conn = self.conn()?;
        let mut stmt =
            conn.prepare("SELECT config_json FROM cdc_streams ORDER BY created_at ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for item in rows {
            let json = item?;
            let cfg: CdcStreamConfig = serde_json::from_str(&json)
                .map_err(|e| CdcError::Store(format!("corrupt stream config: {e}")))?;
            out.push(cfg);
        }
        Ok(out)
    }

    /// Records a scrubbed CDC event and atomically advances the stream's checkpoint.
    ///
    /// # Errors
    /// Returns [`CdcError::Scrub`] if the event is not scrubbed, or [`CdcError::Store`] on DB error.
    pub fn record_event(
        &self,
        event: &CdcEvent,
        receipt: &PublishReceipt,
    ) -> CdcResult<CdcCheckpoint> {
        if !event.pii_scrubbed {
            return Err(CdcError::Scrub(
                "refusing to persist unscrubbed CDC event".into(),
            ));
        }
        let payload_json = serde_json::to_string(event)
            .map_err(|e| CdcError::Store(format!("serialize CDC event: {e}")))?;
        let now = Utc::now();
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO cdc_events
               (event_id, stream_id, engine, instance, branch, schema_name, table_name,
                operation, coordinate, payload_json, delivered_valkey, delivered_nats, captured_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                event.event_id,
                event.stream_id,
                event.engine.as_str(),
                event.instance,
                event.branch,
                event.schema_name,
                event.table_name,
                event.operation.as_str(),
                event.coordinate,
                payload_json,
                i64::from(receipt.delivered_valkey),
                i64::from(receipt.delivered_nats),
                event.captured_at.to_rfc3339(),
            ],
        )?;
        tx.execute(
            "INSERT INTO cdc_checkpoints (stream_id, coordinate, events_processed, updated_at)
             VALUES (?1, ?2, 1, ?3)
             ON CONFLICT(stream_id) DO UPDATE SET
               coordinate = excluded.coordinate,
               events_processed = cdc_checkpoints.events_processed + 1,
               updated_at = excluded.updated_at",
            params![event.stream_id, event.coordinate, now.to_rfc3339()],
        )?;
        let processed: i64 = tx.query_row(
            "SELECT events_processed FROM cdc_checkpoints WHERE stream_id = ?1",
            params![event.stream_id],
            |r| r.get(0),
        )?;
        tx.commit()?;
        self.harden_db_files()?;
        Ok(CdcCheckpoint {
            stream_id: event.stream_id.clone(),
            coordinate: event.coordinate.clone(),
            events_processed: u64::try_from(processed).unwrap_or(0),
            updated_at: now,
        })
    }

    /// Reads the latest durable checkpoint for `stream_id`, if any.
    ///
    /// # Errors
    /// Returns [`CdcError::Store`] on database error.
    pub fn get_checkpoint(&self, stream_id: &str) -> CdcResult<Option<CdcCheckpoint>> {
        let conn = self.conn()?;
        let row: Option<(String, i64, String)> = conn
            .query_row(
                "SELECT coordinate, events_processed, updated_at
                 FROM cdc_checkpoints WHERE stream_id = ?1",
                params![stream_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match row {
            None => Ok(None),
            Some((coordinate, count, ts)) => {
                let updated_at = DateTime::parse_from_rfc3339(&ts)
                    .map(|dt| dt.with_timezone(&Utc))
                    .map_err(|e| CdcError::Store(format!("corrupt checkpoint timestamp: {e}")))?;
                Ok(Some(CdcCheckpoint {
                    stream_id: stream_id.to_string(),
                    coordinate,
                    events_processed: u64::try_from(count).unwrap_or(0),
                    updated_at,
                }))
            }
        }
    }

    /// Lists recent scrubbed CDC events (newest first), optionally filtered by `stream_id`.
    ///
    /// # Errors
    /// Returns [`CdcError::Store`] if querying or strict enum decoding fails.
    pub fn tail_events(&self, stream_id: Option<&str>, limit: usize) -> CdcResult<Vec<CdcEvent>> {
        let conn = self.conn()?;
        let cap = i64::try_from(limit.clamp(1, 500)).unwrap_or(50);
        let mut out = Vec::new();
        if let Some(sid) = stream_id {
            let mut stmt = conn.prepare(
                "SELECT engine, operation, payload_json
                 FROM cdc_events WHERE stream_id = ?1 ORDER BY seq DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![sid, cap], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for item in rows {
                let (eng_raw, op_raw, json) = item?;
                out.push(decode_event_strict(&eng_raw, &op_raw, &json)?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT engine, operation, payload_json
                 FROM cdc_events ORDER BY seq DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![cap], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for item in rows {
                let (eng_raw, op_raw, json) = item?;
                out.push(decode_event_strict(&eng_raw, &op_raw, &json)?);
            }
        }
        Ok(out)
    }
}

fn decode_event_strict(eng_raw: &str, op_raw: &str, json: &str) -> CdcResult<CdcEvent> {
    if CdcSourceEngine::parse_strict(eng_raw).is_none() {
        return Err(CdcError::Store(format!(
            "unknown persisted CDC engine '{eng_raw}'"
        )));
    }
    if CdcOperation::parse_strict(op_raw).is_none() {
        return Err(CdcError::Store(format!(
            "unknown persisted CDC operation '{op_raw}'"
        )));
    }
    serde_json::from_str(json)
        .map_err(|e| CdcError::Store(format!("corrupt persisted CDC event: {e}")))
}

#[cfg(unix)]
fn harden_dir_perms(path: &Path) -> CdcResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
fn harden_dir_perms(_path: &Path) -> CdcResult<()> {
    Ok(())
}

#[cfg(unix)]
fn harden_file_perms(path: &Path) -> CdcResult<()> {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_file_perms(_path: &Path) -> CdcResult<()> {
    Ok(())
}
