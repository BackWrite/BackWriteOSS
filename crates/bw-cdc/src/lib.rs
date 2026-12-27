// SPDX-License-Identifier: Apache-2.0

//! Backwrite Change-Data-Capture (`bw-cdc`):
//! - Captures logical replication events from PostgreSQL (`wal_level = logical`),
//!   MySQL/MariaDB (`binlog ROW`), MongoDB (`oplog.rs`), and local SQLite trigger tables
//! - Routes every row payload through `bw-gateway`'s `AES-256-GCM` + `HMAC-SHA256` blind-index
//!   + format-preserving PII scrubber before emitting anywhere
//! - Publishes scrubbed streams to Valkey 8 (`XADD`) and NATS JetStream (`HPUB` with dedup IDs)
//! - Persists durable stream registrations, checkpoints, and scrubbed history in `0o600` SQLite

pub mod capture;
pub mod config;
pub mod error;
pub mod projections;
pub mod publisher;
pub mod scrub;
pub mod store;

pub use capture::{
    install_sqlite_cdc_triggers, parse_mongo_oplog_entry, parse_mysql_binlog_event,
    parse_postgres_wal_line, poll_sqlite_cdc_outbox, render_postgres_slot_sql, CdcEvent,
    CdcOperation,
};
pub use config::{CdcBrokerConfig, CdcScrubConfig, CdcSourceEngine, CdcStreamConfig};
pub use error::{CdcError, CdcResult};
pub use publisher::{publish_cdc_event, PublishReceipt};
pub use scrub::{is_sensitive_column_name, scrub_cdc_event};
pub use store::{CdcCheckpoint, CdcStore};

use bw_gateway::{CryptoEngine, LocalKeyProvider};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;

/// Outcome of processing a single CDC event through scrub -> publish -> checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngestOutcome {
    /// Scrubbed CDC event (guaranteed zero raw PII).
    pub event: CdcEvent,
    /// Broker delivery receipt.
    pub receipt: PublishReceipt,
    /// Updated durable checkpoint.
    pub checkpoint: CdcCheckpoint,
}

/// High-level CDC pipeline coordinating capture, `bw-gateway` PII scrubbing, broker publishing,
/// and durable SQLite checkpointing.
#[derive(Clone)]
pub struct CdcPipeline {
    store: CdcStore,
    crypto: Arc<CryptoEngine>,
}

impl CdcPipeline {
    /// Opens a persistent [`CdcPipeline`] rooted at `bw_home`, reusing `bw-gateway`'s local keyring.
    ///
    /// # Errors
    /// Returns [`CdcError`] if SQLite or keyring initialization fails.
    pub fn open(bw_home: &Path) -> CdcResult<Self> {
        let store = CdcStore::open(bw_home)?;
        let keys = Arc::new(LocalKeyProvider::load_or_create(bw_home)?);
        let crypto = Arc::new(CryptoEngine::new(keys));
        Ok(Self { store, crypto })
    }

    /// Constructs a [`CdcPipeline`] with an injected [`CryptoEngine`].
    pub fn with_crypto(store: CdcStore, crypto: Arc<CryptoEngine>) -> Self {
        Self { store, crypto }
    }

    /// Returns a reference to the underlying [`CdcStore`].
    pub fn store(&self) -> &CdcStore {
        &self.store
    }

    /// Registers or updates a CDC stream configuration.
    ///
    /// # Errors
    /// Returns [`CdcError`] on validation or persistence failure.
    pub fn register_stream(&self, cfg: &CdcStreamConfig) -> CdcResult<()> {
        self.store.upsert_stream(cfg)
    }

    /// Scrubs `event` with `bw-gateway`, publishes to Valkey/NATS according to the stream's config,
    /// and atomically persists both the scrubbed event and advanced checkpoint.
    ///
    /// # Errors
    /// Returns [`CdcError`] if the stream does not exist, scrubbing fails, or required broker ack fails.
    pub async fn ingest_event(&self, mut event: CdcEvent) -> CdcResult<IngestOutcome> {
        let cfg = self.store.get_stream(&event.stream_id)?;
        if !cfg.include_tables.is_empty()
            && !cfg
                .include_tables
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&event.table_name))
        {
            return Err(CdcError::InvalidConfig(format!(
                "table '{}' is not in stream '{}' include_tables",
                event.table_name, cfg.stream_id
            )));
        }
        scrub_cdc_event(&mut event, &self.crypto, &cfg.scrub)?;
        let receipt = publish_cdc_event(&event, &cfg.brokers).await?;
        let checkpoint = self.store.record_event(&event, &receipt)?;
        Ok(IngestOutcome {
            event,
            receipt,
            checkpoint,
        })
    }

    /// Polls new rows from a local SQLite database's `_bw_cdc_outbox`, scrubs every row through
    /// `bw-gateway`, publishes to Valkey/NATS, and advances the stream checkpoint.
    ///
    /// # Errors
    /// Returns [`CdcError`] on SQLite, scrub, or broker failure.
    pub async fn poll_and_ingest_sqlite(
        &self,
        stream_id: &str,
        db_path: &Path,
        limit: usize,
    ) -> CdcResult<Vec<IngestOutcome>> {
        let cfg = self.store.get_stream(stream_id)?;
        let last_seq = self
            .store
            .get_checkpoint(stream_id)?
            .and_then(|cp| {
                cp.coordinate
                    .strip_prefix("sqlite_seq:")
                    .map(str::to_string)
            })
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        let (events, _max_seq) = poll_sqlite_cdc_outbox(
            db_path,
            stream_id,
            &cfg.instance,
            &cfg.branch,
            last_seq,
            limit,
        )?;
        let mut outcomes = Vec::with_capacity(events.len());
        for ev in events {
            outcomes.push(self.ingest_event(ev).await?);
        }
        Ok(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bw_gateway::ColumnPolicy;
    use rusqlite::Connection;
    use serde_json::json;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn decodes_pg_mysql_and_mongo_replication_frames() {
        let pg = parse_postgres_wal_line(
            "s-pg",
            "app-db",
            "main",
            "0/16B3748",
            "table public.customers: INSERT: id[integer]:42 email[text]:'alice@acme.com' ssn[text]:'123-45-6789'",
        )
        .expect("pg parse");
        assert_eq!(pg.table_name, "customers");
        assert_eq!(pg.operation, CdcOperation::Insert);
        assert_eq!(
            pg.after.as_ref().and_then(|m| m.get("email")),
            Some(&json!("alice@acme.com"))
        );

        let my = parse_mysql_binlog_event(
            "s-my",
            "app-db",
            "main",
            CdcSourceEngine::MysqlBinlog,
            &json!({
                "schema": "billing",
                "table": "invoices",
                "op": "UPDATE_ROWS",
                "gtid": "uuid:1-42",
                "after": {"id": 9, "email": "bob@acme.com"}
            }),
        )
        .expect("mysql parse");
        assert_eq!(my.operation, CdcOperation::Update);
        assert_eq!(my.coordinate, "uuid:1-42");

        let mo = parse_mongo_oplog_entry(
            "s-mo",
            "app-db",
            "main",
            &json!({
                "op": "i",
                "ns": "shop.users",
                "ts": "7389123:1",
                "o": {"_id": "u1", "phone": "555-010-9988"}
            }),
        )
        .expect("mongo parse");
        assert_eq!(mo.schema_name, "shop");
        assert_eq!(mo.table_name, "users");
        assert_eq!(mo.operation, CdcOperation::Insert);
    }

    #[tokio::test]
    async fn live_sqlite_cdc_scrubs_pii_and_publishes_to_mock_valkey_and_nats() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("branch.sqlite");

        // Spin up mock Valkey RESP + mock NATS TCP listeners to prove wire publish with zero PII.
        let valkey_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind valkey");
        let valkey_port = valkey_listener.local_addr().expect("addr").port();
        let valkey_task = tokio::spawn(async move {
            let (mut sock, _) = valkey_listener.accept().await.expect("accept valkey");
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.expect("read valkey");
            sock.write_all(b"$15\r\n1700000000000-0\r\n")
                .await
                .expect("reply valkey");
            String::from_utf8_lossy(&buf[..n]).to_string()
        });

        let nats_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind nats");
        let nats_port = nats_listener.local_addr().expect("addr").port();
        let nats_task = tokio::spawn(async move {
            let (mut sock, _) = nats_listener.accept().await.expect("accept nats");
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.expect("read nats");
            sock.write_all(b"PONG\r\n").await.expect("reply nats");
            String::from_utf8_lossy(&buf[..n]).to_string()
        });

        // Create branch table and install live SQLite CDC triggers.
        {
            let conn = Connection::open(&db_path).expect("open db");
            conn.execute_batch(
                "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, ssn TEXT, secret_notes TEXT);",
            )
            .expect("create table");
        }
        install_sqlite_cdc_triggers(
            &db_path,
            "users",
            &[
                "id".into(),
                "email".into(),
                "ssn".into(),
                "secret_notes".into(),
            ],
        )
        .expect("triggers");
        {
            let conn = Connection::open(&db_path).expect("open db");
            conn.execute(
                "INSERT INTO users (id, email, ssn, secret_notes) VALUES (1, 'alice@acme.com', '123-45-6789', 'top-secret')",
                [],
            )
            .expect("insert");
        }

        let pipeline = CdcPipeline::open(tmp.path()).expect("open pipeline");
        let mut col_policies = HashMap::new();
        col_policies.insert("users.ssn".into(), ColumnPolicy::MaskRead);
        col_policies.insert("users.secret_notes".into(), ColumnPolicy::DenyHidden);
        let cfg = CdcStreamConfig {
            stream_id: "local-users".into(),
            instance: "app-db".into(),
            branch: "main".into(),
            engine: CdcSourceEngine::SqliteWal,
            slot_or_namespace: "users".into(),
            include_tables: vec!["users".into()],
            brokers: CdcBrokerConfig {
                valkey_url: format!("redis://127.0.0.1:{valkey_port}"),
                nats_url: format!("nats://127.0.0.1:{nats_port}"),
                require_broker_ack: true,
                ..CdcBrokerConfig::default()
            },
            scrub: CdcScrubConfig {
                column_policies: col_policies,
                ..CdcScrubConfig::default()
            },
        };
        pipeline.register_stream(&cfg).expect("register stream");

        let outcomes = pipeline
            .poll_and_ingest_sqlite("local-users", &db_path, 50)
            .await
            .expect("poll ingest");
        assert_eq!(outcomes.len(), 1);
        let out = &outcomes[0];
        assert!(out.receipt.delivered_valkey);
        assert!(out.receipt.delivered_nats);
        assert_eq!(out.checkpoint.events_processed, 1);

        let after = out.event.after.as_ref().expect("after");
        assert!(after
            .get("email")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.starts_with("enc_v")));
        assert!(after
            .get("email_bidx")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.starts_with("bidx:")));
        assert_eq!(
            after.get("ssn").and_then(|v| v.as_str()),
            Some("***-**-6789")
        );
        assert!(after.get("secret_notes").is_none());

        let valkey_wire = valkey_task.await.expect("valkey join");
        let nats_wire = nats_task.await.expect("nats join");
        assert!(valkey_wire.contains("XADD"));
        assert!(nats_wire.contains("HPUB bw.cdc.app-db.main.users"));
        assert!(!valkey_wire.contains("alice@acme.com"));
        assert!(!valkey_wire.contains("123-45-6789"));
        assert!(!valkey_wire.contains("top-secret"));
        assert!(!nats_wire.contains("alice@acme.com"));
        assert!(!nats_wire.contains("123-45-6789"));
        assert!(!nats_wire.contains("top-secret"));

        // Re-polling yields 0 duplicate events because checkpoint advanced.
        let second = pipeline
            .poll_and_ingest_sqlite("local-users", &db_path, 50)
            .await
            .expect("second poll");
        assert!(second.is_empty());
    }
}
