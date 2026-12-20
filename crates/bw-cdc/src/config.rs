// SPDX-License-Identifier: Apache-2.0

//! Configuration types for CDC streams, scrubbing rules, and broker targets.

use bw_gateway::ColumnPolicy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Supported CDC source replication protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CdcSourceEngine {
    /// PostgreSQL `wal_level = logical` (`pgoutput` / `test_decoding`).
    PostgresWal,
    /// MySQL `binlog_format = ROW`.
    MysqlBinlog,
    /// MariaDB `binlog_format = ROW` with GTID coordinates.
    MariaDbBinlog,
    /// MongoDB replica-set `local.oplog.rs` change stream.
    MongoOplog,
    /// Local SQLite change-capture trigger table for zero-Docker offline workflows.
    SqliteWal,
}

impl CdcSourceEngine {
    /// Canonical lowercase engine identifier string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PostgresWal => "postgres_wal",
            Self::MysqlBinlog => "mysql_binlog",
            Self::MariaDbBinlog => "mariadb_binlog",
            Self::MongoOplog => "mongo_oplog",
            Self::SqliteWal => "sqlite_wal",
        }
    }

    /// Strict fail-closed parser from persisted string representation.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw {
            "postgres_wal" => Some(Self::PostgresWal),
            "mysql_binlog" => Some(Self::MysqlBinlog),
            "mariadb_binlog" => Some(Self::MariaDbBinlog),
            "mongo_oplog" => Some(Self::MongoOplog),
            "sqlite_wal" => Some(Self::SqliteWal),
            _ => None,
        }
    }
}

/// Target broker configuration for streaming scrubbed CDC events.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdcBrokerConfig {
    /// Optional Valkey 8 RESP endpoint (`redis://127.0.0.1:6379`). Empty disables live Valkey publish.
    #[serde(default)]
    pub valkey_url: String,
    /// Optional NATS JetStream TCP endpoint (`nats://127.0.0.1:4222`). Empty disables live NATS publish.
    #[serde(default)]
    pub nats_url: String,
    /// Valkey `XADD` stream prefix (default `"bw:cdc"`).
    #[serde(default = "default_valkey_prefix")]
    pub valkey_stream_prefix: String,
    /// NATS subject prefix (default `"bw.cdc"`).
    #[serde(default = "default_nats_prefix")]
    pub nats_subject_prefix: String,
    /// Max Valkey stream length cap (`MAXLEN ~ N`) to bound memory usage.
    #[serde(default = "default_max_stream_len")]
    pub max_stream_len: u64,
    /// Network timeout in milliseconds for Valkey/NATS wire calls.
    #[serde(default = "default_timeout_ms")]
    pub wire_timeout_ms: u64,
    /// When `true`, failing to deliver to a configured remote broker aborts ingestion instead of
    /// recording local-only delivery.
    #[serde(default)]
    pub require_broker_ack: bool,
}

fn default_valkey_prefix() -> String {
    "bw:cdc".to_string()
}

fn default_nats_prefix() -> String {
    "bw.cdc".to_string()
}

fn default_max_stream_len() -> u64 {
    10_000
}

fn default_timeout_ms() -> u64 {
    800
}

impl Default for CdcBrokerConfig {
    fn default() -> Self {
        Self {
            valkey_url: String::new(),
            nats_url: String::new(),
            valkey_stream_prefix: default_valkey_prefix(),
            nats_subject_prefix: default_nats_prefix(),
            max_stream_len: default_max_stream_len(),
            wire_timeout_ms: default_timeout_ms(),
            require_broker_ack: false,
        }
    }
}

/// Column scrubbing specification applied to CDC events before publishing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdcScrubConfig {
    /// Explicit per-column policy keyed by `"table.column"` or `"column"` (case-insensitive).
    #[serde(default)]
    pub column_policies: HashMap<String, ColumnPolicy>,
    /// Default policy for auto-detected sensitive column names (`email`, `ssn`, `phone`, `dob`,
    /// `password`, `token`, `secret`, `iban`, `mrn`, `card`).
    #[serde(default = "default_sensitive_policy")]
    pub default_sensitive_policy: ColumnPolicy,
    /// When `true`, also append `<column>_bidx` (`HMAC-SHA256`) alongside encrypted columns so
    /// downstream agents can perform exact-match joins without plaintext.
    #[serde(default = "default_emit_blind_index")]
    pub emit_blind_index: bool,
}

fn default_sensitive_policy() -> ColumnPolicy {
    ColumnPolicy::CiphertextOnly
}

fn default_emit_blind_index() -> bool {
    true
}

impl Default for CdcScrubConfig {
    fn default() -> Self {
        Self {
            column_policies: HashMap::new(),
            default_sensitive_policy: default_sensitive_policy(),
            emit_blind_index: default_emit_blind_index(),
        }
    }
}

/// Registration configuration for a CDC capture stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdcStreamConfig {
    /// Logical stream identifier (unique per instance/branch).
    pub stream_id: String,
    /// Target Backwrite instance name.
    pub instance: String,
    /// Target branch name (e.g., `"main"` or `"feat/auth"`).
    pub branch: String,
    /// Source database protocol.
    pub engine: CdcSourceEngine,
    /// Optional PostgreSQL replication slot name or MySQL server_id / Mongo namespace.
    #[serde(default)]
    pub slot_or_namespace: String,
    /// Optional table allowlist; empty means capture all user tables.
    #[serde(default)]
    pub include_tables: Vec<String>,
    /// Broker delivery configuration.
    #[serde(default)]
    pub brokers: CdcBrokerConfig,
    /// PII scrubbing policy configuration.
    #[serde(default)]
    pub scrub: CdcScrubConfig,
}
