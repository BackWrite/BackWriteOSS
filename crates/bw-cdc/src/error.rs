// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for `bw-cdc`.

use thiserror::Error;

/// Result alias used across `bw-cdc`.
pub type CdcResult<T> = std::result::Result<T, CdcError>;

/// Errors produced by logical-replication capture, PII scrubbing, publishing, or checkpointing.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CdcError {
    /// Invalid stream configuration, subject name, or source URI.
    #[error("invalid CDC configuration: {0}")]
    InvalidConfig(String),

    /// Failed to parse a PostgreSQL WAL, MySQL/MariaDB binlog, MongoDB oplog, or SQLite change frame.
    #[error("CDC protocol decode failed ({engine}): {reason}")]
    Decode {
        /// Source engine family (`postgres`, `mysql`, `mariadb`, `mongodb`, `sqlite`).
        engine: String,
        /// Human-readable decode failure reason.
        reason: String,
    },

    /// PII scrubbing or encryption via `bw-gateway` failed (fail-closed — raw PII is never published).
    #[error("CDC PII scrub failed: {0}")]
    Scrub(String),

    /// Stream or checkpoint not found.
    #[error("CDC resource not found: {0}")]
    NotFound(String),

    /// Valkey or NATS broker transport error.
    #[error("CDC broker publish error ({broker}): {reason}")]
    Publish {
        /// Broker identifier (`valkey` or `nats`).
        broker: String,
        /// Transport error detail.
        reason: String,
    },

    /// Durable SQLite store error.
    #[error("CDC store error: {0}")]
    Store(String),

    /// Underlying I/O error.
    #[error("CDC I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<bw_gateway::GatewayError> for CdcError {
    fn from(err: bw_gateway::GatewayError) -> Self {
        Self::Scrub(err.to_string())
    }
}

impl From<rusqlite::Error> for CdcError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.to_string())
    }
}
