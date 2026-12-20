// SPDX-License-Identifier: Apache-2.0

//! Typed errors for `bw-multiplayer`.

use thiserror::Error;

/// Result alias for `bw-multiplayer`.
pub type MultiplayerResult<T> = std::result::Result<T, MultiplayerError>;

/// Errors produced by agent locking, event broadcasting, shared memory, or handoffs.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum MultiplayerError {
    /// Invalid request parameter or identifier.
    #[error("invalid multiplayer configuration: {0}")]
    InvalidInput(String),

    /// Exclusive branch or table lock conflict with another agent.
    #[error("lock conflict on '{resource}': held by '{holder}' until {expires_at}")]
    LockConflict {
        /// Contended branch or `branch::table` resource.
        resource: String,
        /// Current lock holder agent ID.
        holder: String,
        /// RFC 3339 lease expiration timestamp.
        expires_at: String,
    },

    /// Requested lock, note, or handoff target not found.
    #[error("multiplayer resource not found: {0}")]
    NotFound(String),

    /// PII encryption or scrubbing failed.
    #[error("multiplayer crypto error: {0}")]
    Crypto(String),

    /// Durable SQLite store error.
    #[error("multiplayer store error: {0}")]
    Store(String),

    /// Underlying I/O error.
    #[error("multiplayer I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for MultiplayerError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.to_string())
    }
}

impl From<bw_gateway::GatewayError> for MultiplayerError {
    fn from(err: bw_gateway::GatewayError) -> Self {
        Self::Crypto(err.to_string())
    }
}
