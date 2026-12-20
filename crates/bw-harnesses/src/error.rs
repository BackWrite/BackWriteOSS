// SPDX-License-Identifier: Apache-2.0

//! Typed errors for `bw-harnesses`.

use thiserror::Error;

/// Result alias for `bw-harnesses`.
pub type HarnessResult<T> = std::result::Result<T, HarnessError>;

/// Errors produced by Backwrite test harnesses.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HarnessError {
    /// Invalid request parameter, unsafe path/bucket/key, or disallowed replay target.
    #[error("invalid harness input: {0}")]
    InvalidInput(String),

    /// Requested message, webhook, object, or cassette was not found.
    #[error("harness item not found: {0}")]
    NotFound(String),

    /// SQLite or local persistence failure.
    #[error("harness storage error: {0}")]
    Storage(String),

    /// Network/replay failure (SMTP bind, webhook replay HTTP error, etc.).
    #[error("harness transport error: {0}")]
    Transport(String),

    /// Cryptographic or JWT verification failure.
    #[error("harness crypto error: {0}")]
    Crypto(String),

    /// Underlying I/O error.
    #[error("harness I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<rusqlite::Error> for HarnessError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}
