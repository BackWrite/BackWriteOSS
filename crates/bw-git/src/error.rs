// SPDX-License-Identifier: Apache-2.0

//! Typed error hierarchy for `bw-git` mapped cleanly to structured CLI exit codes.

use thiserror::Error;

/// Result alias for `bw-git` operations.
pub type GitResult<T> = std::result::Result<T, GitError>;

/// Structured errors returned by the Backwrite database change and release engine.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum GitError {
    /// Invalid configuration or input parameter.
    #[error("invalid change-engine configuration: {0}")]
    InvalidConfig(String),

    /// Schema introspection failed on a local or remote database.
    #[error("schema introspection failed ({context}): {detail}")]
    Introspection {
        /// Operation or database context.
        context: String,
        /// Underlying error detail.
        detail: String,
    },

    /// Irreversible DDL detected without `--allow-irreversible` or custom `rollback_sql`.
    #[error(
        "irreversible DDL detected ({operations}): supply custom --rollback-sql or pass --allow-irreversible explicitly"
    )]
    IrreversibleDdl {
        /// Comma-separated list of irreversible operations.
        operations: String,
    },

    /// Attempted to capture row data from a table not on the seed allowlist or containing PII.
    #[error("seed table capture blocked for '{table}': {reason}")]
    SeedTableBlocked {
        /// Offending table name.
        table: String,
        /// Reason the table was rejected.
        reason: String,
    },

    /// Branch schema changed after pending changes were captured.
    #[error(
        "schema drift detected on branch '{branch}': captured hash '{captured_hash}' != live hash '{live_hash}'; re-capture changes before saving"
    )]
    CaptureDrift {
        /// Branch name or identifier.
        branch: String,
        /// Schema hash recorded at capture time.
        captured_hash: String,
        /// Current live branch schema hash.
        live_hash: String,
    },

    /// Target database drifted out-of-band before promotion.
    #[error(
        "target database '{target}' drifted out-of-band: expected base hash '{expected_hash}', live target hash '{actual_hash}'"
    )]
    TargetSchemaDrift {
        /// Target identifier.
        target: String,
        /// Expected pre-promotion schema hash.
        expected_hash: String,
        /// Actual live target schema hash.
        actual_hash: String,
    },

    /// Missing rollback SQL while `changes.require_rollback_sql = true`.
    #[error("rollback SQL is required before saving changeset on branch '{branch}'")]
    MissingRollbackSql {
        /// Branch name.
        branch: String,
    },

    /// No pending changes exist to save into a changeset.
    #[error(
        "no pending changes captured on branch '{branch}'; run `backwrite change capture` first"
    )]
    NothingCaptured {
        /// Branch name.
        branch: String,
    },

    /// Requested changeset, tag, or release does not exist.
    #[error("{kind} '{id}' not found")]
    NotFound {
        /// Object category (`changeset`, `tag`, `release`, `pending_change`).
        kind: &'static str,
        /// Requested identifier.
        id: String,
    },

    /// Ambiguous changeset ID prefix matched multiple records.
    #[error(
        "changeset prefix '{prefix}' is ambiguous ({matches} matches); provide more hex characters"
    )]
    AmbiguousPrefix {
        /// Caller-supplied prefix.
        prefix: String,
        /// Number of matching rows.
        matches: usize,
    },

    /// SQL statement failed validation or AST safety parsing.
    #[error("invalid SQL ({context}): {detail}")]
    InvalidSql {
        /// Validation context.
        context: String,
        /// Parser or validation error.
        detail: String,
    },

    /// Illegal state transition or policy conflict on a release or workflow.
    #[error("release state conflict ({action}): {reason}")]
    StateConflict {
        /// Attempted action.
        action: String,
        /// Reason the transition was denied.
        reason: String,
    },

    /// SQLite metadata or state persistence failure.
    #[error("storage error ({context}): {source}")]
    Storage {
        /// Failing storage operation.
        context: String,
        /// Underlying SQLite error.
        #[source]
        source: rusqlite::Error,
    },

    /// Serialization or deserialization failure.
    #[error("serialization error ({context}): {source}")]
    Serialization {
        /// Failing serialization context.
        context: String,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },

    /// Filesystem I/O error.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Failing I/O context.
        context: String,
        /// Underlying OS error.
        #[source]
        source: std::io::Error,
    },
}

impl GitError {
    /// Wraps a `rusqlite::Error` with operation context.
    pub fn storage(context: impl Into<String>, source: rusqlite::Error) -> Self {
        Self::Storage {
            context: context.into(),
            source,
        }
    }

    /// Wraps a `serde_json::Error` with operation context.
    pub fn serialization(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Serialization {
            context: context.into(),
            source,
        }
    }

    /// Wraps a `std::io::Error` with operation context.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Maps this error to a deterministic CLI exit code.
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::InvalidConfig(_) | Self::InvalidSql { .. } | Self::AmbiguousPrefix { .. } => 2,
            Self::NotFound { .. } | Self::NothingCaptured { .. } => 3,
            Self::IrreversibleDdl { .. }
            | Self::SeedTableBlocked { .. }
            | Self::MissingRollbackSql { .. } => 4,
            Self::CaptureDrift { .. }
            | Self::TargetSchemaDrift { .. }
            | Self::StateConflict { .. } => 5,
            Self::Introspection { .. }
            | Self::Storage { .. }
            | Self::Serialization { .. }
            | Self::Io { .. } => 6,
        }
    }
}
