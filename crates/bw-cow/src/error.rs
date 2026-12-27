// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for Copy-on-Write branching, external imports, and
//! production database reconstruction.

use bw_engine::error::EngineError;
use std::path::PathBuf;
use thiserror::Error;

/// Convenience result alias used across `bw-cow`.
pub type CowResult<T> = Result<T, CowError>;

/// Strongly-typed error domain for all `bw-cow` operations.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CowError {
    /// Propagated error from the underlying engine supervisor or catalog.
    #[error(transparent)]
    Engine(#[from] EngineError),

    /// Invalid branch or snapshot name (prevents path traversal and shell meta chars).
    #[error("invalid branch name '{0}': use 1-63 chars from [a-zA-Z0-9/_-] without '..' or leading/trailing '/'")]
    InvalidBranchName(String),

    /// Attempted to mutate or delete a protected (`main` or `frozen`) branch.
    #[error("branch '{0}' is protected or frozen and cannot be modified directly")]
    ProtectedBranch(String),

    /// Another agent currently holds an active multiplayer write lock on this branch.
    #[error("branch '{branch}' is locked by agent '{holder}' until {expires_at} (pass `handoff` or wait for release)")]
    BranchLocked {
        /// Branch name.
        branch: String,
        /// Current lock owner.
        holder: String,
        /// Lease expiration timestamp (RFC 3339).
        expires_at: String,
    },

    /// Configured CoW branch or storage quota was reached.
    #[error("CoW guard quota exceeded: {0}")]
    QuotaExceeded(String),

    /// Action was denied by the CoW Permissions Policy Engine.
    #[error("policy denied ({control}): {reason}")]
    PolicyDenied {
        /// Control slug that blocked the request.
        control: &'static str,
        /// Human-readable reason.
        reason: String,
    },

    /// Action requires human approval under Enterprise policy before execution.
    #[error("human approval required: {0}")]
    ApprovalRequired(String),

    /// Invalid duration or `backwrite.toml` configuration value.
    #[error("invalid CoW configuration: {0}")]
    InvalidConfig(String),

    /// Native cloud database branching provider error (Neon, Supabase, RDS/Aurora, Cloud SQL).
    #[error("cloud branching provider error: {0}")]
    CloudProvider(String),

    /// Branch already exists for this instance.
    #[error("branch '{branch}' already exists on instance '{instance}'")]
    BranchAlreadyExists {
        /// Instance identifier.
        instance: String,
        /// Branch name.
        branch: String,
    },

    /// Requested branch does not exist on this instance.
    #[error("branch '{branch}' does not exist on instance '{instance}'")]
    BranchNotFound {
        /// Instance identifier.
        instance: String,
        /// Branch name.
        branch: String,
    },

    /// Attempted to delete a branch that still has child branches without `--force`.
    #[error("branch '{branch}' has active child branches ({children}); delete children first or pass --force")]
    BranchHasChildren {
        /// Branch name.
        branch: String,
        /// Comma-separated child branch names.
        children: String,
    },

    /// Requested snapshot ID does not exist.
    #[error("snapshot '{snapshot_id}' not found on instance '{instance}'")]
    SnapshotNotFound {
        /// Instance identifier.
        instance: String,
        /// Snapshot identifier.
        snapshot_id: String,
    },

    /// Refused to follow a symlink or path outside the allowed instance boundary.
    #[error("unsafe path '{path}' escapes allowed branch root")]
    UnsafePath {
        /// Offending path.
        path: PathBuf,
    },

    /// Pre-clone quiesce or consistency fence failed.
    #[error("pre-clone quiesce failed for {engine} ({detail})")]
    QuiesceFailed {
        /// Engine identifier.
        engine: &'static str,
        /// Failure details.
        detail: String,
    },

    /// External source database URI failed validation (credentials redacted).
    #[error("invalid source database URI '{redacted_uri}': {reason}")]
    InvalidSourceUri {
        /// Redacted URI safe for logs and user display.
        redacted_uri: String,
        /// Validation failure reason.
        reason: &'static str,
    },

    /// Invalid SQL table identifier or unsafe filter clause in import options.
    #[error("invalid import specification: {0}")]
    InvalidImportSpec(String),

    /// Checksum verification failed during Full Mirror import or reconstruction.
    #[error("checksum verification failed for '{target}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        /// File or logical stream identifier.
        target: String,
        /// Expected SHA-256 hex digest.
        expected: String,
        /// Actual computed SHA-256 hex digest.
        actual: String,
    },

    /// One stage of the 4-stage Prod Reconstruct pipeline failed.
    #[error("prod reconstruct run '{run_id}' failed at stage '{stage}': {detail}")]
    ReconstructFailed {
        /// Reconstruct run identifier.
        run_id: String,
        /// Stage label where the failure occurred.
        stage: &'static str,
        /// Actionable error detail.
        detail: String,
    },

    /// Metadata database (`SQLite`) error.
    #[error("metadata store error ({context}): {source}")]
    Metadata {
        /// Operation description.
        context: String,
        /// Underlying SQLite error.
        #[source]
        source: rusqlite::Error,
    },

    /// Filesystem I/O failure with context.
    #[error("I/O error ({context}): {source}")]
    Io {
        /// Operation description.
        context: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization/deserialization failure.
    #[error("JSON error ({context}): {source}")]
    Json {
        /// Operation description.
        context: String,
        /// Underlying serde error.
        #[source]
        source: serde_json::Error,
    },
}

impl CowError {
    /// Wraps an I/O error with descriptive context.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Wraps a SQLite metadata error with descriptive context.
    pub fn metadata(context: impl Into<String>, source: rusqlite::Error) -> Self {
        Self::Metadata {
            context: context.into(),
            source,
        }
    }

    /// Wraps a JSON error with descriptive context.
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }
}
