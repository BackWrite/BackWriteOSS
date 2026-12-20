// SPDX-License-Identifier: Apache-2.0

//! Configuration structures for `[changes]` and `[releases]` in `backwrite.toml`.

use crate::error::{GitError, GitResult};
use serde::{Deserialize, Serialize};

/// Settings controlling database change capture and changeset creation (`[changes]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangesConfig {
    /// Require every saved changeset to carry non-empty `rollback_sql` (default `true`).
    #[serde(default = "default_true")]
    pub require_rollback_sql: bool,
    /// Permit irreversible DDL (`DROP TABLE`, `DROP COLUMN`, narrowing type changes)
    /// without an explicit `--allow-irreversible` flag (default `false`).
    #[serde(default)]
    pub allow_irreversible_ddl: bool,
    /// Explicit allowlist of small lookup/reference tables permitted for row-level capture
    /// (e.g., `["plans", "roles", "feature_flags"]`; default empty = DDL only).
    #[serde(default)]
    pub seed_table_allowlist: Vec<String>,
    /// Maximum rows allowed when capturing a seed table diff (default `1000`).
    #[serde(default = "default_max_seed_rows")]
    pub max_seed_rows: usize,
}

impl Default for ChangesConfig {
    fn default() -> Self {
        Self {
            require_rollback_sql: true,
            allow_irreversible_ddl: false,
            seed_table_allowlist: Vec::new(),
            max_seed_rows: default_max_seed_rows(),
        }
    }
}

/// Settings controlling automated DB CI checks and real-time promotion (`[releases]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleasesConfig {
    /// Lock timeout injected into target promotion sessions in milliseconds (default `3000`).
    #[serde(default = "default_lock_timeout_ms")]
    pub lock_timeout_ms: u64,
    /// Statement timeout injected into target promotion sessions in milliseconds (default `30000`).
    #[serde(default = "default_statement_timeout_ms")]
    pub statement_timeout_ms: u64,
    /// Run Check 4 (shadow query regression replay) during release verification (default `true`).
    #[serde(default = "default_true")]
    pub run_shadow_check: bool,
}

impl Default for ReleasesConfig {
    fn default() -> Self {
        Self {
            lock_timeout_ms: default_lock_timeout_ms(),
            statement_timeout_ms: default_statement_timeout_ms(),
            run_shadow_check: true,
        }
    }
}

/// Combined configuration root for the database change and release engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChangeEngineConfig {
    /// Capture & changeset rules (`[changes]`).
    #[serde(default)]
    pub changes: ChangesConfig,
    /// Check & promotion settings (`[releases]`).
    #[serde(default)]
    pub releases: ReleasesConfig,
}

impl ChangeEngineConfig {
    /// Validates configuration invariants, failing closed on unsafe timeout or row bounds.
    ///
    /// # Errors
    /// Returns [`GitError::InvalidConfig`] on out-of-range settings.
    pub fn validate(&self) -> GitResult<()> {
        if self.changes.max_seed_rows == 0 || self.changes.max_seed_rows > 50_000 {
            return Err(GitError::InvalidConfig(
                "changes.max_seed_rows must be within 1..=50000".to_string(),
            ));
        }
        if self.releases.lock_timeout_ms < 100 || self.releases.lock_timeout_ms > 120_000 {
            return Err(GitError::InvalidConfig(
                "releases.lock_timeout_ms must be within 100..=120000".to_string(),
            ));
        }
        if self.releases.statement_timeout_ms < self.releases.lock_timeout_ms
            || self.releases.statement_timeout_ms > 600_000
        {
            return Err(GitError::InvalidConfig(
                "releases.statement_timeout_ms must be >= lock_timeout_ms and <= 600000"
                    .to_string(),
            ));
        }
        Ok(())
    }
}

const fn default_true() -> bool {
    true
}

const fn default_max_seed_rows() -> usize {
    1_000
}

const fn default_lock_timeout_ms() -> u64 {
    3_000
}

const fn default_statement_timeout_ms() -> u64 {
    30_000
}
