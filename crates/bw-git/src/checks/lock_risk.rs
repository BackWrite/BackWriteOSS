// SPDX-License-Identifier: Apache-2.0

//! Check 1 — Lock-Risk Analyzer (`checks/lock_risk.rs`).
//!
//! Scans forward DDL statements for operations that acquire `ACCESS EXCLUSIVE` locks,
//! force full-table rewrites, build indexes without `CONCURRENTLY`, or add blocking
//! foreign keys without `NOT VALID`.

use crate::capture::split_sql_statements;
use crate::error::GitResult;
use crate::traits::{CheckFinding, CheckReport, CheckStatus, FindingSeverity, ReleaseCheck};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use chrono::Utc;
use std::time::Instant;

/// Automated Check 1: static DDL lock-risk and table-rewrite analyzer.
#[derive(Debug, Clone)]
pub struct LockRiskCheck {
    /// Target database engine family (affects `CONCURRENTLY` / `NOT VALID` rules).
    pub engine: EngineKind,
    /// When `true`, non-concurrent `CREATE INDEX` on PostgreSQL fails the check (otherwise warning).
    pub strict_concurrent_index: bool,
}

impl Default for LockRiskCheck {
    fn default() -> Self {
        Self {
            engine: EngineKind::Postgres,
            strict_concurrent_index: true,
        }
    }
}

#[async_trait]
impl ReleaseCheck for LockRiskCheck {
    fn name(&self) -> &'static str {
        "lock_risk"
    }

    async fn run(
        &self,
        forward_sql: &str,
        _rollback_sql: &str,
        _base_schema_hash: &str,
    ) -> GitResult<CheckReport> {
        let started = Instant::now();
        let mut findings = Vec::new();

        for stmt in split_sql_statements(forward_sql) {
            let norm = stmt
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_uppercase();
            let excerpt: String = stmt.chars().take(96).collect();

            // 1. Explicit full-table lock / rewrite statements (`LOCK TABLE`, `VACUUM FULL`, `CLUSTER`).
            if norm.starts_with("LOCK TABLE ")
                || norm.starts_with("VACUUM FULL")
                || norm.starts_with("CLUSTER ")
            {
                findings.push(CheckFinding {
                    code: "LOCK_ACCESS_EXCLUSIVE".to_string(),
                    severity: FindingSeverity::Error,
                    target: excerpt.clone(),
                    message:
                        "statement acquires an ACCESS EXCLUSIVE lock blocking all reads and writes"
                            .to_string(),
                });
            }

            // 2. `ALTER TABLE ... ALTER COLUMN ... TYPE` (table rewrite under ACCESS EXCLUSIVE lock).
            if norm.starts_with("ALTER TABLE ")
                && norm.contains("ALTER COLUMN ")
                && norm.contains(" TYPE ")
            {
                findings.push(CheckFinding {
                    code: "LOCK_TABLE_REWRITE_ALTER_TYPE".to_string(),
                    severity: FindingSeverity::Error,
                    target: excerpt.clone(),
                    message: "ALTER COLUMN TYPE acquires ACCESS EXCLUSIVE lock and may rewrite the entire table; use expand-and-contract (add new column, backfill, swap)".to_string(),
                });
            }

            // 3. `ALTER TABLE ... ADD COLUMN ... NOT NULL` without a `DEFAULT`.
            if norm.starts_with("ALTER TABLE ")
                && norm.contains("ADD COLUMN ")
                && norm.contains("NOT NULL")
                && !norm.contains("DEFAULT")
            {
                findings.push(CheckFinding {
                    code: "LOCK_ADD_NOT_NULL_NO_DEFAULT".to_string(),
                    severity: FindingSeverity::Error,
                    target: excerpt.clone(),
                    message: "ADD COLUMN ... NOT NULL without a safe DEFAULT fails on non-empty tables or forces a full validation scan under ACCESS EXCLUSIVE lock".to_string(),
                });
            }

            // 4. Non-concurrent `CREATE [UNIQUE] INDEX` on PostgreSQL.
            if matches!(self.engine, EngineKind::Postgres)
                && (norm.starts_with("CREATE INDEX ") || norm.starts_with("CREATE UNIQUE INDEX "))
                && !norm.contains("CONCURRENTLY")
            {
                findings.push(CheckFinding {
                    code: "LOCK_NON_CONCURRENT_INDEX".to_string(),
                    severity: if self.strict_concurrent_index {
                        FindingSeverity::Error
                    } else {
                        FindingSeverity::Warning
                    },
                    target: excerpt.clone(),
                    message: "CREATE INDEX without CONCURRENTLY blocks writes for the entire index build; use CREATE INDEX CONCURRENTLY".to_string(),
                });
            }

            // 5. Blocking `ALTER TABLE ... ADD CONSTRAINT ... FOREIGN KEY` without `NOT VALID`.
            if matches!(self.engine, EngineKind::Postgres)
                && norm.starts_with("ALTER TABLE ")
                && norm.contains("FOREIGN KEY")
                && !norm.contains("NOT VALID")
            {
                findings.push(CheckFinding {
                    code: "LOCK_BLOCKING_FOREIGN_KEY".to_string(),
                    severity: FindingSeverity::Error,
                    target: excerpt.clone(),
                    message: "ADD CONSTRAINT ... FOREIGN KEY without NOT VALID takes a SHARE ROW EXCLUSIVE lock across both tables; add with NOT VALID then run VALIDATE CONSTRAINT".to_string(),
                });
            }

            // 6. Non-concurrent `DROP INDEX` on PostgreSQL acquires ACCESS EXCLUSIVE lock.
            if matches!(self.engine, EngineKind::Postgres)
                && norm.starts_with("DROP INDEX ")
                && !norm.contains("CONCURRENTLY")
            {
                findings.push(CheckFinding {
                    code: "LOCK_NON_CONCURRENT_DROP_INDEX".to_string(),
                    severity: if self.strict_concurrent_index {
                        FindingSeverity::Error
                    } else {
                        FindingSeverity::Warning
                    },
                    target: excerpt.clone(),
                    message: "DROP INDEX without CONCURRENTLY acquires an ACCESS EXCLUSIVE lock; use DROP INDEX CONCURRENTLY".to_string(),
                });
            }

            // 7. Blocking `ALTER TABLE ... ADD CONSTRAINT ... CHECK (...)` without `NOT VALID`.
            if matches!(self.engine, EngineKind::Postgres)
                && norm.starts_with("ALTER TABLE ")
                && norm.contains("ADD CONSTRAINT ")
                && norm.contains(" CHECK")
                && !norm.contains("NOT VALID")
            {
                findings.push(CheckFinding {
                    code: "LOCK_BLOCKING_CHECK_CONSTRAINT".to_string(),
                    severity: FindingSeverity::Error,
                    target: excerpt.clone(),
                    message: "ADD CONSTRAINT ... CHECK without NOT VALID scans the full table under ACCESS EXCLUSIVE lock; add NOT VALID then run VALIDATE CONSTRAINT".to_string(),
                });
            }

            // 8. Breaking table/column renames during zero-downtime rolling deploys.
            if norm.starts_with("ALTER TABLE ")
                && (norm.contains(" RENAME COLUMN ") || norm.contains(" RENAME TO "))
            {
                findings.push(CheckFinding {
                    code: "LOCK_BREAKING_RENAME".to_string(),
                    severity: FindingSeverity::Warning,
                    target: excerpt.clone(),
                    message: "RENAME TABLE/COLUMN breaks in-flight application queries during rolling deploys; prefer expand-and-contract".to_string(),
                });
            }
        }

        let status = if findings
            .iter()
            .any(|f| f.severity == FindingSeverity::Error)
        {
            CheckStatus::Failed
        } else if findings
            .iter()
            .any(|f| f.severity == FindingSeverity::Warning)
        {
            CheckStatus::Warning
        } else {
            CheckStatus::Passed
        };

        Ok(CheckReport {
            check_name: self.name().to_string(),
            status,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(0),
            findings,
            completed_at: Utc::now(),
        })
    }
}
