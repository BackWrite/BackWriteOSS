// SPDX-License-Identifier: Apache-2.0

//! Automated 4-check database CI pipeline for release verification:
//! 1. [`lock_risk`]: `ACCESS EXCLUSIVE` locks, table rewrites, non-concurrent index builds,
//!    and blocking foreign-key additions.
//! 2. [`pii`]: Cross-checks newly added/modified columns against `bw-gateway` PII policies.
//! 3. [`dry_run`]: Ephemeral `bw-cow` clone -> apply `forward_sql` -> apply `rollback_sql` ->
//!    assert exact pre-release `schema_hash` -> destroy clone cleanly.
//! 4. [`shadow`]: Replays recorded production query shapes against a migrated `bw-cow` clone
//!    to catch broken queries and `EXPLAIN` plan regressions.

pub mod dry_run;
pub mod lock_risk;
pub mod pii;
pub mod shadow;

pub use dry_run::DryRunRollbackCheck;
pub use lock_risk::LockRiskCheck;
pub use pii::PiiPolicyCheck;
pub use shadow::{ShadowQueryCheck, ShadowQueryShape};

use crate::error::GitResult;
use crate::release::{ReleaseRecord, ReleaseStore};
use crate::traits::{CheckReport, ReleaseCheck};

/// Runs an ordered set of [`ReleaseCheck`] implementations against a release proposal,
/// emitting live progress telemetry and committing the final check reports atomically.
pub async fn run_release_checks(
    releases: &ReleaseStore,
    release_id: &str,
    forward_sql: &str,
    rollback_sql: &str,
    base_schema_hash: &str,
    checks: &[Box<dyn ReleaseCheck>],
) -> GitResult<ReleaseRecord> {
    releases.mark_checks_running(release_id)?;
    let mut reports: Vec<CheckReport> = Vec::with_capacity(checks.len());
    for check in checks {
        releases.emit_live_progress(
            release_id,
            "release.check_running",
            &format!("running check '{}'", check.name()),
        );
        let report = check
            .run(forward_sql, rollback_sql, base_schema_hash)
            .await?;
        releases.emit_live_progress(
            release_id,
            "release.check_completed",
            &format!(
                "check '{}' finished: {:?}",
                report.check_name, report.status
            ),
        );
        reports.push(report);
    }
    releases.record_check_results(release_id, &reports)
}
