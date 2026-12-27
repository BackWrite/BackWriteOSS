// SPDX-License-Identifier: Apache-2.0

//! Unified Policy Evaluation Output (`ControlDecision`) produced from a [`ScanReport`].

use crate::auth::GatewayRole;
use crate::control::pointers::DataPointer;
use crate::control::scanners::ScanReport;
use serde::{Deserialize, Serialize};

/// Deterministic evaluation outcome emitted by the Universal Command Control Engine.
#[must_use = "ControlDecision must be enforced; never ignore Block, Rewrite, MaskStream, or RequireHitl"]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlDecision {
    /// Forward cleanly to upstream or read replica.
    Allow,
    /// Forward after applying mandatory rewrites (`LIMIT`, `statement_timeout`, `WHERE tenant_id`).
    Rewrite { reason: String },
    /// Execute and redact matched pointers/patterns on the outbound stream.
    MaskStream { pointers: Vec<DataPointer> },
    /// Pause execution, run shadow-branch dry-run diff, and dispatch HITL approval.
    RequireHitl { reason: String },
    /// Allow in Observe/Shadow mode while emitting structured risk telemetry.
    ObserveOnly { reason: String },
    /// Reject immediately with a typed rule ID and stack-trace-free safe error.
    Block {
        rule_id: &'static str,
        safe_error: String,
    },
}

impl ControlDecision {
    /// Native PostgreSQL SQLSTATE error code for denials (`42501` = insufficient_privilege,
    /// `57014` = query_canceled for DoS/cost traps) so ORMs fail fast without retry loops.
    pub fn pg_sqlstate(&self) -> &'static str {
        match self {
            Self::Block { rule_id, .. } if rule_id.contains("dos") || rule_id.contains("cost") => {
                "57014"
            }
            _ => "42501",
        }
    }

    /// Native MySQL/MariaDB error number (`1142` = ER_TABLEACCESS_DENIED_ERROR).
    pub const fn mysql_errno(&self) -> u16 {
        1142
    }

    /// Native MongoDB error code (`13` = Unauthorized).
    pub const fn mongo_code(&self) -> i32 {
        13
    }

    /// Native Valkey/Redis RESP error prefix (`NOPERM`).
    pub const fn resp_err_prefix(&self) -> &'static str {
        "NOPERM"
    }
}

/// Evaluates a [`ScanReport`] for `role`, returning a deterministic [`ControlDecision`].
pub fn evaluate_scan(report: &ScanReport, role: GatewayRole) -> ControlDecision {
    if role != GatewayRole::Admin {
        if let Some(hit) = report.hits.first() {
            return ControlDecision::Block {
                rule_id: hit.rule_id,
                safe_error: hit.detail.clone(),
            };
        }
        for op in &report.ops {
            if op.is_blocked_for_non_admin() {
                return ControlDecision::Block {
                    rule_id: op.rule_id(),
                    safe_error: format!(
                        "operation '{op:?}' on '{}' is blocked by Backwrite policy",
                        report.primary_command
                    ),
                };
            }
        }
    }
    ControlDecision::Allow
}
