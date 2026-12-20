// SPDX-License-Identifier: Apache-2.0

//! Check 2 — PII & Gateway Policy Check (`checks/pii.rs`).
//!
//! Scans newly added or modified columns against `bw-gateway`'s [`GatewayPolicyEngine`]
//! and fails if any sensitive PII/PHI column (`email`, `phone`, `ssn`, `iban`, `mrn`, etc.)
//! lacks `AES-256-GCM`, `blind_index`, masking, or hidden-column protection.

use crate::capture::split_sql_statements;
use crate::diff::is_sensitive_column_name;
use crate::error::GitResult;
use crate::traits::{CheckFinding, CheckReport, CheckStatus, FindingSeverity, ReleaseCheck};
use async_trait::async_trait;
use bw_gateway::auth::GatewayRole;
use bw_gateway::crypto::ColumnPolicy;
use bw_gateway::policy::{GatewayPolicyEngine, PolicyEvaluator};
use chrono::Utc;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

/// Automated Check 2: verifies every newly added/altered PII column has a `bw-gateway`
/// encryption, blind-index, masking, or hidden-column policy rule before promotion.
#[derive(Clone)]
pub struct PiiPolicyCheck {
    /// Active gateway policy engine evaluated for the `branch_dev` / agent role.
    pub policy: Arc<GatewayPolicyEngine>,
    /// Explicit `(table, column)` pairs captured from schema diffing (supplemented by SQL scan).
    pub touched_columns: Vec<(String, String)>,
}

impl std::fmt::Debug for PiiPolicyCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PiiPolicyCheck")
            .field("touched_columns", &self.touched_columns)
            .finish()
    }
}

#[async_trait]
impl ReleaseCheck for PiiPolicyCheck {
    fn name(&self) -> &'static str {
        "pii_policy"
    }

    async fn run(
        &self,
        forward_sql: &str,
        _rollback_sql: &str,
        _base_schema_hash: &str,
    ) -> GitResult<CheckReport> {
        let started = Instant::now();
        let mut columns_to_check: BTreeSet<(String, String)> = self
            .touched_columns
            .iter()
            .map(|(t, c)| (t.to_ascii_lowercase(), c.to_ascii_lowercase()))
            .collect();

        for (tbl, col) in extract_added_columns_from_sql(forward_sql) {
            columns_to_check.insert((tbl.to_ascii_lowercase(), col.to_ascii_lowercase()));
        }

        // Check effective rules for standard coding agents (`BranchDev`).
        let rules = self.policy.resolve_ruleset("agent", GatewayRole::BranchDev);
        let mut findings = Vec::new();

        for (table, col) in columns_to_check {
            if !is_sensitive_column_name(&col) {
                continue;
            }
            let effective = rules.column_policy(Some(&table), &col);
            let is_protected = matches!(
                effective,
                ColumnPolicy::MaskRead
                    | ColumnPolicy::BlindIndexOnly
                    | ColumnPolicy::CiphertextOnly
                    | ColumnPolicy::SyntheticSwap
                    | ColumnPolicy::DenyHidden
            );
            if !is_protected {
                findings.push(CheckFinding {
                    code: "PII_UNMASKED_COLUMN".to_string(),
                    severity: FindingSeverity::Error,
                    target: format!("{table}.{col}"),
                    message: format!(
                        "sensitive PII/PHI column '{table}.{col}' resolves to plaintext ({effective:?}) under bw-gateway policy; add an AES-256-GCM, blind_index, or mask_read rule before promoting"
                    ),
                });
            }
        }

        let status = if findings.is_empty() {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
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

/// Extracts `(table, column)` pairs introduced by `CREATE TABLE` and `ALTER TABLE ... ADD COLUMN`
/// statements in `forward_sql`.
fn extract_added_columns_from_sql(sql: &str) -> Vec<(String, String)> {
    static ADD_COL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CREATE_TBL_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let add_col_re = ADD_COL_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)ALTER\s+TABLE\s+"?([A-Za-z0-9_.]+)"?\s+ADD\s+(?:COLUMN\s+)?"?([A-Za-z0-9_]+)"?"#,
        )
        .ok()
    });
    let create_tbl_re = CREATE_TBL_RE.get_or_init(|| {
        Regex::new(
            r#"(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"?([A-Za-z0-9_.]+)"?\s*\((.*)\)"#,
        )
        .ok()
    });

    let mut out = Vec::new();
    for stmt in split_sql_statements(sql) {
        if let Some(re) = add_col_re {
            for cap in re.captures_iter(&stmt) {
                if let (Some(t), Some(c)) = (cap.get(1), cap.get(2)) {
                    let tbl = t.as_str().rsplit('.').next().unwrap_or(t.as_str());
                    out.push((tbl.to_string(), c.as_str().to_string()));
                }
            }
        }

        if let Some(re) = create_tbl_re {
            if let Some(cap) = re.captures(&stmt) {
                if let (Some(t), Some(body)) = (cap.get(1), cap.get(2)) {
                    let tbl = t.as_str().rsplit('.').next().unwrap_or(t.as_str());
                    for item in split_top_level_commas(body.as_str()) {
                        let first = item
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_matches('"')
                            .trim_matches('`');
                        if first.is_empty()
                            || matches!(
                                first.to_ascii_uppercase().as_str(),
                                "PRIMARY" | "FOREIGN" | "UNIQUE" | "CHECK" | "CONSTRAINT"
                            )
                        {
                            continue;
                        }
                        out.push((tbl.to_string(), first.to_string()));
                    }
                }
            }
        }
    }
    out
}

/// Splits a `CREATE TABLE (...)` body on top-level commas only, ignoring commas inside
/// `NUMERIC(10, 2)`, `CHECK (role IN ('a', 'b'))`, or single-quoted string defaults.
fn split_top_level_commas(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth: usize = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut start = 0usize;
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_single {
            if ch == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if ch == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
        } else {
            match ch {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'(' => depth = depth.saturating_add(1),
                b')' => depth = depth.saturating_sub(1),
                b',' if depth == 0 => {
                    parts.push(&body[start..i]);
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }
    if start < body.len() {
        parts.push(&body[start..]);
    }
    parts
}
