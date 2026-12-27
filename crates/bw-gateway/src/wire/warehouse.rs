// SPDX-License-Identifier: Apache-2.0

//! Tier 2 — Cloud Data Warehouses (**BigQuery** & **Snowflake**) REST / SQL API proxy guards.
//!
//! Enforces mandatory dry-run **bytes-billed cost gates**, dataset/schema/view allowlists,
//! destructive DDL/DML blocking, and recursive outbound JSON row/cell PII/DLP masking.

use crate::auth::GatewayRole;
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Warehouse dialect identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WarehouseKind {
    BigQuery,
    Snowflake,
}

/// Cost & access policy for BigQuery and Snowflake SQL API proxies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarehouseProxyPolicy {
    /// Maximum dry-run bytes billed permitted per query (default: 1 GiB).
    #[serde(default = "default_max_bytes_billed")]
    pub max_bytes_billed: u64,
    /// If non-empty, queries must reference one of these datasets/schemas/views.
    #[serde(default)]
    pub allowed_datasets: Vec<String>,
    /// Datasets/schemas unconditionally denied (e.g. `raw_kyc`, `pii_vault`).
    #[serde(default)]
    pub denied_datasets: Vec<String>,
    /// Require `maximumBytesBilled` (BigQuery) or dry-run estimate check before executing.
    #[serde(default = "default_true")]
    pub require_dry_run_cost_gate: bool,
}

fn default_max_bytes_billed() -> u64 {
    1_073_741_824 // 1 GiB
}
fn default_true() -> bool {
    true
}

impl Default for WarehouseProxyPolicy {
    fn default() -> Self {
        Self {
            max_bytes_billed: default_max_bytes_billed(),
            allowed_datasets: Vec::new(),
            denied_datasets: vec!["raw_kyc".into(), "pii_vault".into()],
            require_dry_run_cost_gate: true,
        }
    }
}

/// Evaluates a BigQuery (`POST /bigquery/v2/projects/{p}/queries`) or Snowflake
/// (`POST /api/v2/statements`) SQL request plus its dry-run `estimated_bytes_billed`.
pub fn guard_warehouse_query(
    kind: WarehouseKind,
    sql: &str,
    estimated_bytes_billed: Option<u64>,
    role: GatewayRole,
    policy: &WarehouseProxyPolicy,
) -> GatewayResult<()> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(GatewayError::PolicyDenied {
            layer: "warehouse",
            reason: "empty warehouse SQL statement".into(),
        });
    }
    let upper = trimmed.to_ascii_uppercase();

    // 1. Block destructive DDL/export/copy operations for non-admin roles
    for blocked in [
        "DROP ",
        "TRUNCATE ",
        "EXPORT DATA",
        "COPY INTO ",
        "PUT FILE://",
        "GET @",
        "CREATE OR REPLACE ",
        "GRANT ",
        "REVOKE ",
    ] {
        if upper.contains(blocked) && role != GatewayRole::Admin {
            return Err(GatewayError::PolicyDenied {
                layer: "warehouse",
                reason: format!(
                    "{kind:?} blocked destructive/exfil operation '{blocked}' for role '{}'",
                    role.as_str()
                ),
            });
        }
    }

    if (upper.starts_with("INSERT ") || upper.starts_with("UPDATE ") || upper.starts_with("DELETE ") || upper.starts_with("MERGE "))
        && matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder)
    {
        return Err(GatewayError::PolicyDenied {
            layer: "warehouse",
            reason: format!("{kind:?} write DML denied for read-only role"),
        });
    }

    // 2. Dataset / schema allowlist & denylist
    for denied in &policy.denied_datasets {
        if upper.contains(&denied.trim().to_ascii_uppercase()) {
            return Err(GatewayError::PolicyDenied {
                layer: "warehouse",
                reason: format!("{kind:?} dataset '{}' is explicitly denied", denied.trim()),
            });
        }
    }
    if !policy.allowed_datasets.is_empty() {
        let ok = policy
            .allowed_datasets
            .iter()
            .any(|ds| upper.contains(&ds.trim().to_ascii_uppercase()));
        if !ok {
            return Err(GatewayError::PolicyDenied {
                layer: "warehouse",
                reason: format!("{kind:?} query does not target an allowlisted dataset/view"),
            });
        }
    }

    // 3. Mandatory dry-run bytes-billed cost gate
    if policy.require_dry_run_cost_gate {
        let Some(bytes) = estimated_bytes_billed else {
            return Err(GatewayError::PolicyDenied {
                layer: "warehouse_cost",
                reason: format!(
                    "{kind:?} dry-run bytes-billed estimate is required before execution"
                ),
            });
        };
        if bytes > policy.max_bytes_billed {
            return Err(GatewayError::PolicyDenied {
                layer: "warehouse_cost",
                reason: format!(
                    "{kind:?} dry-run estimate {bytes} bytes exceeds max_bytes_billed={} bytes",
                    policy.max_bytes_billed
                ),
            });
        }
    }

    Ok(())
}

/// Recursively redacts PII/secrets across BigQuery (`rows[].f[].v`) and Snowflake (`data[][]`)
/// JSON response payloads.
pub fn redact_warehouse_json(value: &mut Value) -> usize {
    let mut hits = 0usize;
    match value {
        Value::String(s) => {
            let scan = redact_content_dlp(s);
            if !scan.findings.is_empty() {
                *s = scan.redacted;
                hits += scan.findings.len();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += redact_warehouse_json(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                hits += redact_warehouse_json(v);
            }
        }
        _ => {}
    }
    hits
}
