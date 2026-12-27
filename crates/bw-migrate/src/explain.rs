// SPDX-License-Identifier: Apache-2.0

//! Phase 8.1 — Unified Multi-Engine `EXPLAIN` & Query Cost Analyzer (`bw explain`).
//!
//! Parses structured JSON `EXPLAIN` output from PostgreSQL (`FORMAT JSON`),
//! MySQL (`FORMAT=JSON`), MongoDB (`.explain("executionStats")`), ClickHouse,
//! DuckDB, and BigQuery dry-runs, computes a `0..100` blast-radius score,
//! estimates cloud cost, generates AI rewrite suggestions, and diffs plans
//! across branches to catch regressions pre-merge.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExplainEngine {
    Postgres,
    Mysql,
    Clickhouse,
    Duckdb,
    Mongodb,
    BigQuery,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainAnalysis {
    pub engine: ExplainEngine,
    pub estimated_rows: u64,
    pub total_cost: f64,
    pub bytes_processed: Option<u64>,
    pub blast_radius_score: u8,
    pub flags: Vec<String>,
    pub suggestions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanRegressionDiff {
    pub cost_delta: f64,
    pub cost_ratio: f64,
    pub rows_delta: i64,
    pub new_risk_flags: Vec<String>,
    pub regressed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudCostEstimate {
    pub provider: String,
    pub estimated_usd: f64,
    pub unit_summary: String,
}

/// Analyzes an `EXPLAIN` JSON/text payload from any supported engine.
pub fn analyze_explain(engine: ExplainEngine, raw_plan: &str) -> ExplainAnalysis {
    let mut flags = Vec::new();
    let mut suggestions = Vec::new();
    let mut estimated_rows = 0u64;
    let mut total_cost = 0.0f64;
    let mut bytes_processed: Option<u64> = None;

    if let Ok(json) = serde_json::from_str::<Value>(raw_plan) {
        walk_explain_json(
            &json,
            &mut estimated_rows,
            &mut total_cost,
            &mut bytes_processed,
            &mut flags,
        );
    }

    let upper = raw_plan.to_ascii_uppercase();
    if upper.contains("SEQ SCAN")
        || upper.contains("COLLSCAN")
        || upper.contains("FULL TABLE SCAN")
    {
        push_unique(&mut flags, "full_table_scan");
    }
    if upper.contains("NESTED LOOP") && estimated_rows > 10_000 {
        push_unique(&mut flags, "nested_loop_explosion");
    }
    if upper.contains("CARTESIAN") || upper.contains("CROSS JOIN") {
        push_unique(&mut flags, "cartesian_join");
    }
    if upper.contains("EXTERNAL MERGE") || upper.contains("TEMP DISK") || upper.contains("FILESORT")
    {
        push_unique(&mut flags, "temp_disk_spill");
    }

    for f in &flags {
        match f.as_str() {
            "full_table_scan" => push_unique(
                &mut suggestions,
                "Add a selective composite index on your WHERE/JOIN filter columns to eliminate the full scan.",
            ),
            "nested_loop_explosion" => push_unique(
                &mut suggestions,
                "Ensure join keys are indexed or rewrite correlated subquery as a hash-joinable CTE.",
            ),
            "cartesian_join" => push_unique(
                &mut suggestions,
                "Add an explicit JOIN ON predicate to eliminate Cartesian row multiplication.",
            ),
            "temp_disk_spill" => push_unique(
                &mut suggestions,
                "Add a covering index matching ORDER BY / GROUP BY or use keyset pagination instead of OFFSET.",
            ),
            "low_scan_selectivity" => push_unique(
                &mut suggestions,
                "Documents examined vastly exceed documents returned; tighten index prefix or add a covering compound index.",
            ),
            _ => {}
        }
    }

    let mut score: u32 = 0;
    if flags.iter().any(|f| f == "full_table_scan") {
        score += 35;
    }
    if flags.iter().any(|f| f == "cartesian_join") {
        score += 40;
    }
    if flags.iter().any(|f| f == "nested_loop_explosion") {
        score += 25;
    }
    if flags.iter().any(|f| f == "temp_disk_spill") {
        score += 15;
    }
    if flags.iter().any(|f| f == "low_scan_selectivity") {
        score += 20;
    }
    if estimated_rows > 100_000 {
        score += 20;
    } else if estimated_rows > 10_000 {
        score += 10;
    }
    if total_cost > 10_000.0 {
        score += 15;
    }

    ExplainAnalysis {
        engine,
        estimated_rows,
        total_cost,
        bytes_processed,
        blast_radius_score: score.min(100) as u8,
        flags,
        suggestions,
    }
}

fn walk_explain_json(
    v: &Value,
    rows: &mut u64,
    cost: &mut f64,
    bytes_processed: &mut Option<u64>,
    flags: &mut Vec<String>,
) {
    match v {
        Value::Object(map) => {
            // PostgreSQL / MySQL / MongoDB / DuckDB row & cost fields
            for key in [
                "Plan Rows",
                "Actual Rows",
                "rows_examined_per_scan",
                "rows",
                "totalDocsExamined",
                "estimated_rows",
            ] {
                if let Some(n) = map.get(key).and_then(Value::as_u64) {
                    *rows = (*rows).max(n);
                }
            }
            for key in ["Total Cost", "query_cost", "cost"] {
                if let Some(c) = map.get(key).and_then(Value::as_f64) {
                    *cost = (*cost).max(c);
                } else if let Some(s) = map.get(key).and_then(Value::as_str) {
                    if let Ok(c) = s.parse::<f64>() {
                        *cost = (*cost).max(c);
                    }
                }
            }
            // BigQuery dry-run `statistics.totalBytesProcessed`
            if let Some(b) = map
                .get("totalBytesProcessed")
                .and_then(|v| v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            {
                *bytes_processed = Some(bytes_processed.unwrap_or(0).max(b));
            }
            // PostgreSQL Node Type
            if let Some(node_type) = map.get("Node Type").and_then(Value::as_str) {
                if node_type.eq_ignore_ascii_case("Seq Scan") {
                    push_unique(flags, "full_table_scan");
                } else if node_type.eq_ignore_ascii_case("Nested Loop")
                    && map.get("Join Filter").is_none()
                    && map.get("Index Cond").is_none()
                    && *rows > 1_000
                {
                    push_unique(flags, "nested_loop_explosion");
                }
            }
            // MySQL `FORMAT=JSON` access_type / using_filesort / using_temporary_table
            if map
                .get("access_type")
                .and_then(Value::as_str)
                .is_some_and(|a| a.eq_ignore_ascii_case("ALL"))
            {
                push_unique(flags, "full_table_scan");
            }
            if map.get("using_filesort").and_then(Value::as_bool) == Some(true)
                || map.get("using_temporary_table").and_then(Value::as_bool) == Some(true)
            {
                push_unique(flags, "temp_disk_spill");
            }
            // MongoDB `.explain("executionStats")` COLLSCAN & selectivity ratio
            if map
                .get("stage")
                .and_then(Value::as_str)
                .is_some_and(|s| s.eq_ignore_ascii_case("COLLSCAN"))
            {
                push_unique(flags, "full_table_scan");
            }
            if let (Some(examined), Some(returned)) = (
                map.get("totalDocsExamined").and_then(Value::as_u64),
                map.get("nReturned").and_then(Value::as_u64),
            ) {
                if examined > 1_000 && examined > returned.saturating_mul(20) {
                    push_unique(flags, "low_scan_selectivity");
                }
            }
            for child in map.values() {
                walk_explain_json(child, rows, cost, bytes_processed, flags);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                walk_explain_json(item, rows, cost, bytes_processed, flags);
            }
        }
        _ => {}
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|x| x == item) {
        list.push(item.to_string());
    }
}

/// Side-by-side plan regression diff comparing `main` vs. an agent branch before PR merge.
pub fn diff_explain_plans(
    main_plan: &ExplainAnalysis,
    branch_plan: &ExplainAnalysis,
) -> PlanRegressionDiff {
    let cost_delta = branch_plan.total_cost - main_plan.total_cost;
    let cost_ratio = if main_plan.total_cost > 0.0 {
        branch_plan.total_cost / main_plan.total_cost
    } else if branch_plan.total_cost > 0.0 {
        f64::INFINITY
    } else {
        1.0
    };
    let rows_delta = branch_plan.estimated_rows as i64 - main_plan.estimated_rows as i64;
    let new_risk_flags: Vec<String> = branch_plan
        .flags
        .iter()
        .filter(|f| !main_plan.flags.contains(*f))
        .cloned()
        .collect();
    let regressed = cost_ratio > 1.5
        || !new_risk_flags.is_empty()
        || branch_plan.blast_radius_score > main_plan.blast_radius_score.saturating_add(15);
    PlanRegressionDiff {
        cost_delta,
        cost_ratio,
        rows_delta,
        new_risk_flags,
        regressed,
    }
}

/// Estimates cloud query cost in USD for BigQuery (`bytes_billed`), DynamoDB (`rcu`), or Firestore (`reads`).
pub fn estimate_cloud_query_cost(
    provider: &str,
    bytes_billed: Option<u64>,
    read_units: Option<u64>,
) -> CloudCostEstimate {
    match provider.trim().to_ascii_lowercase().as_str() {
        "bigquery" => {
            let bytes = bytes_billed.unwrap_or(0) as f64;
            let tib = bytes / (1024.0 * 1024.0 * 1024.0 * 1024.0);
            CloudCostEstimate {
                provider: "bigquery".into(),
                estimated_usd: (tib * 6.25 * 10_000.0).round() / 10_000.0,
                unit_summary: format!("{:.4} TiB @ $6.25/TiB", tib),
            }
        }
        "dynamodb" => {
            let rcu = read_units.unwrap_or(0) as f64;
            CloudCostEstimate {
                provider: "dynamodb".into(),
                estimated_usd: ((rcu / 1_000_000.0) * 0.25 * 10_000.0).round() / 10_000.0,
                unit_summary: format!("{rcu} RCU @ $0.25/1M"),
            }
        }
        "firestore" => {
            let reads = read_units.unwrap_or(0) as f64;
            CloudCostEstimate {
                provider: "firestore".into(),
                estimated_usd: ((reads / 100_000.0) * 0.06 * 10_000.0).round() / 10_000.0,
                unit_summary: format!("{reads} doc reads @ $0.06/100K"),
            }
        }
        other => CloudCostEstimate {
            provider: other.to_string(),
            estimated_usd: 0.0,
            unit_summary: "self-hosted / zero cloud metering".into(),
        },
    }
}
