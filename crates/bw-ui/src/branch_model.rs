// SPDX-License-Identifier: Apache-2.0
//! Engine-neutral branch presentation. Missing measurements remain unknown.
use chrono::{DateTime, Utc};
use serde_json::Value;
use std::collections::BTreeSet;

pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}
pub fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}
/// Only data-generating scopes send a row limit; reject invalid input rather than clamp it.
pub fn scope_row_limit(scope: &str, raw: &str) -> Result<Option<u64>, &'static str> {
    if !matches!(scope, "subset" | "synthetic-seed") {
        return Ok(None);
    }
    let raw = raw.trim();
    let limit = if raw.is_empty() {
        1000
    } else {
        raw.parse::<u64>()
            .map_err(|_| "Row count must be a whole number of at least 1")?
    };
    if limit == 0 {
        return Err("Row count must be at least 1");
    }
    if scope == "synthetic-seed" && limit > 1000 {
        return Err("Synthetic row count must be between 1 and 1000");
    }
    Ok(Some(limit))
}

pub fn date(v: &Value, key: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(text(v, key))
        .ok()
        .map(|x| x.timestamp())
}
pub fn ttl_seconds(v: &Value, now: i64) -> Option<i64> {
    let minutes = v.get("ttl_minutes")?.as_u64()?;
    if minutes == 0 || flag(v, "pinned") {
        return None;
    }
    Some(
        date(v, "created_at")?
            .saturating_add(i64::try_from(minutes).ok()?.saturating_mul(60))
            .saturating_sub(now),
    )
}
pub fn ttl_label(v: &Value, now: i64) -> String {
    if flag(v, "pinned") {
        return "Pinned".into();
    }
    match ttl_seconds(v, now) {
        Some(seconds) if seconds <= 0 => "Expired".into(),
        Some(seconds) => format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60),
        None if v.get("ttl_minutes").and_then(Value::as_u64) == Some(0) => "No expiry".into(),
        None => "Not reported".into(),
    }
}
pub fn bytes(n: u64) -> String {
    if n < 1024 {
        format!("{n} B")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else if n < 1024 * 1024 * 1024 {
        format!("{:.1} MB", n as f64 / 1048576.0)
    } else {
        format!("{:.2} GB", n as f64 / 1073741824.0)
    }
}
pub fn engine_label(engine: &str) -> &str {
    match engine {
        "postgres" => "PostgreSQL",
        "mysql" => "MySQL",
        "mariadb" => "MariaDB",
        "sqlite" => "SQLite",
        "duckdb" => "DuckDB",
        "valkey" => "Valkey",
        "mongodb" => "MongoDB",
        "clickhouse" => "ClickHouse",
        _ => engine,
    }
}
pub fn sql_engine(engine: &str) -> bool {
    matches!(
        engine,
        "postgres" | "mysql" | "mariadb" | "sqlite" | "duckdb" | "clickhouse"
    )
}
pub fn active_lock<'a>(branch: &'a Value, locks: &'a [Value], now: i64) -> Option<&'a Value> {
    let valid = |l: &&Value| {
        text(l, "branch") == text(branch, "name")
            && text(l, "instance") == text(branch, "instance")
            && date(l, "expires_at").is_some_and(|t| t > now)
    };
    locks.iter().find(valid).or_else(|| {
        branch
            .get("branch_lock")
            .filter(|l| !l.is_null() && date(l, "expires_at").is_some_and(|t| t > now))
    })
}
pub fn author(branch: &Value, locks: &[Value], now: i64) -> String {
    // A live lock identifies its current operator, never the historical author.
    let id = active_lock(branch, locks, now)
        .map(|l| text(l, "agent_id"))
        .unwrap_or(text(branch, "author"));
    let lower = id.to_lowercase();
    if lower.contains("claude") {
        "Claude Code".into()
    } else if lower.contains("codex") {
        "Codex".into()
    } else if lower.contains("cursor") {
        "Cursor".into()
    } else if lower == "ci" || lower.starts_with("ci/") {
        "CI".into()
    } else if lower == "human" {
        "Human".into()
    } else if id.is_empty() {
        "Unattributed".into()
    } else {
        id.into()
    }
}
#[derive(Default)]
pub struct Filters<'a> {
    pub search: &'a str,
    pub status: &'a str,
    pub author: &'a str,
    pub sort: &'a str,
}
pub fn filtered(branches: &[Value], locks: &[Value], f: &Filters<'_>, now: i64) -> Vec<Value> {
    let needle = f.search.trim().to_lowercase();
    let mut result: Vec<Value> = branches
        .iter()
        .filter(|b| {
            let operator = author(b, locks, now);
            let hay = [
                text(b, "name"),
                text(b, "parent_branch"),
                text(b, "parent_lsn"),
                text(b, "parent_gtid"),
                text(b, "base_snapshot_id"),
                text(b, "engine"),
                text(b, "instance"),
                active_lock(b, locks, now)
                    .map(|l| text(l, "agent_id"))
                    .unwrap_or(""),
            ]
            .join(" ")
                + &b.get("port").map(Value::to_string).unwrap_or_default();
            let status = match f.status {
                "" | "all" => true,
                "locked" => active_lock(b, locks, now).is_some(),
                "expiring" => ttl_seconds(b, now).is_some_and(|t| t <= 86400),
                "conflicted" => flag(b, "conflicted"),
                s => text(b, "state").eq_ignore_ascii_case(s),
            };
            hay.to_lowercase().contains(&needle)
                && status
                && (f.author.is_empty()
                    || f.author == "all"
                    || operator.eq_ignore_ascii_case(f.author))
        })
        .cloned()
        .collect();
    result.sort_by(|a, b| {
        let ord = match f.sort {
            "delta" => b
                .get("cow_delta_bytes")
                .and_then(Value::as_u64)
                .cmp(&a.get("cow_delta_bytes").and_then(Value::as_u64)),
            "ttl" => ttl_seconds(a, now)
                .unwrap_or(i64::MAX)
                .cmp(&ttl_seconds(b, now).unwrap_or(i64::MAX)),
            _ => date(b, "last_active_at").cmp(&date(a, "last_active_at")),
        };
        ord.then_with(|| text(a, "name").cmp(text(b, "name")))
    });
    result
}
/// Follows actual parent links; a filter never reparents descendants to main.
pub fn depth(branch: &Value, branches: &[Value]) -> (usize, bool) {
    let mut seen = BTreeSet::new();
    let mut current = branch;
    let mut depth = 0;
    while !text(current, "parent_branch").is_empty() {
        if !seen.insert(text(current, "name")) {
            return (depth, true);
        }
        let Some(parent) = branches.iter().find(|b| {
            text(b, "instance") == text(current, "instance")
                && text(b, "name") == text(current, "parent_branch")
        }) else {
            break;
        };
        depth += 1;
        current = parent;
    }
    (depth, false)
}
pub fn masked_uri(uri: &str) -> String {
    // Query parameters may also contain secrets; never copy them from the masked view.
    let safe = uri.split(['?', '#']).next().unwrap_or("");
    if let Some((scheme, rest)) = safe.split_once("://") {
        if let Some((_, address)) = rest.rsplit_once('@') {
            return format!("{scheme}://••••@{address}");
        }
    }
    safe.to_string()
}

/// Default target engine for a production import provider.
pub fn import_provider_target(provider: &str) -> Option<&'static str> {
    match provider {
        "neon" | "supabase" | "postgres" => Some("postgres"),
        "mysql" => Some("mysql"),
        "mariadb" => Some("mariadb"),
        "sqlite" => Some("sqlite"),
        "duckdb" => Some("duckdb"),
        "mongodb" => Some("mongodb"),
        "valkey" => Some("valkey"),
        "clickhouse" => Some("clickhouse"),
        _ => None,
    }
}

/// Validates a provider source URI against the local target engine before creating a database.
pub fn validate_import_source(
    provider: &str,
    engine: &str,
    source_uri: &str,
) -> Result<(), &'static str> {
    let uri = source_uri.trim();
    if uri.is_empty() {
        return Err("Enter the production database connection URI");
    }
    let Some((scheme, rest)) = uri.split_once("://") else {
        return Err("Connection URI must include a scheme such as postgresql:// or mysql://");
    };
    let scheme = scheme.to_ascii_lowercase();
    match provider {
        "neon" | "supabase" | "postgres" => {
            if !matches!(scheme.as_str(), "postgres" | "postgresql") {
                return Err("Neon, Supabase, and PostgreSQL sources need a postgres:// or postgresql:// URI");
            }
            if engine != "postgres" {
                return Err("PostgreSQL provider sources must import into a PostgreSQL target");
            }
        }
        "mysql" => {
            if scheme != "mysql" {
                return Err("MySQL sources need a mysql:// URI");
            }
            if !matches!(engine, "mysql" | "mariadb") {
                return Err("MySQL sources must import into a MySQL or MariaDB target");
            }
        }
        "mariadb" => {
            if !matches!(scheme.as_str(), "mariadb" | "mysql") {
                return Err("MariaDB sources need a mariadb:// or mysql:// URI");
            }
            if !matches!(engine, "mariadb" | "mysql") {
                return Err("MariaDB sources must import into a MariaDB or MySQL target");
            }
        }
        "sqlite" => {
            if scheme != "file" {
                return Err("SQLite sources need a file:// URI to a local file");
            }
            if engine != "sqlite" {
                return Err("SQLite file sources must import into a SQLite target");
            }
        }
        "duckdb" => {
            if scheme != "file" {
                return Err("DuckDB sources need a file:// URI to a local file");
            }
            if engine != "duckdb" {
                return Err("DuckDB file sources must import into a DuckDB target");
            }
        }
        "mongodb" => {
            if !matches!(scheme.as_str(), "mongodb" | "mongodb+srv") {
                return Err("MongoDB sources need a mongodb:// or mongodb+srv:// URI");
            }
            if engine != "mongodb" {
                return Err("MongoDB sources must import into a MongoDB target");
            }
        }
        "valkey" => {
            if !matches!(scheme.as_str(), "valkey" | "redis") {
                return Err("Valkey sources need a valkey:// or redis:// URI");
            }
            if engine != "valkey" {
                return Err("Valkey sources must import into a Valkey target");
            }
        }
        "clickhouse" => {
            if !matches!(scheme.as_str(), "clickhouse" | "http" | "https") {
                return Err("ClickHouse sources need a clickhouse://, http:// or https:// URI");
            }
            if engine != "clickhouse" {
                return Err("ClickHouse sources must import into a ClickHouse target");
            }
        }
        _ => return Err("Choose a supported database provider"),
    }
    if scheme != "file" {
        let after_scheme = rest
            .split_once('@')
            .map(|(_, address)| address)
            .unwrap_or(rest);
        let host = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        if host.trim().is_empty() {
            return Err("Connection URI must include a hostname");
        }
    }
    Ok(())
}
pub fn now() -> i64 {
    Utc::now().timestamp()
}

/// Redact connection secrets in operation receipts; revealing credentials is a separate UI action.
pub fn masked_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    let lower = key.to_ascii_lowercase();
                    let redacted = if ["password", "secret", "token", "lock_token"]
                        .contains(&lower.as_str())
                    {
                        Value::String("••••".into())
                    } else if ["connection_uri", "dsn"].contains(&lower.as_str()) {
                        value
                            .as_str()
                            .map(|s| Value::String(masked_uri(s)))
                            .unwrap_or(Value::Null)
                    } else {
                        masked_value(value)
                    };
                    (key.clone(), redacted)
                })
                .collect(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(masked_value).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn filters_include_ports_and_isolate_lock_owners_by_database() {
        let branches = vec![
            json!({"name":"feat/a","instance":"a","port":5435,"state":"RUNNING"}),
            json!({"name":"feat/a","instance":"b","port":3308,"state":"SLEEPING"}),
        ];
        let locks = vec![
            json!({"instance":"a","branch":"feat/a","agent_id":"claude-code","expires_at":"2030-01-01T00:00:00Z"}),
        ];
        assert_eq!(
            filtered(
                &branches,
                &locks,
                &Filters {
                    status: "locked",
                    ..Default::default()
                },
                0
            )
            .len(),
            1
        );
        assert_eq!(
            filtered(
                &branches,
                &locks,
                &Filters {
                    search: "3308",
                    ..Default::default()
                },
                0
            )
            .len(),
            1
        );
        assert_eq!(author(&branches[1], &locks, 0), "Unattributed");
        assert!(active_lock(&branches[0], &locks, 2_000_000_000).is_none());
    }
    #[test]
    fn ttl_is_based_on_creation_not_last_activity_and_pin_has_no_expiry() {
        let mut b = json!({"created_at":"1970-01-01T00:00:00Z","last_active_at":"2030-01-01T00:00:00Z","ttl_minutes":60});
        assert_eq!(ttl_seconds(&b, 1800), Some(1800));
        assert_eq!(ttl_label(&b, 4000), "Expired");
        b["pinned"] = json!(true);
        assert_eq!(ttl_label(&b, 4000), "Pinned");
    }
    #[test]
    fn lineage_follows_nested_parents_and_detects_cycles() {
        let mut b = vec![
            json!({"instance":"db","name":"main"}),
            json!({"instance":"db","name":"feat/a","parent_branch":"main"}),
            json!({"instance":"db","name":"agent/fix","parent_branch":"feat/a"}),
        ];
        assert_eq!(depth(&b[2], &b), (2, false));
        b[0]["parent_branch"] = json!("agent/fix");
        assert!(depth(&b[2], &b).1);
    }
    #[test]
    fn missing_delta_is_unknown_and_sorts_after_measured_delta() {
        let b = vec![
            json!({"name":"unknown"}),
            json!({"name":"measured","cow_delta_bytes":0}),
        ];
        let result = filtered(
            &b,
            &[],
            &Filters {
                sort: "delta",
                ..Default::default()
            },
            0,
        );
        assert_eq!(text(&result[0], "name"), "measured");
        assert!(b[0].get("cow_delta_bytes").is_none());
    }
    #[test]
    fn uri_mask_removes_userinfo_query_and_fragment() {
        assert_eq!(
            masked_uri("postgres://user:p%40ss@127.0.0.1:5435/app?password=secret#key"),
            "postgres://••••@127.0.0.1:5435/app"
        );
        assert_eq!(masked_uri("sqlite:///tmp/test.db"), "sqlite:///tmp/test.db");
    }
    #[test]
    fn scope_row_counts_match_the_request_without_clamping() {
        assert_eq!(scope_row_limit("synthetic-seed", " 2 "), Ok(Some(2)));
        assert_eq!(scope_row_limit("synthetic-seed", "1"), Ok(Some(1)));
        assert_eq!(scope_row_limit("synthetic-seed", "1000"), Ok(Some(1000)));
        assert_eq!(scope_row_limit("subset", "1001"), Ok(Some(1001)));
        assert_eq!(scope_row_limit("subset", ""), Ok(Some(1000)));
        assert_eq!(scope_row_limit("synthetic-seed", ""), Ok(Some(1000)));
        for invalid in ["0", "-1", "1.5", "no", "18446744073709551616"] {
            assert!(scope_row_limit("subset", invalid).is_err());
            assert!(scope_row_limit("synthetic-seed", invalid).is_err());
        }
        assert!(scope_row_limit("synthetic-seed", "1001").is_err());
        assert_eq!(
            scope_row_limit("schema-only", "invalid old input"),
            Ok(None)
        );
        assert_eq!(scope_row_limit("full-cow", "0"), Ok(None));
    }

    #[test]
    fn import_provider_validation_blocks_mismatched_target_and_bad_scheme() {
        assert_eq!(import_provider_target("neon"), Some("postgres"));
        assert_eq!(import_provider_target("supabase"), Some("postgres"));
        assert_eq!(import_provider_target("mariadb"), Some("mariadb"));
        assert!(validate_import_source(
            "neon",
            "postgres",
            "postgresql://user:pass@ep-example.us-east-2.aws.neon.tech/app?sslmode=require"
        )
        .is_ok());
        assert!(validate_import_source(
            "supabase",
            "sqlite",
            "postgresql://postgres:pass@db.ref.supabase.co:5432/postgres"
        )
        .is_err());
        assert!(validate_import_source("neon", "postgres", "mysql://user:pass@host/app").is_err());
        assert!(validate_import_source("sqlite", "sqlite", "file:///tmp/a.sqlite").is_ok());
        assert!(validate_import_source("duckdb", "duckdb", "file:///tmp/a.duckdb").is_ok());
        assert!(
            validate_import_source("mysql", "mysql", "mysql://user:pass@host:3306/app").is_ok()
        );
        assert!(
            validate_import_source("mariadb", "mariadb", "mariadb://user:pass@host:3306/app")
                .is_ok()
        );
        assert!(
            validate_import_source("postgres", "postgres", "postgresql:///missing-host").is_err()
        );
        assert!(validate_import_source("postgres", "postgres", "   ").is_err());
    }

    #[test]
    fn all_eight_engines_keep_their_capabilities() {
        for engine in [
            "postgres",
            "mysql",
            "mariadb",
            "sqlite",
            "duckdb",
            "valkey",
            "mongodb",
            "clickhouse",
        ] {
            assert!(!engine_label(engine).is_empty());
            assert_eq!(sql_engine(engine), !matches!(engine, "mongodb" | "valkey"));
        }
    }
}
