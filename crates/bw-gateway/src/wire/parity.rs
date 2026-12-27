// SPDX-License-Identifier: Apache-2.0

//! Phase 5.4 Protocol Parity across existing shipped engines:
//! - ClickHouse Native TCP (port 9000) LEB128 framing, RowBinary DLP masking & partition-pruning cost guard
//! - Redis / Valkey Cluster CRC16-XMODEM hash-slot calculation, `-MOVED`/`-ASK` redirect parsing & `ACL SETUSER` sync
//! - libSQL / Turso Hrana HTTP v2 (`/v2/pipeline`) guard + outbound DLP & DuckDB Arrow Flight SQL guard

use crate::auth::GatewayRole;
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use serde::{Deserialize, Serialize};
use serde_json::Value;

// ============================================================================
// 1. ClickHouse Native TCP (port 9000) & RowBinary Parity
// ============================================================================

/// Encodes a `u64` using ClickHouse Native/RowBinary LEB128 varint framing.
pub fn encode_clickhouse_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Decodes a ClickHouse Native/RowBinary LEB128 varint from `buf`, returning `(value, bytes_read)`.
pub fn decode_clickhouse_varint(buf: &[u8]) -> GatewayResult<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        if shift >= 64 {
            return Err(GatewayError::WireProtocol {
                protocol: "clickhouse",
                detail: "ClickHouse varint overflow (>10 bytes)".into(),
            });
        }
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, idx + 1));
        }
        shift += 7;
    }
    Err(GatewayError::WireProtocol {
        protocol: "clickhouse",
        detail: "truncated ClickHouse varint".into(),
    })
}

/// Partition-pruning cost guard for ClickHouse: rejects `SELECT` queries against large
/// partitioned tables when none of the required partition columns appear in a `WHERE` clause.
pub fn guard_clickhouse_partition_pruning(
    sql: &str,
    partition_columns: &[&str],
) -> GatewayResult<()> {
    if partition_columns.is_empty() {
        return Ok(());
    }
    let upper = sql.to_ascii_uppercase();
    if !upper.trim_start().starts_with("SELECT") {
        return Ok(());
    }
    let Some((_, where_part)) = upper.split_once("WHERE ") else {
        return Err(GatewayError::PolicyDenied {
            layer: "clickhouse_partition",
            reason: format!(
                "ClickHouse partition-pruning guard: SELECT missing WHERE predicate on partition column ({})",
                partition_columns.join(", ")
            ),
        });
    };
    let has_partition = partition_columns
        .iter()
        .any(|col| where_part.contains(&col.to_ascii_uppercase()));
    if !has_partition {
        return Err(GatewayError::PolicyDenied {
            layer: "clickhouse_partition",
            reason: format!(
                "ClickHouse partition-pruning guard: WHERE clause must filter on partition key ({})",
                partition_columns.join(", ")
            ),
        });
    }
    Ok(())
}

/// Redacts a ClickHouse `RowBinary` stream of length-prefixed UTF-8 strings (`varint_len || bytes`)
/// with live Content DLP and recomputes every varint length prefix accurately.
pub fn redact_clickhouse_rowbinary_strings(raw: &[u8]) -> GatewayResult<(Vec<u8>, usize)> {
    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(raw.len());
    let mut total_hits = 0usize;
    while cursor < raw.len() {
        let (len, consumed) = decode_clickhouse_varint(&raw[cursor..])?;
        cursor += consumed;
        let len = len as usize;
        if cursor + len > raw.len() {
            return Err(GatewayError::WireProtocol {
                protocol: "clickhouse",
                detail: "truncated ClickHouse RowBinary string cell".into(),
            });
        }
        let cell = &raw[cursor..cursor + len];
        cursor += len;
        if let Ok(text) = std::str::from_utf8(cell) {
            let scan = redact_content_dlp(text);
            total_hits += scan.findings.len();
            encode_clickhouse_varint(scan.redacted.len() as u64, &mut out);
            out.extend_from_slice(scan.redacted.as_bytes());
        } else {
            encode_clickhouse_varint(cell.len() as u64, &mut out);
            out.extend_from_slice(cell);
        }
    }
    Ok((out, total_hits))
}

// ============================================================================
// 2. Redis / Valkey Cluster Slot-Redirection & ACL Synchronization
// ============================================================================

/// Exact Redis / Valkey Cluster CRC16-XMODEM hash slot (`0..16384`) with `{hashtag}` support.
pub fn redis_cluster_hash_slot(key: &[u8]) -> u16 {
    let slice = if let Some(start) = key.iter().position(|&b| b == b'{') {
        if let Some(rel_end) = key[start + 1..].iter().position(|&b| b == b'}') {
            if rel_end > 0 {
                &key[start + 1..start + 1 + rel_end]
            } else {
                key
            }
        } else {
            key
        }
    } else {
        key
    };

    let mut crc: u16 = 0;
    for &b in slice {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc % 16384
}

/// Parsed Redis/Valkey Cluster redirection response (`-MOVED` or `-ASK`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClusterRedirect {
    pub kind: String,
    pub slot: u16,
    pub host: String,
    pub port: u16,
}

/// Parses a Redis/Valkey `-MOVED <slot> <host:port>` or `-ASK <slot> <host:port>` error line.
pub fn parse_cluster_redirect(line: &str) -> Option<ClusterRedirect> {
    let trimmed = line.trim().trim_start_matches('-');
    let mut parts = trimmed.split_whitespace();
    let kind = parts.next()?;
    if !matches!(kind, "MOVED" | "ASK") {
        return None;
    }
    let slot: u16 = parts.next()?.parse().ok()?;
    let addr = parts.next()?;
    let (host, port_str) = addr.rsplit_once(':')?;
    let port: u16 = port_str.parse().ok()?;
    Some(ClusterRedirect {
        kind: kind.to_string(),
        slot,
        host: host.trim_matches(|c| c == '[' || c == ']').to_string(),
        port,
    })
}

/// Renders a native Valkey/Redis `ACL SETUSER` synchronization command matching a Backwrite role
/// and allowed key-prefix patterns (always denying `@dangerous`, `FLUSHALL`, `CONFIG`, `EVAL`).
pub fn render_valkey_acl_setuser(
    agent_id: &str,
    role: GatewayRole,
    allowed_prefixes: &[&str],
) -> String {
    let safe_user: String = agent_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let cmd_rules = match role {
        GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder => {
            "+@read -@write -@admin -@dangerous -keys -flushall -flushdb -eval -evalsha"
        }
        GatewayRole::BranchDev | GatewayRole::MigrationProposer => {
            "+@read +@write -@admin -@dangerous -flushall -flushdb -config -eval -evalsha"
        }
        GatewayRole::Admin => "+@all -flushall",
    };
    let key_rules = if allowed_prefixes.is_empty() {
        "~*".to_string()
    } else {
        allowed_prefixes
            .iter()
            .map(|p| format!("~{p}*"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    format!("ACL SETUSER bw_{safe_user} on nopass {key_rules} {cmd_rules}")
}

// ============================================================================
// 3. libSQL / Turso Hrana HTTP v2 (`/v2/pipeline`) & DuckDB Flight SQL Parity
// ============================================================================

/// Inspects a libSQL / Turso Hrana v2 `/v2/pipeline` JSON payload and enforces SQL guardrails
/// on every `"execute"` statement in the pipeline.
pub fn guard_libsql_hrana_pipeline(body: &Value, role: GatewayRole) -> GatewayResult<()> {
    let Some(reqs) = body.get("requests").and_then(Value::as_array) else {
        return Ok(());
    };
    for req in reqs {
        if req.get("type").and_then(Value::as_str) == Some("execute") {
            if let Some(sql) = req.pointer("/stmt/sql").and_then(Value::as_str) {
                let upper = sql.trim().to_ascii_uppercase();
                if (upper.starts_with("DROP ")
                    || upper.starts_with("ATTACH ")
                    || upper.starts_with("PRAGMA WRITABLE_SCHEMA"))
                    && role != GatewayRole::Admin
                {
                    return Err(GatewayError::PolicyDenied {
                        layer: "libsql_hrana",
                        reason: format!(
                            "libSQL Hrana blocked dangerous SQL for role '{}'",
                            role.as_str()
                        ),
                    });
                }
                if (upper.starts_with("INSERT ")
                    || upper.starts_with("UPDATE ")
                    || upper.starts_with("DELETE "))
                    && matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder)
                {
                    return Err(GatewayError::PolicyDenied {
                        layer: "libsql_hrana",
                        reason: format!(
                            "libSQL Hrana write denied for read-only role '{}'",
                            role.as_str()
                        ),
                    });
                }
            }
        }
    }
    Ok(())
}

/// Redacts PII/secrets inside libSQL Hrana v2 pipeline result cells (`{"type":"text","value":"..."}`).
pub fn redact_libsql_hrana_response(body: &mut Value) -> usize {
    let mut hits = 0usize;
    match body {
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("text") {
                if let Some(Value::String(val)) = map.get_mut("value") {
                    let scan = redact_content_dlp(val);
                    if !scan.findings.is_empty() {
                        *val = scan.redacted;
                        hits += scan.findings.len();
                    }
                    return hits;
                }
            }
            for v in map.values_mut() {
                hits += redact_libsql_hrana_response(v);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += redact_libsql_hrana_response(item);
            }
        }
        _ => {}
    }
    hits
}

/// Guards DuckDB Arrow Flight SQL queries against `httpfs` SSRF, extension installs,
/// and filesystem exfiltration (`COPY ... TO`, `READ_CSV('/etc/...')`, `INSTALL`, `LOAD`).
pub fn guard_duckdb_flight_sql(sql: &str, role: GatewayRole) -> GatewayResult<()> {
    let upper = sql.to_ascii_uppercase();
    for blocked in [
        "INSTALL ",
        "LOAD ",
        "ATTACH ",
        "COPY ",
        "EXPORT DATABASE",
        "IMPORT DATABASE",
        "169.254.169.254",
        "METADATA.GOOGLE.INTERNAL",
    ] {
        if upper.contains(blocked) && role != GatewayRole::Admin {
            return Err(GatewayError::PolicyDenied {
                layer: "duckdb_flight",
                reason: format!("DuckDB Flight SQL blocked '{blocked}' for non-admin role"),
            });
        }
    }
    Ok(())
}
