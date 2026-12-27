// SPDX-License-Identifier: Apache-2.0

//! Tier 3 Engine Expansion:
//! - **6.5 Cassandra & ScyllaDB (`CQL` native v4/v5 binary framing):** 9-byte CQL frame header,
//!   blocks `ALLOW FILTERING`, `DROP`/`TRUNCATE`, requires partition-key `WHERE` on `SELECT`,
//!   synthesizes native CQL `ERROR (0x00)` frames, and redacts outbound ledger/telemetry PII.
//! - **6.6 Azure Cosmos DB (SQL API HTTP/JSON):** RU budget (`x-ms-request-charge`) enforcement,
//!   `x-ms-documentdb-partitionkey` tenant scoping, write/delete blocking, and JSON PII redaction.
//! - **6.7 Neo4j (`Bolt` chunked framing + Cypher guardrails):** Blocks `DETACH DELETE`, `DELETE`,
//!   `DROP`, `CALL apoc.*`/`dbms.*`, unbounded variable-length path traversals (`[*]`, `[*..]`,
//!   `[*1..50]`), and redacts outbound node/property PII.

use crate::auth::{GatewayRole, SessionContext};
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

// ============================================================================
// 1. Cassandra & ScyllaDB (`CQL` Native Binary Protocol v4/v5)
// ============================================================================

pub const CQL_OP_ERROR: u8 = 0x00;
pub const CQL_OP_QUERY: u8 = 0x07;
pub const CQL_OP_RESULT: u8 = 0x08;
pub const CQL_OP_PREPARE: u8 = 0x09;
pub const CQL_OP_BATCH: u8 = 0x0D;

/// Decoded 9-byte CQL native v4/v5 frame.
#[derive(Debug, Clone)]
pub struct CqlFrame {
    pub version: u8,
    pub flags: u8,
    pub stream_id: i16,
    pub opcode: u8,
    pub body: Vec<u8>,
}

/// Parses a 9-byte CQL native binary frame (`version`, `flags`, `stream_id`, `opcode`, `length`).
pub fn parse_cql_frame(raw: &[u8]) -> GatewayResult<CqlFrame> {
    if raw.len() < 9 {
        return Err(GatewayError::WireProtocol {
            protocol: "cql",
            detail: "truncated CQL frame (<9 bytes)".into(),
        });
    }
    let body_len = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]) as usize;
    if 9 + body_len > raw.len() {
        return Err(GatewayError::WireProtocol {
            protocol: "cql",
            detail: format!("truncated CQL frame body (expected {body_len})"),
        });
    }
    Ok(CqlFrame {
        version: raw[0],
        flags: raw[1],
        stream_id: i16::from_be_bytes([raw[2], raw[3]]),
        opcode: raw[4],
        body: raw[9..9 + body_len].to_vec(),
    })
}

/// Encodes a CQL `QUERY (0x07)` frame containing a `[long string]` CQL statement.
pub fn encode_cql_query_frame(stream_id: i16, cql: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + cql.len());
    body.extend_from_slice(&(cql.len() as u32).to_be_bytes());
    body.extend_from_slice(cql.as_bytes());
    encode_cql_frame(0x04, 0, stream_id, CQL_OP_QUERY, &body)
}

/// Extracts the UTF-8 `[long string]` CQL query from a `QUERY (0x07)` or `PREPARE (0x09)` body.
pub fn decode_cql_long_string(body: &[u8]) -> GatewayResult<String> {
    if body.len() < 4 {
        return Err(GatewayError::WireProtocol {
            protocol: "cql",
            detail: "CQL long string missing 4-byte length".into(),
        });
    }
    let len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    if 4 + len > body.len() {
        return Err(GatewayError::WireProtocol {
            protocol: "cql",
            detail: "truncated CQL long string".into(),
        });
    }
    String::from_utf8(body[4..4 + len].to_vec()).map_err(|e| GatewayError::WireProtocol {
        protocol: "cql",
        detail: format!("invalid UTF-8 in CQL query: {e}"),
    })
}

/// Builds a native CQL `ERROR (0x00)` response frame (error code `0x2100` Unauthorized).
pub fn build_cql_error_frame(stream_id: i16, message: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(6 + message.len());
    body.extend_from_slice(&0x2100u32.to_be_bytes()); // CQL Unauthorized
    body.extend_from_slice(&(message.len() as u16).to_be_bytes());
    body.extend_from_slice(message.as_bytes());
    encode_cql_frame(0x84, 0, stream_id, CQL_OP_ERROR, &body)
}

fn encode_cql_frame(version: u8, flags: u8, stream_id: i16, opcode: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + body.len());
    out.push(version);
    out.push(flags);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.push(opcode);
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Evaluates a Cassandra/ScyllaDB CQL query:
/// - Blocks `ALLOW FILTERING` (prevents cluster-wide full-ring scans)
/// - Blocks `DROP`/`TRUNCATE`/`ALTER` for non-admin
/// - Requires a `WHERE` partition-key clause on `SELECT`
/// - Blocks write DML (`INSERT`/`UPDATE`/`DELETE`/`BATCH`) for read-only roles.
pub fn guard_cql_query(
    cql: &str,
    role: GatewayRole,
    required_partition_key: Option<&str>,
) -> GatewayResult<()> {
    let upper = cql.trim().to_ascii_uppercase();
    if upper.contains("ALLOW FILTERING") {
        return Err(GatewayError::PolicyDenied {
            layer: "cql",
            reason: "CQL ALLOW FILTERING is blocked (prevents full-cluster scan)".into(),
        });
    }
    for ddl in ["DROP ", "TRUNCATE ", "ALTER ", "CREATE ROLE", "GRANT "] {
        if upper.starts_with(ddl) && role != GatewayRole::Admin {
            return Err(GatewayError::PolicyDenied {
                layer: "cql",
                reason: format!("CQL DDL '{ddl}' denied for role '{}'", role.as_str()),
            });
        }
    }
    if (upper.starts_with("INSERT ")
        || upper.starts_with("UPDATE ")
        || upper.starts_with("DELETE ")
        || upper.starts_with("BEGIN BATCH"))
        && matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder)
    {
        return Err(GatewayError::PolicyDenied {
            layer: "cql",
            reason: format!("CQL write denied for read-only role '{}'", role.as_str()),
        });
    }
    if upper.starts_with("SELECT ") {
        let Some((_, where_clause)) = upper.split_once(" WHERE ") else {
            return Err(GatewayError::PolicyDenied {
                layer: "cql",
                reason: "CQL SELECT requires a partition-key WHERE clause".into(),
            });
        };
        if let Some(pk) = required_partition_key {
            if !where_clause.contains(&pk.to_ascii_uppercase()) {
                return Err(GatewayError::PolicyDenied {
                    layer: "cql",
                    reason: format!("CQL SELECT WHERE clause must filter on partition key '{pk}'"),
                });
            }
        }
    }
    Ok(())
}

/// Redacts PII/secrets inside outbound CQL result payloads.
pub fn redact_cql_outbound(payload: &[u8]) -> (Vec<u8>, usize) {
    if let Ok(text) = std::str::from_utf8(payload) {
        let scan = redact_content_dlp(text);
        if !scan.findings.is_empty() {
            return (scan.redacted.into_bytes(), scan.findings.len());
        }
    }
    (payload.to_vec(), 0)
}

// ============================================================================
// 2. Azure Cosmos DB (SQL API HTTP/JSON)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CosmosProxyPolicy {
    #[serde(default = "default_max_ru")]
    pub max_ru_per_request: f64,
    #[serde(default = "default_true")]
    pub require_partition_key: bool,
}

fn default_max_ru() -> f64 {
    100.0
}
fn default_true() -> bool {
    true
}

impl Default for CosmosProxyPolicy {
    fn default() -> Self {
        Self {
            max_ru_per_request: default_max_ru(),
            require_partition_key: true,
        }
    }
}

/// Guards an Azure Cosmos DB SQL API request:
/// - Blocks `DELETE`/`PUT` and non-query `POST` writes for read-only roles
/// - Enforces `x-ms-documentdb-partitionkey` matching verified `session.tenant_id` (blocking cross-partition scans)
/// - Enforces RU budget cap on `x-ms-request-charge`.
pub fn guard_cosmos_request(
    method: &str,
    is_query_header: bool,
    partition_key_header: Option<&str>,
    session: &SessionContext,
    policy: &CosmosProxyPolicy,
) -> GatewayResult<()> {
    let m = method.trim().to_ascii_uppercase();
    let is_write = matches!(m.as_str(), "DELETE" | "PUT" | "PATCH")
        || (m == "POST" && !is_query_header);
    if is_write
        && matches!(
            session.role,
            GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder
        )
    {
        return Err(GatewayError::PolicyDenied {
            layer: "cosmos_db",
            reason: format!("Cosmos DB write '{m}' denied for read-only role"),
        });
    }
    if policy.require_partition_key {
        let Some(pk) = partition_key_header.filter(|s| !s.trim().is_empty()) else {
            return Err(GatewayError::PolicyDenied {
                layer: "cosmos_db",
                reason: "Cosmos DB cross-partition query denied (missing x-ms-documentdb-partitionkey)"
                    .into(),
            });
        };
        if let Some(verified_tenant) = &session.tenant_id {
            if !pk.contains(verified_tenant) {
                return Err(GatewayError::PolicyDenied {
                    layer: "cosmos_db",
                    reason: format!(
                        "Cosmos DB partition key '{pk}' does not match verified tenant '{verified_tenant}'"
                    ),
                });
            }
        }
    }
    Ok(())
}

pub fn check_cosmos_ru_budget(request_charge: f64, policy: &CosmosProxyPolicy) -> GatewayResult<()> {
    if request_charge > policy.max_ru_per_request {
        return Err(GatewayError::PolicyDenied {
            layer: "cosmos_db",
            reason: format!(
                "Cosmos DB x-ms-request-charge={request_charge:.1} RU exceeds max_ru_per_request={:.1}",
                policy.max_ru_per_request
            ),
        });
    }
    Ok(())
}

// ============================================================================
// 3. Neo4j (`Bolt` Chunked Framing + Cypher Guardrails)
// ============================================================================

/// Encodes a Bolt v4/v5 message using standard 2-byte big-endian chunk framing terminated by `0x0000`.
pub fn encode_bolt_chunked_message(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    for chunk in payload.chunks(u16::MAX as usize) {
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&0u16.to_be_bytes());
    out
}

/// Decodes a Bolt chunked message stream into its contiguous payload bytes.
pub fn decode_bolt_chunked_message(raw: &[u8]) -> GatewayResult<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos + 2 <= raw.len() {
        let chunk_len = usize::from(u16::from_be_bytes([raw[pos], raw[pos + 1]]));
        pos += 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if pos + chunk_len > raw.len() {
            return Err(GatewayError::WireProtocol {
                protocol: "neo4j_bolt",
                detail: "truncated Bolt chunk".into(),
            });
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    Err(GatewayError::WireProtocol {
        protocol: "neo4j_bolt",
        detail: "Bolt message missing 0x0000 terminator".into(),
    })
}

/// Evaluates a Neo4j Cypher query:
/// - Blocks `DETACH DELETE`, `DELETE`, `DROP`, `REMOVE`, `CALL apoc.*`, `CALL dbms.*`, `LOAD CSV`
/// - Blocks unbounded or excessive variable-length path traversals (`-[*]-`, `-[*..]-`, `-[*1..20]-`)
///   exceeding `max_hop_depth` (preventing exponential graph explosion DoS).
pub fn guard_cypher_query(
    cypher: &str,
    role: GatewayRole,
    max_hop_depth: u32,
) -> GatewayResult<()> {
    let upper = cypher.trim().to_ascii_uppercase();
    for blocked in [
        "DETACH DELETE",
        "DROP ",
        "CALL DBMS.",
        "CALL APOC.",
        "LOAD CSV",
    ] {
        if upper.contains(blocked) && role != GatewayRole::Admin {
            return Err(GatewayError::PolicyDenied {
                layer: "neo4j_bolt",
                reason: format!("Cypher blocked dangerous operation '{blocked}'"),
            });
        }
    }
    if (upper.contains("DELETE ")
        || upper.contains("CREATE ")
        || upper.contains("MERGE ")
        || upper.contains("SET ")
        || upper.contains("REMOVE "))
        && matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder)
    {
        return Err(GatewayError::PolicyDenied {
            layer: "neo4j_bolt",
            reason: format!("Cypher write denied for read-only role '{}'", role.as_str()),
        });
    }

    // Detect unbounded `[*]` or `[*1..]` or bounded `[*1..N]` where N > max_hop_depth
    static VARLEN_RE: OnceLock<Regex> = OnceLock::new();
    let re = VARLEN_RE.get_or_init(|| {
        Regex::new(r"\[\s*[^\]\*]*\*(\d*)(\.\.(\d*))?\s*\]").expect("valid cypher regex")
    });
    for caps in re.captures_iter(cypher) {
        let min_str = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let has_range = caps.get(2).is_some();
        let max_str = caps.get(3).map(|m| m.as_str()).unwrap_or("");

        // `[*]` or `[*..]` or `[*2..]` -> unbounded!
        if (min_str.is_empty() && !has_range) || (has_range && max_str.is_empty()) {
            return Err(GatewayError::PolicyDenied {
                layer: "neo4j_bolt",
                reason: format!(
                    "Cypher unbounded variable-length traversal denied (max_hop_depth={max_hop_depth})"
                ),
            });
        }
        let upper_bound = if has_range {
            max_str.parse::<u32>().unwrap_or(u32::MAX)
        } else {
            min_str.parse::<u32>().unwrap_or(u32::MAX)
        };
        if upper_bound > max_hop_depth {
            return Err(GatewayError::PolicyDenied {
                layer: "neo4j_bolt",
                reason: format!(
                    "Cypher traversal depth {upper_bound} exceeds max_hop_depth={max_hop_depth}"
                ),
            });
        }
    }
    Ok(())
}

/// Recursively redacts PII/secrets inside Neo4j Cypher JSON node/relationship properties.
pub fn redact_cypher_json(value: &mut Value) -> usize {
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
                hits += redact_cypher_json(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                hits += redact_cypher_json(v);
            }
        }
        _ => {}
    }
    hits
}
