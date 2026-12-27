// SPDX-License-Identifier: Apache-2.0

//! Tier 2 — Oracle Database (`TNS` wire framing + PL/SQL & core-banking guardrails).
//!
//! Parses real 8-byte Oracle TNS packet headers (`CONNECT=0x01`, `ACCEPT=0x02`,
//! `REFUSE=0x04`, `DATA=0x06`), enforces PL/SQL & core-banking schema allowlists,
//! blocks `UTL_FILE`, `UTL_HTTP`, `DBMS_SCHEDULER`, `EXECUTE IMMEDIATE`, `ALTER SYSTEM`,
//! and un-scoped DML, synthesizes TNS `REFUSE (0x04)` packets on denial, and runs
//! outbound PCI/KYC Content DLP redaction.

use crate::auth::GatewayRole;
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use serde::{Deserialize, Serialize};

pub const TNS_CONNECT: u8 = 0x01;
pub const TNS_ACCEPT: u8 = 0x02;
pub const TNS_REFUSE: u8 = 0x04;
pub const TNS_DATA: u8 = 0x06;

const BLOCKED_ORACLE_KEYWORDS: &[&str] = &[
    "UTL_FILE",
    "UTL_HTTP",
    "UTL_TCP",
    "UTL_INADDR",
    "DBMS_SCHEDULER",
    "DBMS_PIPE",
    "DBMS_ADVISOR",
    "DBMS_JAVA",
    "EXECUTE IMMEDIATE",
    "ALTER SYSTEM",
    "ALTER DATABASE",
    "CREATE DIRECTORY",
    "GRANT DBA",
    "SYS.USER$",
];

/// Decoded Oracle TNS packet.
#[derive(Debug, Clone)]
pub struct TnsPacket {
    pub packet_type: u8,
    pub payload: Vec<u8>,
}

/// Policy for Oracle banking/telco schema isolation and read-only enforcement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleProxyPolicy {
    /// Allowed Oracle schemas (e.g. `["LEDGER_RO", "REPORTING"]`).
    #[serde(default)]
    pub allowed_schemas: Vec<String>,
    /// Denied system/vault schemas (default: `SYS`, `SYSTEM`, `CORE_VAULT`, `PCI_RAW`).
    #[serde(default)]
    pub denied_schemas: Vec<String>,
    /// Enforce strict read-only core-banking mode (blocks all DML/DDL/PLSQL writes).
    #[serde(default = "default_true")]
    pub read_only_core_banking: bool,
}

fn default_true() -> bool {
    true
}

impl Default for OracleProxyPolicy {
    fn default() -> Self {
        Self {
            allowed_schemas: Vec::new(),
            denied_schemas: vec![
                "SYS".into(),
                "SYSTEM".into(),
                "CORE_VAULT".into(),
                "PCI_RAW".into(),
            ],
            read_only_core_banking: true,
        }
    }
}

/// Parses a real 8-byte Oracle TNS packet header + payload.
pub fn parse_tns_packet(raw: &[u8]) -> GatewayResult<TnsPacket> {
    if raw.len() < 8 {
        return Err(GatewayError::WireProtocol {
            protocol: "oracle_tns",
            detail: "truncated TNS packet (<8 bytes)".into(),
        });
    }
    let length = usize::from(u16::from_be_bytes([raw[0], raw[1]]));
    if length < 8 || length > raw.len() {
        return Err(GatewayError::WireProtocol {
            protocol: "oracle_tns",
            detail: format!("invalid TNS packet length {length} (buf={})", raw.len()),
        });
    }
    Ok(TnsPacket {
        packet_type: raw[4],
        payload: raw[8..length].to_vec(),
    })
}

/// Encodes an Oracle TNS packet (`type` + payload) with valid 8-byte header.
pub fn encode_tns_packet(packet_type: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (8 + payload.len()) as u16;
    let mut out = Vec::with_capacity(usize::from(total_len));
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // packet checksum
    out.push(packet_type);
    out.push(0); // reserved
    out.extend_from_slice(&0u16.to_be_bytes()); // header checksum
    out.extend_from_slice(payload);
    out
}

/// Synthesizes a native Oracle TNS `REFUSE (0x04)` packet carrying an ORA-28000 / Backwrite denial reason.
pub fn build_tns_refuse_packet(reason: &str) -> Vec<u8> {
    let msg = format!("(DESCRIPTION=(ERR=28000)(VSNNUM=0)(ERROR_STACK=(ERROR=(CODE=28000)(EMFI=4)(MSG={reason}))))");
    let mut payload = Vec::with_capacity(4 + msg.len());
    payload.push(0x22); // user reason
    payload.push(0x00); // system reason
    payload.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    payload.extend_from_slice(msg.as_bytes());
    encode_tns_packet(TNS_REFUSE, &payload)
}

/// Evaluates an Oracle SQL / PL/SQL statement against dangerous package escapes,
/// core-banking read-only rules, schema allow/denylists, and un-scoped DML guards.
pub fn guard_oracle_sql(
    sql: &str,
    role: GatewayRole,
    policy: &OracleProxyPolicy,
) -> GatewayResult<()> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let upper = trimmed.to_ascii_uppercase();

    for kw in BLOCKED_ORACLE_KEYWORDS {
        if upper.contains(kw) {
            return Err(GatewayError::PolicyDenied {
                layer: "oracle_tns",
                reason: format!("Oracle PL/SQL dangerous escape '{kw}' is blocked"),
            });
        }
    }

    for denied in &policy.denied_schemas {
        let prefix = format!("{}.", denied.trim().to_ascii_uppercase());
        if upper.contains(&prefix) {
            return Err(GatewayError::PolicyDenied {
                layer: "oracle_tns",
                reason: format!("Oracle schema '{}' is denied by policy", denied.trim()),
            });
        }
    }

    if !policy.allowed_schemas.is_empty() {
        let matched = policy.allowed_schemas.iter().any(|s| {
            let prefix = format!("{}.", s.trim().to_ascii_uppercase());
            upper.contains(&prefix)
        });
        if !matched && upper.contains("FROM ") {
            return Err(GatewayError::PolicyDenied {
                layer: "oracle_tns",
                reason: "Oracle query must target an explicitly allowlisted schema".into(),
            });
        }
    }

    let is_write_or_ddl = upper.starts_with("INSERT ")
        || upper.starts_with("UPDATE ")
        || upper.starts_with("DELETE ")
        || upper.starts_with("MERGE ")
        || upper.starts_with("DROP ")
        || upper.starts_with("TRUNCATE ")
        || upper.starts_with("ALTER ")
        || upper.starts_with("CREATE ")
        || upper.starts_with("GRANT ")
        || upper.starts_with("REVOKE ")
        || upper.starts_with("BEGIN ")
        || upper.starts_with("DECLARE ");

    if is_write_or_ddl
        && (policy.read_only_core_banking
            || matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder))
        && role != GatewayRole::Admin
    {
        return Err(GatewayError::PolicyDenied {
            layer: "oracle_tns",
            reason: format!(
                "Oracle write/DDL/PLSQL blocked under core-banking read-only policy for role '{}'",
                role.as_str()
            ),
        });
    }

    if (upper.starts_with("UPDATE ") || upper.starts_with("DELETE ")) && !upper.contains(" WHERE ")
    {
        return Err(GatewayError::PolicyDenied {
            layer: "oracle_tns",
            reason: "Oracle un-scoped UPDATE/DELETE missing WHERE clause".into(),
        });
    }

    Ok(())
}

/// Redacts PCI/KYC PII inside outbound Oracle TNS `DATA` payloads.
pub fn redact_oracle_outbound_payload(payload: &[u8]) -> (Vec<u8>, usize) {
    if let Ok(text) = std::str::from_utf8(payload) {
        let scan = redact_content_dlp(text);
        if !scan.findings.is_empty() {
            return (scan.redacted.into_bytes(), scan.findings.len());
        }
    }
    (payload.to_vec(), 0)
}
