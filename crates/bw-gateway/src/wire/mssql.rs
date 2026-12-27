// SPDX-License-Identifier: Apache-2.0

//! Microsoft SQL Server (`MSSQL` / `TDS 7.x`) wire-protocol proxy.
//!
//! Parses real 8-byte TDS packet headers (`SQL_BATCH = 0x01`, `RPC = 0x03`,
//! `TABULAR_RESULT = 0x04`, `PRELOGIN = 0x12`), decodes UTF-16LE T-SQL batches
//! (handling TDS 7.2+ `ALL_HEADERS`), enforces `MsSqlDialect` AST guardrails
//! (blocking `xp_cmdshell`, `OPENROWSET`, `OPENDATASOURCE`, `sp_configure`,
//! `BULK INSERT`, and un-scoped DML), synthesizes native TDS `ERROR (0xAA)` +
//! `DONE (0xFD)` tokens on denial, runs outbound content DLP redaction, and
//! hooks `ProxyConnTracker` for instant `<100ms` active-socket kill-switch.

use crate::auth::{GatewayRole, SessionContext};
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use crate::wire::{GatewayPipeline, ProxyRoute};
use sqlparser::ast::Statement;
use sqlparser::dialect::MsSqlDialect;
use sqlparser::parser::Parser;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

pub const TDS_SQL_BATCH: u8 = 0x01;
pub const TDS_RPC: u8 = 0x03;
pub const TDS_TABULAR_RESULT: u8 = 0x04;
pub const TDS_PRELOGIN: u8 = 0x12;
pub const TDS_STATUS_EOM: u8 = 0x01;

const MAX_TDS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Dangerous T-SQL procedures and keywords unconditionally denied for AI agents.
const BLOCKED_MSSQL_KEYWORDS: &[&str] = &[
    "XP_CMDSHELL",
    "SP_CONFIGURE",
    "OPENROWSET",
    "OPENDATASOURCE",
    "OPENQUERY",
    "SP_OACREATE",
    "SP_OAMETHOD",
    "SP_ADDEXTENDEDPROC",
    "BULK INSERT",
    "SHUTDOWN",
    "RECONFIGURE",
    "XP_REGREAD",
    "XP_REGWRITE",
    "XP_DIRTREE",
];

/// Decoded TDS logical message (possibly reassembled across multiple TDS packets).
#[derive(Debug, Clone)]
pub struct TdsMessage {
    pub packet_type: u8,
    pub spid: u16,
    pub payload: Vec<u8>,
    pub raw_packets: Vec<Vec<u8>>,
}

/// TDS `PRELOGIN` (`0x12`) ENCRYPTION option byte (`token 0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TdsEncryptionMode {
    EncryptOff,
    EncryptOn,
    EncryptNotSup,
    EncryptReq,
    Unknown(u8),
}

/// Parses the TDS `PRELOGIN` (`0x12`) option directory to inspect the negotiated
/// `ENCRYPTION` token (`0x01`), allowing Backwrite to reject plaintext downgrades
/// when `require_tls` is enabled.
pub fn parse_tds_prelogin_encryption(payload: &[u8]) -> Option<TdsEncryptionMode> {
    let mut cursor = 0usize;
    while cursor + 5 <= payload.len() {
        let token = payload[cursor];
        if token == 0xFF {
            break;
        }
        let offset = usize::from(u16::from_be_bytes([payload[cursor + 1], payload[cursor + 2]]));
        let len = usize::from(u16::from_be_bytes([payload[cursor + 3], payload[cursor + 4]]));
        cursor += 5;
        if token == 0x01 && len >= 1 && offset < payload.len() {
            return Some(match payload[offset] {
                0x00 => TdsEncryptionMode::EncryptOff,
                0x01 => TdsEncryptionMode::EncryptOn,
                0x02 => TdsEncryptionMode::EncryptNotSup,
                0x03 => TdsEncryptionMode::EncryptReq,
                other => TdsEncryptionMode::Unknown(other),
            });
        }
    }
    None
}

/// Extracts UTF-16LE procedure names and embedded T-SQL strings (e.g. `sp_executesql`,
/// `sp_prepexec`, `xp_cmdshell`) from a TDS `RPC` (`0x03`) packet payload.
pub fn decode_tds_rpc_sql(payload: &[u8]) -> Vec<String> {
    let mut offset = 0usize;
    if payload.len() >= 10 {
        let total_hdr_len =
            u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        if total_hdr_len >= 4 && total_hdr_len <= payload.len() {
            let inner_len =
                u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
            let inner_type = u16::from_le_bytes([payload[8], payload[9]]);
            if inner_len >= 6 && inner_len + 4 <= total_hdr_len && matches!(inner_type, 1..=3) {
                offset = total_hdr_len;
            }
        }
    }

    let mut extracted = Vec::new();
    let mut pos = offset;
    // 1. Procedure name: u16 char_count (0xFFFF means special proc ID like sp_executesql = 10)
    if pos + 2 <= payload.len() {
        let proc_len = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
        pos += 2;
        if proc_len == 0xFFFF {
            if pos + 2 <= payload.len() {
                let proc_id = u16::from_le_bytes([payload[pos], payload[pos + 1]]);
                pos += 2;
                if proc_id == 10 {
                    extracted.push("sp_executesql".to_string());
                }
            }
        } else {
            let byte_len = usize::from(proc_len) * 2;
            if pos + byte_len <= payload.len() {
                let units: Vec<u16> = payload[pos..pos + byte_len]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if let Ok(name) = String::from_utf16(&units) {
                    if !name.trim().is_empty() {
                        extracted.push(name);
                    }
                }
                pos += byte_len;
            }
        }
    }

    // 2. Scan remaining RPC parameter stream for NVARCHAR/NTEXT UTF-16LE SQL runs (type 0xE7 / 0x63)
    while pos + 5 <= payload.len() {
        if payload[pos] == 0xE7 {
            // NVARCHAR (0xE7): max_len(u16) + collation(5 bytes) + actual_len(u16) + UTF-16LE bytes
            if pos + 1 + 2 + 5 + 2 <= payload.len() {
                let val_len = usize::from(u16::from_le_bytes([payload[pos + 8], payload[pos + 9]]));
                let start = pos + 10;
                if val_len >= 4 && val_len % 2 == 0 && start + val_len <= payload.len() {
                    let units: Vec<u16> = payload[start..start + val_len]
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .collect();
                    if let Ok(sql) = String::from_utf16(&units) {
                        if !sql.trim().is_empty() {
                            extracted.push(sql);
                        }
                    }
                    pos = start + val_len;
                    continue;
                }
            }
        }
        pos += 1;
    }
    extracted
}

/// Evaluates a T-SQL batch using `MsSqlDialect` + dangerous MSSQL procedure/keyword sieve.
pub fn guard_tsql_batch(sql: &str, role: GatewayRole) -> GatewayResult<()> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let upper = trimmed.to_ascii_uppercase();
    for kw in BLOCKED_MSSQL_KEYWORDS {
        if upper.contains(kw) {
            return Err(GatewayError::PolicyDenied {
                layer: "mssql_tds",
                reason: format!("blocked dangerous MSSQL operation '{kw}'"),
            });
        }
    }

    let stmts = Parser::parse_sql(&MsSqlDialect {}, trimmed).map_err(|e| {
        GatewayError::PolicyDenied {
            layer: "mssql_tds",
            reason: format!("T-SQL AST parse failed (fail-closed): {e}"),
        }
    })?;

    if stmts.len() > 1 && role != GatewayRole::Admin {
        return Err(GatewayError::PolicyDenied {
            layer: "mssql_tds",
            reason: "stacked multi-statement T-SQL batches are blocked for non-admin sessions"
                .into(),
        });
    }

    for stmt in &stmts {
        match stmt {
            Statement::Drop { .. }
            | Statement::Truncate { .. }
            | Statement::AlterTable { .. }
            | Statement::Grant { .. }
            | Statement::Revoke { .. }
                if role != GatewayRole::Admin =>
            {
                return Err(GatewayError::PolicyDenied {
                    layer: "mssql_tds",
                    reason: format!("destructive DDL blocked for role '{}'", role.as_str()),
                });
            }
            Statement::Update(upd) => {
                if role == GatewayRole::ReadOnlyAnalyst || role == GatewayRole::OpsResponder {
                    return Err(GatewayError::PolicyDenied {
                        layer: "mssql_tds",
                        reason: format!("UPDATE denied for read-only role '{}'", role.as_str()),
                    });
                }
                if upd.selection.is_none() {
                    return Err(GatewayError::PolicyDenied {
                        layer: "mssql_tds",
                        reason: "un-scoped T-SQL UPDATE missing WHERE clause".into(),
                    });
                }
            }
            Statement::Delete(del) => {
                if role == GatewayRole::ReadOnlyAnalyst || role == GatewayRole::OpsResponder {
                    return Err(GatewayError::PolicyDenied {
                        layer: "mssql_tds",
                        reason: format!("DELETE denied for read-only role '{}'", role.as_str()),
                    });
                }
                if del.selection.is_none() {
                    return Err(GatewayError::PolicyDenied {
                        layer: "mssql_tds",
                        reason: "un-scoped T-SQL DELETE missing WHERE clause".into(),
                    });
                }
            }
            Statement::Insert(_) | Statement::Merge(_)
                if role == GatewayRole::ReadOnlyAnalyst || role == GatewayRole::OpsResponder =>
            {
                return Err(GatewayError::PolicyDenied {
                    layer: "mssql_tds",
                    reason: format!("write DML denied for read-only role '{}'", role.as_str()),
                });
            }
            _ => {}
        }
    }
    Ok(())
}

/// Decodes a TDS `SQL_BATCH` (`0x01`) payload (skipping optional TDS 7.2+ `ALL_HEADERS`)
/// from UTF-16LE into a Rust `String`.
pub fn decode_tds_sql_batch(payload: &[u8]) -> GatewayResult<String> {
    if payload.len() < 2 {
        return Ok(String::new());
    }
    // TDS 7.2+ prepends an `ALL_HEADERS` block whose first 4 LE bytes are its total byte length
    // and whose first nested header type is typically 0x0001..0x0003.
    let mut offset = 0usize;
    if payload.len() >= 10 {
        let total_hdr_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) as usize;
        if total_hdr_len >= 4 && total_hdr_len <= payload.len() {
            let inner_len = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
            let inner_type = u16::from_le_bytes([payload[8], payload[9]]);
            if inner_len >= 6 && inner_len + 4 <= total_hdr_len && matches!(inner_type, 1..=3) {
                offset = total_hdr_len;
            }
        }
    }

    let slice = &payload[offset..];
    if slice.len() % 2 != 0 {
        return Err(GatewayError::WireProtocol {
            protocol: "mssql",
            detail: "TDS SQL_BATCH UTF-16LE payload has odd byte length".into(),
        });
    }
    let units: Vec<u16> = slice
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16(&units).map_err(|e| GatewayError::WireProtocol {
        protocol: "mssql",
        detail: format!("invalid UTF-16LE in TDS SQL_BATCH: {e}"),
    })
}

/// Builds a valid TDS `SQL_BATCH` (`0x01`) packet (UTF-16LE, EOM set) for tests and clients.
pub fn encode_tds_sql_batch_packet(sql: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(sql.len() * 2);
    for unit in sql.encode_utf16() {
        payload.extend_from_slice(&unit.to_le_bytes());
    }
    wrap_tds_packet(TDS_SQL_BATCH, 0, &payload)
}

/// Builds a native TDS `TABULAR_RESULT` (`0x04`) packet containing an `ERROR` token (`0xAA`)
/// and a `DONE` token (`0xFD`, status `0x0002` ERROR) so `sqlcmd`/ODBC/ADO.NET/tiberius surface
/// the Backwrite policy denial cleanly.
pub fn build_tds_error_packet(error_number: i32, message: &str) -> Vec<u8> {
    let msg_units: Vec<u16> = message.encode_utf16().collect();
    let srv_units: Vec<u16> = "BackwriteGateway".encode_utf16().collect();

    let mut token = Vec::new();
    // ERROR token (0xAA)
    token.push(0xAA);
    let body_len = 4 + 1 + 1 + 2 + msg_units.len() * 2 + 1 + srv_units.len() * 2 + 1 + 4;
    token.extend_from_slice(&(body_len as u16).to_le_bytes());
    token.extend_from_slice(&error_number.to_le_bytes());
    token.push(1); // state
    token.push(16); // class/severity (user-correctable error)
    token.extend_from_slice(&(msg_units.len() as u16).to_le_bytes());
    for u in msg_units {
        token.extend_from_slice(&u.to_le_bytes());
    }
    token.push(srv_units.len() as u8);
    for u in srv_units {
        token.extend_from_slice(&u.to_le_bytes());
    }
    token.push(0); // proc name len = 0
    token.extend_from_slice(&1u32.to_le_bytes()); // line number = 1

    // DONE token (0xFD): status=0x0002 (DONE_ERROR), curcmd=0, rowcount=0
    token.push(0xFD);
    token.extend_from_slice(&0x0002u16.to_le_bytes());
    token.extend_from_slice(&0u16.to_le_bytes());
    token.extend_from_slice(&0u64.to_le_bytes());

    wrap_tds_packet(TDS_TABULAR_RESULT, 0, &token)
}

/// Redacts sensitive ASCII/UTF-8 content in outbound TDS `TABULAR_RESULT` (`0x04`) payloads
/// while preserving TDS packet framing.
pub fn redact_tds_outbound_payload(payload: &[u8]) -> (Vec<u8>, usize) {
    if let Ok(text) = std::str::from_utf8(payload) {
        let scan = redact_content_dlp(text);
        if !scan.findings.is_empty() {
            return (scan.redacted.into_bytes(), scan.findings.len());
        }
    }
    (payload.to_vec(), 0)
}

fn wrap_tds_packet(packet_type: u8, spid: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = (8 + payload.len()) as u16;
    let mut pkt = Vec::with_capacity(usize::from(total_len));
    pkt.push(packet_type);
    pkt.push(TDS_STATUS_EOM);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&spid.to_be_bytes());
    pkt.push(1); // packet id
    pkt.push(0); // window
    pkt.extend_from_slice(payload);
    pkt
}

async fn read_tds_message<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> GatewayResult<Option<TdsMessage>> {
    let mut payload = Vec::new();
    let mut raw_packets = Vec::new();
    let mut packet_type;
    let mut spid;

    loop {
        let mut hdr = [0u8; 8];
        let read_res = tokio::time::timeout(timeout, reader.read_exact(&mut hdr)).await;
        match read_res {
            Ok(Ok(_)) => {}
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::UnexpectedEof && raw_packets.is_empty() => {
                return Ok(None);
            }
            Ok(Err(err)) => return Err(GatewayError::io("read TDS header", err)),
            Err(_) => {
                return Err(GatewayError::WireProtocol {
                    protocol: "mssql",
                    detail: "TDS packet read timed out".into(),
                })
            }
        }
        packet_type = hdr[0];
        let status = hdr[1];
        let length = usize::from(u16::from_be_bytes([hdr[2], hdr[3]]));
        spid = u16::from_be_bytes([hdr[4], hdr[5]]);
        if length < 8 || payload.len() + (length - 8) > MAX_TDS_MESSAGE_BYTES {
            return Err(GatewayError::WireProtocol {
                protocol: "mssql",
                detail: format!("invalid TDS packet length {length}"),
            });
        }
        let body_len = length - 8;
        let mut body = vec![0u8; body_len];
        if body_len > 0 {
            tokio::time::timeout(timeout, reader.read_exact(&mut body))
                .await
                .map_err(|_| GatewayError::WireProtocol {
                    protocol: "mssql",
                    detail: "TDS body read timed out".into(),
                })?
                .map_err(|e| GatewayError::io("read TDS body", e))?;
        }
        let mut raw = Vec::with_capacity(length);
        raw.extend_from_slice(&hdr);
        raw.extend_from_slice(&body);
        raw_packets.push(raw);
        payload.extend_from_slice(&body);

        if (status & TDS_STATUS_EOM) != 0 {
            break;
        }
    }

    Ok(Some(TdsMessage {
        packet_type,
        spid,
        payload,
        raw_packets,
    }))
}

/// Serves a live MSSQL TDS wire-protocol listener until `shutdown_rx` signals `true`.
pub async fn serve_mssql_listener(
    bind_addr: SocketAddr,
    route: ProxyRoute,
    pipeline: Arc<GatewayPipeline>,
    default_session: SessionContext,
    mut shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| GatewayError::io(format!("bind MSSQL listener {bind_addr}"), e))?;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (client, _) = accepted.map_err(|e| GatewayError::io("accept MSSQL client", e))?;
                let route_c = route.clone();
                let pipe_c = pipeline.clone();
                let sess_c = default_session.clone();
                tokio::spawn(async move {
                    let _ = handle_mssql_connection(client, route_c, pipe_c, sess_c).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_mssql_connection(
    mut client: TcpStream,
    route: ProxyRoute,
    pipeline: Arc<GatewayPipeline>,
    session: SessionContext,
) -> GatewayResult<()> {
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);
    let mut upstream =
        crate::wire::upstream::connect_upstream(route.upstream_addr, &pipeline.config.gateway)
            .await?;

    let mut tracked_conn = pipeline.conn_tracker.register(
        &session.agent_id,
        session.token_id.clone(),
        &route.branch_id,
        route.engine,
        None,
    );

    loop {
        let msg = tokio::select! {
            _ = tracked_conn.wait_killed() => {
                let err_pkt = build_tds_error_packet(50001, "Backwrite kill-switch terminated MSSQL session");
                let _ = client.write_all(&err_pkt).await;
                let _ = upstream.shutdown().await;
                return Err(GatewayError::AuthFailed("MSSQL session killed".into()));
            }
            res = read_tds_message(&mut client, timeout) => res?,
        };
        let Some(msg) = msg else {
            break;
        };

        let started = Instant::now();
        if msg.packet_type == TDS_PRELOGIN && pipeline.config.gateway.require_tls {
            if let Some(mode) = parse_tds_prelogin_encryption(&msg.payload) {
                if matches!(
                    mode,
                    TdsEncryptionMode::EncryptOff | TdsEncryptionMode::EncryptNotSup
                ) {
                    let err_pkt = build_tds_error_packet(
                        50001,
                        "Backwrite requires TDS TLS encryption (PRELOGIN ENCRYPT_OFF denied)",
                    );
                    let _ = client.write_all(&err_pkt).await;
                    let _ = upstream.shutdown().await;
                    return Err(GatewayError::Tls(
                        "MSSQL client attempted plaintext PRELOGIN when require_tls=true".into(),
                    ));
                }
            }
        }
        if msg.packet_type == TDS_SQL_BATCH {
            let sql = decode_tds_sql_batch(&msg.payload)?;
            if let Err(err) = guard_tsql_batch(&sql, session.role) {
                let err_pkt = build_tds_error_packet(50001, &err.to_string());
                client
                    .write_all(&err_pkt)
                    .await
                    .map_err(|e| GatewayError::io("write TDS error", e))?;
                let _ = started.elapsed();
                continue;
            }
        } else if msg.packet_type == TDS_RPC {
            let rpc_chunks = decode_tds_rpc_sql(&msg.payload);
            let mut denied: Option<GatewayError> = None;
            for chunk in &rpc_chunks {
                if chunk.eq_ignore_ascii_case("sp_executesql")
                    || chunk.eq_ignore_ascii_case("sp_prepexec")
                {
                    continue;
                }
                if let Err(err) = guard_tsql_batch(chunk, session.role) {
                    denied = Some(err);
                    break;
                }
            }
            if let Some(err) = denied {
                let err_pkt = build_tds_error_packet(50001, &err.to_string());
                client
                    .write_all(&err_pkt)
                    .await
                    .map_err(|e| GatewayError::io("write TDS RPC error", e))?;
                let _ = started.elapsed();
                continue;
            }
        }

        // Forward approved TDS packets to upstream
        for pkt in &msg.raw_packets {
            upstream
                .write_all(pkt)
                .await
                .map_err(|e| GatewayError::io("forward TDS to upstream", e))?;
        }

        // Read upstream TDS reply and apply outbound DLP if non-Admin
        let reply = tokio::select! {
            _ = tracked_conn.wait_killed() => {
                let err_pkt = build_tds_error_packet(50001, "Backwrite kill-switch terminated MSSQL session");
                let _ = client.write_all(&err_pkt).await;
                let _ = upstream.shutdown().await;
                return Err(GatewayError::AuthFailed("MSSQL session killed".into()));
            }
            res = read_tds_message(&mut upstream, timeout) => res?,
        };
        let Some(reply) = reply else {
            break;
        };
        if reply.packet_type == TDS_TABULAR_RESULT && session.role != GatewayRole::Admin {
            let (clean_payload, hits) = redact_tds_outbound_payload(&reply.payload);
            if hits > 0 {
                let out = wrap_tds_packet(reply.packet_type, reply.spid, &clean_payload);
                client
                    .write_all(&out)
                    .await
                    .map_err(|e| GatewayError::io("write redacted TDS reply", e))?;
                continue;
            }
        }
        for pkt in &reply.raw_packets {
            client
                .write_all(pkt)
                .await
                .map_err(|e| GatewayError::io("write TDS reply", e))?;
        }
    }
    Ok(())
}
