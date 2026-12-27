// SPDX-License-Identifier: Apache-2.0

//! MySQL (`8.0`, `8.4`, `9.7`) wire-protocol TCP proxy:
//! - Relays server greeting and client auth handshake (`caching_sha2_password` / native)
//! - Intercepts `COM_QUERY` (`0x03`) and `COM_STMT_PREPARE` (`0x16`)
//! - Rewrites SQL and masks/decrypts/strips `ResultSet` text rows on the wire
//! - Scrubs PII leaks from `ERR_Packet` (`0xFF`) responses before reaching agents

use crate::ast_guard::{SqlDialect, StatementKind};
use crate::auth::SessionContext;
use crate::crypto::{scrub_error_message, ColumnPolicy};
use crate::error::{GatewayError, GatewayResult};
use crate::policy::PolicyEvaluator;
use crate::wire::{elapsed_us, GatewayPipeline, PreparedQuery, ProxyRoute, WireProxy};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

const COM_QUIT: u8 = 0x01;
const COM_QUERY: u8 = 0x03;
const COM_STMT_PREPARE: u8 = 0x16;
const COM_STMT_EXECUTE: u8 = 0x17;

/// Standalone MySQL wire-protocol proxy implementing [`WireProxy`].
pub struct MysqlWireProxy {
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
    dialect: SqlDialect,
}

impl MysqlWireProxy {
    /// Creates a new MySQL wire proxy for `route`.
    pub fn new(pipeline: GatewayPipeline, route: ProxyRoute, session: SessionContext) -> Self {
        Self {
            pipeline,
            route,
            session,
            dialect: SqlDialect::Mysql,
        }
    }
}

#[async_trait]
impl WireProxy for MysqlWireProxy {
    fn protocol_name(&self) -> &'static str {
        "mysql"
    }

    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind mysql proxy {bind_addr}"), e))?;
        serve_mysql_listener(
            listener,
            self.pipeline.clone(),
            self.route.clone(),
            self.session.clone(),
            self.dialect,
            shutdown_rx,
        )
        .await
    }
}

/// Accepts and proxies MySQL/MariaDB wire connections on `listener` until `shutdown_rx` fires.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_mysql_listener(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
    dialect: SqlDialect,
    shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    serve_mysql_listener_tls(
        listener,
        pipeline,
        route,
        default_session,
        dialect,
        None,
        shutdown_rx,
    )
    .await
}

/// Accepts and proxies MySQL/MariaDB wire connections with optional TLS 1.3 / mTLS (`CLIENT_SSL`).
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_mysql_listener_tls(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
    dialect: SqlDialect,
    tls_config: Option<Arc<rustls::ServerConfig>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            Some(result) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = result { tracing::warn!(%error, "gateway connection task failed"); }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((client, peer_addr)) = accepted else {
                    break;
                };
                let pipe = pipeline.clone();
                let rt = route.clone();
                let sess = default_session.clone();
                let tls = tls_config.clone();
                connections.spawn(async move {
                    let sess = pipe.resolve_tailnet_session(peer_addr, sess).await;
                    let _ = handle_mysql_connection(client, pipe, rt, sess, dialect, tls).await;
                });
            }
        }
    }
    // Stop accepting first, allow in-flight operations to finish, then enforce the drain deadline.
    let drained = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "gateway connection drain failed");
            }
        }
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    Ok(())
}

const MYSQL_CLIENT_SSL: u32 = 0x0000_0800;

async fn handle_mysql_connection(
    mut client: TcpStream,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
    dialect: SqlDialect,
    tls_config: Option<Arc<rustls::ServerConfig>>,
) -> GatewayResult<()> {
    let _permit = pipeline
        .limits
        .acquire_connection(&session.agent_id, &route.branch_id)?;
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    let mut upstream =
        crate::wire::upstream::connect_upstream(route.upstream_addr, &pipeline.config.gateway)
            .await?;

    // 1. Relay server greeting -> client
    let Some((seq, greeting)) = read_mysql_packet(&mut upstream, max_pkt, timeout).await? else {
        return Ok(());
    };
    write_mysql_packet(&mut client, seq, &greeting).await?;

    // 2. Read client response; handle MySQL `SSLRequest` (32-byte packet with `CLIENT_SSL` flag) if TLS is configured.
    let Some((c_seq, first_resp)) = read_mysql_packet(&mut client, max_pkt, timeout).await? else {
        return Ok(());
    };
    let is_ssl_request = first_resp.len() == 32
        && (u32::from_le_bytes([first_resp[0], first_resp[1], first_resp[2], first_resp[3]])
            & MYSQL_CLIENT_SSL)
            != 0;
    if is_ssl_request {
        let Some(cfg) = tls_config else {
            let err_pkt = build_mysql_err_packet(
                2026,
                "HY000",
                "MySQL TLS requested but gateway TLS is not configured",
            );
            let _ = write_mysql_packet(&mut client, c_seq.wrapping_add(1), &err_pkt).await;
            return Err(GatewayError::Tls(
                "MySQL CLIENT_SSL requested without TLS config".into(),
            ));
        };
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let guard = crate::wire::upstream::TlsAcceptGuard::from_config(&pipeline.config.gateway);
        let mut tls_client = guard.accept(&acceptor, client).await?;
        let mut session = session;
        let peer = crate::wire::upstream::extract_mtls_peer_details(
            tls_client.get_ref().1.peer_certificates(),
        );
        if let Some(ref peer_info) = peer {
            crate::wire::upstream::verify_mtls_peer_policy(
                peer_info,
                &pipeline.revoked_certs,
                pipeline.config.gateway.mtls_enabled,
            )?;
            session.agent_id = peer_info.agent_id.clone();
        } else if pipeline.config.gateway.mtls_enabled {
            return Err(GatewayError::Tls(
                "mTLS client certificate required for MySQL/MariaDB session".into(),
            ));
        }
        let posture = crate::wire::upstream::extract_tls_posture(
            tls_client.get_ref().1,
            peer.as_ref(),
            upstream.is_tls_verified(),
        );
        tracing::info!(
            agent_id = %session.agent_id,
            branch_id = %route.branch_id,
            tls_version = %posture.tls_version,
            cipher_suite = %posture.cipher_suite,
            sni = ?posture.sni,
            cert_san = ?posture.cert_san,
            cert_sha256_full = ?posture.cert_sha256_full,
            upstream_tls_verified = posture.upstream_tls_verified,
            "mysql TLS/mTLS session posture verified"
        );
        let Some((auth_seq, auth_resp)) =
            read_mysql_packet(&mut tls_client, max_pkt, timeout).await?
        else {
            return Ok(());
        };
        return finish_mysql_handshake_and_loop(
            tls_client, upstream, pipeline, route, session, dialect, auth_seq, auth_resp,
        )
        .await;
    }

    // Prevent STARTTLS stripping: hard-reject plaintext auth handshake when TLS/mTLS is required.
    if pipeline.config.gateway.require_tls || pipeline.config.gateway.mtls_enabled {
        let err_pkt = build_mysql_err_packet(
            3159,
            "HY000",
            "Connections using insecure transport are prohibited; CLIENT_SSL is required",
        );
        let _ = write_mysql_packet(&mut client, c_seq.wrapping_add(1), &err_pkt).await;
        return Err(GatewayError::Tls(
            "plaintext MySQL/MariaDB handshake rejected (require_tls/mtls_enabled)".into(),
        ));
    }

    finish_mysql_handshake_and_loop(
        client, upstream, pipeline, route, session, dialect, c_seq, first_resp,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_mysql_handshake_and_loop<S, U>(
    mut client: S,
    mut upstream: U,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
    _dialect: SqlDialect,
    c_seq: u8,
    auth_resp: Vec<u8>,
) -> GatewayResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    let mysql_user = extract_mysql_handshake_username(&auth_resp);
    let session = match pipeline.authenticate_wire_secret(
        mysql_user
            .as_deref()
            .filter(|value| value.starts_with("bw_tok_") || value.matches('.').count() == 2),
        &route.branch_id,
        &session,
    ) {
        Ok(s) => s,
        Err(err) => {
            let err_pkt = build_mysql_err_packet(1045, "28000", &err.to_string());
            let _ = write_mysql_packet(&mut client, c_seq.wrapping_add(1), &err_pkt).await;
            return Err(err);
        }
    };
    write_mysql_packet(&mut upstream, c_seq, &auth_resp).await?;

    let Some((s_seq, auth_res)) = read_mysql_packet(&mut upstream, max_pkt, timeout).await? else {
        return Ok(());
    };
    let clean_auth = if auth_res.first().copied() == Some(0xFF) {
        scrub_mysql_err_packet(&auth_res)
    } else {
        auth_res
    };
    write_mysql_packet(&mut client, s_seq, &clean_auth).await?;
    if clean_auth.first().copied() == Some(0xFF) {
        return Ok(());
    }

    if pipeline.config.guardrails.inject_session_context {
        let timeout_ms = pipeline.config.guardrails.statement_timeout_ms;
        let ctx_sql = format!("SET SESSION max_execution_time = {timeout_ms}");
        let mut pkt = Vec::with_capacity(1 + ctx_sql.len());
        pkt.push(COM_QUERY);
        pkt.extend_from_slice(ctx_sql.as_bytes());
        let _ = write_mysql_packet(&mut upstream, 0, &pkt).await;
        let _ = read_mysql_packet(&mut upstream, max_pkt, timeout).await;
    }

    // 3. Command phase loop (`COM_QUERY`, `COM_STMT_PREPARE`, `COM_STMT_EXECUTE`, etc.)
    let mut prepared_stmts: HashMap<u32, (PreparedQuery, String)> = HashMap::new();
    let mut tracked_conn = pipeline.conn_tracker.register(
        &session.agent_id,
        session.token_id.clone(),
        &route.branch_id,
        route.engine,
        None,
    );
    loop {
        let next_pkt = tokio::select! {
            _ = tracked_conn.wait_killed() => {
                // Immediately shut down upstream MySQL/MariaDB socket so any open transaction rolls back.
                let _ = upstream.shutdown().await;
                let err_pkt = build_mysql_err_packet(
                    1317,
                    "70100",
                    "session terminated immediately by Backwrite kill-switch / revocation",
                );
                let _ = write_mysql_packet(&mut client, 1, &err_pkt).await;
                return Err(GatewayError::AuthFailed(
                    "mysql session terminated by active kill-switch".into(),
                ));
            }
            res = read_mysql_packet(&mut client, max_pkt, timeout) => res?,
        };
        let Some((cmd_seq, payload)) = next_pkt else {
            break;
        };
        let Some(&cmd) = payload.first() else {
            break;
        };
        if cmd == COM_QUIT {
            let _ = write_mysql_packet(&mut upstream, cmd_seq, &payload).await;
            break;
        }

        let schema_map = pipeline.get_branch_schema(&route.branch_id);
        if cmd == COM_QUERY || cmd == COM_STMT_PREPARE {
            let raw_sql = String::from_utf8_lossy(&payload[1..]).into_owned();
            match pipeline.prepare_sql(
                &session,
                &route.branch_id,
                route.engine,
                route.environment,
                &raw_sql,
                &schema_map,
            ) {
                Ok(prep) => {
                    if cmd == COM_QUERY
                        && pipeline.config.guardrails.preflight_explain
                        && prep.parsed.kind == StatementKind::Select
                        && !prep.parsed.is_introspection
                    {
                        if let Err(err) = run_mysql_preflight_explain(
                            &mut upstream,
                            &prep.rewritten.sql,
                            pipeline.config.guardrails.block_seq_scan_over_rows,
                            max_pkt,
                            timeout,
                        )
                        .await
                        {
                            let err_pkt = build_mysql_err_packet(1142, "42000", &err.to_string());
                            write_mysql_packet(&mut client, cmd_seq.wrapping_add(1), &err_pkt)
                                .await?;
                            continue;
                        }
                    }
                    let mut fwd = Vec::with_capacity(1 + prep.rewritten.sql.len());
                    fwd.push(cmd);
                    fwd.extend_from_slice(prep.rewritten.sql.as_bytes());
                    write_mysql_packet(&mut upstream, cmd_seq, &fwd).await?;
                    if cmd == COM_STMT_PREPARE {
                        if let Some((r_seq, resp)) =
                            read_mysql_packet(&mut upstream, max_pkt, timeout).await?
                        {
                            if resp.first().copied() == Some(0x00) && resp.len() >= 5 {
                                let stmt_id =
                                    u32::from_le_bytes([resp[1], resp[2], resp[3], resp[4]]);
                                prepared_stmts.insert(stmt_id, (prep, raw_sql));
                            }
                            let clean = if resp.first().copied() == Some(0xFF) {
                                scrub_mysql_err_packet(&resp)
                            } else {
                                resp
                            };
                            write_mysql_packet(&mut client, r_seq, &clean).await?;
                        }
                    } else {
                        relay_mysql_response(
                            &mut upstream,
                            &mut client,
                            &pipeline,
                            &session,
                            &route,
                            &prep,
                            &raw_sql,
                        )
                        .await?;
                    }
                }
                Err(err) => {
                    let err_pkt = build_mysql_err_packet(1142, "42000", &err.to_string());
                    write_mysql_packet(&mut client, cmd_seq.wrapping_add(1), &err_pkt).await?;
                }
            }
        } else if cmd == COM_STMT_EXECUTE && payload.len() >= 5 {
            let stmt_id = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
            write_mysql_packet(&mut upstream, cmd_seq, &payload).await?;
            if let Some((prep, raw_sql)) = prepared_stmts.get(&stmt_id).cloned() {
                relay_mysql_response(
                    &mut upstream,
                    &mut client,
                    &pipeline,
                    &session,
                    &route,
                    &prep,
                    &raw_sql,
                )
                .await?;
            } else if let Some((r_seq, resp)) =
                read_mysql_packet(&mut upstream, max_pkt, timeout).await?
            {
                let clean = if resp.first().copied() == Some(0xFF) {
                    scrub_mysql_err_packet(&resp)
                } else {
                    resp
                };
                write_mysql_packet(&mut client, r_seq, &clean).await?;
            }
        } else {
            write_mysql_packet(&mut upstream, cmd_seq, &payload).await?;
            if let Some((r_seq, resp)) = read_mysql_packet(&mut upstream, max_pkt, timeout).await? {
                let clean = if resp.first().copied() == Some(0xFF) {
                    scrub_mysql_err_packet(&resp)
                } else {
                    resp
                };
                write_mysql_packet(&mut client, r_seq, &clean).await?;
            }
        }
    }

    Ok(())
}

async fn run_mysql_preflight_explain<U: AsyncRead + AsyncWrite + Unpin>(
    upstream: &mut U,
    sql: &str,
    max_seq_scan_rows: u64,
    max_pkt: usize,
    timeout: Duration,
) -> GatewayResult<()> {
    let explain_sql = format!("EXPLAIN {sql}");
    let mut pkt = Vec::with_capacity(1 + explain_sql.len());
    pkt.push(COM_QUERY);
    pkt.extend_from_slice(explain_sql.as_bytes());
    write_mysql_packet(upstream, 0, &pkt).await?;

    let Some((_, first)) = read_mysql_packet(upstream, max_pkt, timeout).await? else {
        return Ok(());
    };
    let head = first.first().copied().unwrap_or(0);
    if head == 0x00 || head == 0xFF {
        return Ok(());
    }
    let col_count = usize::from(head);
    let mut type_idx = None;
    let mut rows_idx = None;
    for i in 0..col_count {
        let Some((_, c_body)) = read_mysql_packet(upstream, max_pkt, timeout).await? else {
            return Ok(());
        };
        let name = extract_mysql_col_name(&c_body).to_ascii_lowercase();
        if name == "type" {
            type_idx = Some(i);
        } else if name == "rows" {
            rows_idx = Some(i);
        }
    }
    let mut saw_col_eof = false;
    let mut violation: Option<u64> = None;
    loop {
        let Some((_, row_pkt)) = read_mysql_packet(upstream, max_pkt, timeout).await? else {
            break;
        };
        let tag = row_pkt.first().copied().unwrap_or(0);
        if tag == 0xFE && row_pkt.len() < 9 {
            if saw_col_eof {
                break;
            }
            saw_col_eof = true;
            continue;
        }
        if tag == 0xFF {
            break;
        }
        let cells = parse_mysql_text_row(&row_pkt, col_count);
        let is_all_scan = type_idx
            .and_then(|i| cells.get(i).and_then(|v| v.as_deref()))
            .is_some_and(|t| t.eq_ignore_ascii_case("ALL"));
        let est_rows = rows_idx
            .and_then(|i| cells.get(i).and_then(|v| v.as_deref()))
            .and_then(|r| r.parse::<u64>().ok())
            .unwrap_or(0);
        if is_all_scan && est_rows > max_seq_scan_rows {
            violation = Some(est_rows);
        }
    }
    if let Some(est) = violation {
        return Err(GatewayError::SqlGuardrailRejected(format!(
            "MySQL EXPLAIN full table scan (ALL) estimated {est} rows exceeds limit {max_seq_scan_rows}"
        )));
    }
    Ok(())
}

async fn relay_mysql_response<U: AsyncRead + Unpin, S: AsyncWrite + Unpin>(
    upstream: &mut U,
    client: &mut S,
    pipeline: &GatewayPipeline,
    session: &SessionContext,
    route: &ProxyRoute,
    prep: &PreparedQuery,
    raw_sql: &str,
) -> GatewayResult<()> {
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    let Some((first_seq, first_body)) = read_mysql_packet(upstream, max_pkt, timeout).await? else {
        return Ok(());
    };
    let head = first_body.first().copied().unwrap_or(0);
    // OK (0x00) or ERR (0xFF)
    if head == 0x00 || head == 0xFF {
        let out = if head == 0xFF {
            scrub_mysql_err_packet(&first_body)
        } else {
            first_body
        };
        write_mysql_packet(client, first_seq, &out).await?;
        pipeline
            .audit
            .record_query(&crate::audit::AuditQueryInput {
                trace_id: &prep.trace_id,
                agent_id: &session.agent_id,
                role: session.role,
                branch_id: &route.branch_id,
                engine: route.engine,
                raw_sql,
                tables_touched: &prep.parsed.tables,
                columns_masked: &[],
                rows_returned: 0,
                outcome: prep.decision.outcome,
                latency_us: elapsed_us(prep.started),
            })?;
        return Ok(());
    }

    // ResultSet: first_body is column count (length-encoded integer).
    let col_count = usize::from(head);
    let mut col_defs: Vec<(u8, String, Vec<u8>)> = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let Some((c_seq, c_body)) = read_mysql_packet(upstream, max_pkt, timeout).await? else {
            return Ok(());
        };
        let col_name = extract_mysql_col_name(&c_body);
        col_defs.push((c_seq, col_name, c_body));
    }

    let rules = pipeline
        .policy
        .resolve_ruleset(&session.agent_id, session.role);
    let primary_table = prep.parsed.tables.first().map(String::as_str);
    if let Some(tbl) = primary_table {
        if !prep.parsed.is_introspection && col_defs.len() >= 2 {
            let names: Vec<String> = col_defs.iter().map(|(_, n, _)| n.clone()).collect();
            pipeline.register_branch_schema(&route.branch_id, tbl, names);
        }
    }
    let mut visible_indices = Vec::new();
    let mut col_policies = Vec::new();
    let mut masked_cols = Vec::new();

    for (idx, (_, name, _)) in col_defs.iter().enumerate() {
        let pol = rules.column_policy(primary_table, name);
        if pol == ColumnPolicy::DenyHidden {
            if !masked_cols.contains(name) {
                masked_cols.push(name.clone());
            }
            continue;
        }
        if matches!(
            pol,
            ColumnPolicy::MaskRead
                | ColumnPolicy::CiphertextOnly
                | ColumnPolicy::BlindIndexOnly
                | ColumnPolicy::SyntheticSwap
        ) && !masked_cols.contains(name)
        {
            masked_cols.push(name.clone());
        }
        visible_indices.push(idx);
        col_policies.push(pol);
    }

    // Write adjusted column count and visible column definitions.
    let mut out_seq = first_seq;
    let vis_count = u8::try_from(visible_indices.len()).unwrap_or(0);
    write_mysql_packet(client, out_seq, &[vis_count]).await?;
    out_seq = out_seq.wrapping_add(1);
    for &idx in &visible_indices {
        write_mysql_packet(client, out_seq, &col_defs[idx].2).await?;
        out_seq = out_seq.wrapping_add(1);
    }

    // Relay optional EOF marker between column definitions and rows, then transform rows.
    let mut row_count = 0u64;
    let mut egress_bytes = 0u64;
    let mut saw_col_eof = false;
    let tbl_prefix = primary_table.unwrap_or("table");
    let max_resp_bytes = pipeline.config.limits.max_response_bytes;
    let max_stream_ms = pipeline.config.limits.max_query_stream_ms;
    let stream_start = Instant::now();

    loop {
        if max_stream_ms > 0 && stream_start.elapsed().as_millis() as u64 > max_stream_ms {
            let err_pkt = build_mysql_err_packet(
                3024,
                "HY000",
                &format!("query response streaming exceeded {max_stream_ms}ms cap"),
            );
            write_mysql_packet(client, out_seq, &err_pkt).await?;
            return Err(GatewayError::RateLimited(format!(
                "mysql query stream exceeded {max_stream_ms}ms"
            )));
        }
        let Some((_, pkt)) = read_mysql_packet(upstream, max_pkt, timeout).await? else {
            break;
        };
        let tag = pkt.first().copied().unwrap_or(0);
        if tag == 0xFE && pkt.len() < 9 {
            write_mysql_packet(client, out_seq, &pkt).await?;
            out_seq = out_seq.wrapping_add(1);
            if saw_col_eof {
                break;
            }
            saw_col_eof = true;
            continue;
        }
        if tag == 0xFF {
            let clean = scrub_mysql_err_packet(&pkt);
            write_mysql_packet(client, out_seq, &clean).await?;
            break;
        }
        // Support both Binary Protocol Resultset Row (0x00 header + null bitmap for COM_STMT_EXECUTE)
        // and Text Protocol Resultset Row (length-encoded strings per column).
        let is_binary_row = tag == 0x00 && pkt.len() > (col_count + 9) / 8;
        let cells = if is_binary_row {
            parse_mysql_binary_string_row(&pkt, col_count)
        } else {
            parse_mysql_text_row(&pkt, col_count)
        };
        if prep.parsed.is_introspection {
            let col_idx = col_defs.iter().position(|(_, n, _)| {
                let lc = n.to_ascii_lowercase();
                lc == "column_name" || lc == "field" || lc == "name"
            });
            let tbl_idx = col_defs.iter().position(|(_, n, _)| {
                let lc = n.to_ascii_lowercase();
                lc == "table_name"
            });
            if let Some(ci) = col_idx {
                if let Some(Some(cname)) = cells.get(ci) {
                    let tname = tbl_idx.and_then(|ti| cells.get(ti).and_then(|o| o.as_deref()));
                    if rules.column_policy(tname, cname) == ColumnPolicy::DenyHidden {
                        continue;
                    }
                }
            }
        }
        let mut out_cells: Vec<Option<String>> = Vec::with_capacity(visible_indices.len());
        for (slot, &orig_idx) in visible_indices.iter().enumerate() {
            let col_name = &col_defs[orig_idx].1;
            let pol = col_policies[slot];
            match cells.get(orig_idx).cloned().flatten() {
                None => out_cells.push(None),
                Some(raw_val) => {
                    let aad = format!("{tbl_prefix}.{col_name}");
                    let mut transformed = pipeline
                        .crypto
                        .transform_for_read(&raw_val, pol, col_name, &aad)?;
                    if session.role != crate::auth::GatewayRole::Admin {
                        if let Some(s) = transformed {
                            let dlp = crate::dlp::redact_content_dlp(&s);
                            if !dlp.findings.is_empty() {
                                pipeline.audit.metrics().record_dlp_findings(&dlp.findings);
                                transformed = Some(dlp.redacted);
                            } else {
                                transformed = Some(s);
                            }
                        }
                    }
                    if let Some(ref s) = transformed {
                        egress_bytes =
                            egress_bytes.saturating_add(u64::try_from(s.len()).unwrap_or(0));
                    }
                    out_cells.push(transformed);
                }
            }
        }
        if max_resp_bytes > 0 && egress_bytes > max_resp_bytes {
            let err_pkt = build_mysql_err_packet(
                1118,
                "42000",
                &format!(
                    "response payload exceeded per-response cap of {max_resp_bytes} bytes (blocked)"
                ),
            );
            write_mysql_packet(client, out_seq, &err_pkt).await?;
            return Err(GatewayError::RateLimited(format!(
                "mysql response exceeded {max_resp_bytes} bytes"
            )));
        }
        row_count = row_count.saturating_add(1);
        let encoded_row = if is_binary_row {
            encode_mysql_binary_string_row(&out_cells)
        } else {
            encode_mysql_text_row(&out_cells)
        };
        write_mysql_packet(client, out_seq, &encoded_row).await?;
        out_seq = out_seq.wrapping_add(1);
    }

    if let Err(err) = pipeline
        .limits
        .record_egress(&session.agent_id, row_count, egress_bytes)
    {
        let err_pkt = build_mysql_err_packet(1226, "42000", &err.to_string());
        let _ = write_mysql_packet(client, out_seq, &err_pkt).await;
        return Err(err);
    }
    pipeline
        .audit
        .record_query(&crate::audit::AuditQueryInput {
            trace_id: &prep.trace_id,
            agent_id: &session.agent_id,
            role: session.role,
            branch_id: &route.branch_id,
            engine: route.engine,
            raw_sql,
            tables_touched: &prep.parsed.tables,
            columns_masked: &masked_cols,
            rows_returned: row_count,
            outcome: prep.decision.outcome,
            latency_us: elapsed_us(prep.started),
        })?;
    Ok(())
}

/// Parses a MySQL binary protocol ResultSet row (`0x00` + null-bitmap + lenenc strings).
fn parse_mysql_binary_string_row(pkt: &[u8], col_count: usize) -> Vec<Option<String>> {
    let bitmap_len = (col_count + 9) / 8;
    if pkt.len() < 1 + bitmap_len {
        return vec![None; col_count];
    }
    let bitmap = &pkt[1..1 + bitmap_len];
    let mut pos = 1 + bitmap_len;
    let mut out = Vec::with_capacity(col_count);
    for col in 0..col_count {
        let byte_idx = (col + 2) / 8;
        let bit_idx = (col + 2) % 8;
        if (bitmap[byte_idx] & (1 << bit_idx)) != 0 {
            out.push(None);
            continue;
        }
        if let Some((len, next_pos)) = read_lenenc_int_local(pkt, pos) {
            let end = next_pos.saturating_add(len).min(pkt.len());
            out.push(Some(
                String::from_utf8_lossy(&pkt[next_pos..end]).into_owned(),
            ));
            pos = end;
        } else {
            out.push(None);
        }
    }
    out
}

/// Encodes a MySQL binary protocol ResultSet row (`0x00` + null-bitmap + lenenc strings).
fn encode_mysql_binary_string_row(cells: &[Option<String>]) -> Vec<u8> {
    let bitmap_len = (cells.len() + 9) / 8;
    let mut out = vec![0x00u8; 1 + bitmap_len];
    for (col, cell) in cells.iter().enumerate() {
        if cell.is_none() {
            let byte_idx = (col + 2) / 8;
            let bit_idx = (col + 2) % 8;
            out[1 + byte_idx] |= 1 << bit_idx;
        }
    }
    for cell in cells.iter().flatten() {
        let bytes = cell.as_bytes();
        write_lenenc_int_local(&mut out, bytes.len());
        out.extend_from_slice(bytes);
    }
    out
}

fn read_lenenc_int_local(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *buf.get(pos)?;
    match first {
        0..=250 => Some((first as usize, pos + 1)),
        0xFC => {
            let v = u16::from_le_bytes([*buf.get(pos + 1)?, *buf.get(pos + 2)?]) as usize;
            Some((v, pos + 3))
        }
        0xFD => {
            let v = (*buf.get(pos + 1)? as usize)
                | ((*buf.get(pos + 2)? as usize) << 8)
                | ((*buf.get(pos + 3)? as usize) << 16);
            Some((v, pos + 4))
        }
        _ => None,
    }
}

fn write_lenenc_int_local(out: &mut Vec<u8>, len: usize) {
    if len < 251 {
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0xFC);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        out.push(0xFD);
        out.push((len & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
    }
}

/// Builds a compliant MySQL/MariaDB `ERR_Packet` (`0xFF`) with error code, SQLSTATE, and scrubbed message.
pub fn build_mysql_err_packet(error_code: u16, sqlstate: &str, message: &str) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0xFF);
    buf.extend_from_slice(&error_code.to_le_bytes());
    buf.push(b'#');
    let state = &sqlstate.as_bytes()[..5.min(sqlstate.len())];
    buf.extend_from_slice(state);
    buf.resize(9, b'0');
    buf.extend_from_slice(scrub_error_message(message).as_bytes());
    buf
}

/// Scrubs PII from a MySQL/MariaDB `ERR_Packet` (`0xFF`) payload.
pub fn scrub_mysql_err_packet(pkt: &[u8]) -> Vec<u8> {
    if pkt.len() < 9 || pkt[0] != 0xFF || pkt[3] != b'#' {
        return pkt.to_vec();
    }
    let msg = String::from_utf8_lossy(&pkt[9..]);
    let clean = scrub_error_message(&msg);
    let mut out = Vec::with_capacity(9 + clean.len());
    out.extend_from_slice(&pkt[..9]);
    out.extend_from_slice(clean.as_bytes());
    out
}

/// Extracts the column name (5th length-encoded string) from a MySQL `ColumnDefinition41` packet.
pub fn extract_mysql_col_name(body: &[u8]) -> String {
    let mut pos = 0usize;
    for field_idx in 0..5 {
        let Some((len, next_pos)) = read_lenenc_int(body, pos) else {
            return format!("col_{field_idx}");
        };
        pos = next_pos;
        if pos + len > body.len() {
            return format!("col_{field_idx}");
        }
        if field_idx == 4 {
            return String::from_utf8_lossy(&body[pos..pos + len]).into_owned();
        }
        pos += len;
    }
    "unknown".to_string()
}

/// Parses a MySQL text `ResultSet` row packet into nullable strings.
pub fn parse_mysql_text_row(body: &[u8], expected_cols: usize) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(expected_cols);
    let mut pos = 0usize;
    for _ in 0..expected_cols {
        if pos >= body.len() {
            break;
        }
        if body[pos] == 0xFB {
            out.push(None);
            pos += 1;
            continue;
        }
        let Some((len, next_pos)) = read_lenenc_int(body, pos) else {
            break;
        };
        pos = next_pos;
        if pos + len > body.len() {
            break;
        }
        out.push(Some(
            String::from_utf8_lossy(&body[pos..pos + len]).into_owned(),
        ));
        pos += len;
    }
    out
}

/// Encodes nullable strings into a MySQL text `ResultSet` row packet.
pub fn encode_mysql_text_row(cells: &[Option<String>]) -> Vec<u8> {
    let mut buf = Vec::new();
    for cell in cells {
        match cell {
            None => buf.push(0xFB),
            Some(s) => {
                write_lenenc_str(&mut buf, s.as_bytes());
            }
        }
    }
    buf
}

fn read_lenenc_int(body: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *body.get(pos)?;
    if first < 0xFB {
        Some((usize::from(first), pos + 1))
    } else if first == 0xFC && pos + 3 <= body.len() {
        let v = u16::from_le_bytes([body[pos + 1], body[pos + 2]]);
        Some((usize::from(v), pos + 3))
    } else if first == 0xFD && pos + 4 <= body.len() {
        let v = u32::from_le_bytes([body[pos + 1], body[pos + 2], body[pos + 3], 0]);
        Some((usize::try_from(v).unwrap_or(0), pos + 4))
    } else {
        None
    }
}

fn write_lenenc_str(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len();
    if len < 0xFB {
        buf.push(u8::try_from(len).unwrap_or(0));
    } else if len <= usize::from(u16::MAX) {
        buf.push(0xFC);
        let v = u16::try_from(len).unwrap_or(u16::MAX);
        buf.extend_from_slice(&v.to_le_bytes());
    } else {
        buf.push(0xFD);
        let v = u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes();
        buf.extend_from_slice(&v[..3]);
    }
    buf.extend_from_slice(bytes);
}

async fn read_mysql_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_pkt: usize,
    timeout: Duration,
) -> GatewayResult<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 4];
    match tokio::time::timeout(timeout, reader.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => return Err(GatewayError::io("read mysql packet header", e)),
        Err(_) => {
            return Err(GatewayError::WireProtocol {
                protocol: "mysql",
                detail: "mysql wire read timed out".to_string(),
            });
        }
    }
    let len = usize::try_from(u32::from_le_bytes([hdr[0], hdr[1], hdr[2], 0])).unwrap_or(0);
    if len > max_pkt {
        return Err(GatewayError::WireProtocol {
            protocol: "mysql",
            detail: format!("oversized mysql packet {len} > {max_pkt}"),
        });
    }
    let seq = hdr[3];
    let mut body = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(timeout, reader.read_exact(&mut body))
            .await
            .map_err(|_| GatewayError::WireProtocol {
                protocol: "mysql",
                detail: "mysql packet body timed out".to_string(),
            })?
            .map_err(|e| GatewayError::io("read mysql packet body", e))?;
    }
    Ok(Some((seq, body)))
}

async fn write_mysql_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u8,
    body: &[u8],
) -> GatewayResult<()> {
    let len = u32::try_from(body.len()).unwrap_or(u32::MAX).to_le_bytes();
    let hdr = [len[0], len[1], len[2], seq];
    writer
        .write_all(&hdr)
        .await
        .map_err(|e| GatewayError::io("write mysql header", e))?;
    if !body.is_empty() {
        writer
            .write_all(body)
            .await
            .map_err(|e| GatewayError::io("write mysql body", e))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| GatewayError::io("flush mysql packet", e))?;
    Ok(())
}

/// Extracts the NUL-terminated username from a MySQL client HandshakeResponse41 packet
/// (offset 32 bytes after capability flags, max packet size, charset, and 23 reserved bytes).
fn extract_mysql_handshake_username(payload: &[u8]) -> Option<String> {
    if payload.len() <= 32 {
        return None;
    }
    let rest = &payload[32..];
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let user = String::from_utf8_lossy(&rest[..end]).trim().to_string();
    if user.is_empty() {
        None
    } else {
        Some(user)
    }
}
