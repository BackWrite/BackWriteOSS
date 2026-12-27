// SPDX-License-Identifier: Apache-2.0

//! PostgreSQL v3 wire-protocol TCP proxy (`17`, `18`, `19`):
//! - Handles `SSLRequest` (`rustls` TLS 1.3 upgrade or `'N'`), `StartupMessage`, and `CancelRequest`
//! - Intercepts `SimpleQuery` (`'Q'`) and `ExtendedQuery` `Parse` (`'P'`)
//! - Rewrites SQL (`SELECT *`, `LIMIT`, RLS, blind-index, PII encryption) before forwarding
//! - Streams & transforms `RowDescription` (`'T'`) and `DataRow` (`'D'`) packets (stripping
//!   `DENY_HIDDEN`, masking `MASK_READ`, decrypting `ALLOW_PLAINTEXT`, swapping `SYNTHETIC_SWAP`)
//! - Scrubs PII leaks from `ErrorResponse` (`'E'`) and `NoticeResponse` (`'N'`)
//! - Enforces oversized-packet limits, client read timeouts, and graceful socket drain

use crate::ast_guard::{extract_param_bindings, ParamBinding, StatementKind};
use crate::auth::SessionContext;
use crate::crypto::{scrub_error_message, ColumnPolicy, PiiTransformer};
use crate::error::{GatewayError, GatewayResult};
use crate::policy::PolicyEvaluator;
use crate::wire::{GatewayPipeline, PreparedQuery, ProxyRoute, WireProxy};
use async_trait::async_trait;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// PostgreSQL v3 `SSLRequest` magic code (`80877103`).
const PG_SSL_REQUEST_CODE: u32 = 80_877_103;
/// PostgreSQL v3 `CancelRequest` magic code (`80877102`).
const PG_CANCEL_REQUEST_CODE: u32 = 80_877_102;

/// Standalone PostgreSQL v3 wire proxy implementing [`WireProxy`].
pub struct PostgresWireProxy {
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
    tls_config: Option<Arc<rustls::ServerConfig>>,
}

impl PostgresWireProxy {
    /// Creates a new PostgreSQL v3 wire proxy for `route`.
    pub fn new(
        pipeline: GatewayPipeline,
        route: ProxyRoute,
        session: SessionContext,
        tls_config: Option<Arc<rustls::ServerConfig>>,
    ) -> Self {
        Self {
            pipeline,
            route,
            session,
            tls_config,
        }
    }
}

#[async_trait]
impl WireProxy for PostgresWireProxy {
    fn protocol_name(&self) -> &'static str {
        "postgres"
    }

    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind pg proxy {bind_addr}"), e))?;
        serve_postgres_listener(
            listener,
            self.pipeline.clone(),
            self.route.clone(),
            self.session.clone(),
            self.tls_config.clone(),
            shutdown_rx,
        )
        .await
    }
}

/// Accepts and proxies PostgreSQL v3 connections on `listener` until `shutdown_rx` fires.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_postgres_listener(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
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
                    let _ = handle_pg_connection(client, pipe, rt, sess, tls).await;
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

async fn handle_pg_connection(
    mut client: TcpStream,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
    tls_config: Option<Arc<rustls::ServerConfig>>,
) -> GatewayResult<()> {
    let _permit = pipeline
        .limits
        .acquire_connection(&session.agent_id, &route.branch_id)?;
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let read_timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    // Read initial startup/SSL/cancel packet (length-prefixed without type byte).
    let first_pkt = read_pg_startup_packet(&mut client, max_pkt, read_timeout).await?;
    if first_pkt.len() >= 8 {
        let code = u32::from_be_bytes([first_pkt[4], first_pkt[5], first_pkt[6], first_pkt[7]]);
        if code == PG_CANCEL_REQUEST_CODE {
            let mut upstream = TcpStream::connect(route.upstream_addr)
                .await
                .map_err(|e| GatewayError::io("connect upstream pg for cancel", e))?;
            upstream
                .write_all(&first_pkt)
                .await
                .map_err(|e| GatewayError::io("forward cancel request", e))?;
            return Ok(());
        }
        if code == PG_SSL_REQUEST_CODE {
            if let Some(cfg) = tls_config {
                client
                    .write_all(b"S")
                    .await
                    .map_err(|e| GatewayError::io("write SSL accept", e))?;
                let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                let guard =
                    crate::wire::upstream::TlsAcceptGuard::from_config(&pipeline.config.gateway);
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
                        "mTLS client certificate required for PostgreSQL session".into(),
                    ));
                }
                let posture = crate::wire::upstream::extract_tls_posture(
                    tls_client.get_ref().1,
                    peer.as_ref(),
                    pipeline.config.gateway.upstream_tls_enabled,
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
                    "postgres TLS/mTLS session posture verified"
                );
                let startup =
                    read_pg_startup_packet(&mut tls_client, max_pkt, read_timeout).await?;
                return proxy_pg_session(tls_client, startup, pipeline, route, session).await;
            }
            client
                .write_all(b"N")
                .await
                .map_err(|e| GatewayError::io("write SSL decline", e))?;
            if pipeline.config.gateway.require_tls || pipeline.config.gateway.mtls_enabled {
                return Err(GatewayError::Tls(
                    "TLS/mTLS is required on this PostgreSQL listener; plaintext fallback denied"
                        .into(),
                ));
            }
            let startup = read_pg_startup_packet(&mut client, max_pkt, read_timeout).await?;
            return proxy_pg_session(client, startup, pipeline, route, session).await;
        }
    }

    // Prevent STARTTLS stripping: hard-reject plaintext StartupMessage before auth when TLS/mTLS required.
    if pipeline.config.gateway.require_tls || pipeline.config.gateway.mtls_enabled {
        let err_pkt = build_pg_error_response(
            "28000",
            "TLS/mTLS is required on this listener; plaintext StartupMessage rejected before auth",
        );
        let _ = client.write_all(&err_pkt).await;
        return Err(GatewayError::Tls(
            "plaintext PostgreSQL StartupMessage rejected (require_tls/mtls_enabled)".into(),
        ));
    }

    proxy_pg_session(client, first_pkt, pipeline, route, session).await
}

async fn proxy_pg_session<S>(
    mut client: S,
    startup_pkt: Vec<u8>,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
) -> GatewayResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let read_timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    // Extract optional wire token/JWT from StartupMessage (`options` or `user` parameter).
    let startup_secret = extract_pg_startup_secret(&startup_pkt);
    let mut session = match pipeline.authenticate_wire_secret(
        startup_secret.as_deref(),
        &route.branch_id,
        &default_session,
    ) {
        Ok(s) => s,
        Err(err) => {
            let err_body = build_pg_error_response("28P01", &err.to_string());
            let _ = write_pg_typed_message(&mut client, b'E', &err_body).await;
            return Err(err);
        }
    };

    let mut upstream =
        crate::wire::upstream::connect_upstream(route.upstream_addr, &pipeline.config.gateway)
            .await?;
    upstream
        .write_all(&startup_pkt)
        .await
        .map_err(|e| GatewayError::io("forward pg startup", e))?;

    // Relay startup/auth phase until backend sends ReadyForQuery ('Z') or fatal ErrorResponse ('E').
    loop {
        let Some((msg_type, body)) =
            read_pg_typed_message(&mut upstream, max_pkt, read_timeout).await?
        else {
            return Ok(());
        };
        let out_body = if msg_type == b'E' || msg_type == b'N' {
            scrub_pg_error_or_notice_body(&body)
        } else {
            body
        };
        write_pg_typed_message(&mut client, msg_type, &out_body).await?;
        if msg_type == b'Z' {
            break;
        }
        // Authentication challenge requiring frontend response ('R' with non-zero auth code).
        if msg_type == b'R' && out_body.len() >= 4 {
            let auth_code =
                u32::from_be_bytes([out_body[0], out_body[1], out_body[2], out_body[3]]);
            if auth_code != 0 {
                if let Some((fe_type, fe_body)) =
                    read_pg_typed_message(&mut client, max_pkt, read_timeout).await?
                {
                    if fe_type == b'p' {
                        let pw = cstring_from_bytes(&fe_body);
                        match pipeline.authenticate_wire_secret(
                            Some(pw.as_str()).filter(|value| {
                                value.starts_with("bw_tok_") || value.matches('.').count() == 2
                            }),
                            &route.branch_id,
                            &session,
                        ) {
                            Ok(s) => session = s,
                            Err(err) => {
                                let err_body = build_pg_error_response("28P01", &err.to_string());
                                let _ = write_pg_typed_message(&mut client, b'E', &err_body).await;
                                return Err(err);
                            }
                        }
                    }
                    write_pg_typed_message(&mut upstream, fe_type, &fe_body).await?;
                } else {
                    return Ok(());
                }
            }
        }
    }

    // Optional live session context injection (`SET app.agent_id / statement_timeout / lock_timeout / idle_in_transaction_session_timeout`).
    if pipeline.config.guardrails.inject_session_context {
        let stmts = crate::auth::render_postgres_session_context_sql_full(
            &session,
            pipeline.config.guardrails.statement_timeout_ms,
            pipeline.config.guardrails.lock_timeout_ms,
            pipeline.config.guardrails.idle_in_transaction_timeout_ms,
        );
        let ctx_sql = stmts
            .into_iter()
            .map(|s| s.replace("SET LOCAL ", "SET "))
            .collect::<Vec<_>>()
            .join("; ");
        let mut q_body = ctx_sql.into_bytes();
        q_body.push(0);
        write_pg_typed_message(&mut upstream, b'Q', &q_body).await?;
        drain_pg_until_ready(&mut upstream, max_pkt, read_timeout).await?;
    }

    // Main frontend <-> backend message loop.
    let mut active_prep: Option<(PreparedQuery, String)> = None;
    let mut stmt_bindings: HashMap<String, (PreparedQuery, Vec<ParamBinding>)> = HashMap::new();

    let mut tracked_conn = pipeline.conn_tracker.register(
        &session.agent_id,
        session.token_id.clone(),
        &route.branch_id,
        route.engine,
        None,
    );

    loop {
        let next_msg = tokio::select! {
            _ = tracked_conn.wait_killed() => {
                // Immediately terminate upstream TCP socket so any open PG transaction rolls back cleanly.
                let _ = upstream.shutdown().await;
                let err_body = build_pg_error_response(
                    "57P01",
                    "session terminated immediately by Backwrite kill-switch / revocation",
                );
                let _ = write_pg_typed_message(&mut client, b'E', &err_body).await;
                return Err(GatewayError::AuthFailed(
                    "session terminated by active kill-switch".into(),
                ));
            }
            res = read_pg_typed_message(&mut client, max_pkt, read_timeout) => res?,
        };
        let Some((fe_type, fe_body)) = next_msg else {
            break;
        };
        if fe_type == b'X' {
            let _ = write_pg_typed_message(&mut upstream, b'X', &fe_body).await;
            break;
        }

        let schema_map = pipeline.get_branch_schema(&route.branch_id);
        match fe_type {
            // SimpleQuery ('Q'): C-string SQL
            b'Q' => {
                let raw_sql = cstring_from_bytes(&fe_body);
                match pipeline.prepare_sql(
                    &session,
                    &route.branch_id,
                    route.engine,
                    route.environment,
                    &raw_sql,
                    &schema_map,
                ) {
                    Ok(prep) => {
                        if pipeline.config.guardrails.preflight_explain
                            && prep.parsed.kind == StatementKind::Select
                            && (pipeline.config.guardrails.block_seq_scan_over_rows > 0
                                || pipeline.config.guardrails.max_explain_cost > 0.0)
                        {
                            if let Err(err) = run_pg_preflight_explain(
                                &mut upstream,
                                &prep.rewritten.sql,
                                pipeline.config.guardrails.block_seq_scan_over_rows,
                                pipeline.config.guardrails.max_explain_cost,
                                max_pkt,
                                read_timeout,
                            )
                            .await
                            {
                                let err_body = build_pg_error_response("54000", &err.to_string());
                                write_pg_typed_message(&mut client, b'E', &err_body).await?;
                                write_pg_typed_message(&mut client, b'Z', b"I").await?;
                                continue;
                            }
                        }
                        let mut rewritten_body = prep.rewritten.sql.as_bytes().to_vec();
                        rewritten_body.push(0);
                        write_pg_typed_message(&mut upstream, b'Q', &rewritten_body).await?;
                        relay_pg_query_response(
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
                    Err(err) => {
                        let err_body = build_pg_error_response("42501", &err.to_string());
                        write_pg_typed_message(&mut client, b'E', &err_body).await?;
                        write_pg_typed_message(&mut client, b'Z', b"I").await?;
                    }
                }
            }
            // ExtendedQuery Parse ('P'): stmt_name\0 + query\0 + param_types...
            b'P' => {
                let (stmt_name, query, tail) = parse_pg_parse_message(&fe_body);
                match pipeline.prepare_sql(
                    &session,
                    &route.branch_id,
                    route.engine,
                    route.environment,
                    &query,
                    &schema_map,
                ) {
                    Ok(prep) => {
                        if pipeline.config.guardrails.preflight_explain
                            && prep.parsed.kind == StatementKind::Select
                            && !prep.rewritten.sql.contains('$')
                            && (pipeline.config.guardrails.block_seq_scan_over_rows > 0
                                || pipeline.config.guardrails.max_explain_cost > 0.0)
                        {
                            if let Err(err) = run_pg_preflight_explain(
                                &mut upstream,
                                &prep.rewritten.sql,
                                pipeline.config.guardrails.block_seq_scan_over_rows,
                                pipeline.config.guardrails.max_explain_cost,
                                max_pkt,
                                read_timeout,
                            )
                            .await
                            {
                                let err_body = build_pg_error_response("54000", &err.to_string());
                                write_pg_typed_message(&mut client, b'E', &err_body).await?;
                                write_pg_typed_message(&mut client, b'Z', b"I").await?;
                                continue;
                            }
                        }
                        let bindings = extract_param_bindings(&query);
                        stmt_bindings.insert(stmt_name.clone(), (prep.clone(), bindings));
                        let mut new_body = Vec::new();
                        new_body.extend_from_slice(stmt_name.as_bytes());
                        new_body.push(0);
                        new_body.extend_from_slice(prep.rewritten.sql.as_bytes());
                        new_body.push(0);
                        new_body.extend_from_slice(tail);
                        write_pg_typed_message(&mut upstream, b'P', &new_body).await?;
                        active_prep = Some((prep, query));
                    }
                    Err(err) => {
                        let err_body = build_pg_error_response("42501", &err.to_string());
                        write_pg_typed_message(&mut client, b'E', &err_body).await?;
                        write_pg_typed_message(&mut client, b'Z', b"I").await?;
                    }
                }
            }
            // ExtendedQuery Bind ('B'): rewrite parameterized write values (`AES-256-GCM`)
            // and `WHERE` filter values (`bidx:...`) on the wire.
            b'B' => {
                let rewritten = rewrite_pg_bind_params(&fe_body, &stmt_bindings, &pipeline);
                write_pg_typed_message(&mut upstream, b'B', &rewritten).await?;
            }
            // ExtendedQuery Sync ('S'): flush backend responses until ReadyForQuery ('Z')
            b'S' => {
                write_pg_typed_message(&mut upstream, b'S', &fe_body).await?;
                if let Some((prep, raw_sql)) = active_prep.take() {
                    relay_pg_query_response(
                        &mut upstream,
                        &mut client,
                        &pipeline,
                        &session,
                        &route,
                        &prep,
                        &raw_sql,
                    )
                    .await?;
                } else {
                    relay_until_ready(&mut upstream, &mut client, max_pkt, read_timeout).await?;
                }
            }
            // Other ExtendedQuery packets ('D' Describe, 'E' Execute, 'C' Close, 'H' Flush)
            other => {
                write_pg_typed_message(&mut upstream, other, &fe_body).await?;
            }
        }
    }

    Ok(())
}

async fn relay_pg_query_response<U, S>(
    upstream: &mut U,
    client: &mut S,
    pipeline: &GatewayPipeline,
    session: &SessionContext,
    route: &ProxyRoute,
    prep: &PreparedQuery,
    raw_sql: &str,
) -> GatewayResult<()>
where
    U: AsyncRead + AsyncWrite + Unpin,
    S: AsyncWrite + Unpin,
{
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let read_timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);
    let rules = pipeline
        .policy
        .resolve_ruleset(&session.agent_id, session.role);
    let primary_table = prep.parsed.tables.first().map(String::as_str);
    let mut active_columns: Vec<PgColumnDesc> = Vec::new();
    let mut visible_indices: Vec<usize> = Vec::new();
    let mut col_policies: Vec<ColumnPolicy> = Vec::new();
    let mut masked_cols: Vec<String> = Vec::new();
    let mut row_count = 0u64;
    let mut egress_bytes = 0u64;

    loop {
        let Some((be_type, be_body)) =
            read_pg_typed_message(upstream, max_pkt, read_timeout).await?
        else {
            break;
        };

        match be_type {
            // RowDescription ('T'): strip DENY_HIDDEN columns, cache table schema, and track masking policies.
            b'T' => {
                active_columns = parse_pg_row_description(&be_body);
                if let Some(tbl) = primary_table {
                    if !prep.parsed.is_introspection && active_columns.len() >= 2 {
                        let col_names: Vec<String> =
                            active_columns.iter().map(|c| c.name.clone()).collect();
                        pipeline.register_branch_schema(&route.branch_id, tbl, col_names);
                    }
                }
                visible_indices.clear();
                col_policies.clear();
                let mut visible_descs = Vec::new();
                for (idx, desc) in active_columns.iter().enumerate() {
                    let pol = rules.column_policy(primary_table, &desc.name);
                    if pol == ColumnPolicy::DenyHidden {
                        if !masked_cols.contains(&desc.name) {
                            masked_cols.push(desc.name.clone());
                        }
                        continue;
                    }
                    if matches!(
                        pol,
                        ColumnPolicy::MaskRead
                            | ColumnPolicy::CiphertextOnly
                            | ColumnPolicy::BlindIndexOnly
                            | ColumnPolicy::SyntheticSwap
                    ) && !masked_cols.contains(&desc.name)
                    {
                        masked_cols.push(desc.name.clone());
                    }
                    visible_indices.push(idx);
                    col_policies.push(pol);
                    visible_descs.push(desc);
                }
                let encoded = encode_pg_row_description(&visible_descs);
                write_pg_typed_message(client, b'T', &encoded).await?;
            }
            // DataRow ('D'): filter DENY_HIDDEN introspection rows and transform visible cells on the wire.
            b'D' if !active_columns.is_empty() => {
                let cells = parse_pg_data_row(&be_body);
                if prep.parsed.is_introspection {
                    let col_name_idx = active_columns.iter().position(|c| {
                        let lc = c.name.to_ascii_lowercase();
                        lc == "column_name" || lc == "attname" || lc == "name" || lc == "field"
                    });
                    let table_name_idx = active_columns.iter().position(|c| {
                        let lc = c.name.to_ascii_lowercase();
                        lc == "table_name" || lc == "relname"
                    });
                    if let Some(c_idx) = col_name_idx {
                        if let Some(Some(col_bytes)) = cells.get(c_idx) {
                            let cname = String::from_utf8_lossy(col_bytes);
                            let tname = table_name_idx
                                .and_then(|ti| cells.get(ti).and_then(|o| o.as_ref()))
                                .map(|b| String::from_utf8_lossy(b).into_owned());
                            if rules.column_policy(tname.as_deref(), &cname)
                                == ColumnPolicy::DenyHidden
                            {
                                continue;
                            }
                        }
                    }
                }
                let mut out_cells: Vec<Option<Vec<u8>>> = Vec::with_capacity(visible_indices.len());
                let tbl_prefix = primary_table.unwrap_or("table");
                for (slot, &orig_idx) in visible_indices.iter().enumerate() {
                    let col_name = &active_columns[orig_idx].name;
                    let pol = col_policies[slot];
                    match cells.get(orig_idx).cloned().flatten() {
                        None => out_cells.push(None),
                        Some(raw_bytes) => {
                            let raw_str = String::from_utf8_lossy(&raw_bytes);
                            let aad = format!("{tbl_prefix}.{col_name}");
                            let mut transformed = pipeline
                                .crypto
                                .transform_for_read(&raw_str, pol, col_name, &aad)?;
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
                                egress_bytes = egress_bytes
                                    .saturating_add(u64::try_from(s.len()).unwrap_or(0));
                            }
                            out_cells.push(transformed.map(String::into_bytes));
                        }
                    }
                }
                row_count = row_count.saturating_add(1);
                let max_resp_bytes = pipeline.config.limits.max_response_bytes;
                if max_resp_bytes > 0 && egress_bytes > max_resp_bytes {
                    let err_body = build_pg_error_response(
                        "54000",
                        &format!(
                            "response payload exceeded per-response cap of {max_resp_bytes} bytes (blocked)"
                        ),
                    );
                    write_pg_typed_message(client, b'E', &err_body).await?;
                    drain_pg_until_ready(upstream, max_pkt, read_timeout).await?;
                    write_pg_typed_message(client, b'Z', b"I").await?;
                    return Err(GatewayError::RateLimited(format!(
                        "postgres response exceeded {max_resp_bytes} bytes"
                    )));
                }
                let max_stream_ms = pipeline.config.limits.max_query_stream_ms;
                if max_stream_ms > 0 && prep.started.elapsed().as_millis() as u64 > max_stream_ms {
                    let err_body = build_pg_error_response(
                        "57014",
                        &format!("query response streaming exceeded {max_stream_ms}ms cap"),
                    );
                    write_pg_typed_message(client, b'E', &err_body).await?;
                    drain_pg_until_ready(upstream, max_pkt, read_timeout).await?;
                    write_pg_typed_message(client, b'Z', b"I").await?;
                    return Err(GatewayError::RateLimited(format!(
                        "postgres query stream exceeded {max_stream_ms}ms"
                    )));
                }
                let encoded = encode_pg_data_row(&out_cells);
                write_pg_typed_message(client, b'D', &encoded).await?;
            }
            // ErrorResponse ('E') & NoticeResponse ('N'): scrub leaked PII before forwarding.
            b'E' | b'N' => {
                let scrubbed = scrub_pg_error_or_notice_body(&be_body);
                write_pg_typed_message(client, be_type, &scrubbed).await?;
            }
            // NotificationResponse ('A'): scrub LISTEN/NOTIFY payloads for PII.
            b'A' => {
                let scrubbed = scrub_pg_notification_body(&be_body);
                write_pg_typed_message(client, b'A', &scrubbed).await?;
            }
            // ReadyForQuery ('Z'): finalize egress check & audit log.
            b'Z' => {
                if let Err(err) =
                    pipeline
                        .limits
                        .record_egress(&session.agent_id, row_count, egress_bytes)
                {
                    let err_body = build_pg_error_response("54000", &err.to_string());
                    write_pg_typed_message(client, b'E', &err_body).await?;
                    write_pg_typed_message(client, b'Z', &be_body).await?;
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
                        latency_us: crate::wire::elapsed_us(prep.started),
                    })?;
                write_pg_typed_message(client, b'Z', &be_body).await?;
                break;
            }
            other => {
                write_pg_typed_message(client, other, &be_body).await?;
            }
        }
    }
    Ok(())
}

async fn relay_until_ready<U, S>(
    upstream: &mut U,
    client: &mut S,
    max_pkt: usize,
    read_timeout: Duration,
) -> GatewayResult<()>
where
    U: AsyncRead + Unpin,
    S: AsyncWrite + Unpin,
{
    loop {
        let Some((be_type, be_body)) =
            read_pg_typed_message(upstream, max_pkt, read_timeout).await?
        else {
            break;
        };
        let body = if be_type == b'E' || be_type == b'N' {
            scrub_pg_error_or_notice_body(&be_body)
        } else {
            be_body
        };
        write_pg_typed_message(client, be_type, &body).await?;
        if be_type == b'Z' {
            break;
        }
    }
    Ok(())
}

/// Column metadata descriptor parsed from a PostgreSQL v3 `RowDescription` (`'T'`) packet.
#[derive(Debug, Clone)]
pub struct PgColumnDesc {
    /// Column name.
    pub name: String,
    /// Trailing 18-byte PG column type/format metadata preserved verbatim.
    pub meta: [u8; 18],
}

/// Parses a PostgreSQL v3 `RowDescription` body into [`PgColumnDesc`] entries.
pub fn parse_pg_row_description(body: &[u8]) -> Vec<PgColumnDesc> {
    if body.len() < 2 {
        return Vec::new();
    }
    let count = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut out = Vec::with_capacity(count);
    let mut pos = 2usize;
    for _ in 0..count {
        let Some(nul_rel) = body[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let name = String::from_utf8_lossy(&body[pos..pos + nul_rel]).into_owned();
        pos += nul_rel + 1;
        if pos + 18 > body.len() {
            break;
        }
        let mut meta = [0u8; 18];
        meta.copy_from_slice(&body[pos..pos + 18]);
        pos += 18;
        out.push(PgColumnDesc { name, meta });
    }
    out
}

/// Re-encodes visible [`PgColumnDesc`] descriptors into a PostgreSQL v3 `RowDescription` body.
pub fn encode_pg_row_description(descs: &[&PgColumnDesc]) -> Vec<u8> {
    let mut buf = Vec::new();
    let count = u16::try_from(descs.len()).unwrap_or(u16::MAX);
    buf.extend_from_slice(&count.to_be_bytes());
    for d in descs {
        buf.extend_from_slice(d.name.as_bytes());
        buf.push(0);
        buf.extend_from_slice(&d.meta);
    }
    buf
}

/// Parses a PostgreSQL v3 `DataRow` (`'D'`) body into nullable raw byte fields.
pub fn parse_pg_data_row(body: &[u8]) -> Vec<Option<Vec<u8>>> {
    if body.len() < 2 {
        return Vec::new();
    }
    let count = usize::from(u16::from_be_bytes([body[0], body[1]]));
    let mut out = Vec::with_capacity(count);
    let mut pos = 2usize;
    for _ in 0..count {
        if pos + 4 > body.len() {
            break;
        }
        let len_i32 = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if len_i32 < 0 {
            out.push(None);
        } else {
            let n = usize::try_from(len_i32).unwrap_or(0);
            if pos + n > body.len() {
                break;
            }
            out.push(Some(body[pos..pos + n].to_vec()));
            pos += n;
        }
    }
    out
}

/// Re-encodes nullable byte fields into a PostgreSQL v3 `DataRow` (`'D'`) body.
pub fn encode_pg_data_row(cells: &[Option<Vec<u8>>]) -> Vec<u8> {
    let mut buf = Vec::new();
    let count = u16::try_from(cells.len()).unwrap_or(u16::MAX);
    buf.extend_from_slice(&count.to_be_bytes());
    for cell in cells {
        match cell {
            None => buf.extend_from_slice(&(-1_i32).to_be_bytes()),
            Some(bytes) => {
                let len = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(bytes);
            }
        }
    }
    buf
}

/// Scrubs PII from every message/detail/hint field of a PostgreSQL `ErrorResponse` or `NoticeResponse`.
pub fn scrub_pg_error_or_notice_body(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut pos = 0usize;
    while pos < body.len() {
        let code = body[pos];
        pos += 1;
        out.push(code);
        if code == 0 {
            break;
        }
        let Some(nul_rel) = body[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        let val = String::from_utf8_lossy(&body[pos..pos + nul_rel]);
        pos += nul_rel + 1;
        let cleaned = if matches!(code, b'M' | b'D' | b'H' | b'W' | b'q') {
            scrub_error_message(&val)
        } else {
            val.into_owned()
        };
        out.extend_from_slice(cleaned.as_bytes());
        out.push(0);
    }
    out
}

fn scrub_pg_notification_body(body: &[u8]) -> Vec<u8> {
    if body.len() < 4 {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(body.len());
    out.extend_from_slice(&body[..4]); // backend PID
    let rest = &body[4..];
    if let Some(ch_nul) = rest.iter().position(|&b| b == 0) {
        out.extend_from_slice(&rest[..=ch_nul]);
        let payload_part = &rest[ch_nul + 1..];
        let payload_str = cstring_from_bytes(payload_part);
        let scrubbed = scrub_error_message(&payload_str);
        out.extend_from_slice(scrubbed.as_bytes());
        out.push(0);
        out
    } else {
        body.to_vec()
    }
}

/// Builds a compliant PostgreSQL v3 `ErrorResponse` (`'E'`) body with SQLSTATE `code` and `message`.
pub fn build_pg_error_response(sqlstate: &str, message: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(b'S');
    out.extend_from_slice(b"ERROR\0");
    out.push(b'C');
    out.extend_from_slice(sqlstate.as_bytes());
    out.push(0);
    out.push(b'M');
    out.extend_from_slice(scrub_error_message(message).as_bytes());
    out.push(0);
    out.push(0);
    out
}

fn parse_pg_parse_message(body: &[u8]) -> (String, String, &[u8]) {
    let Some(n1) = body.iter().position(|&b| b == 0) else {
        return (String::new(), String::new(), &[]);
    };
    let stmt = String::from_utf8_lossy(&body[..n1]).into_owned();
    let rest = &body[n1 + 1..];
    let Some(n2) = rest.iter().position(|&b| b == 0) else {
        return (stmt, String::new(), &[]);
    };
    let query = String::from_utf8_lossy(&rest[..n2]).into_owned();
    (stmt, query, &rest[n2 + 1..])
}

fn cstring_from_bytes(b: &[u8]) -> String {
    let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

async fn read_pg_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_pkt: usize,
    timeout: Duration,
) -> GatewayResult<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(timeout, reader.read_exact(&mut len_buf))
        .await
        .map_err(|_| GatewayError::WireProtocol {
            protocol: "postgres",
            detail: "client startup read timed out".to_string(),
        })?
        .map_err(|e| GatewayError::io("read pg startup length", e))?;
    let total_len = usize::try_from(u32::from_be_bytes(len_buf)).unwrap_or(0);
    if total_len < 4 || total_len > max_pkt {
        return Err(GatewayError::WireProtocol {
            protocol: "postgres",
            detail: format!("oversized or invalid startup packet length {total_len}"),
        });
    }
    let mut pkt = vec![0u8; total_len];
    pkt[..4].copy_from_slice(&len_buf);
    tokio::time::timeout(timeout, reader.read_exact(&mut pkt[4..]))
        .await
        .map_err(|_| GatewayError::WireProtocol {
            protocol: "postgres",
            detail: "client startup body timed out".to_string(),
        })?
        .map_err(|e| GatewayError::io("read pg startup body", e))?;
    Ok(pkt)
}

async fn read_pg_typed_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_pkt: usize,
    timeout: Duration,
) -> GatewayResult<Option<(u8, Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    match tokio::time::timeout(timeout, reader.read_exact(&mut hdr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => return Err(GatewayError::io("read pg message header", e)),
        Err(_) => {
            return Err(GatewayError::WireProtocol {
                protocol: "postgres",
                detail: "wire read timed out (slow-loris guard)".to_string(),
            });
        }
    }
    let msg_type = hdr[0];
    let len = usize::try_from(u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]])).unwrap_or(0);
    if len < 4 || len > max_pkt {
        return Err(GatewayError::WireProtocol {
            protocol: "postgres",
            detail: format!("oversized pg packet length {len} > {max_pkt}"),
        });
    }
    let mut body = vec![0u8; len - 4];
    if !body.is_empty() {
        tokio::time::timeout(timeout, reader.read_exact(&mut body))
            .await
            .map_err(|_| GatewayError::WireProtocol {
                protocol: "postgres",
                detail: "wire body read timed out".to_string(),
            })?
            .map_err(|e| GatewayError::io("read pg message body", e))?;
    }
    Ok(Some((msg_type, body)))
}

async fn write_pg_typed_message<W: AsyncWrite + Unpin>(
    writer: &mut W,
    msg_type: u8,
    body: &[u8],
) -> GatewayResult<()> {
    let len = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
    let mut hdr = [0u8; 5];
    hdr[0] = msg_type;
    hdr[1..5].copy_from_slice(&len.to_be_bytes());
    writer
        .write_all(&hdr)
        .await
        .map_err(|e| GatewayError::io("write pg header", e))?;
    if !body.is_empty() {
        writer
            .write_all(body)
            .await
            .map_err(|e| GatewayError::io("write pg body", e))?;
    }
    writer
        .flush()
        .await
        .map_err(|e| GatewayError::io("flush pg message", e))?;
    Ok(())
}

/// Extracts an optional `bw_tok_...` or JWT credential from a PostgreSQL v3 `StartupMessage`
/// (`options` or `user` startup parameter).
fn extract_pg_startup_secret(startup_pkt: &[u8]) -> Option<String> {
    if startup_pkt.len() <= 8 {
        return None;
    }
    let parts: Vec<&[u8]> = startup_pkt[8..].split(|&b| b == 0).collect();
    let mut i = 0usize;
    while i + 1 < parts.len() {
        let key = String::from_utf8_lossy(parts[i]);
        let val = String::from_utf8_lossy(parts[i + 1]);
        if key.is_empty() {
            break;
        }
        if key.eq_ignore_ascii_case("options") {
            for tok in val.split_whitespace() {
                if let Some(t) = tok.strip_prefix("bw_token=") {
                    return Some(t.to_string());
                }
                if tok.starts_with("bw_tok_") {
                    return Some(tok.to_string());
                }
            }
        } else if key.eq_ignore_ascii_case("user") && val.starts_with("bw_tok_") {
            return Some(val.into_owned());
        }
        i += 2;
    }
    None
}

async fn drain_pg_until_ready<U: AsyncRead + Unpin>(
    upstream: &mut U,
    max_pkt: usize,
    read_timeout: Duration,
) -> GatewayResult<()> {
    loop {
        let Some((be_type, _)) = read_pg_typed_message(upstream, max_pkt, read_timeout).await?
        else {
            break;
        };
        if be_type == b'Z' {
            break;
        }
    }
    Ok(())
}

async fn run_pg_preflight_explain<U: AsyncRead + AsyncWrite + Unpin>(
    upstream: &mut U,
    sql: &str,
    max_seq_scan_rows: u64,
    max_total_cost: f64,
    max_pkt: usize,
    read_timeout: Duration,
) -> GatewayResult<()> {
    let explain_sql = format!("EXPLAIN {sql}\0");
    write_pg_typed_message(upstream, b'Q', explain_sql.as_bytes()).await?;
    let mut plan_lines = Vec::new();
    loop {
        let Some((be_type, be_body)) =
            read_pg_typed_message(upstream, max_pkt, read_timeout).await?
        else {
            break;
        };
        if be_type == b'D' {
            let cells = parse_pg_data_row(&be_body);
            if let Some(Some(bytes)) = cells.first() {
                plan_lines.push(String::from_utf8_lossy(bytes).into_owned());
            }
        }
        if be_type == b'Z' {
            break;
        }
    }
    crate::ast_guard::check_explain_plan(&plan_lines.join("\n"), max_seq_scan_rows, max_total_cost)
}

/// Parses a PostgreSQL v3 `Bind ('B')` packet and encrypts/blind-indexes any text
/// parameters mapped to sensitive columns by [`extract_param_bindings`].
fn rewrite_pg_bind_params(
    body: &[u8],
    stmt_bindings: &HashMap<String, (PreparedQuery, Vec<ParamBinding>)>,
    pipeline: &GatewayPipeline,
) -> Vec<u8> {
    let Some(p_end) = body.iter().position(|&b| b == 0) else {
        return body.to_vec();
    };
    let rest1 = &body[p_end + 1..];
    let Some(s_end) = rest1.iter().position(|&b| b == 0) else {
        return body.to_vec();
    };
    let stmt_name = String::from_utf8_lossy(&rest1[..s_end]).into_owned();
    let Some((prep, bindings)) = stmt_bindings.get(&stmt_name) else {
        return body.to_vec();
    };
    if bindings.is_empty() {
        return body.to_vec();
    }

    let primary_table = prep.parsed.tables.first().map(String::as_str);
    let tbl_prefix = primary_table.unwrap_or("table");

    // Offset right after portal\0 + stmt\0
    let mut pos = p_end + 1 + s_end + 1;
    if pos + 2 > body.len() {
        return body.to_vec();
    }
    let fmt_count = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    if pos + fmt_count * 2 + 2 > body.len() {
        return body.to_vec();
    }
    let param_formats: Vec<u16> = (0..fmt_count)
        .map(|k| u16::from_be_bytes([body[pos + k * 2], body[pos + k * 2 + 1]]))
        .collect();
    pos += fmt_count * 2;
    let header_end = pos;

    let param_count = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;

    let mut out = Vec::with_capacity(body.len() + 64);
    out.extend_from_slice(&body[..header_end]);
    out.extend_from_slice(&(u16::try_from(param_count).unwrap_or(0)).to_be_bytes());

    let mut changed = false;
    for idx in 0..param_count {
        if pos + 4 > body.len() {
            return body.to_vec();
        }
        let plen = i32::from_be_bytes([body[pos], body[pos + 1], body[pos + 2], body[pos + 3]]);
        pos += 4;
        if plen < 0 {
            out.extend_from_slice(&plen.to_be_bytes());
            continue;
        }
        let ulen = usize::try_from(plen).unwrap_or(0);
        if pos + ulen > body.len() {
            return body.to_vec();
        }
        let raw_slice = &body[pos..pos + ulen];
        pos += ulen;

        let is_text = param_formats.is_empty()
            || (param_formats.len() == 1 && param_formats[0] == 0)
            || param_formats.get(idx).copied().unwrap_or(0) == 0;

        let mut final_bytes: Option<Vec<u8>> = None;
        if is_text {
            if let Some(binding) = bindings.iter().find(|b| b.param_index == idx) {
                let pol = prep.rules.column_policy(primary_table, &binding.column);
                let val_str = String::from_utf8_lossy(raw_slice);
                if binding.is_write_value {
                    if matches!(
                        pol,
                        ColumnPolicy::CiphertextOnly
                            | ColumnPolicy::MaskRead
                            | ColumnPolicy::BlindIndexOnly
                            | ColumnPolicy::SyntheticSwap
                    ) && !crate::crypto::CryptoEngine::is_encrypted_envelope(&val_str)
                    {
                        let aad = format!("{tbl_prefix}.{}", binding.column);
                        if let Ok(ct) = pipeline.crypto.encrypt_field(&val_str, &aad) {
                            final_bytes = Some(ct.into_bytes());
                            changed = true;
                        }
                    }
                } else if pol == ColumnPolicy::BlindIndexOnly && !val_str.starts_with("bidx:") {
                    if let Ok(bidx) = pipeline.crypto.blind_index(&val_str) {
                        final_bytes = Some(bidx.into_bytes());
                        changed = true;
                    }
                }
            }
        }
        let slice = final_bytes.as_deref().unwrap_or(raw_slice);
        let new_len = i32::try_from(slice.len()).unwrap_or(0);
        out.extend_from_slice(&new_len.to_be_bytes());
        out.extend_from_slice(slice);
    }

    if !changed {
        return body.to_vec();
    }
    // Preserve trailing result-column format codes untouched.
    out.extend_from_slice(&body[pos..]);
    out
}
