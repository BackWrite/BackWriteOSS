// SPDX-License-Identifier: Apache-2.0

//! ClickHouse (`24.x`, `25.x`, `26.x`) HTTP/JSON wire proxy enforcing AST
//! guardrails, 7-layer permissions, runaway-scan & memory-per-query caps
//! (`max_rows_to_read`, `max_memory_usage`), JSON/JSONEachRow PII column masking,
//! and error-response PII scrubbing.

use crate::auth::SessionContext;
use crate::crypto::{scrub_error_message, ColumnPolicy};
use crate::error::{GatewayError, GatewayResult};
use crate::policy::PolicyEvaluator;
use crate::wire::{elapsed_us, GatewayPipeline, ProxyRoute, WireProxy};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Standalone ClickHouse HTTP/JSON wire proxy implementing [`WireProxy`].
pub struct ClickhouseWireProxy {
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
}

impl ClickhouseWireProxy {
    /// Creates a new ClickHouse HTTP proxy for `route`.
    pub fn new(pipeline: GatewayPipeline, route: ProxyRoute, session: SessionContext) -> Self {
        Self {
            pipeline,
            route,
            session,
        }
    }
}

#[async_trait]
impl WireProxy for ClickhouseWireProxy {
    fn protocol_name(&self) -> &'static str {
        "clickhouse"
    }

    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind clickhouse proxy {bind_addr}"), e))?;
        serve_clickhouse_listener(
            listener,
            self.pipeline.clone(),
            self.route.clone(),
            self.session.clone(),
            shutdown_rx,
        )
        .await
    }
}

/// Accepts and proxies ClickHouse HTTP queries on `listener` until `shutdown_rx` fires.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_clickhouse_listener(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
    shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    serve_clickhouse_listener_tls(
        listener,
        pipeline,
        route,
        default_session,
        None,
        shutdown_rx,
    )
    .await
}

/// Accepts and proxies ClickHouse HTTP/HTTPS queries on `listener` until `shutdown_rx` fires.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_clickhouse_listener_tls(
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
                    if let Some(cfg) = tls {
                        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
                        if let Ok(tls_stream) = acceptor.accept(client).await {
                            let _ = handle_clickhouse_http(tls_stream, pipe, rt, sess).await;
                        }
                    } else {
                        let _ = handle_clickhouse_http(client, pipe, rt, sess).await;
                    }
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

async fn handle_clickhouse_http<S>(
    mut client: S,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
) -> GatewayResult<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let _permit = pipeline
        .limits
        .acquire_connection(&session.agent_id, &route.branch_id)?;
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    let raw_req = read_http_message(&mut client, max_pkt, timeout).await?;
    if raw_req.is_empty() {
        return Ok(());
    }
    let (method, path_and_query, body) = parse_http_request(&raw_req);
    let auth_header = extract_http_header(&raw_req, "authorization")
        .or_else(|| extract_http_header(&raw_req, "x-clickhouse-key"));
    let session =
        match pipeline.authenticate_wire_secret(auth_header.as_deref(), &route.branch_id, &session)
        {
            Ok(s) => s,
            Err(err) => {
                let resp = http_response(401, "text/plain", &err.to_string());
                let _ = client.write_all(resp.as_bytes()).await;
                return Err(err);
            }
        };
    let raw_sql = if !body.trim().is_empty() {
        body.trim().to_string()
    } else {
        extract_query_param(&path_and_query, "query").unwrap_or_default()
    };

    if raw_sql.is_empty() {
        let resp = http_response(400, "text/plain", "missing ClickHouse SQL query");
        client
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| GatewayError::io("write ch 400", e))?;
        return Ok(());
    }

    if let Err(err) = reject_clickhouse_settings_override(&raw_sql) {
        let resp = http_response(403, "text/plain", &scrub_error_message(&err.to_string()));
        client
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| GatewayError::io("write ch settings deny", e))?;
        return Ok(());
    }

    let schema_map = pipeline.get_branch_schema(&route.branch_id);
    let prep = match pipeline.prepare_sql(
        &session,
        &route.branch_id,
        route.engine,
        route.environment,
        &raw_sql,
        &schema_map,
    ) {
        Ok(p) => p,
        Err(err) => {
            let status = if matches!(err, GatewayError::RateLimited(_)) {
                429
            } else {
                403
            };
            let resp = http_response(status, "text/plain", &scrub_error_message(&err.to_string()));
            client
                .write_all(resp.as_bytes())
                .await
                .map_err(|e| GatewayError::io("write ch deny", e))?;
            return Ok(());
        }
    };

    // Clamp client-supplied ClickHouse URL params & enforce timeout_overflow_mode=throw.
    let max_read_rows = pipeline.config.guardrails.block_seq_scan_over_rows.max(1);
    let max_result_rows = pipeline.config.guardrails.max_rows.max(1);
    let max_exec_sec = pipeline
        .config
        .guardrails
        .statement_timeout_ms
        .div_ceil(1000)
        .max(1);
    let upstream_path = build_clamped_clickhouse_query_path(
        &path_and_query,
        max_read_rows,
        max_result_rows,
        max_exec_sec,
        268_435_456,
    );
    let mut upstream =
        crate::wire::upstream::connect_upstream(route.upstream_addr, &pipeline.config.gateway)
            .await?;
    let fwd_sql_text = if prep.rewritten.sql.to_ascii_uppercase().contains("FORMAT ") {
        prep.rewritten.sql.clone()
    } else {
        format!("{} FORMAT JSON", prep.rewritten.sql.trim_end_matches(';'))
    };
    let fwd_sql = fwd_sql_text.as_bytes();
    let fwd_req = format!(
        "{method} {upstream_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        fwd_sql.len()
    );
    upstream
        .write_all(fwd_req.as_bytes())
        .await
        .map_err(|e| GatewayError::io("write ch upstream header", e))?;
    upstream
        .write_all(fwd_sql)
        .await
        .map_err(|e| GatewayError::io("write ch upstream body", e))?;
    upstream
        .flush()
        .await
        .map_err(|e| GatewayError::io("flush ch upstream", e))?;

    let mut tracked_conn = pipeline.conn_tracker.register(
        &session.agent_id,
        session.token_id.clone(),
        &route.branch_id,
        route.engine,
        None,
    );
    let raw_resp = tokio::select! {
        _ = tracked_conn.wait_killed() => {
            let _ = upstream.shutdown().await;
            let resp = http_response(403, "text/plain", "ClickHouse stream terminated by Backwrite kill-switch");
            let _ = client.write_all(resp.as_bytes()).await;
            return Err(GatewayError::AuthFailed("clickhouse stream terminated by active kill-switch".into()));
        }
        res = read_http_message(&mut upstream, max_pkt, timeout) => res?,
    };
    let (status_code, resp_body) = split_http_response(&raw_resp);

    let rules = pipeline
        .policy
        .resolve_ruleset(&session.agent_id, session.role);
    let primary_table = prep.parsed.tables.first().map(String::as_str);

    let (final_body, masked_cols) = if status_code >= 400 {
        (scrub_error_message(&resp_body), Vec::new())
    } else {
        mask_clickhouse_json_body(&resp_body, primary_table, &rules, &pipeline.crypto)?
    };

    pipeline
        .audit
        .record_query(&crate::audit::AuditQueryInput {
            trace_id: &prep.trace_id,
            agent_id: &session.agent_id,
            role: session.role,
            branch_id: &route.branch_id,
            engine: route.engine,
            raw_sql: &raw_sql,
            tables_touched: &prep.parsed.tables,
            columns_masked: &masked_cols,
            rows_returned: 1,
            outcome: prep.decision.outcome,
            latency_us: elapsed_us(prep.started),
        })?;

    let out = http_response(status_code, "application/json", &final_body);
    client
        .write_all(out.as_bytes())
        .await
        .map_err(|e| GatewayError::io("write ch client response", e))?;
    client
        .flush()
        .await
        .map_err(|e| GatewayError::io("flush ch client", e))?;
    Ok(())
}

/// Masks or strips declared PII columns inside ClickHouse `JSON` or `JSONEachRow` responses.
pub fn mask_clickhouse_json_body(
    body: &str,
    primary_table: Option<&str>,
    rules: &crate::policy::PolicyRuleSet,
    crypto: &crate::crypto::CryptoEngine,
) -> GatewayResult<(String, Vec<String>)> {
    let mut masked_cols = Vec::new();
    let tbl_prefix = primary_table.unwrap_or("table");

    // Try single JSON object (`FORMAT JSON`) or newline-delimited JSONEachRow.
    if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(body) {
        if let Some(arr) = root.get_mut("data").and_then(|d| d.as_array_mut()) {
            for row in arr {
                mask_json_row(
                    row,
                    primary_table,
                    tbl_prefix,
                    rules,
                    crypto,
                    &mut masked_cols,
                )?;
            }
            let encoded = serde_json::to_string(&root)
                .map_err(|e| GatewayError::serialization("encode masked ch json", e))?;
            return Ok((encoded, masked_cols));
        }
        if root.is_object() {
            mask_json_row(
                &mut root,
                primary_table,
                tbl_prefix,
                rules,
                crypto,
                &mut masked_cols,
            )?;
            let encoded = serde_json::to_string(&root)
                .map_err(|e| GatewayError::serialization("encode masked ch object", e))?;
            return Ok((encoded, masked_cols));
        }
    }

    // Fallback: line-by-line JSONEachRow
    let mut lines_out = Vec::new();
    for line in body.lines() {
        if let Ok(mut obj) = serde_json::from_str::<serde_json::Value>(line) {
            if obj.is_object() {
                mask_json_row(
                    &mut obj,
                    primary_table,
                    tbl_prefix,
                    rules,
                    crypto,
                    &mut masked_cols,
                )?;
                lines_out.push(
                    serde_json::to_string(&obj)
                        .map_err(|e| GatewayError::serialization("encode ch row", e))?,
                );
                continue;
            }
        }
        if !line.trim().is_empty() {
            return Err(GatewayError::WireProtocol {
                protocol: "clickhouse",
                detail: "protected results require JSON or JSONEachRow; unsupported output format"
                    .into(),
            });
        }
    }
    Ok((lines_out.join("\n"), masked_cols))
}

fn mask_json_row(
    row: &mut serde_json::Value,
    primary_table: Option<&str>,
    tbl_prefix: &str,
    rules: &crate::policy::PolicyRuleSet,
    crypto: &crate::crypto::CryptoEngine,
    masked_cols: &mut Vec<String>,
) -> GatewayResult<()> {
    let Some(map) = row.as_object_mut() else {
        return Ok(());
    };
    let mut to_remove = Vec::new();
    for (col, val) in map.iter_mut() {
        let pol = rules.column_policy(primary_table, col);
        if pol == ColumnPolicy::DenyHidden {
            to_remove.push(col.clone());
            if !masked_cols.contains(col) {
                masked_cols.push(col.clone());
            }
            continue;
        }
        if matches!(
            pol,
            ColumnPolicy::MaskRead
                | ColumnPolicy::CiphertextOnly
                | ColumnPolicy::BlindIndexOnly
                | ColumnPolicy::SyntheticSwap
        ) {
            if let Some(raw) = val.as_str() {
                let aad = format!("{tbl_prefix}.{col}");
                if let Some(replaced) = crypto.transform_for_read(raw, pol, col, &aad)? {
                    *val = serde_json::Value::String(replaced);
                    if !masked_cols.contains(col) {
                        masked_cols.push(col.clone());
                    }
                }
            }
        } else if let Some(raw) = val.as_str() {
            let dlp = crate::dlp::redact_content_dlp(raw);
            if !dlp.findings.is_empty() {
                *val = serde_json::Value::String(dlp.redacted);
                if !masked_cols.contains(col) {
                    masked_cols.push(col.clone());
                }
            }
        }
    }
    for k in to_remove {
        map.remove(&k);
    }
    Ok(())
}

async fn read_http_message<S>(
    stream: &mut S,
    max_pkt: usize,
    timeout: Duration,
) -> GatewayResult<Vec<u8>>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut expected_total: Option<usize> = None;

    loop {
        let n = match tokio::time::timeout(timeout, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(GatewayError::io("read clickhouse http", e)),
            Err(_) => break,
        };
        if buf.len() + n > max_pkt {
            return Err(GatewayError::WireProtocol {
                protocol: "clickhouse",
                detail: format!("oversized HTTP payload > {max_pkt} bytes"),
            });
        }
        buf.extend_from_slice(&tmp[..n]);
        if expected_total.is_none() {
            if let Some(hdr_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr_text = String::from_utf8_lossy(&buf[..hdr_end]);
                let content_len = hdr_text
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
                expected_total = Some(hdr_end + 4 + content_len);
            }
        }
        if let Some(total) = expected_total {
            if buf.len() >= total {
                break;
            }
        }
    }
    Ok(buf)
}

fn parse_http_request(raw: &[u8]) -> (String, String, String) {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut first_line = head
        .lines()
        .next()
        .unwrap_or("POST / HTTP/1.1")
        .split_whitespace();
    let method = first_line.next().unwrap_or("POST").to_string();
    let path = first_line.next().unwrap_or("/").to_string();
    (method, path, body.to_string())
}

fn split_http_response(raw: &[u8]) -> (u16, String) {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or(("", &text));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    (status, body.to_string())
}

fn extract_query_param(path: &str, key: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.replace('+', " ").replace("%20", " "));
            }
        }
    }
    None
}

fn extract_http_header(raw_req: &[u8], name_lc: &str) -> Option<String> {
    let text = String::from_utf8_lossy(raw_req);
    let head = text.split("\r\n\r\n").next().unwrap_or(&text);
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name_lc) {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn http_response(status: u16, content_type: &str, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        429 => "Too Many Requests",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Parses client-supplied ClickHouse URL query parameters and **clamps** all resource/timeout
/// settings to `1..=policy_cap` (preventing `?max_execution_time=0` or `?max_execution_time=999999`),
/// forcing `timeout_overflow_mode=throw` so ClickHouse never silently returns truncated rows.
pub fn build_clamped_clickhouse_query_path(
    client_path_and_query: &str,
    max_rows_to_read: u64,
    max_result_rows: u64,
    max_exec_sec: u64,
    max_memory_bytes: u64,
) -> String {
    let mut eff_rows_to_read = max_rows_to_read.max(1);
    let mut eff_result_rows = max_result_rows.max(1);
    let mut eff_exec_sec = max_exec_sec.max(1);
    let mut eff_memory = max_memory_bytes.max(1);
    let mut passthrough: Vec<String> = Vec::new();

    if let Some((_, query)) = client_path_and_query.split_once('?') {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let Some((k, v)) = pair.split_once('=') else {
                continue;
            };
            match k.to_ascii_lowercase().as_str() {
                "max_execution_time" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if n > 0 && n < eff_exec_sec {
                            eff_exec_sec = n;
                        }
                    }
                }
                "max_rows_to_read" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if n > 0 && n < eff_rows_to_read {
                            eff_rows_to_read = n;
                        }
                    }
                }
                "max_result_rows" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if n > 0 && n < eff_result_rows {
                            eff_result_rows = n;
                        }
                    }
                }
                "max_memory_usage" => {
                    if let Ok(n) = v.parse::<u64>() {
                        if n > 0 && n < eff_memory {
                            eff_memory = n;
                        }
                    }
                }
                // Strip client overrides of overflow modes and raw `query=` (sent in POST body)
                "timeout_overflow_mode"
                | "result_overflow_mode"
                | "read_overflow_mode"
                | "query" => {}
                _ => passthrough.push(pair.to_string()),
            }
        }
    }

    let mut params = vec![
        format!("max_rows_to_read={eff_rows_to_read}"),
        format!("max_result_rows={eff_result_rows}"),
        format!("max_execution_time={eff_exec_sec}"),
        format!("max_memory_usage={eff_memory}"),
        "timeout_overflow_mode=throw".to_string(),
        "result_overflow_mode=throw".to_string(),
    ];
    params.extend(passthrough);
    format!("/?{}", params.join("&"))
}

/// Rejects ClickHouse inline `SETTINGS` clauses that attempt to disable or weaken
/// execution timeouts, row caps, memory caps, or overflow modes inside the SQL body.
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] when a dangerous `SETTINGS` override is found.
pub fn reject_clickhouse_settings_override(sql: &str) -> GatewayResult<()> {
    let code_only = crate::control::catchers::mask_sql_string_literals(sql);
    let lower = code_only.to_ascii_lowercase();
    if !lower.contains("settings") {
        return Ok(());
    }
    for forbidden in [
        "max_execution_time",
        "max_rows_to_read",
        "max_result_rows",
        "max_memory_usage",
        "timeout_overflow_mode",
        "result_overflow_mode",
        "read_overflow_mode",
    ] {
        if lower.contains(forbidden) {
            return Err(GatewayError::SqlGuardrailRejected(format!(
                "ClickHouse inline SETTINGS override of '{forbidden}' is blocked by Backwrite policy"
            )));
        }
    }
    Ok(())
}
