// SPDX-License-Identifier: Apache-2.0

//! MongoDB (`OP_MSG` / `OP_QUERY`) BSON wire-protocol proxy inside `bw-gateway`.
//!
//! Powered by `mongodb/bson-rust` (`bson`), enforcing:
//! - TLS 1.3 / mTLS termination and rate-limit / connection-permit quotas
//! - Command & aggregation-pipeline sieve blocking `dropDatabase`, `drop`,
//!   `dropIndexes`, `eval`, `mapReduce`, `$out`, `$merge`, `$where`, and un-scoped
//!   `delete` / `update` (empty filter `{}`)
//! - Collection allowlist/denylist enforcement via [`GatewayPolicyEngine`]
//! - Recursive BSON document field-path PII masking (`customer.kyc.id_number`, `email`, etc.)
//! - Per-response `max_response_bytes` ceiling & audit logging

use crate::auth::{GatewayRole, SessionContext};
use crate::crypto::ColumnPolicy;
use crate::error::{GatewayError, GatewayResult};
use crate::policy::{
    DataPlaneAction, EnforcementOutcome, PolicyEvaluator, PolicyRequest, PolicyRuleSet, TableAction,
};
use crate::wire::{elapsed_us, GatewayPipeline, ProxyRoute, WireProxy};
use async_trait::async_trait;
use bson::{Bson, Document};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const OP_REPLY: i32 = 1;
const OP_QUERY: i32 = 2004;
const OP_MSG: i32 = 2013;

/// Standalone MongoDB `OP_MSG` wire proxy implementing [`WireProxy`].
pub struct MongoWireProxy {
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
}

impl MongoWireProxy {
    /// Creates a new MongoDB wire proxy for `route`.
    pub fn new(pipeline: GatewayPipeline, route: ProxyRoute, session: SessionContext) -> Self {
        Self {
            pipeline,
            route,
            session,
        }
    }
}

#[async_trait]
impl WireProxy for MongoWireProxy {
    fn protocol_name(&self) -> &'static str {
        "mongodb"
    }

    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind mongo proxy {bind_addr}"), e))?;
        serve_mongo_listener_tls(
            listener,
            self.pipeline.clone(),
            self.route.clone(),
            self.session.clone(),
            None,
            shutdown_rx,
        )
        .await
    }
}

/// Accepts and proxies MongoDB connections with optional TLS 1.3 / mTLS termination.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_mongo_listener_tls(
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
                if let Err(error) = result {
                    tracing::warn!(%error, "mongo gateway connection task failed");
                }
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
                        let guard = crate::wire::upstream::TlsAcceptGuard::from_config(
                            &pipe.config.gateway,
                        );
                        if let Ok(tls_stream) = guard.accept(&acceptor, client).await {
                            let mut sess = sess;
                            let peer = crate::wire::upstream::extract_mtls_peer_details(
                                tls_stream.get_ref().1.peer_certificates(),
                            );
                            if let Some(ref peer_info) = peer {
                                if crate::wire::upstream::verify_mtls_peer_policy(
                                    peer_info,
                                    &pipe.revoked_certs,
                                    pipe.config.gateway.mtls_enabled,
                                )
                                .is_err()
                                {
                                    return;
                                }
                                sess.agent_id = peer_info.agent_id.clone();
                            } else if pipe.config.gateway.mtls_enabled {
                                return;
                            }
                            let posture = crate::wire::upstream::extract_tls_posture(
                                tls_stream.get_ref().1,
                                peer.as_ref(),
                                pipe.config.gateway.upstream_tls_enabled,
                            );
                            tracing::info!(
                                agent_id = %sess.agent_id,
                                branch_id = %rt.branch_id,
                                tls_version = %posture.tls_version,
                                cipher_suite = %posture.cipher_suite,
                                sni = ?posture.sni,
                                cert_san = ?posture.cert_san,
                                cert_sha256_full = ?posture.cert_sha256_full,
                                upstream_tls_verified = posture.upstream_tls_verified,
                                "mongodb TLS/mTLS session posture verified"
                            );
                            let _ = handle_mongo_stream(tls_stream, pipe, rt, sess).await;
                        }
                    } else if pipe.config.gateway.require_tls || pipe.config.gateway.mtls_enabled {
                        tracing::warn!(
                            branch_id = %rt.branch_id,
                            "rejected plaintext MongoDB connection (require_tls/mtls_enabled)"
                        );
                    } else {
                        let _ = handle_mongo_stream(client, pipe, rt, sess).await;
                    }
                });
            }
        }
    }
    let drained = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(result) = connections.join_next().await {
            if let Err(error) = result {
                tracing::warn!(%error, "mongo gateway connection drain failed");
            }
        }
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
    }
    Ok(())
}

/// Inspects a parsed BSON command document via the Universal Command Control Engine
/// (`phf` `O(1)` map + deep BSON walker + tautology/JS-eval catchers).
///
/// # Errors
/// Returns [`GatewayError::SqlGuardrailRejected`] when [`crate::control::ControlDecision::Block`] fires.
pub fn inspect_mongo_command(
    doc: &Document,
    role: GatewayRole,
    require_where: bool,
) -> GatewayResult<(String, Option<String>, bool)> {
    let registry = crate::control::CommandRegistry::new();
    let report =
        crate::control::scan_mongo_bson_deep(doc, "local", "default", require_where, &registry);
    if let crate::control::ControlDecision::Block { safe_error, .. } =
        crate::control::evaluate_scan(&report, role)
    {
        return Err(GatewayError::SqlGuardrailRejected(safe_error));
    }
    let is_write = report.ops.iter().any(|op| op.is_write());
    Ok((report.primary_command, report.primary_object, is_write))
}

/// Recursively masks string fields in a BSON document using `rules` and `pipeline.crypto`.
pub fn mask_bson_document(
    doc: &mut Document,
    collection: &str,
    path_prefix: &str,
    rules: &PolicyRuleSet,
    pipeline: &GatewayPipeline,
    masked_cols: &mut Vec<String>,
) -> GatewayResult<()> {
    let keys: Vec<String> = doc.keys().cloned().collect();
    for key in keys {
        let full_path = if path_prefix.is_empty() {
            key.clone()
        } else {
            format!("{path_prefix}.{key}")
        };
        let pol = {
            let by_path = rules.column_policy(Some(collection), &full_path);
            if by_path != ColumnPolicy::AllowPlaintext {
                by_path
            } else {
                rules.column_policy(Some(collection), &key)
            }
        };

        if pol == ColumnPolicy::DenyHidden {
            doc.remove(&key);
            if !masked_cols.contains(&full_path) {
                masked_cols.push(full_path);
            }
            continue;
        }

        if let Some(val) = doc.get_mut(&key) {
            match val {
                Bson::String(s) if pol != ColumnPolicy::AllowPlaintext => {
                    let aad = format!("{collection}.{full_path}");
                    match pipeline.crypto.transform_for_read(s, pol, &key, &aad)? {
                        Some(transformed) => *s = transformed,
                        None => *val = Bson::Null,
                    }
                    if !masked_cols.contains(&full_path) {
                        masked_cols.push(full_path);
                    }
                }
                Bson::String(s) => {
                    let dlp = crate::dlp::redact_content_dlp(s);
                    if !dlp.findings.is_empty() {
                        pipeline.audit.metrics().record_dlp_findings(&dlp.findings);
                        *s = dlp.redacted;
                        if !masked_cols.contains(&full_path) {
                            masked_cols.push(full_path);
                        }
                    }
                }
                Bson::Document(sub) => {
                    mask_bson_document(sub, collection, &full_path, rules, pipeline, masked_cols)?;
                }
                Bson::Array(items) => {
                    for item in items.iter_mut() {
                        if let Bson::Document(sub) = item {
                            mask_bson_document(
                                sub,
                                collection,
                                &full_path,
                                rules,
                                pipeline,
                                masked_cols,
                            )?;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

async fn handle_mongo_stream<S>(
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
    let mut upstream =
        crate::wire::upstream::connect_upstream(route.upstream_addr, &pipeline.config.gateway)
            .await?;
    let max_pkt = pipeline.config.gateway.max_packet_bytes;
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);
    let max_resp_bytes = pipeline.config.limits.max_response_bytes;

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
                let _ = upstream.shutdown().await;
                return Err(GatewayError::AuthFailed(
                    "mongodb session terminated by active kill-switch".into(),
                ));
            }
            res = read_mongo_message(&mut client, max_pkt, timeout) => res?,
        };
        let Some((opcode, req_id, raw, body)) = next_msg else {
            break;
        };
        let started = Instant::now();
        let trace_id = format!("tr-{}", uuid::Uuid::new_v4().simple());

        // Per-command session & break-glass TTL/revocation check (cuts off expired open sockets immediately).
        if let Err(err) = pipeline.auth.validate_session(&session, &route.branch_id) {
            let err_msg = build_mongo_error_reply(opcode, req_id, &err.to_string(), 13);
            let _ = client.write_all(&err_msg).await;
            return Err(err);
        }

        pipeline.limits.check_query_rate(&session.agent_id)?;
        let rules = pipeline
            .policy
            .resolve_ruleset(&session.agent_id, session.role);

        let cmd_doc = extract_first_command_doc(opcode, &body);
        let registry = crate::control::CommandRegistry::new();
        let (cmd_name, collection, mut tables, columns, is_write) = match cmd_doc.as_ref() {
            Some(doc) => {
                let report = crate::control::scan_mongo_bson_deep(
                    doc,
                    &route.instance,
                    &route.branch_id,
                    rules.require_where,
                    &registry,
                );
                if let crate::control::ControlDecision::Block { safe_error, .. } =
                    crate::control::evaluate_scan(&report, session.role)
                {
                    let _ = pipeline.limits.record_deny(&session.agent_id);
                    let _ = pipeline.audit.record_query(&crate::audit::AuditQueryInput {
                        trace_id: &trace_id,
                        agent_id: &session.agent_id,
                        role: session.role,
                        branch_id: &route.branch_id,
                        engine: route.engine,
                        raw_sql: &format!("MONGO {doc}"),
                        tables_touched: &[],
                        columns_masked: &[],
                        rows_returned: 0,
                        outcome: EnforcementOutcome::Deny,
                        latency_us: elapsed_us(started),
                    });
                    let err_msg = build_mongo_error_reply(opcode, req_id, &safe_error, 13);
                    client
                        .write_all(&err_msg)
                        .await
                        .map_err(|e| GatewayError::io("write mongo deny reply", e))?;
                    continue;
                }
                let mut colls: Vec<String> = report
                    .pointers
                    .iter()
                    .filter_map(|p| match p {
                        crate::control::DataPointer::Doc { collection, .. } => {
                            Some(collection.clone())
                        }
                        _ => None,
                    })
                    .collect();
                colls.sort();
                colls.dedup();
                let mut field_paths: Vec<String> = report
                    .pointers
                    .iter()
                    .filter_map(|p| match p {
                        crate::control::DataPointer::Doc {
                            collection,
                            json_path: Some(fp),
                            ..
                        } => {
                            let clean = fp.strip_prefix("$.").unwrap_or(fp);
                            Some(format!("{collection}.{clean}"))
                        }
                        _ => None,
                    })
                    .collect();
                field_paths.sort();
                field_paths.dedup();
                let is_write = report.ops.iter().any(|op| op.is_write());
                (
                    report.primary_command,
                    report.primary_object,
                    colls,
                    field_paths,
                    is_write,
                )
            }
            None => ("unknown".to_string(), None, vec![], vec![], false),
        };
        if tables.is_empty() {
            if let Some(ref c) = collection {
                tables.push(c.clone());
            }
        }
        let decision = pipeline.policy.evaluate(&PolicyRequest {
            agent_id: session.agent_id.clone(),
            role: session.role,
            environment: route.environment,
            db_action: None,
            table_action: Some(if is_write {
                TableAction::Update
            } else {
                TableAction::Select
            }),
            tables: tables.clone(),
            columns,
            data_plane: DataPlaneAction::QueryExecute,
            is_write,
        });
        if matches!(
            decision.outcome,
            EnforcementOutcome::Deny | EnforcementOutcome::RequireApproval
        ) {
            let _ = pipeline.limits.record_deny(&session.agent_id);
            let err_msg = build_mongo_error_reply(opcode, req_id, &decision.reason, 13);
            client
                .write_all(&err_msg)
                .await
                .map_err(|e| GatewayError::io("write mongo policy reply", e))?;
            continue;
        }

        // Inject maxTimeMS timeout into OP_MSG command documents when configured and not already set.
        let outbound_raw = inject_mongo_max_time_ms(
            opcode,
            req_id,
            &raw,
            &body,
            cmd_doc.as_ref(),
            pipeline.config.guardrails.statement_timeout_ms,
        );

        upstream
            .write_all(&outbound_raw)
            .await
            .map_err(|e| GatewayError::io("write mongo upstream", e))?;

        let Some((reply_op, _, reply_raw, reply_body)) =
            read_mongo_message(&mut upstream, max_pkt, timeout).await?
        else {
            break;
        };

        if max_resp_bytes > 0 && (reply_raw.len() as u64) > max_resp_bytes {
            let err_msg = build_mongo_error_reply(
                opcode,
                req_id,
                &format!(
                    "MongoDB response size {} bytes exceeded per-response cap {} bytes",
                    reply_raw.len(),
                    max_resp_bytes
                ),
                13,
            );
            client
                .write_all(&err_msg)
                .await
                .map_err(|e| GatewayError::io("write mongo cap reply", e))?;
            continue;
        }

        let mut masked_cols = Vec::new();
        let coll_name = collection.as_deref().unwrap_or("collection");
        let out_bytes = if reply_op == OP_MSG {
            mask_op_msg_reply(
                &reply_raw,
                &reply_body,
                coll_name,
                &rules,
                &pipeline,
                &mut masked_cols,
            )?
        } else {
            reply_raw
        };

        let egress = out_bytes.len() as u64;
        pipeline
            .limits
            .record_egress(&session.agent_id, 1, egress)?;
        pipeline
            .audit
            .record_query(&crate::audit::AuditQueryInput {
                trace_id: &trace_id,
                agent_id: &session.agent_id,
                role: session.role,
                branch_id: &route.branch_id,
                engine: route.engine,
                raw_sql: &format!("MONGO {cmd_name} {}", coll_name),
                tables_touched: &tables,
                columns_masked: &masked_cols,
                rows_returned: 1,
                outcome: if masked_cols.is_empty() {
                    decision.outcome
                } else {
                    EnforcementOutcome::AllowMasked
                },
                latency_us: elapsed_us(started),
            })?;

        client
            .write_all(&out_bytes)
            .await
            .map_err(|e| GatewayError::io("write mongo client reply", e))?;
    }
    Ok(())
}

async fn read_mongo_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_pkt: usize,
    timeout: Duration,
) -> GatewayResult<Option<(i32, i32, Vec<u8>, Vec<u8>)>> {
    let mut head = [0u8; 16];
    match tokio::time::timeout(timeout, reader.read_exact(&mut head)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Ok(Err(e)) => return Err(GatewayError::io("read mongo header", e)),
        Err(_) => {
            return Err(GatewayError::WireProtocol {
                protocol: "mongodb",
                detail: "mongo read timed out".into(),
            })
        }
    }
    let len = i32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    if len < 16 || (len as usize) > max_pkt {
        return Err(GatewayError::WireProtocol {
            protocol: "mongodb",
            detail: format!("invalid mongo message length {len}"),
        });
    }
    let req_id = i32::from_le_bytes([head[4], head[5], head[6], head[7]]);
    let opcode = i32::from_le_bytes([head[12], head[13], head[14], head[15]]);
    let mut body = vec![0u8; (len as usize) - 16];
    tokio::time::timeout(timeout, reader.read_exact(&mut body))
        .await
        .map_err(|_| GatewayError::WireProtocol {
            protocol: "mongodb",
            detail: "mongo body read timed out".into(),
        })?
        .map_err(|e| GatewayError::io("read mongo body", e))?;
    let mut raw = head.to_vec();
    raw.extend_from_slice(&body);
    Ok(Some((opcode, req_id, raw, body)))
}

fn extract_first_command_doc(opcode: i32, body: &[u8]) -> Option<Document> {
    if opcode == OP_MSG {
        if body.len() < 10 || body[4] != 0 {
            return None;
        }
        let doc_len = i32::from_le_bytes([body[5], body[6], body[7], body[8]]) as usize;
        if doc_len < 5 || 5 + doc_len > body.len() {
            return None;
        }
        Document::from_reader(&mut &body[5..5 + doc_len]).ok()
    } else if opcode == OP_QUERY {
        let nul = body.get(4..)?.iter().position(|&b| b == 0)?;
        let doc_start = 4 + nul + 1 + 8;
        if doc_start + 5 > body.len() {
            return None;
        }
        let doc_len = i32::from_le_bytes([
            body[doc_start],
            body[doc_start + 1],
            body[doc_start + 2],
            body[doc_start + 3],
        ]) as usize;
        if doc_len < 5 || doc_start + doc_len > body.len() {
            return None;
        }
        Document::from_reader(&mut &body[doc_start..doc_start + doc_len]).ok()
    } else {
        None
    }
}

fn mask_op_msg_reply(
    raw: &[u8],
    body: &[u8],
    collection: &str,
    rules: &PolicyRuleSet,
    pipeline: &GatewayPipeline,
    masked_cols: &mut Vec<String>,
) -> GatewayResult<Vec<u8>> {
    if body.len() < 10 || body[4] != 0 {
        return Ok(raw.to_vec());
    }
    let flags = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let clean_flags = flags & !1; // strip checksum bit if present after rewriting
    let doc_len = i32::from_le_bytes([body[5], body[6], body[7], body[8]]) as usize;
    if doc_len < 5 || 5 + doc_len > body.len() {
        return Ok(raw.to_vec());
    }
    let mut doc = Document::from_reader(&mut &body[5..5 + doc_len]).map_err(|e| {
        GatewayError::WireProtocol {
            protocol: "mongodb",
            detail: format!("decode mongo reply BSON: {e}"),
        }
    })?;
    mask_bson_document(&mut doc, collection, "", rules, pipeline, masked_cols)?;
    let mut encoded_doc = Vec::new();
    doc.to_writer(&mut encoded_doc)
        .map_err(|e| GatewayError::WireProtocol {
            protocol: "mongodb",
            detail: format!("encode mongo reply BSON: {e}"),
        })?;

    let mut out_body = clean_flags.to_le_bytes().to_vec();
    out_body.push(0);
    out_body.extend_from_slice(&encoded_doc);

    let total_len = i32::try_from(16 + out_body.len()).map_err(|_| GatewayError::WireProtocol {
        protocol: "mongodb",
        detail: "mongo reply too large".into(),
    })?;
    let mut out = total_len.to_le_bytes().to_vec();
    out.extend_from_slice(&raw[4..12]);
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&out_body);
    Ok(out)
}

/// Injects or clamps `maxTimeMS` into an outbound MongoDB `OP_MSG` command document when
/// `statement_timeout_ms > 0`:
/// - Never allows `maxTimeMS <= 0` (unlimited in MongoDB) or values exceeding `statement_timeout_ms`
/// - Applies to all long-running commands (`find`, `aggregate`, `count`, `distinct`, `update`,
///   `delete`, `findAndModify`, `getMore`, `bulkWrite`) while skipping handshake/session commands
/// - Mutates ONLY section kind `0` while preserving trailing `OP_MSG` payload type `1`
///   document-sequence sections and recomputing `messageLength` cleanly.
pub fn inject_mongo_max_time_ms(
    opcode: i32,
    req_id: i32,
    raw: &[u8],
    body: &[u8],
    cmd_doc: Option<&Document>,
    statement_timeout_ms: u64,
) -> Vec<u8> {
    if opcode != OP_MSG || statement_timeout_ms == 0 || body.len() < 10 || body[4] != 0 {
        return raw.to_vec();
    }
    let Some(doc) = cmd_doc else {
        return raw.to_vec();
    };
    if let Some((first_key, _)) = doc.iter().next() {
        let lower = first_key.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "hello"
                | "ismaster"
                | "ping"
                | "buildinfo"
                | "saslstart"
                | "saslcontinue"
                | "getnonce"
                | "authenticate"
                | "endsessions"
                | "killcursors"
        ) {
            return raw.to_vec();
        }
    }
    let policy_max = i64::try_from(statement_timeout_ms).unwrap_or(30_000).max(1);
    let existing = doc.get("maxTimeMS").and_then(|v| match v {
        Bson::Int32(n) => Some(i64::from(*n)),
        Bson::Int64(n) => Some(*n),
        Bson::Double(f) if f.is_finite() => Some(*f as i64),
        _ => None,
    });
    let clamped = match existing {
        Some(client_val) if client_val > 0 && client_val <= policy_max => {
            // Client already supplied a strictly tighter valid timeout; no rewrite needed.
            return raw.to_vec();
        }
        // Reject/clamp unlimited (`<= 0`) or oversized (`> policy_max`) or missing `maxTimeMS`
        _ => policy_max,
    };

    let doc_len = i32::from_le_bytes([body[5], body[6], body[7], body[8]]) as usize;
    if doc_len < 5 || 5 + doc_len > body.len() {
        return raw.to_vec();
    }
    let flags = i32::from_le_bytes([body[0], body[1], body[2], body[3]]);
    let clean_flags = flags & !1; // clear checksumPresent when rewriting payload
    let mut patched = doc.clone();
    patched.insert("maxTimeMS", clamped);
    let mut encoded_doc = Vec::new();
    if patched.to_writer(&mut encoded_doc).is_err() {
        return raw.to_vec();
    }
    // Preserve any trailing OP_MSG payload type `1` document-sequence sections intact.
    let tail_end = if (flags & 1) != 0 && body.len() >= 5 + doc_len + 4 {
        body.len() - 4
    } else {
        body.len()
    };
    let mut out_body = clean_flags.to_le_bytes().to_vec();
    out_body.push(0);
    out_body.extend_from_slice(&encoded_doc);
    out_body.extend_from_slice(&body[5 + doc_len..tail_end]);

    let Ok(total_len) = i32::try_from(16 + out_body.len()) else {
        return raw.to_vec();
    };
    let mut out = total_len.to_le_bytes().to_vec();
    out.extend_from_slice(&req_id.to_le_bytes());
    out.extend_from_slice(&raw[8..12]);
    out.extend_from_slice(&OP_MSG.to_le_bytes());
    out.extend_from_slice(&out_body);
    out
}

/// Builds a MongoDB `OP_MSG` or `OP_REPLY` error packet.
pub fn build_mongo_error_reply(opcode: i32, reply_to: i32, message: &str, code: i32) -> Vec<u8> {
    let doc = bson::doc! {
        "ok": 0.0,
        "errmsg": message,
        "code": code,
        "codeName": "Unauthorized",
    };
    let mut doc_bytes = Vec::new();
    let _ = doc.to_writer(&mut doc_bytes);

    if opcode == OP_QUERY {
        let mut body = 0i32.to_le_bytes().to_vec(); // responseFlags
        body.extend_from_slice(&0i64.to_le_bytes()); // cursorID
        body.extend_from_slice(&0i32.to_le_bytes()); // startingFrom
        body.extend_from_slice(&1i32.to_le_bytes()); // numberReturned
        body.extend_from_slice(&doc_bytes);
        let len = (16 + body.len()) as i32;
        let mut out = len.to_le_bytes().to_vec();
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&reply_to.to_le_bytes());
        out.extend_from_slice(&OP_REPLY.to_le_bytes());
        out.extend_from_slice(&body);
        out
    } else {
        let mut body = 0i32.to_le_bytes().to_vec(); // flagBits
        body.push(0); // section kind 0
        body.extend_from_slice(&doc_bytes);
        let len = (16 + body.len()) as i32;
        let mut out = len.to_le_bytes().to_vec();
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&reply_to.to_le_bytes());
        out.extend_from_slice(&OP_MSG.to_le_bytes());
        out.extend_from_slice(&body);
        out
    }
}
