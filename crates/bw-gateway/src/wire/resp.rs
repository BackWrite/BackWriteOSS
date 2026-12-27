// SPDX-License-Identifier: Apache-2.0

//! Valkey (`9.0`, `9.1`, `9.2`) RESP2/RESP3 TCP wire proxy enforcing branch
//! key-prefix ACL isolation (`<branch_id>:`), blocking dangerous administrative
//! commands (`FLUSHALL`, `FLUSHDB`, `CONFIG`, `DEBUG`, `SHUTDOWN`, `SCRIPT`,
//! `EVAL`, `MODULE`, `ACL`, `SLAVEOF`, `REPLICAOF`), and recording audit traces.

use crate::auth::{GatewayRole, SessionContext};
use crate::error::{GatewayError, GatewayResult};
use crate::policy::EnforcementOutcome;
use crate::wire::{elapsed_us, GatewayPipeline, ProxyRoute, WireProxy};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Standalone Valkey RESP2/RESP3 wire proxy implementing [`WireProxy`].
pub struct RespWireProxy {
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
}

impl RespWireProxy {
    /// Creates a new Valkey RESP proxy for `route`.
    pub fn new(pipeline: GatewayPipeline, route: ProxyRoute, session: SessionContext) -> Self {
        Self {
            pipeline,
            route,
            session,
        }
    }
}

#[async_trait]
impl WireProxy for RespWireProxy {
    fn protocol_name(&self) -> &'static str {
        "resp"
    }

    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind resp proxy {bind_addr}"), e))?;
        serve_resp_listener(
            listener,
            self.pipeline.clone(),
            self.route.clone(),
            self.session.clone(),
            shutdown_rx,
        )
        .await
    }
}

/// Accepts and proxies Valkey RESP2/RESP3 connections on `listener` until `shutdown_rx` fires.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_resp_listener(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
    shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    serve_resp_listener_tls(
        listener,
        pipeline,
        route,
        default_session,
        None,
        shutdown_rx,
    )
    .await
}

/// Accepts and proxies Valkey RESP2/RESP3 connections with optional TLS 1.3 termination.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal accept failure.
pub async fn serve_resp_listener_tls(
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
                                "valkey/resp TLS/mTLS session posture verified"
                            );
                            let _ = handle_resp_connection(tls_stream, pipe, rt, sess).await;
                        }
                    } else if pipe.config.gateway.require_tls || pipe.config.gateway.mtls_enabled {
                        tracing::warn!(
                            branch_id = %rt.branch_id,
                            "rejected plaintext Valkey/RESP connection (require_tls/mtls_enabled)"
                        );
                    } else {
                        let _ = handle_resp_connection(client, pipe, rt, sess).await;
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

/// Evaluates and rewrites one parsed RESP command array for branch prefix isolation and ACLs.
///
/// # Errors
/// Returns [`GatewayError::PolicyDenied`] if the command is blocked or attempts cross-branch access.
pub fn guard_and_rewrite_resp_command(
    mut args: Vec<String>,
    branch_id: &str,
    role: GatewayRole,
) -> GatewayResult<Vec<String>> {
    let cmd = args
        .first()
        .ok_or_else(|| GatewayError::WireProtocol {
            protocol: "resp",
            detail: "empty RESP command".into(),
        })?
        .to_ascii_uppercase();
    let deny = |reason: &str| GatewayError::PolicyDenied {
        layer: "resp_acl",
        reason: format!("{cmd}: {reason}"),
    };
    if role != GatewayRole::Admin
        && crate::control::maps::lookup_resp_op(&cmd)
            .is_some_and(crate::control::UniversalOp::is_blocked_for_non_admin)
    {
        return Err(deny("blocked by Universal Command Control Engine"));
    }
    let mut key_indices = Vec::new();
    let readonly;
    match cmd.as_str() {
        "PING" | "ECHO" | "QUIT" => {
            readonly = true;
        }
        "GET" | "GETRANGE" | "STRLEN" | "TYPE" | "TTL" | "PTTL" | "EXPIRETIME" | "PEXPIRETIME"
        | "HGET" | "HMGET" | "HGETALL" | "HEXISTS" | "HLEN" | "HKEYS" | "HVALS" | "HSTRLEN"
        | "HRANDFIELD" | "LINDEX" | "LLEN" | "LRANGE" | "LPOS" | "SCARD" | "SISMEMBER"
        | "SMISMEMBER" | "SMEMBERS" | "SRANDMEMBER" | "ZCARD" | "ZCOUNT" | "ZLEXCOUNT"
        | "ZRANGE" | "ZRANGEBYSCORE" | "ZRANGEBYLEX" | "ZREVRANGE" | "ZREVRANGEBYSCORE"
        | "ZRANK" | "ZREVRANK" | "ZSCORE" | "ZMSCORE" | "ZRANDMEMBER" | "GETBIT" | "BITCOUNT"
        | "BITPOS" | "HSCAN" | "SSCAN" | "ZSCAN" | "XLEN" | "XRANGE" | "XREVRANGE" | "XPENDING" => {
            readonly = true;
            key_indices.push(1);
        }
        "SET" | "SETNX" | "SETEX" | "PSETEX" | "GETSET" | "GETDEL" | "GETEX" | "SETRANGE"
        | "APPEND" | "INCR" | "INCRBY" | "INCRBYFLOAT" | "DECR" | "DECRBY" | "EXPIRE"
        | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" | "HSET" | "HSETNX" | "HMSET"
        | "HDEL" | "HINCRBY" | "HINCRBYFLOAT" | "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX"
        | "LPOP" | "RPOP" | "LSET" | "LINSERT" | "LTRIM" | "LREM" | "SADD" | "SREM" | "SPOP"
        | "ZADD" | "ZINCRBY" | "ZREM" | "ZPOPMIN" | "ZPOPMAX" | "ZREMRANGEBYRANK"
        | "ZREMRANGEBYSCORE" | "ZREMRANGEBYLEX" | "SETBIT" | "BITFIELD" | "XADD" | "XDEL"
        | "XTRIM" | "XACK" | "XCLAIM" | "XAUTOCLAIM" => {
            readonly = false;
            key_indices.push(1);
        }
        "MGET" | "EXISTS" | "TOUCH" | "SUNION" | "SINTER" | "SDIFF" | "PFCOUNT" => {
            readonly = true;
            key_indices.extend(1..args.len());
        }
        "DEL" | "UNLINK" => {
            readonly = false;
            key_indices.extend(1..args.len());
        }
        "MSET" | "MSETNX" => {
            readonly = false;
            if args.len() < 3 || args.len() % 2 != 1 {
                return Err(deny("expected key/value pairs"));
            }
            key_indices.extend((1..args.len()).step_by(2));
        }
        "RENAME" | "RENAMENX" | "COPY" | "SMOVE" | "RPOPLPUSH" | "BRPOPLPUSH" | "LMOVE"
        | "BLMOVE" => {
            readonly = false;
            key_indices.extend([1, 2]);
            if cmd == "COPY"
                && args.iter().skip(3).any(|s| s.eq_ignore_ascii_case("DB"))
                && role != GatewayRole::Admin
            {
                return Err(deny("cross-database COPY requires admin"));
            }
        }
        "BLPOP" | "BRPOP" | "BZPOPMIN" | "BZPOPMAX" => {
            readonly = false;
            if args.len() < 3 {
                return Err(deny("expected keys and timeout"));
            }
            key_indices.extend(1..args.len() - 1);
        }
        "SUNIONSTORE" | "SINTERSTORE" | "SDIFFSTORE" | "PFMERGE" => {
            readonly = false;
            key_indices.extend(1..args.len());
        }
        "ZUNION" | "ZINTER" | "ZDIFF" | "ZUNIONSTORE" | "ZINTERSTORE" | "ZDIFFSTORE" => {
            readonly = !cmd.ends_with("STORE");
            let count_at = if readonly {
                1
            } else {
                key_indices.push(1);
                2
            };
            let count = args
                .get(count_at)
                .and_then(|s| s.parse::<usize>().ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| deny("invalid number of keys"))?;
            let end = (count_at + 1)
                .checked_add(count)
                .filter(|end| *end <= args.len())
                .ok_or_else(|| deny("missing keys"))?;
            key_indices.extend(count_at + 1..end);
        }
        "XREAD" | "XREADGROUP" => {
            readonly = cmd == "XREAD";
            let streams = args
                .iter()
                .position(|s| s.eq_ignore_ascii_case("STREAMS"))
                .ok_or_else(|| deny("missing STREAMS"))?;
            let tail = args.len() - streams - 1;
            if tail == 0 || tail % 2 != 0 {
                return Err(deny("expected stream keys and IDs"));
            }
            key_indices.extend(streams + 1..streams + 1 + tail / 2);
        }
        "XGROUP" | "XINFO" => {
            readonly = cmd == "XINFO";
            key_indices.push(2);
        }
        "PUBLISH" | "SPUBLISH" => {
            readonly = false;
            key_indices.push(1);
        }
        "SUBSCRIBE" | "PSUBSCRIBE" | "SSUBSCRIBE" | "UNSUBSCRIBE" | "PUNSUBSCRIBE"
        | "SUNSUBSCRIBE" => {
            readonly = true;
            key_indices.extend(1..args.len());
        }
        "KEYS" => {
            readonly = true;
            key_indices.push(1);
        }
        "SCAN" => {
            readonly = true;
            if args.len() < 2 {
                return Err(deny("missing scan cursor"));
            }
            if let Some(pos) = args.iter().position(|s| s.eq_ignore_ascii_case("MATCH")) {
                key_indices.push(pos + 1);
            } else {
                args.extend(["MATCH".into(), format!("{branch_id}:*")]);
            }
        }
        "SORT" | "SORT_RO" => {
            readonly = !args.iter().skip(2).any(|s| s.eq_ignore_ascii_case("STORE"));
            key_indices.push(1);
            let mut i = 2;
            while i < args.len() {
                if ["BY", "GET", "STORE"]
                    .iter()
                    .any(|v| args[i].eq_ignore_ascii_case(v))
                {
                    i += 1;
                    if args.get(i).is_none() {
                        return Err(deny("missing SORT option value"));
                    }
                    if args[i] != "#" && !args[i].eq_ignore_ascii_case("nosort") {
                        key_indices.push(i);
                    }
                }
                i += 1;
            }
        }
        _ if role == GatewayRole::Admin => return Ok(args),
        _ => return Err(deny("command has no approved key specification")),
    }
    if !readonly && role == GatewayRole::ReadOnlyAnalyst {
        return Err(deny("write denied for read-only session"));
    }
    if key_indices.is_empty()
        && !matches!(
            cmd.as_str(),
            "PING" | "ECHO" | "QUIT" | "SCAN" | "UNSUBSCRIBE" | "PUNSUBSCRIBE" | "SUNSUBSCRIBE"
        )
    {
        return Err(deny("missing keys"));
    }
    let prefix = format!("{branch_id}:");
    for i in key_indices {
        let key = args.get_mut(i).ok_or_else(|| deny("missing key"))?;
        if !key.starts_with(&prefix) {
            if key.contains(':') && role != GatewayRole::Admin {
                return Err(deny("cross-branch key access denied"));
            }
            *key = format!("{prefix}{key}");
        }
    }
    Ok(args)
}

async fn handle_resp_connection<S>(
    client: S,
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
    let timeout = Duration::from_millis(pipeline.config.gateway.client_read_timeout_ms);

    let (client_rd, mut client_wr) = tokio::io::split(client);
    let mut client_reader = BufReader::new(client_rd);

    let upstream =
        crate::wire::upstream::connect_upstream(route.upstream_addr, &pipeline.config.gateway)
            .await?;
    let (up_rd, mut up_wr) = tokio::io::split(upstream);
    let mut up_reader = BufReader::new(up_rd);

    let mut session = session;
    let mut tracked_conn = pipeline.conn_tracker.register(
        &session.agent_id,
        session.token_id.clone(),
        &route.branch_id,
        route.engine,
        None,
    );
    loop {
        let next_args = tokio::select! {
            _ = tracked_conn.wait_killed() => {
                let _ = client_wr
                    .write_all(b"-ERR session terminated immediately by Backwrite kill-switch\r\n")
                    .await;
                let _ = up_wr.shutdown().await;
                return Err(GatewayError::AuthFailed(
                    "valkey session terminated by active kill-switch".into(),
                ));
            }
            res = read_resp_command(&mut client_reader, timeout) => res?,
        };
        let Some(args) = next_args else {
            break;
        };
        let started = Instant::now();
        let trace_id = format!("tr-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let cmd_text = args.join(" ");

        // Authenticate per-connection `AUTH <bw_tok_... | jwt>` directly at the gateway.
        if args.first().is_some_and(|c| c.eq_ignore_ascii_case("AUTH")) && args.len() >= 2 {
            let secret = args.last().map(String::as_str);
            match pipeline.authenticate_wire_secret(secret, &route.branch_id, &session) {
                Ok(auth_sess) => {
                    session = auth_sess;
                    client_wr
                        .write_all(b"+OK\r\n")
                        .await
                        .map_err(|e| GatewayError::io("write resp AUTH OK", e))?;
                }
                Err(err) => {
                    let msg = format!("-WRONGPASS {err}\r\n");
                    client_wr
                        .write_all(msg.as_bytes())
                        .await
                        .map_err(|e| GatewayError::io("write resp AUTH err", e))?;
                }
            }
            continue;
        }

        if !pipeline.config.gateway.allow_anonymous_local
            && session.token_id.is_none()
            && session.expires_at.is_none()
        {
            client_wr
                .write_all(b"-NOAUTH Authentication required\r\n")
                .await
                .map_err(|e| GatewayError::io("write NOAUTH", e))?;
            continue;
        }
        pipeline.auth.validate_session(&session, &route.branch_id)?;
        if let Err(err) = pipeline.limits.check_query_rate(&session.agent_id) {
            let msg = format!("-ERR {}\r\n", err);
            client_wr
                .write_all(msg.as_bytes())
                .await
                .map_err(|e| GatewayError::io("write resp rate err", e))?;
            continue;
        }

        match guard_and_rewrite_resp_command(args, &route.branch_id, session.role) {
            Ok(rewritten) => {
                pipeline.record_admission(
                    &session,
                    &route.branch_id,
                    route.engine,
                    &cmd_text,
                    &trace_id,
                    &[],
                )?;
                let encoded = encode_resp_array(&rewritten);
                up_wr
                    .write_all(&encoded)
                    .await
                    .map_err(|e| GatewayError::io("write upstream resp", e))?;
                up_wr
                    .flush()
                    .await
                    .map_err(|e| GatewayError::io("flush upstream resp", e))?;

                let reply = read_resp_value(&mut up_reader, timeout).await?;
                let safe_reply = redact_resp_reply_dlp(&reply, &pipeline.audit.metrics());
                client_wr
                    .write_all(&safe_reply)
                    .await
                    .map_err(|e| GatewayError::io("write client resp", e))?;
                client_wr
                    .flush()
                    .await
                    .map_err(|e| GatewayError::io("flush client resp", e))?;

                pipeline
                    .audit
                    .record_query(&crate::audit::AuditQueryInput {
                        trace_id: &trace_id,
                        agent_id: &session.agent_id,
                        role: session.role,
                        branch_id: &route.branch_id,
                        engine: route.engine,
                        raw_sql: &cmd_text,
                        tables_touched: &[],
                        columns_masked: &[],
                        rows_returned: 1,
                        outcome: EnforcementOutcome::Allow,
                        latency_us: elapsed_us(started),
                    })?;
            }
            Err(err) => {
                pipeline.limits.record_deny(&session.agent_id);
                pipeline
                    .audit
                    .record_query(&crate::audit::AuditQueryInput {
                        trace_id: &trace_id,
                        agent_id: &session.agent_id,
                        role: session.role,
                        branch_id: &route.branch_id,
                        engine: route.engine,
                        raw_sql: &cmd_text,
                        tables_touched: &[],
                        columns_masked: &[],
                        rows_returned: 0,
                        outcome: EnforcementOutcome::Deny,
                        latency_us: elapsed_us(started),
                    })?;
                let msg = format!("-ERR {}\r\n", err);
                client_wr
                    .write_all(msg.as_bytes())
                    .await
                    .map_err(|e| GatewayError::io("write resp deny", e))?;
                client_wr
                    .flush()
                    .await
                    .map_err(|e| GatewayError::io("flush resp deny", e))?;
            }
        }
    }

    Ok(())
}

/// Encodes a RESP2/RESP3 command array (`*N\r\n$L\r\nARG\r\n...`).
pub fn encode_resp_array(args: &[String]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n", a.len()).as_bytes());
        out.extend_from_slice(a.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn read_resp_command<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> GatewayResult<Option<Vec<String>>> {
    let mut line = String::new();
    match tokio::time::timeout(timeout, reader.read_line(&mut line)).await {
        Ok(Ok(0)) => return Ok(None),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(GatewayError::io("read resp line", e)),
        Err(_) => return Ok(None),
    }
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some(count_str) = trimmed.strip_prefix('*') {
        let count: usize = count_str.parse().map_err(|_| GatewayError::WireProtocol {
            protocol: "resp",
            detail: format!("invalid RESP array header '{trimmed}'"),
        })?;
        let mut args = Vec::with_capacity(count);
        for _ in 0..count {
            let mut hdr = String::new();
            reader
                .read_line(&mut hdr)
                .await
                .map_err(|e| GatewayError::io("read resp bulk header", e))?;
            let len: usize = hdr
                .trim()
                .strip_prefix('$')
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| GatewayError::WireProtocol {
                    protocol: "resp",
                    detail: "malformed RESP bulk string length".to_string(),
                })?;
            let mut buf = vec![0u8; len + 2];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| GatewayError::io("read resp bulk body", e))?;
            args.push(String::from_utf8_lossy(&buf[..len]).into_owned());
        }
        return Ok(Some(args));
    }
    Ok(Some(
        trimmed.split_whitespace().map(str::to_string).collect(),
    ))
}

async fn read_resp_value<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
    timeout: Duration,
) -> GatewayResult<Vec<u8>> {
    let mut line = String::new();
    tokio::time::timeout(timeout, reader.read_line(&mut line))
        .await
        .map_err(|_| GatewayError::WireProtocol {
            protocol: "resp",
            detail: "upstream valkey read timed out".to_string(),
        })?
        .map_err(|e| GatewayError::io("read upstream resp line", e))?;
    let mut out = line.as_bytes().to_vec();
    if let Some(len_str) = line.trim().strip_prefix('$') {
        if let Ok(len) = len_str.parse::<isize>() {
            if len >= 0 {
                let n = usize::try_from(len).unwrap_or(0) + 2;
                let mut body = vec![0u8; n];
                reader
                    .read_exact(&mut body)
                    .await
                    .map_err(|e| GatewayError::io("read upstream bulk", e))?;
                out.extend_from_slice(&body);
            }
        }
    }
    Ok(out)
}

/// Scans and redacts sensitive PII/secrets in outbound Valkey/Redis RESP2/RESP3 replies:
/// - Bulk strings (`$<len>\r\n<payload>\r\n`)
/// - Verbatim strings (`=<len>\r\ntxt:<payload>\r\n`, preserving 4-byte format prefix)
/// - Nested RESP2/RESP3 arrays (`*<count>\r\n...`) and maps (`%<pairs>\r\n...`)
///
/// Safely skips binary/compressed payloads (gzip, zstd, zlib, protobuf/msgpack, NUL bytes).
pub fn redact_resp_reply_dlp(reply: &[u8], metrics: &crate::audit::GatewayMetrics) -> Vec<u8> {
    redact_resp_frame(reply, 0, metrics)
        .map(|(out, _)| out)
        .unwrap_or_else(|| reply.to_vec())
}

fn redact_resp_frame(
    buf: &[u8],
    depth: usize,
    metrics: &crate::audit::GatewayMetrics,
) -> Option<(Vec<u8>, usize)> {
    if buf.is_empty() || depth > 16 {
        return None;
    }
    let crlf_pos = buf.windows(2).position(|w| w == b"\r\n")?;
    let header_end = crlf_pos + 2;
    match buf[0] {
        b'$' | b'=' => {
            let prefix_byte = buf[0];
            let len_str = std::str::from_utf8(&buf[1..crlf_pos]).ok()?;
            let len: isize = len_str.parse().ok()?;
            if len < 0 {
                return Some((buf[..header_end].to_vec(), header_end));
            }
            let payload_len = usize::try_from(len).ok()?;
            let frame_end = header_end + payload_len + 2;
            if frame_end > buf.len() {
                return None;
            }
            let payload_bytes = &buf[header_end..header_end + payload_len];
            if !is_likely_text_payload(payload_bytes) {
                return Some((buf[..frame_end].to_vec(), frame_end));
            }
            let Ok(payload_str) = std::str::from_utf8(payload_bytes) else {
                return Some((buf[..frame_end].to_vec(), frame_end));
            };
            let started = std::time::Instant::now();
            let (verbatim_prefix, scan_slice) = if prefix_byte == b'='
                && payload_str.len() >= 4
                && payload_str.as_bytes()[3] == b':'
            {
                (&payload_str[..4], &payload_str[4..])
            } else {
                ("", payload_str)
            };
            let dlp = crate::dlp::redact_content_dlp(scan_slice);
            metrics.record_dlp_latency_us(
                "valkey",
                u64::try_from(started.elapsed().as_micros()).unwrap_or(0),
            );
            if dlp.findings.is_empty() {
                return Some((buf[..frame_end].to_vec(), frame_end));
            }
            metrics.record_dlp_findings(&dlp.findings);
            let new_payload_len = verbatim_prefix.len() + dlp.redacted.len();
            let mut out = format!("{}{new_payload_len}\r\n", prefix_byte as char).into_bytes();
            out.extend_from_slice(verbatim_prefix.as_bytes());
            out.extend_from_slice(dlp.redacted.as_bytes());
            out.extend_from_slice(b"\r\n");
            Some((out, frame_end))
        }
        b'*' | b'%' => {
            let is_map = buf[0] == b'%';
            let count_str = std::str::from_utf8(&buf[1..crlf_pos]).ok()?;
            let count: isize = count_str.parse().ok()?;
            if count <= 0 {
                return Some((buf[..header_end].to_vec(), header_end));
            }
            let items = usize::try_from(count).ok()? * if is_map { 2 } else { 1 };
            let mut out = buf[..header_end].to_vec();
            let mut cursor = header_end;
            for _ in 0..items {
                let (child_bytes, consumed) =
                    redact_resp_frame(&buf[cursor..], depth + 1, metrics)?;
                out.extend_from_slice(&child_bytes);
                cursor += consumed;
            }
            Some((out, cursor))
        }
        // Simple strings (`+`), errors (`-`), integers (`:`), booleans (`#`), etc.
        _ => Some((buf[..header_end].to_vec(), header_end)),
    }
}

/// Fast magic-byte + printable-ASCII guard skipping gzip, zstd, zlib, PNG/JPEG/PDF,
/// NUL bytes, and binary Protobuf/MessagePack blobs before running regex/entropy DLP.
pub fn is_likely_text_payload(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    // Common compressed / binary magic headers: gzip, zstd, zlib, PNG, JPEG, PDF
    if bytes.starts_with(&[0x1f, 0x8b])
        || bytes.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || bytes.starts_with(&[0x78, 0x9c])
        || bytes.starts_with(&[0x78, 0xda])
        || bytes.starts_with(&[0x89, b'P', b'N', b'G'])
        || bytes.starts_with(&[0xff, 0xd8, 0xff])
        || bytes.starts_with(b"%PDF-")
    {
        return false;
    }
    let sample_len = bytes.len().min(512);
    let mut non_text = 0usize;
    for &b in &bytes[..sample_len] {
        if b == 0 {
            return false; // NUL byte -> binary payload (Protobuf / MessagePack / etc.)
        }
        if b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r') {
            non_text += 1;
        }
    }
    non_text * 10 <= sample_len
}
