// SPDX-License-Identifier: Apache-2.0

//! Native daemon drivers for Valkey (`9.2`/`9.1`/`9.0`), MongoDB (`8.3`/`8.0`/`7.0`),
//! and ClickHouse (`26.10`/`25.8`/`24.8`).

use crate::catalog::{version_matches_exact, EngineKind};
use crate::drivers::{
    graceful_terminate_pid, require_cached_binary, EngineCapabilities, EngineDriver,
    InstanceConfig, InstancePaths,
};
use crate::error::{EngineError, EngineResult};
use crate::generators::{
    render_clickhouse_users_xml, render_clickhouse_xml, render_mongo_conf, render_valkey_conf,
};
use async_trait::async_trait;
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;

/// Native driver for pinned Valkey releases.
pub struct ValkeyDriver;

impl ValkeyDriver {
    async fn probe_info_server_version(port: u16) -> EngineResult<String> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "valkey INFO server".to_string(),
            detail: format!("connection to 127.0.0.1:{port} timed out"),
        })?
        .map_err(|e| EngineError::io(format!("connect 127.0.0.1:{port}"), e))?;

        stream
            .write_all(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n")
            .await
            .map_err(|e| EngineError::io("write valkey INFO command", e))?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_millis(800), stream.read(&mut buf))
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "valkey INFO server".to_string(),
                detail: "timed out reading response".to_string(),
            })?
            .map_err(|e| EngineError::io("read valkey INFO response", e))?;

        let text = String::from_utf8_lossy(&buf[..n]);
        // Valkey 9 reports a Redis compatibility version first for older clients:
        // `redis_version:7.2.4` then `server_name:valkey` then `valkey_version:9.2.2`.
        // Always prefer `valkey_version` so the live handshake checks the real build.
        if let Some(v) = text
            .lines()
            .find_map(|line| line.strip_prefix("valkey_version:"))
        {
            return Ok(v.trim().to_string());
        }
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("redis_version:") {
                return Ok(v.trim().to_string());
            }
        }
        Err(EngineError::ProcessFailure {
            context: "valkey INFO server".to_string(),
            detail: format!("server on port {port} omitted valkey_version"),
        })
    }
}

#[async_trait]
impl EngineDriver for ValkeyDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::Valkey
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            supports_networking: true,
            supports_replication: true,
            supports_point_in_time_recovery: false,
            supports_logical_backup: false,
            supports_extensions: true,
            supports_hot_upgrade: false,
            supports_transactions: false,
            supports_multi_database: false,
        }
    }

    async fn init_data_dir(
        &self,
        _bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        paths.ensure_dirs()?;
        fs::create_dir_all(&paths.main_data_dir)
            .map_err(|e| EngineError::io("create valkey datadir", e))?;
        fs::write(
            paths.config_dir.join("valkey.conf"),
            render_valkey_conf(paths, cfg),
        )
        .map_err(|e| EngineError::io("write valkey.conf", e))?;
        Ok(())
    }

    async fn start(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<Option<u32>> {
        let spec = format!("valkey@{}", cfg.version);
        let conf = paths.config_dir.join("valkey.conf");
        fs::write(&conf, render_valkey_conf(paths, cfg))
            .map_err(|e| EngineError::io("write valkey.conf", e))?;
        let bin = require_cached_binary(bin_dir, "valkey-server", &spec)?;
        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log_file)
            .map_err(|e| EngineError::io("open engine.log", e))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| EngineError::io("clone engine.log handle", e))?;

        let mut child = Command::new(&bin)
            .arg(&conf)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| EngineError::io(format!("spawn {}", bin.display()), e))?;
        let pid = crate::process::record_child(paths, &mut child).await?;
        Ok(Some(pid))
    }

    async fn stop(
        &self,
        _bin_dir: Option<&Path>,
        pid: Option<u32>,
        _paths: &InstancePaths,
    ) -> EngineResult<()> {
        if let Some(p) = pid {
            graceful_terminate_pid(_paths, p, 3_000).await?;
        }
        Ok(())
    }

    async fn healthcheck(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<bool> {
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", cfg.port)).await else {
            return Ok(false);
        };
        if stream.write_all(b"*1\r\n$4\r\nPING\r\n").await.is_err() {
            return Ok(false);
        }
        let mut buf = [0u8; 7];
        match tokio::time::timeout(Duration::from_millis(500), stream.read_exact(&mut buf)).await {
            Ok(Ok(_)) => Ok(&buf == b"+PONG\r\n"),
            _ => Ok(false),
        }
    }

    async fn verify_runtime_version(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String> {
        let reported = Self::probe_info_server_version(cfg.port).await?;
        let expected = cfg.expected_exact_version();
        if !version_matches_exact(&reported, expected) {
            return Err(EngineError::VersionMismatch {
                spec: format!("valkey@{}", cfg.version),
                stage: "live server handshake",
                expected: expected.to_string(),
                reported,
            });
        }
        Ok(reported)
    }

    fn connection_uri(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> String {
        format!("valkey://127.0.0.1:{}", cfg.port)
    }
}

/// Native driver for pinned MongoDB releases.
pub struct MongodbDriver;

impl MongodbDriver {
    /// Sends a real MongoDB wire protocol `OP_MSG` `{ buildInfo: 1, $db: "admin" }`
    /// query over localhost TCP and parses the returned BSON `"version"` string.
    async fn probe_build_info_version(port: u16) -> EngineResult<String> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "mongodb buildInfo".to_string(),
            detail: format!("connection to 127.0.0.1:{port} timed out"),
        })?
        .map_err(|e| EngineError::io(format!("connect 127.0.0.1:{port}"), e))?;

        // Build BSON document: { "buildInfo": int32(1), "$db": "admin" }
        let mut doc = Vec::new();
        doc.extend_from_slice(&0i32.to_le_bytes()); // placeholder length
        doc.push(0x10); // int32
        doc.extend_from_slice(b"buildInfo\0");
        doc.extend_from_slice(&1i32.to_le_bytes());
        doc.push(0x02); // UTF-8 string
        doc.extend_from_slice(b"$db\0");
        doc.extend_from_slice(&6i32.to_le_bytes()); // "admin\0"
        doc.extend_from_slice(b"admin\0");
        doc.push(0x00); // document terminator
        let doc_len = i32::try_from(doc.len()).unwrap_or(0);
        doc[0..4].copy_from_slice(&doc_len.to_le_bytes());

        // OP_MSG header (16 bytes) + flagBits (4 bytes) + kind=0 (1 byte) + BSON doc
        let msg_len = i32::try_from(16 + 4 + 1 + doc.len()).unwrap_or(0);
        let mut msg = Vec::with_capacity(usize::try_from(msg_len).unwrap_or(64));
        msg.extend_from_slice(&msg_len.to_le_bytes()); // messageLength
        msg.extend_from_slice(&1i32.to_le_bytes()); // requestID
        msg.extend_from_slice(&0i32.to_le_bytes()); // responseTo
        msg.extend_from_slice(&2013i32.to_le_bytes()); // opCode = OP_MSG (2013)
        msg.extend_from_slice(&0u32.to_le_bytes()); // flagBits
        msg.push(0u8); // section kind 0 (body)
        msg.extend_from_slice(&doc);

        stream
            .write_all(&msg)
            .await
            .map_err(|e| EngineError::io("write mongodb OP_MSG buildInfo", e))?;

        let mut hdr = [0u8; 16];
        tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut hdr))
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "mongodb buildInfo".to_string(),
                detail: "timed out reading OP_MSG header".to_string(),
            })?
            .map_err(|e| EngineError::io("read mongodb OP_MSG header", e))?;

        let reply_len = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let body_len = usize::try_from(reply_len.saturating_sub(16)).unwrap_or(0);
        if !(10..=1024 * 1024).contains(&body_len) {
            return Err(EngineError::ProcessFailure {
                context: "mongodb buildInfo".to_string(),
                detail: format!("unexpected OP_MSG length {reply_len}"),
            });
        }
        let mut body = vec![0u8; body_len];
        tokio::time::timeout(Duration::from_millis(1200), stream.read_exact(&mut body))
            .await
            .map_err(|_| EngineError::ProcessFailure {
                context: "mongodb buildInfo".to_string(),
                detail: "timed out reading OP_MSG body".to_string(),
            })?
            .map_err(|e| EngineError::io("read mongodb OP_MSG body", e))?;

        // Skip 4-byte flagBits + 1-byte kind (0) -> BSON document starts at offset 5
        parse_bson_string_field(&body[5..], "version").ok_or_else(|| EngineError::ProcessFailure {
            context: "mongodb buildInfo".to_string(),
            detail: format!("server on port {port} omitted BSON 'version' field"),
        })
    }

    async fn ensure_replica_set_primary(port: u16) -> EngineResult<()> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
        let initiate = repl_set_initiate_document(port);
        let hello = mongodb_hello_document();
        let mut initiated = false;
        let mut last_detail = "no response from mongod".to_string();
        let mut request_id = 10_000i32;
        while tokio::time::Instant::now() < deadline {
            if !initiated {
                request_id = request_id.saturating_add(1);
                match mongodb_admin_command(port, &initiate, request_id, 2500).await {
                    Ok(reply) if parse_bson_ok(&reply) => initiated = true,
                    Ok(reply) => {
                        let code = parse_bson_i32_field(&reply, "code").unwrap_or(0);
                        let message = parse_bson_string_field(&reply, "errmsg").unwrap_or_default();
                        if code == 23
                            || message.to_ascii_lowercase().contains("already initialized")
                        {
                            initiated = true;
                        } else {
                            last_detail =
                                format!("replSetInitiate failed (code {code}): {message}");
                        }
                    }
                    Err(error) => last_detail = error.to_string(),
                }
            }
            if initiated {
                request_id = request_id.saturating_add(1);
                match mongodb_admin_command(port, &hello, request_id, 2500).await {
                    Ok(reply) if parse_bson_ok(&reply) => {
                        let writable = parse_bson_bool_field(&reply, "isWritablePrimary")
                            .unwrap_or(false)
                            || parse_bson_bool_field(&reply, "ismaster").unwrap_or(false);
                        if writable {
                            return Ok(());
                        }
                        last_detail = "hello reports no writable primary yet".to_string();
                    }
                    Ok(reply) => {
                        let message = parse_bson_string_field(&reply, "errmsg").unwrap_or_default();
                        last_detail = format!("hello failed: {message}");
                    }
                    Err(error) => last_detail = error.to_string(),
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        Err(EngineError::ProcessFailure {
            context: "mongodb replica set primary".to_string(),
            detail: format!("timed out waiting for writable primary on port {port}: {last_detail}"),
        })
    }
}

fn bson_read_i32(doc: &[u8], pos: usize, end: usize) -> Option<i32> {
    let stop = pos.checked_add(4)?;
    if stop > end {
        return None;
    }
    let bytes: [u8; 4] = doc.get(pos..stop)?.try_into().ok()?;
    Some(i32::from_le_bytes(bytes))
}

fn bson_skip_cstring(doc: &[u8], pos: usize, end: usize) -> Option<usize> {
    let slice = doc.get(pos..end)?;
    let nul = slice.iter().position(|&b| b == 0)?;
    pos.checked_add(nul + 1)
}

fn bson_skip_value(doc: &[u8], pos: usize, etype: u8, end: usize) -> Option<usize> {
    let bounded = |len: usize| pos.checked_add(len).filter(|next| *next <= end);
    match etype {
        0x01 | 0x09 | 0x11 | 0x12 => bounded(8),
        0x02 | 0x0d | 0x0e => {
            let slen = usize::try_from(bson_read_i32(doc, pos, end)?).ok()?;
            pos.checked_add(4)?
                .checked_add(slen)
                .filter(|next| *next <= end)
        }
        0x03 | 0x04 | 0x0f => {
            let sub = usize::try_from(bson_read_i32(doc, pos, end)?).ok()?;
            pos.checked_add(sub).filter(|next| *next <= end)
        }
        0x05 => {
            let blen = usize::try_from(bson_read_i32(doc, pos, end)?).ok()?;
            pos.checked_add(5)?
                .checked_add(blen)
                .filter(|next| *next <= end)
        }
        0x06 | 0x0a | 0x7f | 0xff => Some(pos),
        0x07 => bounded(12),
        0x08 => bounded(1),
        0x0b => {
            let after_first = bson_skip_cstring(doc, pos, end)?;
            bson_skip_cstring(doc, after_first, end)
        }
        0x0c => {
            let slen = usize::try_from(bson_read_i32(doc, pos, end)?).ok()?;
            pos.checked_add(4)?
                .checked_add(slen)?
                .checked_add(12)
                .filter(|next| *next <= end)
        }
        0x10 => bounded(4),
        0x13 => bounded(16),
        _ => None,
    }
}

/// Scans a top-level BSON document for an element and returns its type and value bytes.
fn bson_top_field<'a>(doc: &'a [u8], target_key: &str) -> Option<(u8, &'a [u8])> {
    if doc.len() < 5 {
        return None;
    }
    let total_len = usize::try_from(bson_read_i32(doc, 0, doc.len())?).ok()?;
    let end = total_len.min(doc.len());
    let mut i = 4usize;
    while i < end {
        let etype = *doc.get(i)?;
        i += 1;
        if etype == 0x00 {
            break;
        }
        let nul = doc.get(i..end)?.iter().position(|&b| b == 0)?;
        let key = std::str::from_utf8(doc.get(i..i + nul)?).ok()?;
        i += nul + 1;
        let value_start = i;
        i = bson_skip_value(doc, i, etype, end)?;
        if key == target_key {
            return Some((etype, doc.get(value_start..i)?));
        }
    }
    None
}

/// Scans a top-level BSON document for a UTF-8 string (`0x02`) element named `target_key`.
fn parse_bson_string_field(doc: &[u8], target_key: &str) -> Option<String> {
    let (etype, value) = bson_top_field(doc, target_key)?;
    if etype != 0x02 {
        return None;
    }
    let slen = usize::try_from(bson_read_i32(value, 0, value.len())?).ok()?;
    let stop = 4usize.checked_add(slen)?;
    if slen == 0 || stop > value.len() {
        return None;
    }
    std::str::from_utf8(value.get(4..stop - 1)?)
        .ok()
        .map(str::to_string)
}

fn parse_bson_bool_field(doc: &[u8], target_key: &str) -> Option<bool> {
    let (etype, value) = bson_top_field(doc, target_key)?;
    if etype != 0x08 {
        return None;
    }
    Some(*value.first()? != 0)
}

fn parse_bson_i32_field(doc: &[u8], target_key: &str) -> Option<i32> {
    let (etype, value) = bson_top_field(doc, target_key)?;
    if etype != 0x10 {
        return None;
    }
    bson_read_i32(value, 0, value.len())
}

fn parse_bson_ok(doc: &[u8]) -> bool {
    let Some((etype, value)) = bson_top_field(doc, "ok") else {
        return false;
    };
    match etype {
        0x01 => value
            .get(..8)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .is_some_and(|bytes| f64::from_le_bytes(bytes) == 1.0),
        0x10 => bson_read_i32(value, 0, value.len()) == Some(1),
        0x12 => value
            .get(..8)
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .is_some_and(|bytes| i64::from_le_bytes(bytes) == 1),
        _ => false,
    }
}

fn bson_append_element(buf: &mut Vec<u8>, etype: u8, key: &str, value: &[u8]) {
    buf.push(etype);
    buf.extend_from_slice(key.as_bytes());
    buf.push(0);
    buf.extend_from_slice(value);
}

fn bson_document(elements: Vec<Vec<u8>>) -> Vec<u8> {
    let body_len: usize = elements.iter().map(Vec::len).sum();
    let Ok(total) = i32::try_from(body_len + 5) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(body_len + 5);
    out.extend_from_slice(&total.to_le_bytes());
    for element in elements {
        out.extend_from_slice(&element);
    }
    out.push(0);
    out
}

fn bson_i32(key: &str, value: i32) -> Vec<u8> {
    let mut out = Vec::new();
    bson_append_element(&mut out, 0x10, key, &value.to_le_bytes());
    out
}

fn bson_string(key: &str, value: &str) -> Vec<u8> {
    let Ok(len) = i32::try_from(value.len() + 1) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut encoded = len.to_le_bytes().to_vec();
    encoded.extend_from_slice(value.as_bytes());
    encoded.push(0);
    bson_append_element(&mut out, 0x02, key, &encoded);
    out
}

fn bson_subdocument(key: &str, doc: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    bson_append_element(&mut out, 0x03, key, doc);
    out
}

fn bson_array(key: &str, doc: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    bson_append_element(&mut out, 0x04, key, doc);
    out
}

fn repl_set_initiate_document(port: u16) -> Vec<u8> {
    let member = bson_document(vec![
        bson_i32("_id", 0),
        bson_string("host", &format!("127.0.0.1:{port}")),
    ]);
    let members = bson_document(vec![bson_subdocument("0", &member)]);
    let settings = bson_document(vec![
        bson_i32("heartbeatIntervalMillis", 1000),
        bson_i32("electionTimeoutMillis", 2000),
    ]);
    let config = bson_document(vec![
        bson_string("_id", "bw0"),
        bson_array("members", &members),
        bson_subdocument("settings", &settings),
    ]);
    bson_document(vec![
        bson_subdocument("replSetInitiate", &config),
        bson_string("$db", "admin"),
    ])
}

fn mongodb_hello_document() -> Vec<u8> {
    bson_document(vec![bson_i32("hello", 1), bson_string("$db", "admin")])
}

/// Holds or releases a MongoDB filesystem fence through the existing bounded OP_MSG transport.
///
/// # Errors
/// Rejects a failed command or a missing/invalid engine-reported lock count.
pub(super) async fn mongodb_fsync(port: u16, lock: bool, timeout_ms: u64) -> EngineResult<()> {
    let mut elements = if lock {
        let mut flag = Vec::new();
        bson_append_element(&mut flag, 0x08, "lock", &[1]);
        vec![bson_i32("fsync", 1), flag]
    } else {
        vec![bson_i32("fsyncUnlock", 1)]
    };
    elements.push(bson_string("$db", "admin"));
    let reply = mongodb_admin_command(port, &bson_document(elements), 20_001, timeout_ms).await?;
    let count = bson_top_field(&reply, "lockCount").and_then(|(kind, value)| match kind {
        0x10 => bson_read_i32(value, 0, value.len()).map(f64::from),
        0x12 => value
            .get(..8)
            .and_then(|v| <[u8; 8]>::try_from(v).ok())
            .map(|v| i64::from_le_bytes(v) as f64),
        0x01 => value
            .get(..8)
            .and_then(|v| <[u8; 8]>::try_from(v).ok())
            .map(f64::from_le_bytes),
        _ => None,
    });
    if !parse_bson_ok(&reply)
        || !count
            .is_some_and(|n| n.is_finite() && n.fract() == 0.0 && n >= f64::from(u8::from(lock)))
    {
        return Err(EngineError::ProcessFailure {
            context: "MongoDB filesystem fence".into(),
            detail: parse_bson_string_field(&reply, "errmsg")
                .unwrap_or_else(|| "fsync command did not confirm its lock count".into()),
        });
    }
    Ok(())
}

async fn mongodb_admin_command(
    port: u16,
    doc: &[u8],
    request_id: i32,
    timeout_ms: u64,
) -> EngineResult<Vec<u8>> {
    let mut stream = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| EngineError::ProcessFailure {
        context: "mongodb admin command".to_string(),
        detail: format!("connection to 127.0.0.1:{port} timed out"),
    })?
    .map_err(|e| EngineError::io(format!("connect 127.0.0.1:{port}"), e))?;

    let msg_len = i32::try_from(
        16usize
            .saturating_add(4)
            .saturating_add(1)
            .saturating_add(doc.len()),
    )
    .map_err(|_| EngineError::ProcessFailure {
        context: "mongodb admin command".to_string(),
        detail: "command document is too large".to_string(),
    })?;
    let mut msg = Vec::with_capacity(usize::try_from(msg_len).unwrap_or(0));
    msg.extend_from_slice(&msg_len.to_le_bytes());
    msg.extend_from_slice(&request_id.to_le_bytes());
    msg.extend_from_slice(&0i32.to_le_bytes());
    msg.extend_from_slice(&2013i32.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.push(0u8);
    msg.extend_from_slice(doc);
    tokio::time::timeout(Duration::from_millis(timeout_ms), stream.write_all(&msg))
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "mongodb admin command".to_string(),
            detail: "timed out writing OP_MSG".to_string(),
        })?
        .map_err(|e| EngineError::io("write mongodb admin OP_MSG", e))?;

    let mut hdr = [0u8; 16];
    tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        stream.read_exact(&mut hdr),
    )
    .await
    .map_err(|_| EngineError::ProcessFailure {
        context: "mongodb admin command".to_string(),
        detail: "timed out reading OP_MSG header".to_string(),
    })?
    .map_err(|e| EngineError::io("read mongodb admin OP_MSG header", e))?;
    let reply_len = i32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let body_len = usize::try_from(reply_len.saturating_sub(16)).unwrap_or(0);
    if !(10..=8 * 1024 * 1024).contains(&body_len) {
        return Err(EngineError::ProcessFailure {
            context: "mongodb admin command".to_string(),
            detail: format!("unexpected OP_MSG length {reply_len}"),
        });
    }
    let mut body = vec![0u8; body_len];
    tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        stream.read_exact(&mut body),
    )
    .await
    .map_err(|_| EngineError::ProcessFailure {
        context: "mongodb admin command".to_string(),
        detail: "timed out reading OP_MSG body".to_string(),
    })?
    .map_err(|e| EngineError::io("read mongodb admin OP_MSG body", e))?;
    if body.get(4) != Some(&0) {
        return Err(EngineError::ProcessFailure {
            context: "mongodb admin command".to_string(),
            detail: "unsupported OP_MSG response section".to_string(),
        });
    }
    Ok(body.get(5..).unwrap_or_default().to_vec())
}

async fn isolate_mongodb_branch(
    bin: &Path,
    paths: &InstancePaths,
    cfg: &InstanceConfig,
) -> EngineResult<()> {
    if paths.main_data_dir == paths.branches_dir.join("main") {
        return Ok(());
    }
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        let metadata = fs::metadata(&paths.main_data_dir)
            .map_err(|e| EngineError::io("inspect MongoDB clone", e))?;
        format!("{}:{}", metadata.dev(), metadata.ino())
    };
    #[cfg(not(unix))]
    return Err(EngineError::PolicyDenied {
        action: "mongodb_branch".into(),
        reason: "clone identity verification is unavailable".into(),
    });
    #[cfg(unix)]
    {
        let marker = paths.config_dir.join(".mongodb-clone-identity");
        if fs::read_to_string(&marker).ok().as_deref() == Some(identity.as_str()) {
            return Ok(());
        }
        // The copied local database belongs to the parent's replica set. Open
        // only this isolated clone in standalone mode, remove local through the
        // engine (never unlink WiredTiger catalog files), then form a new set.
        let config = paths.config_dir.join("mongod-standalone.conf");
        let generated = render_mongo_conf(paths, cfg);
        fs::write(
            &config,
            generated
                .split("\nreplication:")
                .next()
                .unwrap_or(&generated),
        )
        .map_err(|e| EngineError::io("write isolated MongoDB bootstrap config", e))?;
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log_file)
            .map_err(|e| EngineError::io("open MongoDB clone bootstrap log", e))?;
        let mut child = Command::new(bin)
            .arg("--config")
            .arg(&config)
            .kill_on_drop(true)
            .stdin(Stdio::null())
            .stdout(Stdio::from(
                log.try_clone()
                    .map_err(|e| EngineError::io("clone MongoDB log", e))?,
            ))
            .stderr(Stdio::from(log))
            .spawn()
            .map_err(|e| EngineError::io("start isolated MongoDB bootstrap", e))?;
        let pid = crate::process::record_child(paths, &mut child).await?;
        let reset = async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
            while MongodbDriver::probe_build_info_version(cfg.port)
                .await
                .is_err()
            {
                if child
                    .try_wait()
                    .map_err(|e| EngineError::io("inspect MongoDB bootstrap", e))?
                    .is_some()
                    || tokio::time::Instant::now() > deadline
                {
                    return Err(EngineError::ProcessFailure {
                        context: "isolated MongoDB bootstrap".into(),
                        detail: "clone did not become ready".into(),
                    });
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            let command = bson_document(vec![
                bson_i32("dropDatabase", 1),
                bson_string("$db", "local"),
            ]);
            let reply = mongodb_admin_command(cfg.port, &command, 20_002, 5_000).await?;
            if !parse_bson_ok(&reply) {
                return Err(EngineError::ProcessFailure {
                    context: "MongoDB replica isolation".into(),
                    detail: parse_bson_string_field(&reply, "errmsg")
                        .unwrap_or_else(|| "local database reset was not confirmed".into()),
                });
            }
            Ok(())
        }
        .await;
        crate::process::terminate(paths, pid, 15_000, false).await?;
        let _ = child.wait().await;
        crate::supervisor::clear_pid(paths);
        reset?;
        crate::installer::write_file_atomic(&marker, identity.as_bytes())?;
        Ok(())
    }
}

#[async_trait]
impl EngineDriver for MongodbDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::Mongodb
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            supports_networking: true,
            supports_replication: true,
            supports_point_in_time_recovery: true,
            supports_logical_backup: true,
            supports_extensions: false,
            supports_hot_upgrade: true,
            supports_transactions: true,
            supports_multi_database: true,
        }
    }

    async fn init_data_dir(
        &self,
        _bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        paths.ensure_dirs()?;
        fs::create_dir_all(&paths.main_data_dir)
            .map_err(|e| EngineError::io("create mongodb datadir", e))?;
        fs::write(
            paths.config_dir.join("mongod.conf"),
            render_mongo_conf(paths, cfg),
        )
        .map_err(|e| EngineError::io("write mongod.conf", e))?;
        Ok(())
    }

    async fn start(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<Option<u32>> {
        let spec = format!("mongodb@{}", cfg.version);
        let bin = require_cached_binary(bin_dir, "mongod", &spec)?;
        isolate_mongodb_branch(&bin, paths, cfg).await?;
        let conf = paths.config_dir.join("mongod.conf");
        fs::write(&conf, render_mongo_conf(paths, cfg))
            .map_err(|e| EngineError::io("write mongod.conf", e))?;
        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log_file)
            .map_err(|e| EngineError::io("open engine.log", e))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| EngineError::io("clone engine.log handle", e))?;

        let mut child = Command::new(&bin)
            .arg("--config")
            .arg(&conf)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| EngineError::io(format!("spawn {}", bin.display()), e))?;
        let pid = crate::process::record_child(paths, &mut child).await?;
        Ok(Some(pid))
    }

    async fn stop(
        &self,
        _bin_dir: Option<&Path>,
        pid: Option<u32>,
        _paths: &InstancePaths,
    ) -> EngineResult<()> {
        if let Some(p) = pid {
            graceful_terminate_pid(_paths, p, 5_000).await?;
        }
        Ok(())
    }

    async fn healthcheck(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<bool> {
        Ok(TcpStream::connect(("127.0.0.1", cfg.port)).await.is_ok())
    }

    async fn verify_runtime_version(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String> {
        let reported = Self::probe_build_info_version(cfg.port).await?;
        let expected = cfg.expected_exact_version();
        if !version_matches_exact(&reported, expected) {
            return Err(EngineError::VersionMismatch {
                spec: format!("mongodb@{}", cfg.version),
                stage: "live server OP_MSG buildInfo",
                expected: expected.to_string(),
                reported,
            });
        }
        Ok(reported)
    }

    async fn bootstrap_after_start(
        &self,
        _bin_dir: &Path,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        Self::ensure_replica_set_primary(cfg.port).await
    }

    fn connection_uri(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> String {
        format!("mongodb://127.0.0.1:{}/?directConnection=true", cfg.port)
    }
}

/// Native driver for pinned ClickHouse releases.
pub struct ClickhouseDriver;

impl ClickhouseDriver {
    async fn probe_http_version(port: u16) -> EngineResult<String> {
        let mut stream = tokio::time::timeout(
            Duration::from_secs(2),
            TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .map_err(|_| EngineError::ProcessFailure {
            context: "clickhouse HTTP version".to_string(),
            detail: format!("connection to 127.0.0.1:{port} timed out"),
        })?
        .map_err(|e| EngineError::io(format!("connect 127.0.0.1:{port}"), e))?;

        stream
            .write_all(
                b"GET /?query=SELECT+version() HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
            .await
            .map_err(|e| EngineError::io("write clickhouse version query", e))?;

        let mut response = Vec::new();
        loop {
            let mut buf = vec![0u8; 4096];
            match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    response.extend_from_slice(&buf[..n]);
                    if response.len() >= 16 * 1024 {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    return Err(EngineError::io("read clickhouse version response", e));
                }
                Err(_) => {
                    if response.is_empty() {
                        return Err(EngineError::ProcessFailure {
                            context: "clickhouse HTTP version".to_string(),
                            detail: "timed out reading response".to_string(),
                        });
                    }
                    break;
                }
            }
        }

        let text = String::from_utf8_lossy(&response);
        let (headers, raw_body) = text.split_once("\r\n\r\n").unwrap_or(("", ""));
        let body = if headers
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked_body(raw_body.as_bytes())
                .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
                .unwrap_or_else(|| raw_body.trim().to_string())
        } else {
            raw_body.trim().to_string()
        };
        if body.is_empty() {
            return Err(EngineError::ProcessFailure {
                context: "clickhouse HTTP version".to_string(),
                detail: format!("server on port {port} returned empty body"),
            });
        }
        Ok(body)
    }
}

fn decode_chunked_body(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = bytes[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let size_line = std::str::from_utf8(&bytes[pos..line_end]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let size = usize::from_str_radix(size_hex, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        let end = pos.checked_add(size)?;
        let chunk = bytes.get(pos..end)?;
        out.extend_from_slice(chunk);
        pos = end;
        if bytes.get(pos..pos + 2)? != b"\r\n" {
            return None;
        }
        pos += 2;
    }
    Some(out)
}

#[async_trait]
impl EngineDriver for ClickhouseDriver {
    fn kind(&self) -> EngineKind {
        EngineKind::Clickhouse
    }

    fn capabilities(&self) -> EngineCapabilities {
        EngineCapabilities {
            supports_networking: true,
            supports_replication: true,
            supports_point_in_time_recovery: false,
            supports_logical_backup: true,
            supports_extensions: false,
            supports_hot_upgrade: false,
            supports_transactions: false,
            supports_multi_database: true,
        }
    }

    async fn init_data_dir(
        &self,
        _bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<()> {
        paths.ensure_dirs()?;
        fs::create_dir_all(&paths.main_data_dir)
            .map_err(|e| EngineError::io("create clickhouse datadir", e))?;
        fs::create_dir_all(paths.main_data_dir.join("user_files"))
            .map_err(|e| EngineError::io("create clickhouse user_files", e))?;
        fs::create_dir_all(paths.main_data_dir.join("format_schemas"))
            .map_err(|e| EngineError::io("create clickhouse format_schemas", e))?;
        fs::create_dir_all(paths.run_dir.join("tmp"))
            .map_err(|e| EngineError::io("create clickhouse branch tmp dir", e))?;
        fs::write(
            paths.config_dir.join("users.xml"),
            render_clickhouse_users_xml(),
        )
        .map_err(|e| EngineError::io("write users.xml", e))?;
        fs::write(
            paths.config_dir.join("config.xml"),
            render_clickhouse_xml(paths, cfg),
        )
        .map_err(|e| EngineError::io("write config.xml", e))?;
        Ok(())
    }

    async fn start(
        &self,
        bin_dir: &Path,
        paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<Option<u32>> {
        let spec = format!("clickhouse@{}", cfg.version);
        let bin = require_cached_binary(bin_dir, "clickhouse-server", &spec)?;
        fs::create_dir_all(paths.run_dir.join("tmp"))
            .map_err(|e| EngineError::io("create clickhouse branch tmp", e))?;
        fs::create_dir_all(paths.main_data_dir.join("user_files"))
            .map_err(|e| EngineError::io("create clickhouse user_files", e))?;
        fs::create_dir_all(paths.main_data_dir.join("format_schemas"))
            .map_err(|e| EngineError::io("create clickhouse format_schemas", e))?;
        fs::write(
            paths.config_dir.join("users.xml"),
            render_clickhouse_users_xml(),
        )
        .map_err(|e| EngineError::io("write users.xml", e))?;
        let conf = paths.config_dir.join("config.xml");
        fs::write(&conf, render_clickhouse_xml(paths, cfg))
            .map_err(|e| EngineError::io("write config.xml", e))?;
        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&paths.log_file)
            .map_err(|e| EngineError::io("open engine.log", e))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| EngineError::io("clone engine.log handle", e))?;

        let mut child = Command::new(&bin)
            .arg(format!("--config-file={}", conf.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| EngineError::io(format!("spawn {}", bin.display()), e))?;
        let pid = crate::process::record_child(paths, &mut child).await?;
        Ok(Some(pid))
    }

    async fn stop(
        &self,
        _bin_dir: Option<&Path>,
        pid: Option<u32>,
        _paths: &InstancePaths,
    ) -> EngineResult<()> {
        if let Some(p) = pid {
            graceful_terminate_pid(_paths, p, 5_000).await?;
        }
        Ok(())
    }

    async fn healthcheck(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<bool> {
        let Ok(mut stream) = TcpStream::connect(("127.0.0.1", cfg.port)).await else {
            return Ok(false);
        };
        if stream
            .write_all(b"GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .is_err()
        {
            return Ok(false);
        }
        let mut buf = [0u8; 64];
        match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => Ok(std::str::from_utf8(&buf[..n])
                .unwrap_or("")
                .contains("200 OK")),
            _ => Ok(false),
        }
    }

    async fn verify_runtime_version(
        &self,
        _paths: &InstancePaths,
        cfg: &InstanceConfig,
    ) -> EngineResult<String> {
        let reported = Self::probe_http_version(cfg.port).await?;
        let expected = cfg.expected_exact_version();
        if !version_matches_exact(&reported, expected) {
            return Err(EngineError::VersionMismatch {
                spec: format!("clickhouse@{}", cfg.version),
                stage: "live server handshake",
                expected: expected.to_string(),
                reported,
            });
        }
        Ok(reported)
    }

    fn connection_uri(&self, _paths: &InstancePaths, cfg: &InstanceConfig) -> String {
        format!("http://127.0.0.1:{}", cfg.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mongodb_op_msg_build_info_parses_real_bson_version() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req = [0u8; 256];
            let _ = sock.read(&mut req).await;

            // Construct real BSON reply: { "ok": 1.0, "version": "8.3.13" }
            let mut doc = Vec::new();
            doc.extend_from_slice(&0i32.to_le_bytes());
            doc.push(0x01); // double
            doc.extend_from_slice(b"ok\0");
            doc.extend_from_slice(&1.0f64.to_le_bytes());
            doc.push(0x02); // UTF-8 string
            doc.extend_from_slice(b"version\0");
            doc.extend_from_slice(&7i32.to_le_bytes());
            doc.extend_from_slice(b"8.3.13\0");
            doc.push(0x00);
            let dlen = i32::try_from(doc.len()).unwrap_or(0);
            doc[0..4].copy_from_slice(&dlen.to_le_bytes());

            let total_len = i32::try_from(16 + 4 + 1 + doc.len()).unwrap_or(0);
            let mut reply = Vec::new();
            reply.extend_from_slice(&total_len.to_le_bytes());
            reply.extend_from_slice(&2i32.to_le_bytes());
            reply.extend_from_slice(&1i32.to_le_bytes());
            reply.extend_from_slice(&2013i32.to_le_bytes());
            reply.extend_from_slice(&0u32.to_le_bytes());
            reply.push(0u8);
            reply.extend_from_slice(&doc);
            let _ = sock.write_all(&reply).await;
        });

        let reported = MongodbDriver::probe_build_info_version(port)
            .await
            .expect("parse buildInfo version");
        assert_eq!(reported, "8.3.13");
    }

    #[test]
    fn mongodb_replset_initiate_document_and_primary_hello_parse() {
        let doc = repl_set_initiate_document(27017);
        assert_eq!(
            bson_top_field(&doc, "replSetInitiate").map(|(etype, _)| etype),
            Some(0x03)
        );
        let mut writable = Vec::new();
        bson_append_element(&mut writable, 0x08, "isWritablePrimary", &[1]);
        let hello_reply = bson_document(vec![bson_i32("ok", 1), writable]);
        assert!(parse_bson_ok(&hello_reply));
        assert_eq!(
            parse_bson_bool_field(&hello_reply, "isWritablePrimary"),
            Some(true)
        );
    }

    #[test]
    fn decodes_chunked_clickhouse_version_body() {
        let raw = b"B\r\n26.10.33.35\r\n0\r\n\r\n";
        let decoded = decode_chunked_body(raw).expect("decode chunked");
        assert_eq!(String::from_utf8(decoded).unwrap(), "26.10.33.35");
    }
}
