// SPDX-License-Identifier: Apache-2.0

//! Live import connectors for Valkey (RESP), ClickHouse (HTTP), and MongoDB (OP_MSG/BSON).
//! Each connector reads from the external source and writes into the running local
//! target instance so the normal branch and snapshot flow works after import.

use crate::error::{CowError, CowResult};
use crate::importer::{ImportPlan, ImportReceipt};
use crate::quiesce::cow_profile_for;
use crate::storage::{compute_tree_sha256, CloneStats, CowBackend};
use chrono::Utc;
use reqwest::Client;
use std::path::Path;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use url::Url;

fn engine_receipt(
    plan: &ImportPlan,
    target_data_dir: &Path,
    tables_imported: u64,
    rows_imported: u64,
    logical_bytes: u64,
    started: Instant,
) -> CowResult<ImportReceipt> {
    let profile = cow_profile_for(plan.engine)?;
    let tree_sha256 = compute_tree_sha256(target_data_dir, profile.volatile_excluded_files)?;
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ImportReceipt {
        import_id: plan.import_id.clone(),
        instance: plan.instance.clone(),
        vendor: plan.vendor,
        redacted_uri: plan.redacted_uri.clone(),
        mode: plan.mode.clone(),
        tables_imported,
        rows_imported,
        pii_columns_masked: 0,
        clone_stats: CloneStats {
            backend: CowBackend::CopyFallback,
            files_total: 1,
            files_reflinked: 0,
            files_hardlinked: 0,
            files_copied: 1,
            files_skipped: 0,
            logical_bytes,
            duration_ms,
        },
        tree_sha256,
        completed_at: Utc::now(),
    })
}

#[derive(Debug, Clone)]
enum Resp {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<Resp>>),
}

impl Resp {
    fn into_text(self) -> CowResult<String> {
        match self {
            Resp::Simple(value) => Ok(value),
            Resp::Bulk(Some(bytes)) => Ok(String::from_utf8_lossy(&bytes).to_string()),
            Resp::Bulk(None) => Ok(String::new()),
            Resp::Error(message) => Err(CowError::InvalidImportSpec(format!(
                "valkey source error: {message}"
            ))),
            other => Err(CowError::InvalidImportSpec(format!(
                "unexpected valkey reply: {other:?}"
            ))),
        }
    }
    fn into_array(self) -> CowResult<Vec<Resp>> {
        match self {
            Resp::Array(Some(items)) => Ok(items),
            Resp::Array(None) => Ok(Vec::new()),
            Resp::Error(message) => Err(CowError::InvalidImportSpec(format!(
                "valkey source error: {message}"
            ))),
            other => Err(CowError::InvalidImportSpec(format!(
                "unexpected valkey array reply: {other:?}"
            ))),
        }
    }
}

fn resp_encode(args: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
    for arg in args {
        out.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

async fn resp_read<R: AsyncReadExt + Unpin>(reader: &mut R) -> CowResult<Resp> {
    let mut prefix = [0u8; 1];
    reader
        .read_exact(&mut prefix)
        .await
        .map_err(|e| CowError::io("read valkey reply prefix", e))?;
    let line = read_crlf_line(reader).await?;
    match prefix[0] {
        b'+' => Ok(Resp::Simple(line)),
        b'-' => Ok(Resp::Error(line)),
        b':' => Ok(Resp::Int(line.trim().parse::<i64>().unwrap_or(0))),
        b'$' => {
            let len = line.trim().parse::<i64>().unwrap_or(-1);
            if len < 0 {
                return Ok(Resp::Bulk(None));
            }
            let mut data = vec![0u8; len as usize];
            reader
                .read_exact(&mut data)
                .await
                .map_err(|e| CowError::io("read valkey bulk payload", e))?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
            Ok(Resp::Bulk(Some(data)))
        }
        b'*' => {
            let count = line.trim().parse::<i64>().unwrap_or(-1);
            if count < 0 {
                return Ok(Resp::Array(None));
            }
            let mut items = Vec::with_capacity(count as usize);
            for _ in 0..count {
                items.push(Box::pin(resp_read(reader)).await?);
            }
            Ok(Resp::Array(Some(items)))
        }
        other => Err(CowError::InvalidImportSpec(format!(
            "unexpected valkey reply type '{}'",
            other as char
        ))),
    }
}

async fn read_crlf_line<R: AsyncReadExt + Unpin>(reader: &mut R) -> CowResult<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        reader
            .read_exact(&mut byte)
            .await
            .map_err(|e| CowError::io("read valkey reply line", e))?;
        if byte[0] == b'\r' {
            let mut lf = [0u8; 1];
            let _ = reader.read_exact(&mut lf).await;
            break;
        }
        buf.push(byte[0]);
        if buf.len() > 1024 * 1024 {
            return Err(CowError::InvalidImportSpec(
                "valkey reply line is too long".to_string(),
            ));
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

async fn resp_command(stream: &mut TcpStream, args: &[&[u8]]) -> CowResult<Resp> {
    stream
        .write_all(&resp_encode(args))
        .await
        .map_err(|e| CowError::io("write valkey command", e))?;
    let mut reader = BufReader::new(&mut *stream);
    resp_read(&mut reader).await
}

async fn valkey_connect(url: &Url, default_port: u16, label: &str) -> CowResult<TcpStream> {
    let host = url
        .host_str()
        .ok_or_else(|| CowError::InvalidImportSpec(format!("{label} URI needs a hostname")))?;
    let port = url.port().unwrap_or(default_port);
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| {
        CowError::InvalidImportSpec(format!("{label} connection to {host}:{port} timed out"))
    })?
    .map_err(|e| CowError::io(format!("connect {label} {host}:{port}"), e))?;
    Ok(stream)
}

async fn valkey_auth_and_select(stream: &mut TcpStream, url: &Url) -> CowResult<()> {
    let username = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    if !password.is_empty() {
        let reply = if username.is_empty() {
            resp_command(stream, &[b"AUTH", password.as_bytes()]).await?
        } else {
            resp_command(stream, &[b"AUTH", username.as_bytes(), password.as_bytes()]).await?
        };
        if let Resp::Error(message) = reply {
            return Err(CowError::InvalidImportSpec(format!(
                "valkey authentication failed: {message}"
            )));
        }
    }
    let db = url.path().trim_matches('/');
    if !db.is_empty() {
        if let Ok(index) = db.parse::<u32>() {
            let reply = resp_command(stream, &[b"SELECT", index.to_string().as_bytes()]).await?;
            if let Resp::Error(message) = reply {
                return Err(CowError::InvalidImportSpec(format!(
                    "valkey SELECT {index} failed: {message}"
                )));
            }
        }
    }
    Ok(())
}

fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&value[index + 1..index + 3], 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Imports key-value pairs from a remote Valkey/Redis server into the running local
/// Valkey target using DUMP/PTTL/RESTORE.
pub async fn execute_valkey_import(
    plan: &ImportPlan,
    source_uri: &str,
    target_port: u16,
    target_data_dir: &Path,
) -> CowResult<ImportReceipt> {
    let started = Instant::now();
    let url = Url::parse(source_uri.trim()).map_err(|_| CowError::InvalidSourceUri {
        redacted_uri: plan.redacted_uri.clone(),
        reason: "malformed valkey URI",
    })?;
    let mut source = valkey_connect(&url, 6379, "valkey source").await?;
    valkey_auth_and_select(&mut source, &url).await?;
    let local = Url::parse(&format!("valkey://127.0.0.1:{target_port}/")).ok();
    let mut target = match local {
        Some(url) => valkey_connect(&url, target_port, "local valkey target").await?,
        None => TcpStream::connect(("127.0.0.1", target_port))
            .await
            .map_err(|e| CowError::io("connect local valkey target", e))?,
    };
    let confirm = resp_command(&mut target, &[b"PING"]).await?;
    if let Resp::Error(message) = confirm {
        return Err(CowError::InvalidImportSpec(format!(
            "local valkey target is not ready: {message}"
        )));
    }

    let row_limit = match &plan.mode {
        crate::importer::ImportMode::BoundedSubset { row_limit, .. } => Some(*row_limit),
        _ => None,
    };
    let schema_only = matches!(plan.mode, crate::importer::ImportMode::SchemaOnly);
    let mut imported = 0u64;
    let mut bytes = 0u64;
    if !schema_only {
        let mut cursor = "0".to_string();
        'scan: loop {
            let reply =
                resp_command(&mut source, &[b"SCAN", cursor.as_bytes(), b"COUNT", b"500"]).await?;
            let mut parts = reply.into_array()?;
            if parts.len() < 2 {
                break;
            }
            let keys = parts.pop().unwrap_or(Resp::Array(None)).into_array()?;
            cursor = parts.pop().unwrap_or(Resp::Bulk(None)).into_text()?;
            for key in keys {
                let key_bytes = match key {
                    Resp::Bulk(Some(bytes)) => bytes,
                    _ => continue,
                };
                let dump = resp_command(&mut source, &[b"DUMP", &key_bytes]).await?;
                let payload = match dump {
                    Resp::Bulk(Some(bytes)) => bytes,
                    Resp::Bulk(None) => continue,
                    Resp::Error(message) => {
                        return Err(CowError::InvalidImportSpec(format!(
                            "valkey DUMP failed: {message}"
                        )));
                    }
                    other => {
                        return Err(CowError::InvalidImportSpec(format!(
                            "unexpected valkey DUMP reply: {other:?}"
                        )));
                    }
                };
                let ttl_reply = resp_command(&mut source, &[b"PTTL", &key_bytes]).await?;
                let ttl = match ttl_reply {
                    Resp::Int(value) if value > 0 => value,
                    _ => 0,
                };
                let restore = resp_command(
                    &mut target,
                    &[
                        b"RESTORE",
                        &key_bytes,
                        ttl.to_string().as_bytes(),
                        &payload,
                        b"REPLACE",
                    ],
                )
                .await?;
                if let Resp::Error(message) = restore {
                    return Err(CowError::InvalidImportSpec(format!(
                        "local valkey RESTORE failed: {message}"
                    )));
                }
                imported += 1;
                bytes = bytes.saturating_add((key_bytes.len() + payload.len()) as u64);
                if let Some(limit) = row_limit {
                    if imported >= limit {
                        break 'scan;
                    }
                }
            }
            if cursor == "0" || cursor.is_empty() {
                break;
            }
        }
    }
    let _ = resp_command(&mut target, &[b"SAVE"]).await;
    engine_receipt(
        plan,
        target_data_dir,
        if imported > 0 { 1 } else { 0 },
        imported,
        bytes,
        started,
    )
}

struct ClickHouseSource {
    client: Client,
    base: String,
}

async fn ch_request(self_client: &Client, base: &str, body: &str) -> CowResult<Vec<u8>> {
    let client = self_client.clone();
    let response = client
        .post(base)
        .body(body.to_string())
        .send()
        .await
        .map_err(|e| CowError::InvalidImportSpec(format!("ClickHouse request failed: {e}")))?;
    let status = response.status();
    let bytes = response
        .bytes()
        .await
        .map_err(|e| CowError::InvalidImportSpec(format!("ClickHouse response failed: {e}")))?;
    if !status.is_success() {
        return Err(CowError::InvalidImportSpec(format!(
            "ClickHouse query failed ({status}): {}",
            String::from_utf8_lossy(&bytes).trim()
        )));
    }
    Ok(bytes.to_vec())
}

fn ch_quote(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

async fn ch_query_text(source: &ClickHouseSource, body: &str) -> CowResult<String> {
    let bytes = ch_request(&source.client, &source.base, body).await?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Imports databases, tables, DDL, and rows from a ClickHouse source into the running
/// local ClickHouse target over the HTTP SQL interface.
pub async fn execute_clickhouse_import(
    plan: &ImportPlan,
    source_uri: &str,
    target_port: u16,
    target_data_dir: &Path,
) -> CowResult<ImportReceipt> {
    let started = Instant::now();
    let url = Url::parse(source_uri.trim()).map_err(|_| CowError::InvalidSourceUri {
        redacted_uri: plan.redacted_uri.clone(),
        reason: "malformed ClickHouse URI",
    })?;
    let scheme = url.scheme().to_ascii_lowercase();
    let http_scheme = match scheme.as_str() {
        "https" | "clickhouses" => "https",
        _ => "http",
    };
    let host = url
        .host_str()
        .ok_or_else(|| CowError::InvalidImportSpec("ClickHouse URI needs a hostname".into()))?;
    let port = url
        .port()
        .unwrap_or(if http_scheme == "https" { 8443 } else { 8123 });
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let base = format!("{http_scheme}://{host_part}:{port}/");
    let username = percent_decode(url.username());
    let password = url.password().map(percent_decode).unwrap_or_default();
    let mut headers = reqwest::header::HeaderMap::new();
    if !username.is_empty() || !password.is_empty() {
        use base64::Engine;
        let token =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        headers.insert(
            reqwest::header::AUTHORIZATION,
            format!("Basic {token}").parse().map_err(|_| {
                CowError::InvalidImportSpec("invalid ClickHouse credentials".to_string())
            })?,
        );
    }
    let client = Client::builder()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| CowError::InvalidImportSpec(format!("build ClickHouse client: {e}")))?;
    let source = ClickHouseSource {
        client: client.clone(),
        base,
    };
    let target_client = Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| CowError::InvalidImportSpec(format!("build ClickHouse target client: {e}")))?;
    let target_base = format!("http://127.0.0.1:{target_port}/");
    let ping = ch_request(&target_client, &target_base, "SELECT 1").await?;
    if ping.is_empty() {
        return Err(CowError::InvalidImportSpec(
            "local ClickHouse target did not answer SELECT 1".to_string(),
        ));
    }

    let table_list = ch_query_text(
        &source,
        "SELECT database, name, engine FROM system.tables WHERE database NOT IN ('system','information_schema','INFORMATION_SCHEMA') ORDER BY database, name FORMAT TabSeparated",
    )
    .await?;
    let mut tables = Vec::new();
    for line in table_list.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        let db = parts.next().unwrap_or("").trim().to_string();
        let table = parts.next().unwrap_or("").trim().to_string();
        let engine = parts.next().unwrap_or("").trim().to_string();
        if db.is_empty() || table.is_empty() {
            continue;
        }
        tables.push((db, table, engine));
    }
    let schema_only = matches!(plan.mode, crate::importer::ImportMode::SchemaOnly);
    let row_limit = match &plan.mode {
        crate::importer::ImportMode::BoundedSubset { row_limit, .. } => Some(*row_limit),
        _ => None,
    };
    let mut databases_done = std::collections::HashSet::new();
    let mut tables_imported = 0u64;
    let mut rows_imported = 0u64;
    let mut bytes = 0u64;
    for (db, table, engine) in tables {
        if databases_done.insert(db.clone()) {
            let create_db = format!("CREATE DATABASE IF NOT EXISTS {}", ch_quote(&db));
            ch_request(&target_client, &target_base, &create_db)
                .await
                .map_err(|error| {
                    CowError::InvalidImportSpec(format!(
                        "create ClickHouse database {}: {error}",
                        ch_quote(&db)
                    ))
                })?;
        }
        let qualified = format!("{}.{}", ch_quote(&db), ch_quote(&table));
        let ddl = ch_query_text(
            &source,
            &format!("SHOW CREATE TABLE {qualified} FORMAT TabSeparatedRaw"),
        )
        .await?;
        let ddl = ddl.trim().trim_end_matches(';');
        if !ddl.is_empty() {
            ch_request(
                &target_client,
                &target_base,
                &format!("DROP TABLE IF EXISTS {qualified} SYNC"),
            )
            .await?;
            ch_request(&target_client, &target_base, ddl)
                .await
                .map_err(|error| {
                    CowError::InvalidImportSpec(format!(
                        "create ClickHouse table {qualified}: {error}"
                    ))
                })?;
        }
        tables_imported += 1;
        let is_view = engine.to_ascii_lowercase().contains("view");
        if schema_only || is_view {
            continue;
        }
        let limit_clause = row_limit
            .map(|limit| format!(" LIMIT {limit}"))
            .unwrap_or_default();
        let select = format!("SELECT * FROM {qualified}{limit_clause} FORMAT TSV");
        let data = ch_request(&client, &source.base, &select).await?;
        if data.is_empty() {
            continue;
        }
        let row_count = data.iter().filter(|byte| **byte == b'\n').count() as u64;
        rows_imported += row_count;
        bytes = bytes.saturating_add(data.len() as u64);
        let mut insert = format!("INSERT INTO {qualified} FORMAT TSV\n").into_bytes();
        insert.extend_from_slice(&data);
        let response = target_client
            .post(&target_base)
            .body(insert)
            .send()
            .await
            .map_err(|e| CowError::InvalidImportSpec(format!("ClickHouse insert failed: {e}")))?;
        let status = response.status();
        if !status.is_success() {
            let text = response.text().await.unwrap_or_default();
            return Err(CowError::InvalidImportSpec(format!(
                "ClickHouse insert into {qualified} failed ({status}): {}",
                text.trim()
            )));
        }
    }
    engine_receipt(
        plan,
        target_data_dir,
        tables_imported,
        rows_imported,
        bytes,
        started,
    )
}

// ---------------------------------------------------------------------------
// MongoDB: minimal BSON codec and OP_MSG client for document copy.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum BsonVal {
    Double(f64),
    String(String),
    Doc(BsonDoc),
    Array(Vec<BsonVal>),
    Binary(Vec<u8>),
    Bool(bool),
    Null,
    Int32(i32),
    Int64(i64),
    Raw(u8, Vec<u8>),
}

#[derive(Debug, Clone)]
struct BsonDoc {
    raw: Vec<u8>,
    fields: Vec<(String, BsonVal)>,
}

impl BsonDoc {
    fn get(&self, key: &str) -> Option<&BsonVal> {
        self.fields
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }
    fn get_str(&self, key: &str) -> String {
        match self.get(key) {
            Some(BsonVal::String(value)) => value.clone(),
            _ => String::new(),
        }
    }
    fn get_bool(&self, key: &str) -> bool {
        match self.get(key) {
            Some(BsonVal::Bool(value)) => *value,
            Some(BsonVal::Double(value)) => *value != 0.0,
            Some(BsonVal::Int32(value)) => *value != 0,
            Some(BsonVal::Int64(value)) => *value != 0,
            _ => false,
        }
    }
}

fn bson_append_cstring(out: &mut Vec<u8>, value: &str) {
    out.extend_from_slice(value.as_bytes());
    out.push(0);
}

fn bson_append_val(out: &mut Vec<u8>, value: &BsonVal) {
    match value {
        BsonVal::Double(v) => out.extend_from_slice(&v.to_le_bytes()),
        BsonVal::String(s) => {
            out.extend_from_slice(&((s.len() + 1) as i32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
            out.push(0);
        }
        BsonVal::Doc(doc) => out.extend_from_slice(&doc.raw),
        BsonVal::Array(items) => {
            let mut array_doc = Vec::new();
            array_doc.extend_from_slice(&0i32.to_le_bytes());
            for (index, item) in items.iter().enumerate() {
                array_doc.push(bson_type(item));
                bson_append_cstring(&mut array_doc, &index.to_string());
                bson_append_val(&mut array_doc, item);
            }
            array_doc.push(0);
            let len = array_doc.len() as i32;
            array_doc[0..4].copy_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&array_doc);
        }
        BsonVal::Binary(bytes) => {
            out.extend_from_slice(&(bytes.len() as i32).to_le_bytes());
            out.push(0);
            out.extend_from_slice(bytes);
        }
        BsonVal::Bool(v) => out.push(if *v { 1 } else { 0 }),
        BsonVal::Null => {}
        BsonVal::Int32(v) => out.extend_from_slice(&v.to_le_bytes()),
        BsonVal::Int64(v) => out.extend_from_slice(&v.to_le_bytes()),
        BsonVal::Raw(_, bytes) => out.extend_from_slice(bytes),
    }
}

fn bson_type(value: &BsonVal) -> u8 {
    match value {
        BsonVal::Double(_) => 0x01,
        BsonVal::String(_) => 0x02,
        BsonVal::Doc(_) => 0x03,
        BsonVal::Array(_) => 0x04,
        BsonVal::Binary(_) => 0x05,
        BsonVal::Bool(_) => 0x08,
        BsonVal::Null => 0x0A,
        BsonVal::Int32(_) => 0x10,
        BsonVal::Int64(_) => 0x12,
        BsonVal::Raw(t, _) => *t,
    }
}

fn bson_encode(fields: Vec<(&str, BsonVal)>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0i32.to_le_bytes());
    for (name, value) in fields {
        out.push(bson_type(&value));
        bson_append_cstring(&mut out, name);
        bson_append_val(&mut out, &value);
    }
    out.push(0);
    let len = out.len() as i32;
    out[0..4].copy_from_slice(&len.to_le_bytes());
    out
}

fn bson_len_at(data: &[u8], pos: usize) -> Option<usize> {
    let end = pos.checked_add(4)?;
    let bytes: [u8; 4] = data.get(pos..end)?.try_into().ok()?;
    let len = i32::from_le_bytes(bytes);
    if len < 5 {
        return None;
    }
    Some(len as usize)
}

fn bson_parse_doc_at(data: &[u8], pos: usize) -> Option<BsonDoc> {
    let len = bson_len_at(data, pos)?;
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let raw = data[pos..end].to_vec();
    let mut fields = Vec::new();
    let mut cursor = pos + 4;
    while cursor < end.saturating_sub(1) {
        let btype = *data.get(cursor)?;
        cursor += 1;
        let name_start = cursor;
        while cursor < end && data[cursor] != 0 {
            cursor += 1;
        }
        if cursor >= end {
            return None;
        }
        let name = String::from_utf8_lossy(&data[name_start..cursor]).to_string();
        cursor += 1;
        let value = bson_parse_value(data, &mut cursor, btype, end)?;
        fields.push((name, value));
    }
    Some(BsonDoc { raw, fields })
}

fn bson_parse_value(data: &[u8], cursor: &mut usize, btype: u8, end: usize) -> Option<BsonVal> {
    let take = |cursor: &mut usize, count: usize, end: usize| -> Option<&[u8]> {
        let stop = cursor.checked_add(count)?;
        if stop > end || stop > data.len() {
            return None;
        }
        let slice = data.get(*cursor..stop)?;
        *cursor = stop;
        Some(slice)
    };
    match btype {
        0x01 => {
            let bytes: [u8; 8] = take(cursor, 8, end)?.try_into().ok()?;
            Some(BsonVal::Double(f64::from_le_bytes(bytes)))
        }
        0x02 => {
            let len_bytes: [u8; 4] = take(cursor, 4, end)?.try_into().ok()?;
            let len = i32::from_le_bytes(len_bytes).max(0) as usize;
            let bytes = take(cursor, len, end)?;
            let text = bytes.strip_suffix(&[0]).unwrap_or(bytes);
            Some(BsonVal::String(String::from_utf8_lossy(text).to_string()))
        }
        0x03 => {
            let doc = bson_parse_doc_at(data, *cursor)?;
            *cursor += doc.raw.len();
            Some(BsonVal::Doc(doc))
        }
        0x04 => {
            let doc = bson_parse_doc_at(data, *cursor)?;
            *cursor += doc.raw.len();
            let items = doc.fields.into_iter().map(|(_, value)| value).collect();
            Some(BsonVal::Array(items))
        }
        0x05 => {
            let len_bytes: [u8; 4] = take(cursor, 4, end)?.try_into().ok()?;
            let len = i32::from_le_bytes(len_bytes).max(0) as usize;
            let _subtype = take(cursor, 1, end)?[0];
            let bytes = take(cursor, len, end)?.to_vec();
            Some(BsonVal::Binary(bytes))
        }
        0x08 => Some(BsonVal::Bool(take(cursor, 1, end)?[0] != 0)),
        0x0A => Some(BsonVal::Null),
        0x10 => {
            let bytes: [u8; 4] = take(cursor, 4, end)?.try_into().ok()?;
            Some(BsonVal::Int32(i32::from_le_bytes(bytes)))
        }
        0x12 => {
            let bytes: [u8; 8] = take(cursor, 8, end)?.try_into().ok()?;
            Some(BsonVal::Int64(i64::from_le_bytes(bytes)))
        }
        0x07 => {
            let bytes = take(cursor, 12, end)?.to_vec();
            Some(BsonVal::Raw(btype, bytes))
        }
        0x09 | 0x11 | 0x13 => {
            let bytes = take(cursor, 8, end)?.to_vec();
            Some(BsonVal::Raw(btype, bytes))
        }
        0x06 | 0xFF => Some(BsonVal::Raw(btype, Vec::new())),
        0x0B => {
            let _ = take(cursor, 1, end)?;
            let pattern_start = *cursor;
            while *cursor < end && data[*cursor] != 0 {
                *cursor += 1;
            }
            let pattern = data.get(pattern_start..*cursor)?.to_vec();
            *cursor += 1;
            let flags_start = *cursor;
            while *cursor < end && data[*cursor] != 0 {
                *cursor += 1;
            }
            let flags = data.get(flags_start..*cursor)?.to_vec();
            *cursor += 1;
            Some(BsonVal::Raw(btype, [pattern, flags].concat()))
        }
        0x0D | 0x0E => Some(BsonVal::Raw(btype, take(cursor, 4, end)?.to_vec())),
        0x0F => {
            let len_bytes: [u8; 4] = take(cursor, 4, end)?.try_into().ok()?;
            let total = i32::from_le_bytes(len_bytes).max(0) as usize;
            let mut bytes = len_bytes.to_vec();
            bytes.extend_from_slice(take(cursor, total.saturating_sub(4), end)?);
            Some(BsonVal::Raw(btype, bytes))
        }
        0x14 => Some(BsonVal::Raw(btype, take(cursor, 16, end)?.to_vec())),
        _ => None,
    }
}

async fn mongo_command(
    stream: &mut TcpStream,
    request_id: i32,
    fields: Vec<(&str, BsonVal)>,
) -> CowResult<BsonDoc> {
    let doc = bson_encode(fields);
    let msg_len = (16 + 4 + 1 + doc.len()) as i32;
    let mut msg = Vec::with_capacity(msg_len as usize);
    msg.extend_from_slice(&msg_len.to_le_bytes());
    msg.extend_from_slice(&request_id.to_le_bytes());
    msg.extend_from_slice(&0i32.to_le_bytes());
    msg.extend_from_slice(&2013i32.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.push(0u8);
    msg.extend_from_slice(&doc);
    stream
        .write_all(&msg)
        .await
        .map_err(|e| CowError::io("write mongodb command", e))?;
    let mut header = [0u8; 16];
    tokio::time::timeout(
        std::time::Duration::from_secs(20),
        stream.read_exact(&mut header),
    )
    .await
    .map_err(|_| CowError::InvalidImportSpec("mongodb command timed out".to_string()))?
    .map_err(|e| CowError::io("read mongodb header", e))?;
    let reply_len = i32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let opcode = i32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    let body_len = usize::try_from(reply_len.saturating_sub(16)).unwrap_or(0);
    if !(5..=64 * 1024 * 1024).contains(&body_len) || opcode != 2013 {
        return Err(CowError::InvalidImportSpec(format!(
            "unexpected mongodb reply (opcode={opcode}, length={reply_len})"
        )));
    }
    let mut body = vec![0u8; body_len];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|e| CowError::io("read mongodb body", e))?;
    let reply = bson_parse_doc_at(&body, 5)
        .ok_or_else(|| CowError::InvalidImportSpec("malformed mongodb BSON reply".to_string()))?;
    if !reply.get_bool("ok") {
        let errmsg = reply.get_str("errmsg");
        let code = match reply.get("code") {
            Some(BsonVal::Int32(value)) => *value as i64,
            Some(BsonVal::Int64(value)) => *value,
            _ => 0,
        };
        return Err(CowError::InvalidImportSpec(format!(
            "mongodb command failed (code {code}): {errmsg}"
        )));
    }
    Ok(reply)
}

async fn mongo_connect(url: &Url, default_port: u16, label: &str) -> CowResult<TcpStream> {
    let host = url
        .host_str()
        .ok_or_else(|| CowError::InvalidImportSpec(format!("{label} URI needs a hostname")))?;
    let port = url.port().unwrap_or(default_port);
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(6),
        TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| {
        CowError::InvalidImportSpec(format!("{label} connection to {host}:{port} timed out"))
    })?
    .map_err(|e| CowError::io(format!("connect {label} {host}:{port}"), e))?;
    Ok(stream)
}

fn mongo_hello_ok(reply: &BsonDoc) -> bool {
    reply.get_bool("ok")
}

/// Imports databases and collections from a MongoDB source into the running local
/// MongoDB target using OP_MSG commands and raw BSON document transfer.
pub async fn execute_mongodb_import(
    plan: &ImportPlan,
    source_uri: &str,
    target_port: u16,
    target_data_dir: &Path,
) -> CowResult<ImportReceipt> {
    let started = Instant::now();
    let url = Url::parse(source_uri.trim()).map_err(|_| CowError::InvalidSourceUri {
        redacted_uri: plan.redacted_uri.clone(),
        reason: "malformed MongoDB URI",
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        // MongoDB SCRAM handshake is not implemented here. Only fail if the local
        // source actually requires auth; try hello first below.
    }
    let mut source = mongo_connect(&url, 27017, "mongodb source").await?;
    let target_url = Url::parse(&format!("mongodb://127.0.0.1:{target_port}/"))
        .map_err(|_| CowError::InvalidImportSpec("invalid local mongodb target URI".into()))?;
    let mut target = mongo_connect(&target_url, target_port, "local mongodb target").await?;
    let mut request_id = 100i32;

    request_id += 1;
    let hello = mongo_command(
        &mut target,
        request_id,
        vec![
            ("hello", BsonVal::Int32(1)),
            ("$db", BsonVal::String("admin".into())),
        ],
    )
    .await?;
    if !mongo_hello_ok(&hello) {
        return Err(CowError::InvalidImportSpec(
            "local mongodb target hello failed".to_string(),
        ));
    }
    request_id += 1;
    let _source_hello = mongo_command(
        &mut source,
        request_id,
        vec![("hello", BsonVal::Int32(1)), ("$db", BsonVal::String("admin".into()))],
    )
    .await
    .map_err(|error| {
        CowError::InvalidImportSpec(format!(
            "mongodb source handshake failed (authenticated MongoDB sources need SCRAM credentials support): {error}"
        ))
    })?;

    let schema_only = matches!(plan.mode, crate::importer::ImportMode::SchemaOnly);
    let row_limit = match &plan.mode {
        crate::importer::ImportMode::BoundedSubset { row_limit, .. } => Some(*row_limit),
        _ => None,
    };
    let mut tables_imported = 0u64;
    let mut rows_imported = 0u64;
    let mut bytes = 0u64;

    request_id += 1;
    let databases_reply = mongo_command(
        &mut source,
        request_id,
        vec![
            ("listDatabases", BsonVal::Int32(1)),
            ("nameOnly", BsonVal::Bool(true)),
            ("$db", BsonVal::String("admin".into())),
        ],
    )
    .await?;
    let mut database_names = Vec::new();
    if let Some(BsonVal::Array(items)) = databases_reply.get("databases") {
        for item in items {
            if let BsonVal::Doc(doc) = item {
                let name = doc.get_str("name");
                if !name.is_empty() && !matches!(name.as_str(), "admin" | "local" | "config") {
                    database_names.push(name);
                }
            }
        }
    }

    for db in database_names {
        request_id += 1;
        let collections_reply = mongo_command(
            &mut source,
            request_id,
            vec![
                ("listCollections", BsonVal::Int32(1)),
                ("nameOnly", BsonVal::Bool(true)),
                ("$db", BsonVal::String(db.clone())),
            ],
        )
        .await?;
        let mut collections = Vec::new();
        if let Some(BsonVal::Doc(cursor)) = collections_reply.get("cursor") {
            if let Some(BsonVal::Array(batch)) = cursor.get("firstBatch") {
                for item in batch {
                    if let BsonVal::Doc(doc) = item {
                        let name = doc.get_str("name");
                        if !name.is_empty() && !name.starts_with("system.") {
                            collections.push(name);
                        }
                    }
                }
            }
        }
        for collection in collections {
            tables_imported += 1;
            if schema_only {
                continue;
            }
            let mut collection_rows = 0u64;
            let mut cursor_id = 0i64;
            let mut first = true;
            loop {
                request_id += 1;
                let reply = if first {
                    first = false;
                    let mut fields = vec![
                        ("find", BsonVal::String(collection.clone())),
                        ("batchSize", BsonVal::Int32(500)),
                        ("$db", BsonVal::String(db.clone())),
                    ];
                    if let Some(limit) = row_limit {
                        if limit <= 500 {
                            fields.push(("limit", BsonVal::Int64(limit as i64)));
                        }
                    }
                    mongo_command(&mut source, request_id, fields).await?
                } else {
                    mongo_command(
                        &mut source,
                        request_id,
                        vec![
                            ("getMore", BsonVal::Int64(cursor_id)),
                            ("collection", BsonVal::String(collection.clone())),
                            ("batchSize", BsonVal::Int32(500)),
                            ("$db", BsonVal::String(db.clone())),
                        ],
                    )
                    .await?
                };
                let cursor = match reply.get("cursor") {
                    Some(BsonVal::Doc(cursor)) => cursor.clone(),
                    _ => break,
                };
                cursor_id = match cursor.get("id") {
                    Some(BsonVal::Int64(value)) => *value,
                    Some(BsonVal::Int32(value)) => *value as i64,
                    _ => 0,
                };
                let batch = match cursor.get("firstBatch").or_else(|| cursor.get("nextBatch")) {
                    Some(BsonVal::Array(items)) => items.clone(),
                    _ => Vec::new(),
                };
                let mut docs: Vec<BsonVal> = Vec::new();
                for item in batch {
                    if let BsonVal::Doc(doc) = item {
                        docs.push(BsonVal::Doc(doc));
                    }
                    if let Some(limit) = row_limit {
                        if collection_rows + docs.len() as u64 >= limit {
                            break;
                        }
                    }
                }
                if !docs.is_empty() {
                    let count = docs.len() as u64;
                    request_id += 1;
                    let _ = mongo_command(
                        &mut target,
                        request_id,
                        vec![
                            ("insert", BsonVal::String(collection.clone())),
                            ("documents", BsonVal::Array(docs.clone())),
                            ("ordered", BsonVal::Bool(false)),
                            ("$db", BsonVal::String(db.clone())),
                        ],
                    )
                    .await?;
                    collection_rows += count;
                    rows_imported += count;
                    for doc in &docs {
                        if let BsonVal::Doc(raw_doc) = doc {
                            bytes = bytes.saturating_add(raw_doc.raw.len() as u64);
                        }
                    }
                }
                if cursor_id == 0 {
                    break;
                }
                if let Some(limit) = row_limit {
                    if collection_rows >= limit {
                        break;
                    }
                }
            }
        }
    }

    engine_receipt(
        plan,
        target_data_dir,
        tables_imported,
        rows_imported,
        bytes,
        started,
    )
}

// ---------------------------------------------------------------------------
// Public migration / drift helpers for MongoDB and Valkey manifests.
// ---------------------------------------------------------------------------

fn bson_encode_owned(fields: Vec<(String, BsonVal)>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0i32.to_le_bytes());
    for (name, value) in fields {
        out.push(bson_type(&value));
        bson_append_cstring(&mut out, &name);
        bson_append_val(&mut out, &value);
    }
    out.push(0);
    let len = out.len() as i32;
    out[0..4].copy_from_slice(&len.to_le_bytes());
    out
}

fn json_to_bson(value: &serde_json::Value) -> BsonVal {
    match value {
        serde_json::Value::Null => BsonVal::Null,
        serde_json::Value::Bool(flag) => BsonVal::Bool(*flag),
        serde_json::Value::String(text) => BsonVal::String(text.clone()),
        serde_json::Value::Number(number) => {
            if let Some(value) = number.as_i64() {
                if let Ok(small) = i32::try_from(value) {
                    BsonVal::Int32(small)
                } else {
                    BsonVal::Int64(value)
                }
            } else {
                BsonVal::Double(number.as_f64().unwrap_or(0.0))
            }
        }
        serde_json::Value::Array(items) => BsonVal::Array(items.iter().map(json_to_bson).collect()),
        serde_json::Value::Object(map) => {
            let fields: Vec<(String, BsonVal)> = map
                .iter()
                .map(|(key, item)| (key.clone(), json_to_bson(item)))
                .collect();
            let raw = bson_encode_owned(fields.clone());
            BsonVal::Doc(BsonDoc { raw, fields })
        }
    }
}

async fn mongo_local_connect(port: u16) -> CowResult<TcpStream> {
    TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| CowError::io(format!("connect local mongodb 127.0.0.1:{port}"), e))
}

async fn mongo_local_command(
    stream: &mut TcpStream,
    request_id: &mut i32,
    command: Vec<(String, BsonVal)>,
) -> CowResult<BsonDoc> {
    *request_id += 1;
    let mut fields: Vec<(&str, BsonVal)> = command
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    let has_db = fields.iter().any(|(key, _)| *key == "$db");
    if !has_db {
        fields.push(("$db", BsonVal::String("admin".into())));
    }
    mongo_command(stream, *request_id, fields).await
}

/// Runs a MongoDB migration manifest against a local instance over OP_MSG.
/// Supported keys: `commands` (BSON command objects), `collections` (`collection`,
/// `validator`, `indexes`, `drop_indexes`), `drop_collections`, `insert`.
pub async fn execute_mongodb_manifest(port: u16, spec: &str) -> CowResult<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(spec)
        .map_err(|e| CowError::json("parse mongodb migration manifest", e))?;
    let mut stream = mongo_local_connect(port).await?;
    let mut request_id = 50_000i32;
    let mut hello = mongo_local_command(
        &mut stream,
        &mut request_id,
        vec![("hello".into(), BsonVal::Int32(1))],
    )
    .await?;
    if !mongo_hello_ok(&hello) {
        hello = mongo_local_command(
            &mut stream,
            &mut request_id,
            vec![("ping".into(), BsonVal::Int32(1))],
        )
        .await?;
        let _ = hello;
    }
    let mut steps = Vec::new();
    if let Some(commands) = value.get("commands").and_then(serde_json::Value::as_array) {
        for command in commands {
            let object = command.as_object().ok_or_else(|| {
                CowError::InvalidImportSpec("mongodb command entries must be JSON objects".into())
            })?;
            let fields: Vec<(String, BsonVal)> = object
                .iter()
                .map(|(key, item)| (key.clone(), json_to_bson(item)))
                .collect();
            let label = object
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "command".into());
            mongo_local_command(&mut stream, &mut request_id, fields).await?;
            steps.push(format!("command {label}: ok"));
        }
    }
    for collection_spec in value
        .get("collections")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let collection = collection_spec
            .get("collection")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
            .to_string();
        if collection.is_empty() {
            return Err(CowError::InvalidImportSpec(
                "mongodb collection entry needs a collection name".into(),
            ));
        }
        let database = collection_spec
            .get("database")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("test")
            .to_string();
        if let Some(validator) = collection_spec.get("validator") {
            let mut fields = vec![
                ("collMod".to_string(), BsonVal::String(collection.clone())),
                ("validator".to_string(), json_to_bson(validator)),
                ("$db".to_string(), BsonVal::String(database.clone())),
            ];
            if collection_spec
                .get("validation_action")
                .and_then(serde_json::Value::as_str)
                .is_some()
            {
                let action = collection_spec
                    .get("validation_action")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("error");
                fields.push((
                    "validationAction".to_string(),
                    BsonVal::String(action.into()),
                ));
            }
            match mongo_local_command(&mut stream, &mut request_id, fields).await {
                Ok(_) => steps.push(format!("validator {database}.{collection}: updated")),
                Err(_) => {
                    // Collection may not exist yet: create it with the validator.
                    let create = vec![
                        ("create".to_string(), BsonVal::String(collection.clone())),
                        ("validator".to_string(), json_to_bson(validator)),
                        ("$db".to_string(), BsonVal::String(database.clone())),
                    ];
                    mongo_local_command(&mut stream, &mut request_id, create).await?;
                    steps.push(format!("validator {database}.{collection}: created"));
                }
            }
        }
        if let Some(indexes) = collection_spec
            .get("indexes")
            .and_then(serde_json::Value::as_array)
        {
            if !indexes.is_empty() {
                let index_values: Vec<BsonVal> = indexes.iter().map(json_to_bson).collect();
                mongo_local_command(
                    &mut stream,
                    &mut request_id,
                    vec![
                        (
                            "createIndexes".to_string(),
                            BsonVal::String(collection.clone()),
                        ),
                        ("indexes".to_string(), BsonVal::Array(index_values)),
                        ("$db".to_string(), BsonVal::String(database.clone())),
                    ],
                )
                .await?;
                steps.push(format!(
                    "createIndexes {database}.{collection}: {} index(es)",
                    indexes.len()
                ));
            }
        }
        if let Some(drop_indexes) = collection_spec
            .get("drop_indexes")
            .and_then(serde_json::Value::as_array)
        {
            for item in drop_indexes {
                let index_name = item.as_str().unwrap_or("");
                if index_name.is_empty() {
                    continue;
                }
                mongo_local_command(
                    &mut stream,
                    &mut request_id,
                    vec![
                        (
                            "dropIndexes".to_string(),
                            BsonVal::String(collection.clone()),
                        ),
                        ("index".to_string(), BsonVal::String(index_name.to_string())),
                        ("$db".to_string(), BsonVal::String(database.clone())),
                    ],
                )
                .await?;
                steps.push(format!(
                    "dropIndexes {database}.{collection}.{index_name}: ok"
                ));
            }
        }
    }
    for collection in value
        .get("drop_collections")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(name) = collection.as_str() else {
            continue;
        };
        let database = value
            .get("database")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("test");
        mongo_local_command(
            &mut stream,
            &mut request_id,
            vec![
                ("drop".to_string(), BsonVal::String(name.to_string())),
                ("$db".to_string(), BsonVal::String(database.to_string())),
            ],
        )
        .await?;
        steps.push(format!("drop {database}.{name}: ok"));
    }
    for insert in value
        .get("insert")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
    {
        let collection = insert
            .get("collection")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let database = insert
            .get("database")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("test");
        let documents = insert
            .get("documents")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        if collection.is_empty() || documents.is_empty() {
            continue;
        }
        let count = documents.len();
        let values: Vec<BsonVal> = documents.iter().map(json_to_bson).collect();
        mongo_local_command(
            &mut stream,
            &mut request_id,
            vec![
                (
                    "insert".to_string(),
                    BsonVal::String(collection.to_string()),
                ),
                ("documents".to_string(), BsonVal::Array(values)),
                ("$db".to_string(), BsonVal::String(database.to_string())),
            ],
        )
        .await?;
        steps.push(format!(
            "insert {database}.{collection}: {count} document(s)"
        ));
    }
    Ok(steps)
}

/// Returns a stable schema/config fingerprint for a local MongoDB instance.
pub async fn mongodb_fingerprint(port: u16) -> CowResult<String> {
    let mut stream = mongo_local_connect(port).await?;
    let mut request_id = 60_000i32;
    let _ = mongo_local_command(
        &mut stream,
        &mut request_id,
        vec![("hello".into(), BsonVal::Int32(1))],
    )
    .await;
    let databases = mongo_local_command(
        &mut stream,
        &mut request_id,
        vec![
            ("listDatabases".into(), BsonVal::Int32(1)),
            ("nameOnly".into(), BsonVal::Bool(true)),
        ],
    )
    .await?;
    let mut parts = Vec::new();
    if let Some(BsonVal::Array(items)) = databases.get("databases") {
        for item in items {
            let BsonVal::Doc(doc) = item else { continue };
            let db = doc.get_str("name");
            if db.is_empty() || matches!(db.as_str(), "admin" | "local" | "config") {
                continue;
            }
            let collections = mongo_local_command(
                &mut stream,
                &mut request_id,
                vec![
                    ("listCollections".into(), BsonVal::Int32(1)),
                    ("nameOnly".into(), BsonVal::Bool(true)),
                    ("$db".into(), BsonVal::String(db.clone())),
                ],
            )
            .await?;
            let mut names = Vec::new();
            if let Some(BsonVal::Doc(cursor)) = collections.get("cursor") {
                if let Some(BsonVal::Array(batch)) = cursor.get("firstBatch") {
                    for item in batch {
                        if let BsonVal::Doc(doc) = item {
                            let name = doc.get_str("name");
                            if !name.is_empty() && !name.starts_with("system.") {
                                names.push(name);
                            }
                        }
                    }
                }
            }
            names.sort();
            for name in names {
                parts.push(format!("{db}.{name}"));
                if let Ok(indexes) = mongo_local_command(
                    &mut stream,
                    &mut request_id,
                    vec![
                        ("listIndexes".into(), BsonVal::String(name.clone())),
                        ("$db".into(), BsonVal::String(db.clone())),
                    ],
                )
                .await
                {
                    if let Some(BsonVal::Doc(cursor)) = indexes.get("cursor") {
                        if let Some(BsonVal::Array(batch)) = cursor.get("firstBatch") {
                            for item in batch {
                                if let BsonVal::Doc(doc) = item {
                                    parts
                                        .push(format!("{db}.{name}.index:{}", doc.get_str("name")));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    parts.sort();
    Ok(parts.join("\n"))
}

async fn valkey_local_connect(port: u16) -> CowResult<TcpStream> {
    TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| CowError::io(format!("connect local valkey 127.0.0.1:{port}"), e))
}

fn split_manifest_command(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    for ch in line.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

async fn valkey_send(stream: &mut TcpStream, args: &[String]) -> CowResult<Resp> {
    let refs: Vec<&[u8]> = args.iter().map(|arg| arg.as_bytes()).collect();
    let reply = resp_command(stream, &refs).await?;
    if let Resp::Error(message) = &reply {
        return Err(CowError::InvalidImportSpec(format!(
            "valkey command {} failed: {message}",
            args.first().cloned().unwrap_or_default()
        )));
    }
    Ok(reply)
}

/// Runs a Valkey migration manifest (keyspace, TTL, ACL, commands) over RESP.
/// Supported keys: `commands`, `rename_prefix`, `set`, `delete`, `expire`, `acl`,
/// `acl_delete`, `save`.
pub async fn execute_valkey_manifest(port: u16, spec: &str) -> CowResult<Vec<String>> {
    let value: serde_json::Value = serde_json::from_str(spec)
        .map_err(|e| CowError::json("parse valkey migration manifest", e))?;
    let mut stream = valkey_local_connect(port).await?;
    let _ = valkey_send(&mut stream, &["PING".to_string()]).await?;
    let mut steps = Vec::new();
    if let Some(commands) = value.get("commands").and_then(serde_json::Value::as_array) {
        for command in commands {
            let line = command.as_str().unwrap_or("");
            let parts = split_manifest_command(line);
            if parts.is_empty() {
                continue;
            }
            valkey_send(&mut stream, &parts).await?;
            steps.push(format!("command {}: ok", parts[0]));
        }
    }
    if let Some(rename) = value.get("rename_prefix") {
        let from = rename
            .get("from")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let to = rename
            .get("to")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if !from.is_empty() && !to.is_empty() {
            let mut cursor = "0".to_string();
            let mut renamed = 0u64;
            loop {
                let reply = valkey_send(
                    &mut stream,
                    &[
                        "SCAN".into(),
                        cursor.clone(),
                        "MATCH".into(),
                        format!("{from}*"),
                        "COUNT".into(),
                        "500".into(),
                    ],
                )
                .await?;
                let mut parts = reply.into_array()?;
                if parts.len() < 2 {
                    break;
                }
                let keys = parts.pop().unwrap_or(Resp::Array(None)).into_array()?;
                cursor = parts.pop().unwrap_or(Resp::Bulk(None)).into_text()?;
                for key in keys {
                    let key_text = key.into_text()?;
                    if key_text.is_empty() {
                        continue;
                    }
                    let target = format!("{to}{}", key_text.trim_start_matches(from));
                    valkey_send(&mut stream, &["RENAME".into(), key_text, target]).await?;
                    renamed += 1;
                }
                if cursor == "0" || cursor.is_empty() {
                    break;
                }
            }
            steps.push(format!("rename_prefix {from}* -> {to}*: {renamed} key(s)"));
        }
    }
    if let Some(set) = value.get("set").and_then(serde_json::Value::as_object) {
        for (key, item) in set {
            let text = match item {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            valkey_send(&mut stream, &["SET".into(), key.clone(), text]).await?;
            steps.push(format!("set {key}: ok"));
        }
    }
    if let Some(expire) = value.get("expire").and_then(serde_json::Value::as_object) {
        for (key, item) in expire {
            let seconds = item.as_u64().unwrap_or(0);
            valkey_send(
                &mut stream,
                &["EXPIRE".into(), key.clone(), seconds.to_string()],
            )
            .await?;
            steps.push(format!("expire {key} {seconds}s: ok"));
        }
    }
    if let Some(delete) = value.get("delete").and_then(serde_json::Value::as_array) {
        for item in delete {
            if let Some(key) = item.as_str() {
                valkey_send(&mut stream, &["DEL".into(), key.to_string()]).await?;
                steps.push(format!("delete {key}: ok"));
            }
        }
    }
    if let Some(acls) = value.get("acl").and_then(serde_json::Value::as_array) {
        for acl in acls {
            let user = acl
                .get("user")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if user.is_empty() {
                continue;
            }
            let mut args = vec!["ACL".to_string(), "SETUSER".to_string(), user.to_string()];
            if let Some(rules) = acl.get("rules").and_then(serde_json::Value::as_array) {
                args.extend(
                    rules
                        .iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_string),
                );
            }
            valkey_send(&mut stream, &args).await?;
            steps.push(format!("acl setuser {user}: ok"));
        }
    }
    if let Some(users) = value
        .get("acl_delete")
        .and_then(serde_json::Value::as_array)
    {
        for item in users {
            if let Some(user) = item.as_str() {
                valkey_send(
                    &mut stream,
                    &["ACL".into(), "DELUSER".into(), user.to_string()],
                )
                .await?;
                steps.push(format!("acl deluser {user}: ok"));
            }
        }
    }
    if value
        .get("save")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
    {
        valkey_send(&mut stream, &["SAVE".into()]).await?;
        steps.push("save RDB snapshot: ok".into());
    }
    Ok(steps)
}

/// Returns a stable keyspace fingerprint for a local Valkey instance.
pub async fn valkey_fingerprint(port: u16) -> CowResult<String> {
    let mut stream = valkey_local_connect(port).await?;
    let _ = valkey_send(&mut stream, &["PING".into()]).await?;
    let mut cursor = "0".to_string();
    let mut keys = Vec::new();
    loop {
        let reply = valkey_send(
            &mut stream,
            &["SCAN".into(), cursor.clone(), "COUNT".into(), "500".into()],
        )
        .await?;
        let mut parts = reply.into_array()?;
        if parts.len() < 2 {
            break;
        }
        let batch = parts.pop().unwrap_or(Resp::Array(None)).into_array()?;
        cursor = parts.pop().unwrap_or(Resp::Bulk(None)).into_text()?;
        for key in batch {
            keys.push(key.into_text()?);
        }
        if cursor == "0" || cursor.is_empty() {
            break;
        }
    }
    keys.sort();
    let mut parts = vec![format!("keys:{}\n{}", keys.len(), keys.join("\n"))];
    if let Ok(Resp::Bulk(Some(bytes))) =
        valkey_send(&mut stream, &["INFO".into(), "keyspace".into()]).await
    {
        parts.push(String::from_utf8_lossy(&bytes).to_string());
    }
    Ok(parts.join("\n"))
}
