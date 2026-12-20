// SPDX-License-Identifier: Apache-2.0

//! Change-event decoders and local capture adapters for PostgreSQL logical WAL,
//! MySQL/MariaDB row-based binlogs, MongoDB `oplog.rs`, and SQLite trigger tables.

use crate::config::CdcSourceEngine;
use crate::error::{CdcError, CdcResult};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::Path;
use uuid::Uuid;

/// Row-level mutation kind captured from a logical replication log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum CdcOperation {
    /// Row or document inserted.
    Insert,
    /// Row or document updated.
    Update,
    /// Row or document deleted.
    Delete,
    /// Schema DDL event observed in replication stream.
    Ddl,
}

impl CdcOperation {
    /// Canonical uppercase string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
            Self::Ddl => "DDL",
        }
    }

    /// Strict fail-closed parser from persisted string.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        match raw {
            "INSERT" => Some(Self::Insert),
            "UPDATE" => Some(Self::Update),
            "DELETE" => Some(Self::Delete),
            "DDL" => Some(Self::Ddl),
            _ => None,
        }
    }
}

/// Normalized change-data-capture event emitted by any supported database engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdcEvent {
    /// Globally unique event ID (UUIDv4) used for NATS `Nats-Msg-Id` deduplication.
    pub event_id: String,
    /// Logical stream identifier.
    pub stream_id: String,
    /// Source database protocol.
    pub engine: CdcSourceEngine,
    /// Target Backwrite instance name.
    pub instance: String,
    /// Target branch name.
    pub branch: String,
    /// Schema or database name (e.g., `"public"`, `"app"`, `"main"`).
    pub schema_name: String,
    /// Table or collection name.
    pub table_name: String,
    /// Row mutation operation.
    pub operation: CdcOperation,
    /// Engine-native replication coordinate (PG LSN, MySQL/MariaDB GTID/file:pos, Mongo `ts`, SQLite seq).
    pub coordinate: String,
    /// Previous row/document state (for `UPDATE` / `DELETE`), if available.
    #[serde(default)]
    pub before: Option<Map<String, Value>>,
    /// New row/document state (for `INSERT` / `UPDATE`).
    #[serde(default)]
    pub after: Option<Map<String, Value>>,
    /// Names of columns scrubbed or removed by `bw-gateway`.
    #[serde(default)]
    pub scrubbed_columns: Vec<String>,
    /// True once `bw-gateway` PII scrubbing has successfully completed.
    #[serde(default)]
    pub pii_scrubbed: bool,
    /// UTC timestamp when captured.
    pub captured_at: DateTime<Utc>,
}

/// Renders the safe PostgreSQL SQL command to create a logical replication slot (`pgoutput` or
/// `test_decoding`), rejecting unsafe identifiers.
///
/// # Errors
/// Returns [`CdcError::InvalidConfig`] if `slot_name` or `plugin` contains invalid characters.
pub fn render_postgres_slot_sql(slot_name: &str, plugin: &str) -> CdcResult<String> {
    validate_ident(slot_name, "replication slot")?;
    if plugin != "pgoutput" && plugin != "test_decoding" {
        return Err(CdcError::InvalidConfig(format!(
            "unsupported PostgreSQL logical decoding plugin '{plugin}'"
        )));
    }
    Ok(format!(
        "SELECT pg_create_logical_replication_slot('{slot_name}', '{plugin}');"
    ))
}

/// Parses a PostgreSQL `test_decoding` logical WAL line such as:
/// `table public.users: INSERT: id[integer]:1 email[text]:'alice@acme.com'`.
///
/// # Errors
/// Returns [`CdcError::Decode`] if the frame cannot be parsed.
pub fn parse_postgres_wal_line(
    stream_id: &str,
    instance: &str,
    branch: &str,
    lsn: &str,
    line: &str,
) -> CdcResult<CdcEvent> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("table ")
        .ok_or_else(|| CdcError::Decode {
            engine: "postgres_wal".into(),
            reason: "WAL line must begin with 'table <schema>.<table>:'".into(),
        })?;
    let (fq_table, after_table) = rest.split_once(':').ok_or_else(|| CdcError::Decode {
        engine: "postgres_wal".into(),
        reason: "missing ':' after table identifier".into(),
    })?;
    let (schema_name, table_name) = fq_table
        .trim()
        .split_once('.')
        .unwrap_or(("public", fq_table.trim()));
    let after_table = after_table.trim();
    let (op_str, cols_str) = after_table
        .split_once(':')
        .ok_or_else(|| CdcError::Decode {
            engine: "postgres_wal".into(),
            reason: "missing operation delimiter ':'".into(),
        })?;
    let operation = match op_str.trim().to_ascii_uppercase().as_str() {
        "INSERT" => CdcOperation::Insert,
        "UPDATE" => CdcOperation::Update,
        "DELETE" => CdcOperation::Delete,
        other => {
            return Err(CdcError::Decode {
                engine: "postgres_wal".into(),
                reason: format!("unsupported WAL operation '{other}'"),
            });
        }
    };
    let row = parse_pg_column_tokens(cols_str.trim());
    let (before, after) = match operation {
        CdcOperation::Delete => (Some(row), None),
        CdcOperation::Insert | CdcOperation::Update | CdcOperation::Ddl => (None, Some(row)),
    };
    Ok(CdcEvent {
        event_id: Uuid::new_v4().to_string(),
        stream_id: stream_id.to_string(),
        engine: CdcSourceEngine::PostgresWal,
        instance: instance.to_string(),
        branch: branch.to_string(),
        schema_name: schema_name.to_string(),
        table_name: table_name.to_string(),
        operation,
        coordinate: lsn.to_string(),
        before,
        after,
        scrubbed_columns: Vec::new(),
        pii_scrubbed: false,
        captured_at: Utc::now(),
    })
}

fn parse_pg_column_tokens(input: &str) -> Map<String, Value> {
    let mut map = Map::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let col_start = i;
        while i < chars.len() && chars[i] != '[' && !chars[i].is_whitespace() {
            i += 1;
        }
        let col_name: String = chars[col_start..i].iter().collect();
        if i < chars.len() && chars[i] == '[' {
            while i < chars.len() && chars[i] != ']' {
                i += 1;
            }
            if i < chars.len() {
                i += 1;
            }
        }
        if i < chars.len() && chars[i] == ':' {
            i += 1;
        }
        let val = if i < chars.len() && chars[i] == '\'' {
            i += 1;
            let mut s = String::new();
            while i < chars.len() {
                if chars[i] == '\'' {
                    if i + 1 < chars.len() && chars[i + 1] == '\'' {
                        s.push('\'');
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    s.push(chars[i]);
                    i += 1;
                }
            }
            Value::String(s)
        } else {
            let v_start = i;
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            let raw: String = chars[v_start..i].iter().collect();
            if raw.eq_ignore_ascii_case("null") {
                Value::Null
            } else if let Ok(n) = raw.parse::<i64>() {
                Value::Number(n.into())
            } else if raw.eq_ignore_ascii_case("true") {
                Value::Bool(true)
            } else if raw.eq_ignore_ascii_case("false") {
                Value::Bool(false)
            } else {
                Value::String(raw)
            }
        };
        if !col_name.is_empty() {
            map.insert(col_name, val);
        }
    }
    map
}

/// Decodes a structured MySQL or MariaDB row-based binlog JSON frame
/// (`{"schema":"app","table":"users","op":"WRITE_ROWS","gtid":"...","before":{...},"after":{...}}`).
///
/// # Errors
/// Returns [`CdcError::Decode`] if required fields are missing or invalid.
pub fn parse_mysql_binlog_event(
    stream_id: &str,
    instance: &str,
    branch: &str,
    engine: CdcSourceEngine,
    payload: &Value,
) -> CdcResult<CdcEvent> {
    let eng_label = engine.as_str();
    let schema_name = payload
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or("default")
        .to_string();
    let table_name = payload
        .get("table")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CdcError::Decode {
            engine: eng_label.into(),
            reason: "missing 'table' in binlog event".into(),
        })?
        .to_string();
    let op_raw = payload
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| CdcError::Decode {
            engine: eng_label.into(),
            reason: "missing 'op' in binlog event".into(),
        })?;
    let operation = match op_raw.to_ascii_uppercase().as_str() {
        "WRITE_ROWS" | "INSERT" => CdcOperation::Insert,
        "UPDATE_ROWS" | "UPDATE" => CdcOperation::Update,
        "DELETE_ROWS" | "DELETE" => CdcOperation::Delete,
        "QUERY_DDL" | "DDL" => CdcOperation::Ddl,
        other => {
            return Err(CdcError::Decode {
                engine: eng_label.into(),
                reason: format!("unsupported binlog op '{other}'"),
            });
        }
    };
    let coordinate = payload
        .get("gtid")
        .or_else(|| payload.get("position"))
        .and_then(Value::as_str)
        .unwrap_or("binlog:0")
        .to_string();
    let before = payload.get("before").and_then(Value::as_object).cloned();
    let after = payload.get("after").and_then(Value::as_object).cloned();
    Ok(CdcEvent {
        event_id: Uuid::new_v4().to_string(),
        stream_id: stream_id.to_string(),
        engine,
        instance: instance.to_string(),
        branch: branch.to_string(),
        schema_name,
        table_name,
        operation,
        coordinate,
        before,
        after,
        scrubbed_columns: Vec::new(),
        pii_scrubbed: false,
        captured_at: Utc::now(),
    })
}

/// Decodes a MongoDB `local.oplog.rs` document (`{"op":"i"|"u"|"d","ns":"db.coll","ts":"...","o":{...},"o2":{...}}`).
///
/// # Errors
/// Returns [`CdcError::Decode`] if `ns` or `op` is missing or malformed.
pub fn parse_mongo_oplog_entry(
    stream_id: &str,
    instance: &str,
    branch: &str,
    doc: &Value,
) -> CdcResult<CdcEvent> {
    let ns = doc
        .get("ns")
        .and_then(Value::as_str)
        .ok_or_else(|| CdcError::Decode {
            engine: "mongo_oplog".into(),
            reason: "missing 'ns' in oplog document".into(),
        })?;
    let (schema_name, table_name) = ns.split_once('.').ok_or_else(|| CdcError::Decode {
        engine: "mongo_oplog".into(),
        reason: "oplog 'ns' must be '<database>.<collection>'".into(),
    })?;
    let op_raw = doc
        .get("op")
        .and_then(Value::as_str)
        .ok_or_else(|| CdcError::Decode {
            engine: "mongo_oplog".into(),
            reason: "missing 'op' in oplog document".into(),
        })?;
    let operation = match op_raw {
        "i" => CdcOperation::Insert,
        "u" => CdcOperation::Update,
        "d" => CdcOperation::Delete,
        "c" => CdcOperation::Ddl,
        other => {
            return Err(CdcError::Decode {
                engine: "mongo_oplog".into(),
                reason: format!("unsupported oplog op '{other}'"),
            });
        }
    };
    let coordinate = doc
        .get("ts")
        .and_then(Value::as_str)
        .unwrap_or("oplog:0")
        .to_string();
    let doc_o = doc.get("o").and_then(Value::as_object).cloned();
    let doc_o2 = doc.get("o2").and_then(Value::as_object).cloned();
    let (before, after) = match operation {
        CdcOperation::Delete => (doc_o, None),
        CdcOperation::Update => (doc_o2, doc_o),
        CdcOperation::Insert | CdcOperation::Ddl => (None, doc_o),
    };
    Ok(CdcEvent {
        event_id: Uuid::new_v4().to_string(),
        stream_id: stream_id.to_string(),
        engine: CdcSourceEngine::MongoOplog,
        instance: instance.to_string(),
        branch: branch.to_string(),
        schema_name: schema_name.to_string(),
        table_name: table_name.to_string(),
        operation,
        coordinate,
        before,
        after,
        scrubbed_columns: Vec::new(),
        pii_scrubbed: false,
        captured_at: Utc::now(),
    })
}

/// Installs lightweight SQLite `AFTER INSERT / UPDATE / DELETE` CDC triggers onto `table_name`
/// inside a local branch SQLite database so offline/zero-Docker CDC works live without external servers.
///
/// # Errors
/// Returns [`CdcError::InvalidConfig`] if table/column identifiers are unsafe, or [`CdcError::Store`]
/// if SQLite trigger creation fails.
pub fn install_sqlite_cdc_triggers(
    db_path: &Path,
    table_name: &str,
    columns: &[String],
) -> CdcResult<()> {
    validate_ident(table_name, "table")?;
    if columns.is_empty() {
        return Err(CdcError::InvalidConfig(
            "at least one column is required to install SQLite CDC triggers".into(),
        ));
    }
    for col in columns {
        validate_ident(col, "column")?;
    }
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _bw_cdc_outbox (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            table_name TEXT NOT NULL,
            operation TEXT NOT NULL,
            before_json TEXT,
            after_json TEXT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
        );",
    )?;
    let new_obj = columns
        .iter()
        .map(|c| format!("'{c}', NEW.\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let old_obj = columns
        .iter()
        .map(|c| format!("'{c}', OLD.\"{c}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "CREATE TRIGGER IF NOT EXISTS _bw_cdc_{table_name}_ins AFTER INSERT ON \"{table_name}\"
         BEGIN
           INSERT INTO _bw_cdc_outbox (table_name, operation, before_json, after_json)
           VALUES ('{table_name}', 'INSERT', NULL, json_object({new_obj}));
         END;
         CREATE TRIGGER IF NOT EXISTS _bw_cdc_{table_name}_upd AFTER UPDATE ON \"{table_name}\"
         BEGIN
           INSERT INTO _bw_cdc_outbox (table_name, operation, before_json, after_json)
           VALUES ('{table_name}', 'UPDATE', json_object({old_obj}), json_object({new_obj}));
         END;
         CREATE TRIGGER IF NOT EXISTS _bw_cdc_{table_name}_del AFTER DELETE ON \"{table_name}\"
         BEGIN
           INSERT INTO _bw_cdc_outbox (table_name, operation, before_json, after_json)
           VALUES ('{table_name}', 'DELETE', json_object({old_obj}), NULL);
         END;"
    );
    conn.execute_batch(&sql)?;
    Ok(())
}

/// Polls uncommitted rows from `_bw_cdc_outbox` in a local SQLite database strictly after `last_seq`.
///
/// # Errors
/// Returns [`CdcError::Store`] or [`CdcError::Decode`] on database or JSON parse failure.
pub fn poll_sqlite_cdc_outbox(
    db_path: &Path,
    stream_id: &str,
    instance: &str,
    branch: &str,
    last_seq: i64,
    limit: usize,
) -> CdcResult<(Vec<CdcEvent>, i64)> {
    let conn = Connection::open(db_path)?;
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_bw_cdc_outbox'",
        [],
        |r| r.get(0),
    )?;
    if exists == 0 {
        return Ok((Vec::new(), last_seq));
    }
    let cap = i64::try_from(limit.clamp(1, 1000)).unwrap_or(100);
    let mut stmt = conn.prepare(
        "SELECT seq, table_name, operation, before_json, after_json
         FROM _bw_cdc_outbox
         WHERE seq > ?1
         ORDER BY seq ASC
         LIMIT ?2",
    )?;
    let rows = stmt.query_map(params![last_seq, cap], |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
            row.get::<_, Option<String>>(3)?,
            row.get::<_, Option<String>>(4)?,
        ))
    })?;
    let mut events = Vec::new();
    let mut max_seq = last_seq;
    for item in rows {
        let (seq, table_name, op_str, before_raw, after_raw) = item?;
        let operation = CdcOperation::parse_strict(&op_str).ok_or_else(|| CdcError::Decode {
            engine: "sqlite_wal".into(),
            reason: format!("unknown operation '{op_str}' in _bw_cdc_outbox"),
        })?;
        let before = parse_opt_object(before_raw.as_deref())?;
        let after = parse_opt_object(after_raw.as_deref())?;
        max_seq = max_seq.max(seq);
        events.push(CdcEvent {
            event_id: Uuid::new_v4().to_string(),
            stream_id: stream_id.to_string(),
            engine: CdcSourceEngine::SqliteWal,
            instance: instance.to_string(),
            branch: branch.to_string(),
            schema_name: "main".to_string(),
            table_name,
            operation,
            coordinate: format!("sqlite_seq:{seq}"),
            before,
            after,
            scrubbed_columns: Vec::new(),
            pii_scrubbed: false,
            captured_at: Utc::now(),
        });
    }
    Ok((events, max_seq))
}

fn parse_opt_object(raw: Option<&str>) -> CdcResult<Option<Map<String, Value>>> {
    match raw {
        None => Ok(None),
        Some(text) => {
            let val: Value = serde_json::from_str(text).map_err(|e| CdcError::Decode {
                engine: "sqlite_wal".into(),
                reason: format!("invalid JSON row payload: {e}"),
            })?;
            Ok(val.as_object().cloned())
        }
    }
}

fn validate_ident(name: &str, label: &str) -> CdcResult<()> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(CdcError::InvalidConfig(format!(
            "invalid {label} identifier '{name}'"
        )));
    }
    Ok(())
}
