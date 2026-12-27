// SPDX-License-Identifier: Apache-2.0

//! One-way rights-filtered projection sync (`MongoDB -> ClickHouse/DuckDB`).
//!
//! Projects MongoDB change-stream/oplog documents whose `classification == "public"`
//! and `rights_status == "active"` into ClickHouse (`ReplacingMergeTree` `is_deleted`
//! tombstone) or DuckDB (`INSERT OR REPLACE` / `DELETE`), scrubbing PII on the wire.

use crate::projections::firestore::{escape_sql_literal, sanitize_ident, scrub_json_strings};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Analytical sink target for MongoDB projections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MongoProjectionSink {
    ClickHouse,
    DuckDb,
}

/// Incoming MongoDB change-stream / oplog document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MongoDocChange {
    pub object_id: String,
    pub collection: String,
    pub operation: String, // "insert" | "update" | "replace" | "delete"
    pub document: Map<String, Value>,
}

/// Emitted analytical sink statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MongoProjectionResult {
    EmitSql { object_id: String, sql: String, is_tombstone: bool, dlp_redactions: usize },
    Skipped { object_id: String, reason: String },
}

/// Projects a MongoDB change event into ClickHouse or DuckDB SQL with rights filtering & DLP.
pub fn project_mongo_change(
    change: &MongoDocChange,
    target_table: &str,
    sink: MongoProjectionSink,
) -> MongoProjectionResult {
    let table = sanitize_ident(target_table);
    let oid = escape_sql_literal(&change.object_id);
    let coll = escape_sql_literal(&change.collection);

    let classification = change
        .document
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("private");
    let rights = change
        .document
        .get("rights_status")
        .and_then(Value::as_str)
        .unwrap_or("withdrawn");
    let is_tombstone = change.operation.eq_ignore_ascii_case("delete")
        || !rights.eq_ignore_ascii_case("active")
        || !classification.eq_ignore_ascii_case("public");

    if is_tombstone {
        let sql = match sink {
            MongoProjectionSink::ClickHouse => format!(
                "INSERT INTO {table} (object_id, collection, payload_json, is_deleted) VALUES ('{oid}', '{coll}', '{{}}', 1)"
            ),
            MongoProjectionSink::DuckDb => {
                format!("DELETE FROM {table} WHERE object_id = '{oid}'")
            }
        };
        return MongoProjectionResult::EmitSql {
            object_id: change.object_id.clone(),
            sql,
            is_tombstone: true,
            dlp_redactions: 0,
        };
    }

    let mut clean = Value::Object(change.document.clone());
    let dlp_redactions = scrub_json_strings(&mut clean);
    let payload = escape_sql_literal(&clean.to_string());

    let sql = match sink {
        MongoProjectionSink::ClickHouse => format!(
            "INSERT INTO {table} (object_id, collection, payload_json, is_deleted) VALUES ('{oid}', '{coll}', '{payload}', 0)"
        ),
        MongoProjectionSink::DuckDb => format!(
            "INSERT OR REPLACE INTO {table} (object_id, collection, payload_json) VALUES ('{oid}', '{coll}', '{payload}')"
        ),
    };

    MongoProjectionResult::EmitSql {
        object_id: change.object_id.clone(),
        sql,
        is_tombstone: false,
        dlp_redactions,
    }
}
