// SPDX-License-Identifier: Apache-2.0

//! One-way rights-filtered public-data projection sync (`Firestore -> Postgres/DuckDB`).
//!
//! Only documents with `classification == "public"` and `rights_status == "active"`
//! are projected into target SQL tables; PII is scrubbed via `bw_gateway::dlp`;
//! deletions or rights/consent withdrawals emit deterministic `DELETE` tombstones.

use bw_gateway::dlp::redact_content_dlp;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Target analytical/relational sink dialect for Firestore projection sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProjectionSink {
    Postgres,
    DuckDb,
}

/// Incoming Firestore document change event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirestoreDocChange {
    pub doc_id: String,
    pub collection: String,
    pub deleted: bool,
    pub fields: Map<String, Value>,
}

/// Resulting projection action emitted to the sink.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProjectionAction {
    UpsertSql { doc_id: String, sql: String, dlp_redactions: usize },
    DeleteTombstoneSql { doc_id: String, sql: String, reason: String },
    SkippedNonPublic { doc_id: String, reason: String },
}

/// Evaluates a Firestore document change against rights/classification gates,
/// scrubs all string fields via `bw_gateway::dlp`, and emits target SQL.
pub fn project_firestore_change(
    change: &FirestoreDocChange,
    target_table: &str,
    sink: ProjectionSink,
) -> ProjectionAction {
    let safe_table = sanitize_ident(target_table);
    let safe_id = escape_sql_literal(&change.doc_id);

    if change.deleted {
        return ProjectionAction::DeleteTombstoneSql {
            doc_id: change.doc_id.clone(),
            sql: format!("DELETE FROM {safe_table} WHERE doc_id = '{safe_id}'"),
            reason: "source document deleted".into(),
        };
    }

    let classification = change
        .fields
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("private");
    let rights_status = change
        .fields
        .get("rights_status")
        .and_then(Value::as_str)
        .unwrap_or("withdrawn");

    // Any non-public classification OR non-active rights_status emits an idempotent
    // DELETE tombstone so previously synced public docs are ALWAYS purged on downgrade/withdrawal.
    if !rights_status.eq_ignore_ascii_case("active")
        || !classification.eq_ignore_ascii_case("public")
    {
        return ProjectionAction::DeleteTombstoneSql {
            doc_id: change.doc_id.clone(),
            sql: format!("DELETE FROM {safe_table} WHERE doc_id = '{safe_id}'"),
            reason: format!(
                "classification='{classification}', rights_status='{rights_status}' propagated as idempotent tombstone"
            ),
        };
    }

    let mut clean_fields = Value::Object(change.fields.clone());
    let dlp_redactions = scrub_json_strings(&mut clean_fields);
    let payload_lit = escape_sql_literal(&clean_fields.to_string());

    let sql = match sink {
        ProjectionSink::Postgres => format!(
            "INSERT INTO {safe_table} (doc_id, collection, payload_json) VALUES ('{safe_id}', '{}', '{payload_lit}'::jsonb) ON CONFLICT (doc_id) DO UPDATE SET payload_json = EXCLUDED.payload_json",
            escape_sql_literal(&change.collection)
        ),
        ProjectionSink::DuckDb => format!(
            "INSERT OR REPLACE INTO {safe_table} (doc_id, collection, payload_json) VALUES ('{safe_id}', '{}', '{payload_lit}')",
            escape_sql_literal(&change.collection)
        ),
    };

    ProjectionAction::UpsertSql {
        doc_id: change.doc_id.clone(),
        sql,
        dlp_redactions,
    }
}

/// Wraps a batch of projection actions into a single atomic `BEGIN; ...; COMMIT;` SQL
/// transaction so no partial write ever leaves stale or withdrawn rows visible between batches.
pub fn render_atomic_projection_batch(actions: &[ProjectionAction]) -> Option<String> {
    let mut stmts = Vec::new();
    for act in actions {
        match act {
            ProjectionAction::UpsertSql { sql, .. }
            | ProjectionAction::DeleteTombstoneSql { sql, .. } => stmts.push(sql.as_str()),
            ProjectionAction::SkippedNonPublic { .. } => {}
        }
    }
    if stmts.is_empty() {
        return None;
    }
    Some(format!("BEGIN; {}; COMMIT;", stmts.join("; ")))
}

pub(crate) fn scrub_json_strings(val: &mut Value) -> usize {
    let mut hits = 0usize;
    match val {
        Value::String(s) => {
            let scan = redact_content_dlp(s);
            if !scan.findings.is_empty() {
                *s = scan.redacted;
                hits += scan.findings.len();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += scrub_json_strings(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                hits += scrub_json_strings(v);
            }
        }
        _ => {}
    }
    hits
}

pub(crate) fn sanitize_ident(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
        .collect();
    if cleaned.is_empty() {
        "projected_docs".to_string()
    } else {
        cleaned
    }
}

pub(crate) fn escape_sql_literal(raw: &str) -> String {
    raw.replace('\'', "''")
}
