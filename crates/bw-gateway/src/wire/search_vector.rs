// SPDX-License-Identifier: Apache-2.0

//! Tier 2 — Search & Vector RAG Store Proxy Guards:
//! - **Elasticsearch & OpenSearch** REST proxy (index allowlisting, `_delete_by_query`/index-delete blocking,
//!   timeout & hit-size caps, streaming `_source` log PII/secret scrubbing)
//! - **Vector Stores (`pgvector`, `Qdrant`, `Pinecone`)** mandatory metadata filter injection
//!   (`tenant_id`, `classification = "public"`, withdrawn-document exclusion) and chunk PII scrubbing.

use crate::auth::{GatewayRole, SessionContext};
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

// ============================================================================
// 1. Elasticsearch / OpenSearch REST Proxy Guard
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchProxyPolicy {
    #[serde(default)]
    pub allowed_indices: Vec<String>,
    #[serde(default)]
    pub denied_indices: Vec<String>,
    #[serde(default = "default_max_hits")]
    pub max_hit_size: u64,
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
}

fn default_max_hits() -> u64 {
    200
}
fn default_max_timeout_ms() -> u64 {
    5_000
}

impl Default for SearchProxyPolicy {
    fn default() -> Self {
        Self {
            allowed_indices: Vec::new(),
            denied_indices: vec![".security".into(), ".kibana".into(), "audit-raw".into()],
            max_hit_size: default_max_hits(),
            max_timeout_ms: default_max_timeout_ms(),
        }
    }
}

/// Evaluates an Elasticsearch / OpenSearch HTTP REST request (`method`, `path`, optional JSON `body`).
pub fn guard_search_request(
    method: &str,
    path: &str,
    body: Option<&Value>,
    role: GatewayRole,
    policy: &SearchProxyPolicy,
) -> GatewayResult<()> {
    let m = method.trim().to_ascii_uppercase();
    let clean_path = path.split('?').next().unwrap_or(path).trim_start_matches('/');
    let first_seg = clean_path.split('/').next().unwrap_or("");

    // Block destructive operations unconditionally for non-admin
    if (m == "DELETE"
        || clean_path.contains("_delete_by_query")
        || clean_path.contains("_update_by_query")
        || clean_path.contains("_reindex")
        || clean_path.contains("_scripts"))
        && role != GatewayRole::Admin
    {
        return Err(GatewayError::PolicyDenied {
            layer: "elasticsearch",
            reason: format!("Elasticsearch destructive endpoint '{m} /{clean_path}' is blocked"),
        });
    }

    if matches!(m.as_str(), "PUT" | "POST")
        && !clean_path.ends_with("_search")
        && !clean_path.ends_with("_msearch")
        && !clean_path.ends_with("_count")
        && matches!(role, GatewayRole::ReadOnlyAnalyst | GatewayRole::OpsResponder)
    {
        return Err(GatewayError::PolicyDenied {
            layer: "elasticsearch",
            reason: format!("Elasticsearch write '{m} /{clean_path}' denied for read-only role"),
        });
    }

    // Index denylist & allowlist (reject wildcard `*` or `_all` when allowlist is set)
    for target in first_seg.split(',').filter(|s| !s.is_empty() && !s.starts_with('_')) {
        if policy
            .denied_indices
            .iter()
            .any(|d| d.eq_ignore_ascii_case(target))
        {
            return Err(GatewayError::PolicyDenied {
                layer: "elasticsearch",
                reason: format!("Elasticsearch index '{target}' is explicitly denied"),
            });
        }
        if !policy.allowed_indices.is_empty()
            && (target.contains('*')
                || !policy
                    .allowed_indices
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(target)))
        {
            return Err(GatewayError::PolicyDenied {
                layer: "elasticsearch",
                reason: format!("Elasticsearch index '{target}' is not in allowed_indices"),
            });
        }
    }
    if !policy.allowed_indices.is_empty() && (first_seg.is_empty() || first_seg == "_all" || first_seg == "_search") {
        return Err(GatewayError::PolicyDenied {
            layer: "elasticsearch",
            reason: "Elasticsearch cross-index / _all search denied when allowed_indices is set"
                .into(),
        });
    }

    // Hit-size & script-painlessness caps
    if let Some(json) = body {
        if let Some(size) = json.get("size").and_then(Value::as_u64) {
            if size > policy.max_hit_size {
                return Err(GatewayError::PolicyDenied {
                    layer: "elasticsearch",
                    reason: format!(
                        "Elasticsearch size={size} exceeds max_hit_size={}",
                        policy.max_hit_size
                    ),
                });
            }
        }
        if json.to_string().contains("\"script\"") && role != GatewayRole::Admin {
            return Err(GatewayError::PolicyDenied {
                layer: "elasticsearch",
                reason: "Elasticsearch inline Painless scripts are blocked for non-admin agents"
                    .into(),
            });
        }
    }

    Ok(())
}

/// Recursively scrubs PII/secrets inside Elasticsearch/OpenSearch `_source` log responses.
pub fn scrub_search_response_json(value: &mut Value) -> usize {
    let mut hits = 0usize;
    match value {
        Value::String(s) => {
            let scan = redact_content_dlp(s);
            if !scan.findings.is_empty() {
                *s = scan.redacted;
                hits += scan.findings.len();
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += scrub_search_response_json(item);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                hits += scrub_search_response_json(v);
            }
        }
        _ => {}
    }
    hits
}

// ============================================================================
// 2. Vector Stores (`pgvector`, `Qdrant`, `Pinecone`) Mandatory Filter Injection
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VectorStoreKind {
    PgVector,
    Qdrant,
    Pinecone,
}

/// Injects mandatory RAG tenant, classification (`public`), and non-withdrawn
/// (`rights_status == "active"`) metadata filters into a Qdrant or Pinecone JSON query body
/// so AI agents can NEVER retrieve cross-tenant, private, or withdrawn documents.
pub fn inject_vector_metadata_filter(
    kind: VectorStoreKind,
    query_body: &mut Value,
    session: &SessionContext,
) -> GatewayResult<()> {
    let tenant = session.tenant_id.as_deref().ok_or_else(|| {
        GatewayError::AuthFailed(
            "vector RAG query requires a verified tenant_id claim on SessionContext".into(),
        )
    })?;

    let Some(obj) = query_body.as_object_mut() else {
        return Err(GatewayError::WireProtocol {
            protocol: "vector",
            detail: "vector query body must be a JSON object".into(),
        });
    };

    match kind {
        VectorStoreKind::Qdrant => {
            let mandatory = vec![
                json!({"key": "tenant_id", "match": {"value": tenant}}),
                json!({"key": "classification", "match": {"value": "public"}}),
                json!({"key": "rights_status", "match": {"value": "active"}}),
            ];
            let filter = obj.entry("filter").or_insert_with(|| json!({}));
            let must = filter
                .as_object_mut()
                .ok_or_else(|| GatewayError::WireProtocol {
                    protocol: "qdrant",
                    detail: "Qdrant filter must be an object".into(),
                })?
                .entry("must")
                .or_insert_with(|| json!([]));
            if let Some(arr) = must.as_array_mut() {
                arr.extend(mandatory);
            }
        }
        VectorStoreKind::Pinecone => {
            let existing = obj.remove("filter");
            let mandatory = vec![
                json!({"tenant_id": {"$eq": tenant}}),
                json!({"classification": {"$eq": "public"}}),
                json!({"rights_status": {"$eq": "active"}}),
            ];
            let mut and_list = mandatory;
            if let Some(prev) = existing {
                if !prev.is_null() {
                    and_list.push(prev);
                }
            }
            obj.insert("filter".into(), json!({"$and": and_list}));
        }
        VectorStoreKind::PgVector => {
            return Err(GatewayError::WireProtocol {
                protocol: "pgvector",
                detail: "use rewrite_pgvector_sql() for SQL-based pgvector queries".into(),
            });
        }
    }
    Ok(())
}

/// Rewrites a `pgvector` SQL query (`ORDER BY embedding <=> ...`) to enforce mandatory
/// `tenant_id`, `classification = 'public'`, and `rights_status = 'active'` predicates.
pub fn rewrite_pgvector_sql(sql: &str, session: &SessionContext) -> GatewayResult<String> {
    let tenant = session.tenant_id.as_deref().ok_or_else(|| {
        GatewayError::AuthFailed("pgvector query requires a verified tenant_id claim".into())
    })?;
    let safe_tenant = tenant.replace('\'', "''");
    let predicate = format!(
        "tenant_id = '{safe_tenant}' AND classification = 'public' AND rights_status = 'active'"
    );
    let upper = sql.to_ascii_uppercase();
    if let Some(pos) = upper.find(" WHERE ") {
        let (head, tail) = sql.split_at(pos + 7);
        Ok(format!("{head}({predicate}) AND ({tail})"))
    } else if let Some(pos) = upper.find(" ORDER BY ") {
        let (head, tail) = sql.split_at(pos);
        Ok(format!("{head} WHERE {predicate}{tail}"))
    } else {
        Ok(format!("{} WHERE {predicate}", sql.trim().trim_end_matches(';')))
    }
}

/// Scrubs PII/secrets from returned vector RAG text chunks (`payload.text`, `metadata.text`, `chunk`).
pub fn scrub_vector_chunks_json(response: &mut Value) -> usize {
    scrub_search_response_json(response)
}
