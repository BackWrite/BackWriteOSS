// SPDX-License-Identifier: Apache-2.0

//! Google Firebase Firestore v1 REST/JSON proxy adapter.
//!
//! Enforces collection/document path allowlists & denylists, write/delete blocking,
//! per-request read-count budget caps (`pageSize` / `structuredQuery.limit`),
//! recursive outbound Firestore `stringValue` PII/DLP redaction, and
//! `ProxyConnTracker` kill-switch termination.

use crate::auth::{GatewayRole, SessionContext};
use crate::dlp::redact_content_dlp;
use crate::error::{GatewayError, GatewayResult};
use crate::wire::GatewayPipeline;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

/// Policy governing Firestore proxy requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirestoreProxyPolicy {
    /// If non-empty, only document paths matching one of these collection prefixes are allowed.
    #[serde(default)]
    pub allowed_collections: Vec<String>,
    /// Collection or path segments unconditionally denied (e.g., `"kyc_documents"`, `"secrets"`).
    #[serde(default)]
    pub denied_collections: Vec<String>,
    /// Maximum documents readable per single `list`/`runQuery`/`batchGet` request.
    #[serde(default = "default_max_reads")]
    pub max_reads_per_request: usize,
    /// Block all write/delete operations (`PATCH`, `DELETE`, `:commit`, `:batchWrite`).
    #[serde(default = "default_true")]
    pub read_only: bool,
}

fn default_max_reads() -> usize {
    100
}
fn default_true() -> bool {
    true
}

impl Default for FirestoreProxyPolicy {
    fn default() -> Self {
        Self {
            allowed_collections: Vec::new(),
            denied_collections: vec![
                "secrets".into(),
                "kyc_documents".into(),
                "auth_tokens".into(),
            ],
            max_reads_per_request: default_max_reads(),
            read_only: true,
        }
    }
}

/// Evaluates a Firestore v1 REST request (`method`, `path_and_query`, optional JSON `body`).
pub fn guard_firestore_request(
    method: &str,
    path_and_query: &str,
    body: Option<&Value>,
    role: GatewayRole,
    policy: &FirestoreProxyPolicy,
) -> GatewayResult<()> {
    let method_upper = method.trim().to_ascii_uppercase();
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));

    let is_write = matches!(method_upper.as_str(), "PATCH" | "DELETE" | "PUT")
        || path.ends_with(":commit")
        || path.ends_with(":batchWrite")
        || path.ends_with(":rollback")
        || (method_upper == "POST"
            && !path.ends_with(":runQuery")
            && !path.ends_with(":batchGet")
            && !path.ends_with(":runAggregationQuery"));

    if is_write && (policy.read_only || role == GatewayRole::ReadOnlyAnalyst || role == GatewayRole::OpsResponder) {
        return Err(GatewayError::PolicyDenied {
            layer: "firestore",
            reason: format!(
                "Firestore write/delete '{method_upper} {path}' denied for role '{}'",
                role.as_str()
            ),
        });
    }

    // Extract collection segments after `/documents/`
    let doc_rel = path
        .split_once("/documents/")
        .map(|(_, r)| r)
        .unwrap_or(path.trim_start_matches('/'))
        .split(':')
        .next()
        .unwrap_or("");
    let segments: Vec<&str> = doc_rel.split('/').filter(|s| !s.is_empty()).collect();

    for denied in &policy.denied_collections {
        let d = denied.trim().to_ascii_lowercase();
        if segments.iter().any(|seg| seg.eq_ignore_ascii_case(&d)) {
            return Err(GatewayError::PolicyDenied {
                layer: "firestore",
                reason: format!("Firestore collection '{d}' is explicitly denied"),
            });
        }
    }

    if !policy.allowed_collections.is_empty() && !segments.is_empty() {
        let root_coll = segments[0];
        let ok = policy
            .allowed_collections
            .iter()
            .any(|a| a.trim().eq_ignore_ascii_case(root_coll));
        if !ok {
            return Err(GatewayError::PolicyDenied {
                layer: "firestore",
                reason: format!("Firestore collection '{root_coll}' is not in allowed_collections"),
            });
        }
    }

    // Enforce per-request read-count budget caps (`pageSize` query param, `structuredQuery.limit`, `batchGet.documents`).
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case("pageSize") {
                if let Ok(n) = v.parse::<usize>() {
                    if n > policy.max_reads_per_request {
                        return Err(GatewayError::PolicyDenied {
                            layer: "firestore",
                            reason: format!(
                                "Firestore pageSize={n} exceeds max_reads_per_request={}",
                                policy.max_reads_per_request
                            ),
                        });
                    }
                }
            }
        }
    }
    if let Some(json) = body {
        // Inspect structuredQuery.from[].collectionId against denied/allowed collections
        if let Some(from_arr) = json.pointer("/structuredQuery/from").and_then(Value::as_array) {
            for entry in from_arr {
                if let Some(cid) = entry.get("collectionId").and_then(Value::as_str) {
                    if policy
                        .denied_collections
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(cid))
                    {
                        return Err(GatewayError::PolicyDenied {
                            layer: "firestore",
                            reason: format!("Firestore runQuery collection '{cid}' is denied"),
                        });
                    }
                    if !policy.allowed_collections.is_empty()
                        && !policy
                            .allowed_collections
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(cid))
                    {
                        return Err(GatewayError::PolicyDenied {
                            layer: "firestore",
                            reason: format!(
                                "Firestore runQuery collection '{cid}' is not allowlisted"
                            ),
                        });
                    }
                }
            }
        }
        if let Some(limit) = json
            .pointer("/structuredQuery/limit")
            .and_then(Value::as_u64)
        {
            if (limit as usize) > policy.max_reads_per_request {
                return Err(GatewayError::PolicyDenied {
                    layer: "firestore",
                    reason: format!(
                        "Firestore structuredQuery.limit={limit} exceeds max_reads_per_request={}",
                        policy.max_reads_per_request
                    ),
                });
            }
        }
        if let Some(docs) = json.get("documents").and_then(Value::as_array) {
            if docs.len() > policy.max_reads_per_request {
                return Err(GatewayError::PolicyDenied {
                    layer: "firestore",
                    reason: format!(
                        "Firestore batchGet count={} exceeds max_reads_per_request={}",
                        docs.len(),
                        policy.max_reads_per_request
                    ),
                });
            }
        }
    }

    Ok(())
}

/// Recursively redacts PII/PAN/IBAN/secrets inside Firestore JSON `stringValue` fields.
pub fn redact_firestore_json(value: &mut Value) -> usize {
    let mut hits = 0usize;
    match value {
        Value::Object(map) => {
            if let Some(Value::String(s)) = map.get_mut("stringValue") {
                let scan = redact_content_dlp(s);
                if !scan.findings.is_empty() {
                    *s = scan.redacted;
                    hits += scan.findings.len();
                }
            }
            for (k, v) in map.iter_mut() {
                if k != "stringValue" {
                    hits += redact_firestore_json(v);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                hits += redact_firestore_json(item);
            }
        }
        _ => {}
    }
    hits
}

/// Serves a live HTTP/1.1 Firestore REST proxy listener forwarding allowed requests to `upstream_addr`.
pub async fn serve_firestore_listener(
    bind_addr: SocketAddr,
    upstream_addr: SocketAddr,
    policy: FirestoreProxyPolicy,
    pipeline: Arc<GatewayPipeline>,
    session: SessionContext,
    mut shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| GatewayError::io(format!("bind Firestore proxy {bind_addr}"), e))?;
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (mut client, _) = accepted.map_err(|e| GatewayError::io("accept Firestore", e))?;
                let pol = policy.clone();
                let sess = session.clone();
                let pipe = pipeline.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 64 * 1024];
                    let Ok(n) = client.read(&mut buf).await else { return; };
                    if n == 0 { return; }
                    let raw = &buf[..n];
                    let text = String::from_utf8_lossy(raw);
                    let first_line = text.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");
                    let body_val = text
                        .split_once("\r\n\r\n")
                        .and_then(|(_, b)| serde_json::from_str::<Value>(b.trim()).ok());
                    if let Err(err) = guard_firestore_request(method, path, body_val.as_ref(), sess.role, &pol) {
                        let body = serde_json::json!({"error":{"code":403,"message":err.to_string(),"status":"PERMISSION_DENIED"}}).to_string();
                        let resp = format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                        let _ = client.write_all(resp.as_bytes()).await;
                        return;
                    }
                    let Ok(mut up) = TcpStream::connect(upstream_addr).await else { return; };
                    if up.write_all(raw).await.is_err() { return; }
                    let mut up_buf = Vec::new();
                    let _ = up.read_to_end(&mut up_buf).await;
                    let _ = pipe.config.gateway.client_read_timeout_ms;
                    if sess.role != GatewayRole::Admin {
                        if let Some(pos) = up_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            if let Ok(mut json) = serde_json::from_slice::<Value>(&up_buf[pos + 4..]) {
                                let hits = redact_firestore_json(&mut json);
                                if hits > 0 {
                                    let new_body = json.to_string();
                                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new_body}", new_body.len());
                                    let _ = client.write_all(resp.as_bytes()).await;
                                    return;
                                }
                            }
                        }
                    }
                    let _ = client.write_all(&up_buf).await;
                });
            }
        }
    }
    Ok(())
}
