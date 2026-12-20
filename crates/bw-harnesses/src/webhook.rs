// SPDX-License-Identifier: Apache-2.0

//! Outbound Webhook Sink & Replay harness (`harness_webhooks`).
//!
//! Captures outbound webhooks fired by DB triggers, CDC pipelines, or branch tests,
//! and replays captured payloads safely to loopback targets (`127.0.0.1` / `localhost`).

use crate::error::{HarnessError, HarnessResult};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;
use url::Url;
use uuid::Uuid;

/// Captured outbound HTTP webhook event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedWebhook {
    /// Unique webhook capture ID (UUIDv4).
    pub id: String,
    /// Target branch name.
    pub branch: String,
    /// HTTP method (`POST`, `PUT`, etc.).
    pub method: String,
    /// Logical destination path or topic (e.g., `"/stripe/events"`).
    pub path: String,
    /// Captured HTTP headers (sensitive auth values redacted).
    pub headers: BTreeMap<String, String>,
    /// Raw JSON or text payload.
    pub body: String,
    /// UTC capture timestamp.
    pub received_at: DateTime<Utc>,
}

/// Result of replaying a captured webhook against a local target endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookReplayResult {
    /// Replayed webhook ID.
    pub webhook_id: String,
    /// Target loopback URL replayed to.
    pub target_url: String,
    /// HTTP status code returned by the target.
    pub status_code: u16,
    /// Truncated response body preview.
    pub response_preview: String,
}

/// SQLite-backed webhook sink & replay store.
#[derive(Debug, Clone)]
pub struct WebhookSink {
    db_path: PathBuf,
}

impl WebhookSink {
    /// Initializes `harness_webhooks` inside `db_path`.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite failure.
    pub fn open(db_path: PathBuf) -> HarnessResult<Self> {
        let store = Self { db_path };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS harness_webhooks (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                branch TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                headers_json TEXT NOT NULL,
                body TEXT NOT NULL,
                received_at TEXT NOT NULL
            );",
        )?;
        Ok(store)
    }

    fn conn(&self) -> HarnessResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(conn)
    }

    /// Records an outbound webhook event, redacting authorization/cookie headers.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on persistence failure.
    pub fn capture(
        &self,
        branch: &str,
        method: &str,
        path: &str,
        headers: &BTreeMap<String, String>,
        body: &str,
    ) -> HarnessResult<CapturedWebhook> {
        let mut safe_headers = BTreeMap::new();
        for (k, v) in headers {
            let kl = k.to_ascii_lowercase();
            if kl == "authorization" || kl == "cookie" || kl.contains("secret") {
                safe_headers.insert(k.clone(), "<redacted>".to_string());
            } else {
                safe_headers.insert(k.clone(), v.clone());
            }
        }
        let item = CapturedWebhook {
            id: Uuid::new_v4().to_string(),
            branch: if branch.trim().is_empty() {
                "default".to_string()
            } else {
                branch.to_string()
            },
            method: method.to_ascii_uppercase(),
            path: path.to_string(),
            headers: safe_headers,
            body: body.to_string(),
            received_at: Utc::now(),
        };
        let headers_json = serde_json::to_string(&item.headers)
            .map_err(|e| HarnessError::Storage(format!("serialize headers: {e}")))?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO harness_webhooks (id, branch, method, path, headers_json, body, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                item.id,
                item.branch,
                item.method,
                item.path,
                headers_json,
                item.body,
                item.received_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(item)
    }

    /// Fetches a captured webhook by ID.
    ///
    /// # Errors
    /// Returns [`HarnessError::NotFound`] if missing.
    pub fn get(&self, id: &str) -> HarnessResult<CapturedWebhook> {
        let conn = self.conn()?;
        let row: Option<(String, String, String, String, String, String)> = conn
            .query_row(
                "SELECT branch, method, path, headers_json, body, received_at
                 FROM harness_webhooks WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        let (branch, method, path, headers_json, body, ts) =
            row.ok_or_else(|| HarnessError::NotFound(format!("webhook '{id}'")))?;
        let headers: BTreeMap<String, String> =
            serde_json::from_str(&headers_json).unwrap_or_default();
        let received_at = DateTime::parse_from_rfc3339(&ts)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| HarnessError::Storage(format!("corrupt webhook timestamp: {e}")))?;
        Ok(CapturedWebhook {
            id: id.to_string(),
            branch,
            method,
            path,
            headers,
            body,
            received_at,
        })
    }

    /// Lists captured webhooks (newest first), optionally filtered by branch.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on query failure.
    pub fn list(&self, branch: Option<&str>, limit: usize) -> HarnessResult<Vec<CapturedWebhook>> {
        let conn = self.conn()?;
        let cap = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let mut stmt = conn.prepare(
            "SELECT id, branch, method, path, headers_json, body, received_at
             FROM harness_webhooks
             WHERE (?1 IS NULL OR branch = ?1)
             ORDER BY seq DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![branch, cap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, br, method, path, headers_json, body, ts) = item?;
            let headers: BTreeMap<String, String> =
                serde_json::from_str(&headers_json).unwrap_or_default();
            let received_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| HarnessError::Storage(format!("corrupt webhook timestamp: {e}")))?;
            out.push(CapturedWebhook {
                id,
                branch: br,
                method,
                path,
                headers,
                body,
                received_at,
            });
        }
        Ok(out)
    }

    /// Deletes captured webhooks (optionally scoped to `branch`).
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite error.
    pub fn clear(&self, branch: Option<&str>) -> HarnessResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = if let Some(br) = branch {
            tx.execute(
                "DELETE FROM harness_webhooks WHERE branch = ?1",
                params![br],
            )?
        } else {
            tx.execute("DELETE FROM harness_webhooks", [])?
        };
        tx.commit()?;
        Ok(n)
    }

    /// Replays a captured webhook to a **loopback-only** `target_url` (SSRF-safe).
    ///
    /// # Errors
    /// Returns [`HarnessError::InvalidInput`] for non-loopback targets, [`HarnessError::NotFound`]
    /// if the webhook ID does not exist, or [`HarnessError::Transport`] on HTTP failure.
    pub async fn replay(&self, id: &str, target_url: &str) -> HarnessResult<WebhookReplayResult> {
        let parsed = Url::parse(target_url)
            .map_err(|e| HarnessError::InvalidInput(format!("invalid replay URL: {e}")))?;
        let is_loopback = parsed.host_str().is_some_and(|h| {
            h == "localhost"
                || h.parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if !is_loopback || (parsed.scheme() != "http" && parsed.scheme() != "https") {
            return Err(HarnessError::InvalidInput(
                "webhook replay is restricted to loopback HTTP/HTTPS endpoints (SSRF guard)".into(),
            ));
        }
        let webhook = self.get(id)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| HarnessError::Transport(e.to_string()))?;
        let method =
            reqwest::Method::from_bytes(webhook.method.as_bytes()).unwrap_or(reqwest::Method::POST);
        let mut req = client.request(method, parsed.as_str()).body(webhook.body);
        for (k, v) in &webhook.headers {
            if v != "<redacted>" {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| HarnessError::Transport(format!("webhook replay HTTP failed: {e}")))?;
        let status_code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        let preview: String = text.chars().take(512).collect();
        Ok(WebhookReplayResult {
            webhook_id: id.to_string(),
            target_url: parsed.to_string(),
            status_code,
            response_preview: preview,
        })
    }
}
