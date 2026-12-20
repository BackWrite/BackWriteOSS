// SPDX-License-Identifier: Apache-2.0

//! Deterministic HTTP Cassette / VCR Mocker (`harness_cassettes`) for offline/air-gapped
//! third-party API testing (Stripe, GitHub, Slack, LLM providers, etc.).

use crate::error::{HarnessError, HarnessResult};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::PathBuf;
use uuid::Uuid;

/// A single recorded HTTP request/response interaction inside a named cassette.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CassetteEntry {
    /// Unique entry ID (UUIDv4).
    pub id: String,
    /// Cassette suite name (e.g., `"stripe-checkout-v1"`).
    pub cassette: String,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: String,
    /// Full request URL (query included).
    pub url: String,
    /// SHA-256 hex digest of the request body.
    pub request_body_sha256: String,
    /// Recorded HTTP response status code.
    pub response_status: u16,
    /// Recorded HTTP response headers (sensitive headers redacted).
    pub response_headers: BTreeMap<String, String>,
    /// Recorded HTTP response body.
    pub response_body: String,
    /// UTC recording timestamp.
    pub recorded_at: DateTime<Utc>,
}

/// Durable SQLite HTTP cassette / VCR mocker store.
#[derive(Debug, Clone)]
pub struct CassetteStore {
    db_path: PathBuf,
}

/// Parameters required to record an HTTP interaction into a cassette.
#[derive(Debug, Clone)]
pub struct RecordCassetteInput<'a> {
    /// Cassette suite name.
    pub cassette: &'a str,
    /// HTTP method (`GET`, `POST`, etc.).
    pub method: &'a str,
    /// Full request URL.
    pub url: &'a str,
    /// Request body text used to compute the matching SHA-256 hash.
    pub request_body: &'a str,
    /// HTTP response status code.
    pub response_status: u16,
    /// HTTP response headers (sensitive headers will be redacted).
    pub response_headers: &'a BTreeMap<String, String>,
    /// HTTP response body text.
    pub response_body: &'a str,
}

impl CassetteStore {
    /// Initializes `harness_cassettes` inside `db_path`.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite failure.
    pub fn open(db_path: PathBuf) -> HarnessResult<Self> {
        let store = Self { db_path };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS harness_cassettes (
                id TEXT PRIMARY KEY,
                cassette TEXT NOT NULL,
                method TEXT NOT NULL,
                url TEXT NOT NULL,
                request_body_sha256 TEXT NOT NULL,
                response_status INTEGER NOT NULL,
                response_headers_json TEXT NOT NULL,
                response_body TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                UNIQUE(cassette, method, url, request_body_sha256)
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

    /// Records (or updates) an HTTP interaction in `cassette`, redacting sensitive response headers.
    ///
    /// # Errors
    /// Returns [`HarnessError::InvalidInput`] if cassette/url is empty, or [`HarnessError::Storage`].
    pub fn record(&self, input: RecordCassetteInput<'_>) -> HarnessResult<CassetteEntry> {
        if input.cassette.trim().is_empty() || input.url.trim().is_empty() {
            return Err(HarnessError::InvalidInput(
                "cassette name and URL are required".into(),
            ));
        }
        let body_hash = hex::encode(Sha256::digest(input.request_body.as_bytes()));
        let mut safe_headers = BTreeMap::new();
        for (k, v) in input.response_headers {
            let kl = k.to_ascii_lowercase();
            if kl == "set-cookie" || kl == "authorization" || kl.contains("token") {
                safe_headers.insert(k.clone(), "<redacted>".to_string());
            } else {
                safe_headers.insert(k.clone(), v.clone());
            }
        }
        let entry = CassetteEntry {
            id: Uuid::new_v4().to_string(),
            cassette: input.cassette.trim().to_string(),
            method: input.method.to_ascii_uppercase(),
            url: input.url.trim().to_string(),
            request_body_sha256: body_hash,
            response_status: input.response_status,
            response_headers: safe_headers,
            response_body: input.response_body.to_string(),
            recorded_at: Utc::now(),
        };
        let hdr_json = serde_json::to_string(&entry.response_headers)
            .map_err(|e| HarnessError::Storage(e.to_string()))?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO harness_cassettes
               (id, cassette, method, url, request_body_sha256, response_status, response_headers_json, response_body, recorded_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(cassette, method, url, request_body_sha256) DO UPDATE SET
               response_status = excluded.response_status,
               response_headers_json = excluded.response_headers_json,
               response_body = excluded.response_body,
               recorded_at = excluded.recorded_at",
            params![
                entry.id,
                entry.cassette,
                entry.method,
                entry.url,
                entry.request_body_sha256,
                i64::from(entry.response_status),
                hdr_json,
                entry.response_body,
                entry.recorded_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(entry)
    }

    /// Replays a matching recorded HTTP response deterministically by `(cassette, method, url, body_sha256)`.
    ///
    /// # Errors
    /// Returns [`HarnessError::NotFound`] if no cassette interaction matches.
    pub fn replay_match(
        &self,
        cassette: &str,
        method: &str,
        url: &str,
        request_body: &str,
    ) -> HarnessResult<CassetteEntry> {
        let body_hash = hex::encode(Sha256::digest(request_body.as_bytes()));
        let conn = self.conn()?;
        let row: Option<(String, i64, String, String, String)> = conn
            .query_row(
                "SELECT id, response_status, response_headers_json, response_body, recorded_at
                 FROM harness_cassettes
                 WHERE cassette = ?1 AND method = ?2 AND url = ?3 AND request_body_sha256 = ?4",
                params![
                    cassette.trim(),
                    method.to_ascii_uppercase(),
                    url.trim(),
                    body_hash
                ],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let (id, status_i, hdr_json, response_body, ts) = row.ok_or_else(|| {
            HarnessError::NotFound(format!("cassette match '{cassette}' {method} {url}"))
        })?;
        let response_headers: BTreeMap<String, String> =
            serde_json::from_str(&hdr_json).unwrap_or_default();
        let recorded_at = DateTime::parse_from_rfc3339(&ts)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|e| HarnessError::Storage(format!("corrupt cassette timestamp: {e}")))?;
        Ok(CassetteEntry {
            id,
            cassette: cassette.trim().to_string(),
            method: method.to_ascii_uppercase(),
            url: url.trim().to_string(),
            request_body_sha256: body_hash,
            response_status: u16::try_from(status_i).unwrap_or(200),
            response_headers,
            response_body,
            recorded_at,
        })
    }

    /// Lists recorded cassette interactions (optionally filtered by cassette name).
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on query failure.
    pub fn list(&self, cassette: Option<&str>) -> HarnessResult<Vec<CassetteEntry>> {
        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, cassette, method, url, request_body_sha256, response_status,
                    response_headers_json, response_body, recorded_at
             FROM harness_cassettes
             WHERE (?1 IS NULL OR cassette = ?1)
             ORDER BY recorded_at DESC
             LIMIT 200",
        )?;
        let rows = stmt.query_map(params![cassette], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, cas, method, url, hash, status_i, hdr_json, body, ts) = item?;
            let response_headers: BTreeMap<String, String> =
                serde_json::from_str(&hdr_json).unwrap_or_default();
            let recorded_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| HarnessError::Storage(format!("corrupt cassette timestamp: {e}")))?;
            out.push(CassetteEntry {
                id,
                cassette: cas,
                method,
                url,
                request_body_sha256: hash,
                response_status: u16::try_from(status_i).unwrap_or(200),
                response_headers,
                response_body: body,
                recorded_at,
            });
        }
        Ok(out)
    }
}
