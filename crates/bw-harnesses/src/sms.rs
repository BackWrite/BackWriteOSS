// SPDX-License-Identifier: Apache-2.0

//! SMS & OTP Catcher harness (Twilio / WhatsApp / generic SMS stub) with automatic
//! 4–8 digit OTP extraction so AI agents can test phone/2FA verification flows offline.

use crate::error::{HarnessError, HarnessResult};
use chrono::{DateTime, Utc};
use regex::Regex;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::OnceLock;
use uuid::Uuid;

/// Captured SMS / WhatsApp message with optional extracted OTP code.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedSms {
    /// Unique message ID (UUIDv4).
    pub id: String,
    /// Target branch name.
    pub branch: String,
    /// Channel (`"sms"` or `"whatsapp"`).
    pub channel: String,
    /// Destination phone number.
    pub to_number: String,
    /// Sender ID / number.
    pub from_number: String,
    /// Message text.
    pub body: String,
    /// Automatically extracted 4–8 digit OTP code, if present.
    pub extracted_otp: Option<String>,
    /// UTC capture timestamp.
    pub received_at: DateTime<Utc>,
}

/// Durable SQLite SMS/OTP catcher store.
#[derive(Debug, Clone)]
pub struct SmsCatcher {
    db_path: PathBuf,
}

impl SmsCatcher {
    /// Initializes `harness_sms` inside `db_path`.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite error.
    pub fn open(db_path: PathBuf) -> HarnessResult<Self> {
        let store = Self { db_path };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS harness_sms (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                branch TEXT NOT NULL,
                channel TEXT NOT NULL,
                to_number TEXT NOT NULL,
                from_number TEXT NOT NULL,
                body TEXT NOT NULL,
                extracted_otp TEXT,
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

    /// Captures an outbound SMS/WhatsApp message and automatically extracts any 4–8 digit OTP code.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on database failure.
    pub fn capture(
        &self,
        branch: &str,
        channel: &str,
        to_number: &str,
        from_number: &str,
        body: &str,
    ) -> HarnessResult<CapturedSms> {
        let extracted_otp = extract_otp_code(body);
        let msg = CapturedSms {
            id: Uuid::new_v4().to_string(),
            branch: if branch.trim().is_empty() {
                "default".into()
            } else {
                branch.to_string()
            },
            channel: if channel.trim().is_empty() {
                "sms".into()
            } else {
                channel.to_ascii_lowercase()
            },
            to_number: to_number.to_string(),
            from_number: from_number.to_string(),
            body: body.to_string(),
            extracted_otp,
            received_at: Utc::now(),
        };
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO harness_sms
               (id, branch, channel, to_number, from_number, body, extracted_otp, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                msg.id,
                msg.branch,
                msg.channel,
                msg.to_number,
                msg.from_number,
                msg.body,
                msg.extracted_otp,
                msg.received_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(msg)
    }

    /// Lists captured SMS messages (newest first), optionally filtered by branch or recipient phone.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on query failure.
    pub fn list(
        &self,
        branch: Option<&str>,
        to_number: Option<&str>,
        limit: usize,
    ) -> HarnessResult<Vec<CapturedSms>> {
        let conn = self.conn()?;
        let cap = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let mut stmt = conn.prepare(
            "SELECT id, branch, channel, to_number, from_number, body, extracted_otp, received_at
             FROM harness_sms
             WHERE (?1 IS NULL OR branch = ?1)
               AND (?2 IS NULL OR to_number = ?2)
             ORDER BY seq DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![branch, to_number, cap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, String>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for item in rows {
            let (id, br, channel, to_number, from_number, body, extracted_otp, ts) = item?;
            let received_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| HarnessError::Storage(format!("corrupt sms timestamp: {e}")))?;
            out.push(CapturedSms {
                id,
                branch: br,
                channel,
                to_number,
                from_number,
                body,
                extracted_otp,
                received_at,
            });
        }
        Ok(out)
    }

    /// Clears captured SMS messages.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite failure.
    pub fn clear(&self, branch: Option<&str>) -> HarnessResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = if let Some(br) = branch {
            tx.execute("DELETE FROM harness_sms WHERE branch = ?1", params![br])?
        } else {
            tx.execute("DELETE FROM harness_sms", [])?
        };
        tx.commit()?;
        Ok(n)
    }
}

/// Extracts the first standalone 4–8 digit verification OTP code from a message body.
pub fn extract_otp_code(body: &str) -> Option<String> {
    static OTP_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = OTP_RE.get_or_init(|| Regex::new(r"\b(\d{4,8})\b").ok());
    re.as_ref()
        .and_then(|r| r.captures(body))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}
