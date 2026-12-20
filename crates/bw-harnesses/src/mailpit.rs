// SPDX-License-Identifier: Apache-2.0

//! Built-in RFC 5321 local SMTP catcher & Mailpit-compatible inbox store.
//!
//! Works 100% offline/air-gapped with zero external binaries required, while exposing
//! search, inspection, and clear operations for AI coding agents testing auth/billing emails.

use crate::error::{HarnessError, HarnessResult};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// Captured email message stored in the local Mailpit/SMTP harness inbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapturedEmail {
    /// Unique message ID (UUIDv4).
    pub id: String,
    /// Associated Backwrite branch name (or `"default"`).
    pub branch: String,
    /// Envelope `MAIL FROM` address.
    pub from_addr: String,
    /// Envelope `RCPT TO` recipients.
    pub to_addrs: Vec<String>,
    /// Extracted `Subject:` header (if present).
    pub subject: String,
    /// Raw RFC 5322 email body.
    pub body: String,
    /// UTC capture timestamp.
    pub received_at: DateTime<Utc>,
}

/// Durable SQLite-backed email catcher inbox (`harnesses.sqlite`).
#[derive(Debug, Clone)]
pub struct MailInbox {
    db_path: PathBuf,
}

impl MailInbox {
    /// Initializes the `harness_mail` table inside `db_path`.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite error.
    pub fn open(db_path: PathBuf) -> HarnessResult<Self> {
        let store = Self { db_path };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS harness_mail (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                branch TEXT NOT NULL,
                from_addr TEXT NOT NULL,
                to_addrs_json TEXT NOT NULL,
                subject TEXT NOT NULL,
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

    /// Captures an email into the local inbox.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on persistence failure.
    pub fn capture(
        &self,
        branch: &str,
        from_addr: &str,
        to_addrs: &[String],
        subject: &str,
        body: &str,
    ) -> HarnessResult<CapturedEmail> {
        let msg = CapturedEmail {
            id: Uuid::new_v4().to_string(),
            branch: if branch.trim().is_empty() {
                "default".to_string()
            } else {
                branch.to_string()
            },
            from_addr: from_addr.to_string(),
            to_addrs: to_addrs.to_vec(),
            subject: subject.to_string(),
            body: body.to_string(),
            received_at: Utc::now(),
        };
        let to_json = serde_json::to_string(&msg.to_addrs)
            .map_err(|e| HarnessError::Storage(format!("serialize recipients: {e}")))?;
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO harness_mail (id, branch, from_addr, to_addrs_json, subject, body, received_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                msg.id,
                msg.branch,
                msg.from_addr,
                to_json,
                msg.subject,
                msg.body,
                msg.received_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;
        Ok(msg)
    }

    /// Lists captured emails (newest first), optionally filtered by branch or substring search.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on query error.
    pub fn list(
        &self,
        branch: Option<&str>,
        search: Option<&str>,
        limit: usize,
    ) -> HarnessResult<Vec<CapturedEmail>> {
        let conn = self.conn()?;
        let cap = i64::try_from(limit.clamp(1, 200)).unwrap_or(50);
        let like_pat = search.map(|s| format!("%{}%", s.to_ascii_lowercase()));
        let mut stmt = conn.prepare(
            "SELECT id, branch, from_addr, to_addrs_json, subject, body, received_at
             FROM harness_mail
             WHERE (?1 IS NULL OR branch = ?1)
               AND (?2 IS NULL OR lower(subject) LIKE ?2 OR lower(body) LIKE ?2 OR lower(to_addrs_json) LIKE ?2)
             ORDER BY seq DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![branch, like_pat, cap], |r| {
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
            let (id, br, from_addr, to_json, subject, body, ts) = item?;
            let to_addrs: Vec<String> = serde_json::from_str(&to_json).unwrap_or_default();
            let received_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| HarnessError::Storage(format!("corrupt mail timestamp: {e}")))?;
            out.push(CapturedEmail {
                id,
                branch: br,
                from_addr,
                to_addrs,
                subject,
                body,
                received_at,
            });
        }
        Ok(out)
    }

    /// Deletes all captured emails (optionally scoped to `branch`) and returns rows removed.
    ///
    /// # Errors
    /// Returns [`HarnessError::Storage`] on SQLite error.
    pub fn clear(&self, branch: Option<&str>) -> HarnessResult<usize> {
        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = if let Some(br) = branch {
            tx.execute("DELETE FROM harness_mail WHERE branch = ?1", params![br])?
        } else {
            tx.execute("DELETE FROM harness_mail", [])?
        };
        tx.commit()?;
        Ok(n)
    }
}

/// Running local RFC 5321 SMTP listener handle.
pub struct LocalSmtpServer {
    /// Bound localhost socket address.
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl LocalSmtpServer {
    /// Binds a localhost-only RFC 5321 SMTP catcher on `127.0.0.1:<port>` (pass `0` for ephemeral)
    /// that writes every delivered email directly into `inbox`.
    ///
    /// # Errors
    /// Returns [`HarnessError::Transport`] if the TCP port cannot be bound.
    pub async fn start(port: u16, branch: String, inbox: MailInbox) -> HarnessResult<Self> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| HarnessError::Transport(format!("bind local SMTP: {e}")))?;
        let addr = listener
            .local_addr()
            .map_err(|e| HarnessError::Transport(format!("local SMTP addr: {e}")))?;
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let inbox_clone = inbox.clone();
                let br_clone = branch.clone();
                tokio::spawn(async move {
                    let _ = handle_smtp_conn(stream, &br_clone, &inbox_clone).await;
                });
            }
        });
        Ok(Self { addr, task })
    }

    /// Shuts down the local SMTP listener task.
    pub fn stop(self) {
        self.task.abort();
    }
}

async fn handle_smtp_conn(
    stream: tokio::net::TcpStream,
    branch: &str,
    inbox: &MailInbox,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    write_half
        .write_all(b"220 backwrite-mailpit.local ESMTP ready\r\n")
        .await?;

    let mut from_addr = String::new();
    let mut to_addrs: Vec<String> = Vec::new();
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            write_half
                .write_all(b"250-backwrite-mailpit.local\r\n250 OK\r\n")
                .await?;
        } else if upper.starts_with("MAIL FROM:") {
            from_addr = extract_angle_addr(&trimmed[10..]);
            to_addrs.clear();
            write_half.write_all(b"250 OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            to_addrs.push(extract_angle_addr(&trimmed[8..]));
            write_half.write_all(b"250 OK\r\n").await?;
        } else if upper == "DATA" {
            write_half
                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            let mut body = String::new();
            let mut subject = String::new();
            let mut in_headers = true;
            loop {
                line.clear();
                let m = reader.read_line(&mut line).await?;
                if m == 0 || line.trim_end_matches(['\r', '\n']) == "." {
                    break;
                }
                if in_headers {
                    let h = line.trim_end_matches(['\r', '\n']);
                    if h.is_empty() {
                        in_headers = false;
                    } else if let Some(subj) = h
                        .strip_prefix("Subject:")
                        .or_else(|| h.strip_prefix("subject:"))
                    {
                        subject = subj.trim().to_string();
                    }
                }
                if body.len() < 512 * 1024 {
                    body.push_str(&line);
                }
            }
            let _ = inbox.capture(branch, &from_addr, &to_addrs, &subject, &body);
            write_half.write_all(b"250 Message captured\r\n").await?;
        } else if upper == "RSET" {
            from_addr.clear();
            to_addrs.clear();
            write_half.write_all(b"250 Reset OK\r\n").await?;
        } else if upper == "QUIT" {
            write_half.write_all(b"221 Bye\r\n").await?;
            break;
        } else {
            write_half.write_all(b"250 OK\r\n").await?;
        }
    }
    Ok(())
}

fn extract_angle_addr(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string()
}
