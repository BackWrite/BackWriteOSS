// SPDX-License-Identifier: Apache-2.0

//! Shared encrypted agent memory store (`mp_notes`).
//!
//! Automatically scrubs emails, SSNs, card numbers, and tokens via `bw-gateway` BEFORE
//! encrypting note bodies at rest with `AES-256-GCM`, and indexes deterministic 64-dim
//! semantic trigram embeddings (`pgvector`-compatible float vector) for fast cross-agent search.

use crate::error::{MultiplayerError, MultiplayerResult};
use bw_gateway::{scrub_error_message, CryptoEngine, PiiTransformer};
use chrono::{DateTime, Utc};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use uuid::Uuid;

const EMBED_DIM: usize = 64;

/// A shared agent finding or rule-out note persisted with `AES-256-GCM` encryption at rest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentNote {
    /// Unique note identifier (UUIDv4).
    pub note_id: String,
    /// Target database instance.
    pub instance: String,
    /// Target branch name.
    pub branch: String,
    /// Authoring agent ID (e.g., `"claude-code"`, `"cursor"`).
    pub agent_id: String,
    /// Short PII-scrubbed title.
    pub title: String,
    /// PII-scrubbed finding/context body (stored encrypted as `enc_v1:...` on disk).
    pub body: String,
    /// Categorization tags (e.g., `["migration", "ruled-out", "index"]`).
    pub tags: Vec<String>,
    /// UTC creation timestamp.
    pub created_at: DateTime<Utc>,
}

/// Ranked search hit from [`SharedMemoryStore::search`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentNoteMatch {
    /// Matched note (decrypted & PII-scrubbed).
    pub note: AgentNote,
    /// Combined semantic cosine + lexical relevance score (`0.0..=1.0`).
    pub score: f64,
}

/// Encrypted, searchable shared agent memory store backed by SQLite.
#[derive(Clone)]
pub struct SharedMemoryStore {
    db_path: PathBuf,
    crypto: Arc<CryptoEngine>,
}

impl SharedMemoryStore {
    /// Opens or initializes `mp_notes` inside `db_path`.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] on SQLite failure.
    pub fn open(db_path: PathBuf, crypto: Arc<CryptoEngine>) -> MultiplayerResult<Self> {
        let store = Self { db_path, crypto };
        let conn = store.conn()?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mp_notes (
                note_id TEXT PRIMARY KEY,
                instance TEXT NOT NULL,
                branch TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                title_enc TEXT NOT NULL,
                body_enc TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                embedding_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_mp_notes_branch ON mp_notes(instance, branch, created_at DESC);",
        )?;
        Ok(store)
    }

    fn conn(&self) -> MultiplayerResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;",
        )?;
        Ok(conn)
    }

    /// Scrubs raw PII from `title` and `body`, encrypts both at rest with `AES-256-GCM`,
    /// computes a semantic embedding vector, and stores the note durably.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::InvalidInput`], [`MultiplayerError::Crypto`], or [`MultiplayerError::Store`].
    pub fn publish_note(
        &self,
        instance: &str,
        branch: &str,
        agent_id: &str,
        title: &str,
        body: &str,
        tags: &[String],
    ) -> MultiplayerResult<AgentNote> {
        if title.trim().is_empty() || body.trim().is_empty() {
            return Err(MultiplayerError::InvalidInput(
                "note title and body cannot be empty".into(),
            ));
        }
        let clean_title = scrub_error_message(title.trim());
        let clean_body = scrub_error_message(body.trim());
        let clean_tags: Vec<String> = tags
            .iter()
            .map(|t| scrub_error_message(t.trim()))
            .filter(|t| !t.is_empty())
            .collect();

        let note_id = Uuid::new_v4().to_string();
        let aad = format!("mp_note:{instance}:{branch}:{note_id}");
        let title_enc = self.crypto.encrypt_field(&clean_title, &aad)?;
        let body_enc = self.crypto.encrypt_field(&clean_body, &aad)?;

        let combined_for_embed = format!("{clean_title} {clean_body} {}", clean_tags.join(" "));
        let embedding = compute_trigram_embedding(&combined_for_embed);
        let embedding_json = serde_json::to_string(&embedding)
            .map_err(|e| MultiplayerError::Store(format!("serialize embedding: {e}")))?;
        let tags_json = serde_json::to_string(&clean_tags)
            .map_err(|e| MultiplayerError::Store(format!("serialize tags: {e}")))?;
        let created_at = Utc::now();

        let mut conn = self.conn()?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO mp_notes
               (note_id, instance, branch, agent_id, title_enc, body_enc, tags_json, embedding_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                note_id,
                instance,
                branch,
                agent_id,
                title_enc,
                body_enc,
                tags_json,
                embedding_json,
                created_at.to_rfc3339(),
            ],
        )?;
        tx.commit()?;

        Ok(AgentNote {
            note_id,
            instance: instance.to_string(),
            branch: branch.to_string(),
            agent_id: agent_id.to_string(),
            title: clean_title,
            body: clean_body,
            tags: clean_tags,
            created_at,
        })
    }

    /// Searches shared encrypted agent notes by semantic vector similarity + token overlap.
    ///
    /// # Errors
    /// Returns [`MultiplayerError::Store`] or [`MultiplayerError::Crypto`] on read/decrypt failure.
    pub fn search(
        &self,
        query: &str,
        instance: Option<&str>,
        branch: Option<&str>,
        limit: usize,
    ) -> MultiplayerResult<Vec<AgentNoteMatch>> {
        let clean_query = scrub_error_message(query.trim());
        let query_vec = compute_trigram_embedding(&clean_query);
        let query_terms: Vec<String> = clean_query
            .to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
            .filter(|t| t.len() >= 2)
            .map(str::to_string)
            .collect();

        let conn = self.conn()?;
        let mut stmt = conn.prepare(
            "SELECT note_id, instance, branch, agent_id, title_enc, body_enc, tags_json, embedding_json, created_at
             FROM mp_notes
             WHERE (?1 IS NULL OR instance = ?1)
               AND (?2 IS NULL OR branch = ?2)
             ORDER BY created_at DESC
             LIMIT 500",
        )?;
        let rows = stmt.query_map(params![instance, branch], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, String>(7)?,
                r.get::<_, String>(8)?,
            ))
        })?;

        let mut matches = Vec::new();
        for item in rows {
            let (id, inst, br, agent, title_enc, body_enc, tags_json, emb_json, ts_s) = item?;
            let aad = format!("mp_note:{inst}:{br}:{id}");
            let title = self.crypto.decrypt_field(&title_enc, &aad)?.to_string();
            let body = self.crypto.decrypt_field(&body_enc, &aad)?.to_string();
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            let emb: Vec<f32> = serde_json::from_str(&emb_json).unwrap_or_default();
            let created_at = DateTime::parse_from_rfc3339(&ts_s)
                .map(|dt| dt.with_timezone(&Utc))
                .map_err(|e| MultiplayerError::Store(format!("corrupt note timestamp: {e}")))?;

            let score = if clean_query.is_empty() {
                1.0
            } else {
                let cos = cosine_similarity(&query_vec, &emb);
                let hay = format!(
                    "{} {} {}",
                    title.to_ascii_lowercase(),
                    body.to_ascii_lowercase(),
                    tags.join(" ").to_ascii_lowercase()
                );
                let lexical = if query_terms.is_empty() {
                    0.0
                } else {
                    let hits = query_terms
                        .iter()
                        .filter(|t| hay.contains(t.as_str()))
                        .count();
                    hits as f64 / query_terms.len() as f64
                };
                (0.55 * cos + 0.45 * lexical).clamp(0.0, 1.0)
            };

            if clean_query.is_empty() || score > 0.05 {
                matches.push(AgentNoteMatch {
                    note: AgentNote {
                        note_id: id,
                        instance: inst,
                        branch: br,
                        agent_id: agent,
                        title,
                        body,
                        tags,
                        created_at,
                    },
                    score,
                });
            }
        }

        matches.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        matches.truncate(limit.clamp(1, 100));
        Ok(matches)
    }
}

/// Computes a normalized 64-dimension hashed character-trigram + token embedding vector
/// (`pgvector`-compatible `Vec<f32>`).
pub fn compute_trigram_embedding(text: &str) -> Vec<f32> {
    let mut vec = vec![0.0_f32; EMBED_DIM];
    let norm: String = text
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect();
    let bytes = norm.as_bytes();
    if bytes.len() >= 3 {
        for win in bytes.windows(3) {
            let h = fnv1a_32(win);
            let idx = (h as usize) % EMBED_DIM;
            let sign = if (h >> 31) == 0 { 1.0_f32 } else { -1.0_f32 };
            vec[idx] += sign;
        }
    }
    for word in norm.split_whitespace().filter(|w| w.len() >= 2) {
        let h = fnv1a_32(word.as_bytes());
        let idx = (h as usize) % EMBED_DIM;
        vec[idx] += 2.0_f32;
    }
    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    if norm_sq > 0.0 {
        let inv = norm_sq.sqrt().recip();
        for v in &mut vec {
            *v *= inv;
        }
    }
    vec
}

fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let dot: f64 = a
        .iter()
        .zip(b.iter())
        .map(|(x, y)| f64::from(*x) * f64::from(*y))
        .sum();
    dot.max(0.0)
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &b in data {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}
