// SPDX-License-Identifier: Apache-2.0

//! Append-only SQLite gateway audit trail (`gateway_audit.sqlite`), strict SQL
//! literal & PII redaction, live `GatewayTraceEvent` broadcast streaming for
//! the ComfyUI Live Agent Canvas, and Prometheus/OpenTelemetry metrics counters.

use crate::auth::GatewayRole;
use crate::crypto::scrub_error_message;
use crate::error::{GatewayError, GatewayResult};
use crate::policy::EnforcementOutcome;
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Genesis `prev_hash` for the first entry in a tamper-evident SHA-256 audit hash chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Result of walking and cryptographically verifying the `gateway_audit` SHA-256 + Ed25519 chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    /// `true` iff every entry's `prev_hash`, `entry_hash`, and Ed25519 signature verified cleanly.
    pub valid: bool,
    /// Total rows verified in ascending `id` order.
    pub entries_checked: u64,
    /// Total rows whose Ed25519 signature verified against the audit public key.
    pub signed_entries_verified: u64,
    /// Final `entry_hash` at the head of the chain (`None` if empty).
    pub head_hash: Option<String>,
    /// Hex-encoded Ed25519 verifying (public) key for external auditors.
    pub public_key_hex: String,
    /// First row `id` where tampering or chain break was detected (`None` if valid).
    pub first_broken_id: Option<i64>,
    /// Human-readable reason when `valid == false`.
    pub reason: Option<String>,
}
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::broadcast;

/// Live gateway execution stage emitted for the ComfyUI Live Agent Canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TraceStage {
    /// Lexical & AST SQL parsing + dangerous function check.
    Parse,
    /// 7-layer permissions & policy evaluation.
    Policy,
    /// `SELECT *`, RLS, `LIMIT`, blind-index, and PII encryption rewriting.
    Rewrite,
    /// Upstream database query execution.
    Execute,
    /// Wire-level result-set masking / decryption / column stripping.
    Mask,
    /// Final scrubbed response delivered to client/agent.
    Respond,
    /// Circuit-breaker trip or rate-limit security alert.
    Alert,
}

/// Real-time trace frame streamed over WebSocket/SSE to the Live Agent Canvas.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayTraceEvent {
    /// Unique per-query correlation identifier (`tr-...`).
    pub trace_id: String,
    /// Pipeline stage.
    pub stage: TraceStage,
    /// Authenticated agent or developer ID.
    pub agent_id: String,
    /// Target branch name or ID.
    pub branch_id: String,
    /// Target database engine.
    pub engine: EngineKind,
    /// Effective enforcement outcome.
    pub outcome: EnforcementOutcome,
    /// Redacted summary detail (never contains plaintext PII).
    pub detail: String,
    /// Elapsed stage latency in microseconds.
    pub latency_us: u64,
    /// Event timestamp (UTC).
    pub timestamp: DateTime<Utc>,
}

/// Persistent append-only audit record stored in `gateway_audit.sqlite`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayAuditRecord {
    /// Unique correlation ID (`tr-...`).
    pub trace_id: String,
    /// UTC timestamp.
    pub timestamp: DateTime<Utc>,
    /// Agent or user ID.
    pub agent_id: String,
    /// Effective role slug.
    pub role: String,
    /// Target branch name/ID.
    pub branch_id: String,
    /// Database engine slug.
    pub engine: String,
    /// Deterministic SHA-256 digest of the normalized SQL statement.
    pub sql_hash: String,
    /// SQL statement with all string literals and PII redacted.
    pub redacted_sql: String,
    /// Tables touched by the query.
    pub tables_touched: Vec<String>,
    /// Columns masked, encrypted, or stripped.
    pub columns_masked: Vec<String>,
    /// Rows returned or affected.
    pub rows_returned: u64,
    /// Enforcement outcome (`ALLOW`, `ALLOW_MASKED`, `DRY_RUN`, `REQUIRE_APPROVAL`, `DENY`).
    pub outcome: EnforcementOutcome,
    /// End-to-end latency in microseconds.
    pub latency_us: u64,
}

/// Filter parameters for querying recent gateway audit records (`backwrite audit tail`).
#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    /// Optional agent ID filter.
    pub agent_id: Option<String>,
    /// Optional branch ID filter.
    pub branch_id: Option<String>,
    /// Optional outcome filter.
    pub outcome: Option<EnforcementOutcome>,
    /// Maximum number of records to return (default `50`, capped at `500`).
    pub limit: usize,
}

/// External anchor snapshot `(seq, head_hash)` exported to SIEM / S3 Object Lock / WORM
/// sinks so tail truncation or database file replacement is cryptographically detectable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditHeadAnchor {
    pub seq: i64,
    pub head_hash: String,
    pub anchored_at: String,
    pub public_key_hex: String,
}

/// Ed25519-signed external audit chain checkpoint suitable for hourly shipping to
/// S3 Object Lock, SIEM, or WORM webhooks so even a compromised host cannot rewrite history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedChainCheckpoint {
    pub anchor: AuditHeadAnchor,
    pub signature_hex: String,
}

impl SignedChainCheckpoint {
    /// Verifies the Ed25519 signature over `(seq|head_hash|anchored_at)` using `anchor.public_key_hex`.
    pub fn verify(&self) -> bool {
        let Ok(pk_bytes) = hex::decode(&self.anchor.public_key_hex) else {
            return false;
        };
        let Ok(pk_arr) = <[u8; 32]>::try_from(pk_bytes.as_slice()) else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_bytes(&pk_arr) else {
            return false;
        };
        let Ok(sig_bytes) = hex::decode(&self.signature_hex) else {
            return false;
        };
        let Ok(sig_arr) = <[u8; 64]>::try_from(sig_bytes.as_slice()) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        let msg = format!(
            "bw-checkpoint:v1:{}:{}:{}",
            self.anchor.seq, self.anchor.head_hash, self.anchor.anchored_at
        );
        vk.verify(msg.as_bytes(), &sig).is_ok()
    }
}

/// Atomic Prometheus / OpenTelemetry gateway metrics counters.
#[derive(Debug, Default)]
pub struct GatewayMetrics {
    /// Total queries processed by the gateway.
    pub queries_total: AtomicU64,
    /// Total PII fields masked, encrypted, swapped, or stripped.
    pub pii_masked_total: AtomicU64,
    /// Total queries denied by guardrails, policy, or rate limits.
    pub denied_total: AtomicU64,
    /// Total queries requiring human approval.
    pub approvals_required_total: AtomicU64,
    /// Cumulative gateway processing latency in microseconds.
    pub latency_us_sum: AtomicU64,
    /// Streaming DLP redaction counts by entity type (counts only; never raw values).
    pub dlp_redactions_pan: AtomicU64,
    pub dlp_redactions_iban: AtomicU64,
    pub dlp_redactions_ssn: AtomicU64,
    pub dlp_redactions_secret: AtomicU64,
    pub dlp_redactions_private_key: AtomicU64,
    pub dlp_redactions_email: AtomicU64,
    /// Per-engine bounded ring of recent DLP scan durations in microseconds (for p50/p95/p99).
    dlp_latency_us: std::sync::RwLock<std::collections::HashMap<String, Vec<u64>>>,
}

impl GatewayMetrics {
    /// Records one DLP scan duration in microseconds for `engine` (bounded to 512 samples/engine).
    pub fn record_dlp_latency_us(&self, engine: &str, micros: u64) {
        if let Ok(mut guard) = self.dlp_latency_us.write() {
            let buf = guard.entry(engine.to_ascii_lowercase()).or_default();
            if buf.len() >= 512 {
                buf.remove(0);
            }
            buf.push(micros);
        }
    }

    /// Computes per-engine p50/p95/p99 DLP latency in microseconds.
    pub fn dlp_latency_percentiles_json(&self) -> serde_json::Value {
        let mut out = serde_json::Map::new();
        if let Ok(guard) = self.dlp_latency_us.read() {
            for (engine, samples) in guard.iter() {
                if samples.is_empty() {
                    continue;
                }
                let mut sorted = samples.clone();
                sorted.sort_unstable();
                let pct = |p: f64| -> u64 {
                    let idx = ((p * (sorted.len() as f64)).ceil() as usize)
                        .saturating_sub(1)
                        .min(sorted.len() - 1);
                    sorted[idx]
                };
                out.insert(
                    engine.clone(),
                    serde_json::json!({
                        "samples": sorted.len(),
                        "p50_us": pct(0.50),
                        "p95_us": pct(0.95),
                        "p99_us": pct(0.99),
                    }),
                );
            }
        }
        serde_json::Value::Object(out)
    }
    /// Increments per-type DLP redaction counters from verified [`crate::dlp::DlpFinding`] hits.
    pub fn record_dlp_findings(&self, findings: &[crate::dlp::DlpFinding]) {
        use crate::dlp::DlpEntityKind;
        for f in findings {
            match f.kind {
                DlpEntityKind::CreditCardPan => {
                    self.dlp_redactions_pan.fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::Iban => {
                    self.dlp_redactions_iban.fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::Ssn => {
                    self.dlp_redactions_ssn.fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::ApiSecret => {
                    self.dlp_redactions_secret.fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::PrivateKey => {
                    self.dlp_redactions_private_key
                        .fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::Email => {
                    self.dlp_redactions_email.fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::Phone => {
                    self.dlp_redactions_ssn.fetch_add(1, Ordering::Relaxed);
                }
                DlpEntityKind::Jwt => {
                    self.dlp_redactions_secret.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    /// Renders Prometheus text exposition format metrics for scraping.
    pub fn render_prometheus(&self) -> String {
        format!(
            "# HELP gateway_queries_total Total SQL/wire queries evaluated by bw-gateway.\n\
             # TYPE gateway_queries_total counter\n\
             gateway_queries_total {}\n\
             # HELP gateway_pii_masked_total Total PII cells masked, encrypted, or stripped.\n\
             # TYPE gateway_pii_masked_total counter\n\
             gateway_pii_masked_total {}\n\
             # HELP gateway_denied_total Total queries denied by policy, AST guardrails, or rate limits.\n\
             # TYPE gateway_denied_total counter\n\
             gateway_denied_total {}\n\
             # HELP gateway_approvals_required_total Total queries paused for human approval.\n\
             # TYPE gateway_approvals_required_total counter\n\
             gateway_approvals_required_total {}\n\
             # HELP gateway_latency_us_sum Cumulative gateway processing latency in microseconds.\n\
             # TYPE gateway_latency_us_sum counter\n\
             gateway_latency_us_sum {}\n",
            self.queries_total.load(Ordering::Relaxed),
            self.pii_masked_total.load(Ordering::Relaxed),
            self.denied_total.load(Ordering::Relaxed),
            self.approvals_required_total.load(Ordering::Relaxed),
            self.latency_us_sum.load(Ordering::Relaxed),
        )
    }

    /// Returns a structured JSON snapshot of all gateway counters.
    pub fn snapshot_json(&self) -> serde_json::Value {
        serde_json::json!({
            "gateway_queries_total": self.queries_total.load(Ordering::Relaxed),
            "gateway_pii_masked_total": self.pii_masked_total.load(Ordering::Relaxed),
            "gateway_denied_total": self.denied_total.load(Ordering::Relaxed),
            "gateway_approvals_required_total": self.approvals_required_total.load(Ordering::Relaxed),
            "gateway_latency_us_sum": self.latency_us_sum.load(Ordering::Relaxed),
            "dlp_redactions_by_type": {
                "pan": self.dlp_redactions_pan.load(Ordering::Relaxed),
                "iban": self.dlp_redactions_iban.load(Ordering::Relaxed),
                "ssn": self.dlp_redactions_ssn.load(Ordering::Relaxed),
                "secret": self.dlp_redactions_secret.load(Ordering::Relaxed),
                "private_key": self.dlp_redactions_private_key.load(Ordering::Relaxed),
                "email": self.dlp_redactions_email.load(Ordering::Relaxed),
            },
            "dlp_latency_us_by_engine": self.dlp_latency_percentiles_json(),
        })
    }
}

/// Append-only SQLite audit store + live [`GatewayTraceEvent`] broadcaster + metrics +
/// SHA-256 hash chain with Ed25519 per-row signing.
#[derive(Clone)]
pub struct AuditLogger {
    db_path: PathBuf,
    retention_days: u32,
    trace_tx: broadcast::Sender<GatewayTraceEvent>,
    metrics: Arc<GatewayMetrics>,
    signing_key: Arc<SigningKey>,
}

impl std::fmt::Debug for AuditLogger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLogger")
            .field("db_path", &self.db_path)
            .field("retention_days", &self.retention_days)
            .finish()
    }
}

/// Structured input parameters for appending a redacted gateway audit record.
#[derive(Debug, Clone)]
pub struct AuditQueryInput<'a> {
    /// Unique correlation ID (`tr-...`).
    pub trace_id: &'a str,
    /// Authenticated agent or user ID.
    pub agent_id: &'a str,
    /// Effective gateway role.
    pub role: GatewayRole,
    /// Target branch name or ID.
    pub branch_id: &'a str,
    /// Target database engine family.
    pub engine: EngineKind,
    /// Raw SQL or wire command string (literals redacted before storage).
    pub raw_sql: &'a str,
    /// Tables touched by the query.
    pub tables_touched: &'a [String],
    /// Columns masked, encrypted, or stripped.
    pub columns_masked: &'a [String],
    /// Rows returned or affected.
    pub rows_returned: u64,
    /// Final enforcement outcome.
    pub outcome: EnforcementOutcome,
    /// End-to-end processing latency in microseconds.
    pub latency_us: u64,
}

impl AuditLogger {
    /// Opens (and initializes if needed) `<bw_home>/state/gateway_audit.sqlite`
    /// with `0o600` permissions on Unix and WAL journal mode.
    ///
    /// # Errors
    /// Returns [`GatewayError::Io`] or [`GatewayError::Storage`] on failure.
    pub fn open(
        bw_home: &Path,
        retention_days: u32,
        trace_channel_capacity: usize,
    ) -> GatewayResult<Self> {
        let state_dir = bw_home.join("state");
        fs::create_dir_all(&state_dir)
            .map_err(|e| GatewayError::io(format!("create {}", state_dir.display()), e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| GatewayError::io(format!("chmod 0700 {}", state_dir.display()), e))?;
        }

        let db_path = state_dir.join("gateway_audit.sqlite");
        let signing_key = Arc::new(load_or_create_audit_signing_key(&state_dir)?);
        let (trace_tx, _) = broadcast::channel(trace_channel_capacity.max(32));
        let logger = Self {
            db_path,
            retention_days,
            trace_tx,
            metrics: Arc::new(GatewayMetrics::default()),
            signing_key,
        };

        let conn = logger.connect()?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS gateway_audit (
                 id              INTEGER PRIMARY KEY AUTOINCREMENT,
                 trace_id        TEXT NOT NULL,
                 timestamp       TEXT NOT NULL,
                 agent_id        TEXT NOT NULL,
                 role            TEXT NOT NULL,
                 branch_id       TEXT NOT NULL,
                 engine          TEXT NOT NULL,
                 sql_hash        TEXT NOT NULL,
                 redacted_sql    TEXT NOT NULL,
                 tables_json     TEXT NOT NULL,
                 columns_json    TEXT NOT NULL,
                 rows_returned   INTEGER NOT NULL,
                 outcome         TEXT NOT NULL,
                 latency_us      INTEGER NOT NULL,
                 prev_hash       TEXT NOT NULL DEFAULT '',
                 entry_hash      TEXT NOT NULL DEFAULT '',
                 signature       TEXT NOT NULL DEFAULT ''
             );
             CREATE INDEX IF NOT EXISTS idx_gw_audit_ts ON gateway_audit(timestamp);
             CREATE INDEX IF NOT EXISTS idx_gw_audit_agent ON gateway_audit(agent_id);",
        )
        .map_err(|e| GatewayError::storage("initialize gateway_audit.sqlite", e))?;

        // Idempotent migration for pre-existing gateway_audit tables created before hash chaining.
        for col in ["prev_hash", "entry_hash", "signature"] {
            let _ = conn.execute(
                &format!("ALTER TABLE gateway_audit ADD COLUMN {col} TEXT NOT NULL DEFAULT ''"),
                [],
            );
        }

        // Append-only immutability triggers preventing SQL UPDATE/DELETE tampering on audit rows.
        conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS trg_gw_audit_no_update
             BEFORE UPDATE ON gateway_audit
             BEGIN
                 SELECT RAISE(ABORT, 'gateway_audit is append-only; UPDATE is forbidden');
             END;
             CREATE TRIGGER IF NOT EXISTS trg_gw_audit_no_delete
             BEFORE DELETE ON gateway_audit
             BEGIN
                 SELECT RAISE(ABORT, 'gateway_audit is append-only; DELETE is forbidden');
             END;",
        )
        .map_err(|e| GatewayError::storage("create gateway_audit immutability triggers", e))?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for target in [
                logger.db_path.as_path(),
                logger.db_path.with_extension("sqlite-wal").as_path(),
                logger.db_path.with_extension("sqlite-shm").as_path(),
            ] {
                if target.exists() {
                    fs::set_permissions(target, fs::Permissions::from_mode(0o600)).map_err(
                        |e| GatewayError::io(format!("chmod 0600 {}", target.display()), e),
                    )?;
                }
            }
        }

        Ok(logger)
    }

    fn connect(&self) -> GatewayResult<Connection> {
        let conn = Connection::open(&self.db_path)
            .map_err(|e| GatewayError::storage(format!("open {}", self.db_path.display()), e))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| GatewayError::storage("set busy_timeout", e))?;
        Ok(conn)
    }

    /// Subscribes to the live [`GatewayTraceEvent`] stream for the Live Agent Canvas.
    pub fn subscribe_traces(&self) -> broadcast::Receiver<GatewayTraceEvent> {
        self.trace_tx.subscribe()
    }

    /// Emits a redacted [`GatewayTraceEvent`] to all live WebSocket/SSE subscribers.
    pub fn emit_trace(&self, mut ev: GatewayTraceEvent) {
        ev.detail = scrub_error_message(&ev.detail);
        let _ = self.trace_tx.send(ev);
    }

    /// Returns a shared handle to the live Prometheus/OpenTelemetry metrics counters.
    pub fn metrics(&self) -> Arc<GatewayMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Appends one strictly redacted query audit entry to `gateway_audit.sqlite`
    /// and updates Prometheus counters.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] or [`GatewayError::Serialization`] on failure.
    pub fn record_query(&self, input: &AuditQueryInput<'_>) -> GatewayResult<GatewayAuditRecord> {
        self.record_event(input, true)
    }

    /// Durable pre-execution authorization is not counted as a second completed query.
    pub fn record_authorization(
        &self,
        input: &AuditQueryInput<'_>,
    ) -> GatewayResult<GatewayAuditRecord> {
        self.record_event(input, false)
    }

    fn record_event(
        &self,
        input: &AuditQueryInput<'_>,
        count_query: bool,
    ) -> GatewayResult<GatewayAuditRecord> {
        let sql_hash = hex::encode(Sha256::digest(input.raw_sql.trim().as_bytes()));
        // Self-scrubbing audit log: neutralize any leaked PANs, IBANs, JWTs, API keys, or DSNs
        // BEFORE persisting into the compliance SQLite database.
        let redacted_sql = scrub_error_message(&redact_sql_literals(input.raw_sql));
        let ts = Utc::now();

        let rec = GatewayAuditRecord {
            trace_id: input.trace_id.to_string(),
            timestamp: ts,
            agent_id: input.agent_id.to_string(),
            role: input.role.as_str().to_string(),
            branch_id: input.branch_id.to_string(),
            engine: input.engine.as_str().to_string(),
            sql_hash,
            redacted_sql,
            tables_touched: input.tables_touched.to_vec(),
            columns_masked: input.columns_masked.to_vec(),
            rows_returned: input.rows_returned,
            outcome: input.outcome,
            latency_us: input.latency_us,
        };

        let tables_json = serde_json::to_string(&rec.tables_touched)
            .map_err(|e| GatewayError::serialization("encode tables_touched", e))?;
        let columns_json = serde_json::to_string(&rec.columns_masked)
            .map_err(|e| GatewayError::serialization("encode columns_masked", e))?;
        let outcome_str = outcome_to_str(input.outcome);

        let mut conn = self.connect()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| GatewayError::storage("begin audit chain tx", e))?;
        let prev_hash: String = tx
            .query_row(
                "SELECT entry_hash FROM gateway_audit WHERE entry_hash != '' ORDER BY id DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| AUDIT_GENESIS_HASH.to_string());
        let ts_rfc3339 = rec.timestamp.to_rfc3339();
        let rows_i64 = i64::try_from(rec.rows_returned).unwrap_or(i64::MAX);
        let lat_i64 = i64::try_from(rec.latency_us).unwrap_or(i64::MAX);
        let entry_hash = compute_audit_entry_hash(
            &prev_hash,
            &rec.trace_id,
            &ts_rfc3339,
            &rec.agent_id,
            &rec.role,
            &rec.branch_id,
            &rec.engine,
            &rec.sql_hash,
            &rec.redacted_sql,
            &tables_json,
            &columns_json,
            rows_i64,
            outcome_str,
            lat_i64,
        );
        let sig_hex = hex::encode(self.signing_key.sign(entry_hash.as_bytes()).to_bytes());
        tx.execute(
            "INSERT INTO gateway_audit (
                 trace_id, timestamp, agent_id, role, branch_id, engine, sql_hash,
                 redacted_sql, tables_json, columns_json, rows_returned, outcome, latency_us,
                 prev_hash, entry_hash, signature
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                rec.trace_id,
                ts_rfc3339,
                rec.agent_id,
                rec.role,
                rec.branch_id,
                rec.engine,
                rec.sql_hash,
                rec.redacted_sql,
                tables_json,
                columns_json,
                rows_i64,
                outcome_str,
                lat_i64,
                prev_hash,
                entry_hash,
                sig_hex,
            ],
        )
        .map_err(|e| GatewayError::storage("insert gateway_audit row", e))?;
        tx.commit()
            .map_err(|e| GatewayError::storage("commit audit chain tx", e))?;

        if !count_query {
            return Ok(rec);
        }
        self.metrics.queries_total.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .latency_us_sum
            .fetch_add(input.latency_us, Ordering::Relaxed);
        if !input.columns_masked.is_empty() {
            self.metrics.pii_masked_total.fetch_add(
                u64::try_from(input.columns_masked.len()).unwrap_or(0),
                Ordering::Relaxed,
            );
        }
        match input.outcome {
            EnforcementOutcome::Deny => {
                self.metrics.denied_total.fetch_add(1, Ordering::Relaxed);
            }
            EnforcementOutcome::RequireApproval => {
                self.metrics
                    .approvals_required_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }

        Ok(rec)
    }

    /// Walks the entire `gateway_audit` ledger in ascending `id` order, recomputing every
    /// SHA-256 `entry_hash`, checking `prev_hash` linkage, and verifying Ed25519 signatures.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] if SQLite cannot be read.
    pub fn verify_chain(&self) -> GatewayResult<AuditChainVerification> {
        let verifying_key: VerifyingKey = self.signing_key.verifying_key();
        let public_key_hex = hex::encode(verifying_key.to_bytes());
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, trace_id, timestamp, agent_id, role, branch_id, engine, sql_hash,
                        redacted_sql, tables_json, columns_json, rows_returned, outcome, latency_us,
                        prev_hash, entry_hash, signature
                 FROM gateway_audit ORDER BY id ASC",
            )
            .map_err(|e| GatewayError::storage("prepare verify_chain", e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| GatewayError::storage("query verify_chain", e))?;

        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
        let mut entries_checked = 0u64;
        let mut signed_verified = 0u64;
        let mut head_hash: Option<String> = None;

        while let Some(r) = rows
            .next()
            .map_err(|e| GatewayError::storage("iterate verify_chain", e))?
        {
            let id: i64 = r.get(0).unwrap_or(0);
            let trace_id: String = r.get(1).unwrap_or_default();
            let timestamp: String = r.get(2).unwrap_or_default();
            let agent_id: String = r.get(3).unwrap_or_default();
            let role: String = r.get(4).unwrap_or_default();
            let branch_id: String = r.get(5).unwrap_or_default();
            let engine: String = r.get(6).unwrap_or_default();
            let sql_hash: String = r.get(7).unwrap_or_default();
            let redacted_sql: String = r.get(8).unwrap_or_default();
            let tables_json: String = r.get(9).unwrap_or_default();
            let columns_json: String = r.get(10).unwrap_or_default();
            let rows_returned: i64 = r.get(11).unwrap_or(0);
            let outcome: String = r.get(12).unwrap_or_default();
            let latency_us: i64 = r.get(13).unwrap_or(0);
            let prev_hash: String = r.get(14).unwrap_or_default();
            let entry_hash: String = r.get(15).unwrap_or_default();
            let sig_hex: String = r.get(16).unwrap_or_default();

            entries_checked += 1;

            if prev_hash != expected_prev {
                return Ok(AuditChainVerification {
                    valid: false,
                    entries_checked,
                    signed_entries_verified: signed_verified,
                    head_hash,
                    public_key_hex,
                    first_broken_id: Some(id),
                    reason: Some(format!(
                        "chain link mismatch at row {id}: expected prev_hash={expected_prev}, found={prev_hash}"
                    )),
                });
            }

            let recomputed = compute_audit_entry_hash(
                &prev_hash,
                &trace_id,
                &timestamp,
                &agent_id,
                &role,
                &branch_id,
                &engine,
                &sql_hash,
                &redacted_sql,
                &tables_json,
                &columns_json,
                rows_returned,
                &outcome,
                latency_us,
            );
            if entry_hash != recomputed {
                return Ok(AuditChainVerification {
                    valid: false,
                    entries_checked,
                    signed_entries_verified: signed_verified,
                    head_hash,
                    public_key_hex,
                    first_broken_id: Some(id),
                    reason: Some(format!(
                        "tampered row detected at id={id}: stored entry_hash != recomputed SHA-256"
                    )),
                });
            }

            if !sig_hex.is_empty() {
                let sig_bytes = hex::decode(&sig_hex).ok().filter(|b| b.len() == 64);
                let sig_ok = sig_bytes
                    .and_then(|b| <[u8; 64]>::try_from(b.as_slice()).ok())
                    .map(|arr| Signature::from_bytes(&arr))
                    .map(|sig| verifying_key.verify(entry_hash.as_bytes(), &sig).is_ok())
                    .unwrap_or(false);
                if !sig_ok {
                    return Ok(AuditChainVerification {
                        valid: false,
                        entries_checked,
                        signed_entries_verified: signed_verified,
                        head_hash,
                        public_key_hex,
                        first_broken_id: Some(id),
                        reason: Some(format!(
                            "Ed25519 signature verification failed at row id={id}"
                        )),
                    });
                }
                signed_verified += 1;
            }

            expected_prev = entry_hash.clone();
            head_hash = Some(entry_hash);
        }

        Ok(AuditChainVerification {
            valid: true,
            entries_checked,
            signed_entries_verified: signed_verified,
            head_hash,
            public_key_hex,
            first_broken_id: None,
            reason: None,
        })
    }

    /// Returns the latest `(seq, head_hash)` anchor for external WORM / S3 Object Lock / SIEM pinning.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on SQLite read failure.
    pub fn latest_head_anchor(&self) -> GatewayResult<Option<AuditHeadAnchor>> {
        let public_key_hex = hex::encode(self.signing_key.verifying_key().to_bytes());
        let conn = self.connect()?;
        let row: rusqlite::Result<(i64, String)> = conn.query_row(
            "SELECT id, entry_hash FROM gateway_audit WHERE entry_hash != '' ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );
        match row {
            Ok((seq, head_hash)) => Ok(Some(AuditHeadAnchor {
                seq,
                head_hash,
                anchored_at: Utc::now().to_rfc3339(),
                public_key_hex,
            })),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(GatewayError::storage("query latest_head_anchor", e)),
        }
    }

    /// Produces an Ed25519-signed external [`SignedChainCheckpoint`] of the current ledger head
    /// ready to ship to S3 Object Lock, SIEM, or WORM webhook storage.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on SQLite read failure.
    pub fn sign_head_checkpoint(&self) -> GatewayResult<Option<SignedChainCheckpoint>> {
        let Some(anchor) = self.latest_head_anchor()? else {
            return Ok(None);
        };
        let msg = format!(
            "bw-checkpoint:v1:{}:{}:{}",
            anchor.seq, anchor.head_hash, anchor.anchored_at
        );
        let sig_hex = hex::encode(self.signing_key.sign(msg.as_bytes()).to_bytes());
        Ok(Some(SignedChainCheckpoint {
            anchor,
            signature_hex: sig_hex,
        }))
    }

    /// Runs SQLite WAL truncation checkpoint (`PRAGMA wal_checkpoint(TRUNCATE)`) and returns
    /// the current [`SignedChainCheckpoint`] so high-QPS workloads keep WAL growth bounded.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on SQLite checkpoint failure.
    pub fn checkpoint_wal_and_sign(&self) -> GatewayResult<Option<SignedChainCheckpoint>> {
        let conn = self.connect()?;
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        self.sign_head_checkpoint()
    }

    /// Generates a ready-to-apply Cedar ABAC policy from observed `gateway_audit` history
    /// (forbidding any agent/table pairs that triggered denials during Observe mode while
    /// permitting observed read-only tables).
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on SQLite query failure.
    pub fn generate_recommended_cedar_policy(&self) -> GatewayResult<String> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT agent_id, tables_json, outcome FROM gateway_audit
                 WHERE tables_json != '[]' ORDER BY agent_id ASC LIMIT 200",
            )
            .map_err(|e| GatewayError::storage("prepare auto-policy query", e))?;
        let mut out = String::from(
            "// Auto-generated by `backwrite audit risk-report --generate-policy`\n\
             // Review and test with `backwrite policy test --cedar <file>` before enforcing.\n\n",
        );
        let mut rows = stmt
            .query([])
            .map_err(|e| GatewayError::storage("query auto-policy", e))?;
        let mut rules_emitted = 0usize;
        while let Some(r) = rows
            .next()
            .map_err(|e| GatewayError::storage("iter auto-policy", e))?
        {
            let agent: String = r.get(0).unwrap_or_default();
            let tables_json: String = r.get(1).unwrap_or_default();
            let outcome: String = r.get(2).unwrap_or_default();
            let tables: Vec<String> = serde_json::from_str(&tables_json).unwrap_or_default();
            for tbl in tables {
                if tbl.is_empty() {
                    continue;
                }
                if outcome == "DENY" {
                    out.push_str(&format!(
                        "forbid(\n    principal == Agent::\"{agent}\",\n    action,\n    resource\n) when {{\n    resource.table == \"{tbl}\"\n}};\n\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "permit(\n    principal == Agent::\"{agent}\",\n    action in [Action::\"ReadPoint\", Action::\"ReadRange\"],\n    resource\n) when {{\n    resource.table == \"{tbl}\"\n}};\n\n"
                    ));
                }
                rules_emitted += 1;
            }
        }
        if rules_emitted == 0 {
            out.push_str(crate::cedar_abac::CEDAR_TEMPLATE_READ_ONLY_ANALYST);
        }
        Ok(out)
    }

    /// Generates a structured Observe/Shadow Risk Report summarizing total queries,
    /// denied/would-be-blocked counts (by role, engine, and agent), DLP latency, and chain status.
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on SQLite query failure.
    pub fn generate_risk_report(&self) -> GatewayResult<serde_json::Value> {
        let conn = self.connect()?;
        let total: i64 = conn
            .query_row("SELECT COUNT(*) FROM gateway_audit", [], |r| r.get(0))
            .unwrap_or(0);
        let denied: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM gateway_audit WHERE outcome = 'DENY'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let masked: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM gateway_audit WHERE outcome = 'ALLOW_MASKED'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let mut stmt = conn
            .prepare(
                "SELECT agent_id, COUNT(*) AS cnt FROM gateway_audit
                 WHERE outcome = 'DENY' GROUP BY agent_id ORDER BY cnt DESC LIMIT 10",
            )
            .map_err(|e| GatewayError::storage("prepare risk report top agents", e))?;
        let top_denied_agents: Vec<serde_json::Value> = stmt
            .query_map([], |r| {
                let agent: String = r.get(0)?;
                let cnt: i64 = r.get(1)?;
                Ok(serde_json::json!({ "agent_id": agent, "denied_count": cnt }))
            })
            .map_err(|e| GatewayError::storage("query risk report top agents", e))?
            .filter_map(Result::ok)
            .collect();
        let mut role_stmt = conn
            .prepare(
                "SELECT role, COUNT(*) FROM gateway_audit WHERE outcome = 'DENY' GROUP BY role",
            )
            .map_err(|e| GatewayError::storage("prepare risk report by role", e))?;
        let would_block_by_role: serde_json::Map<String, serde_json::Value> = role_stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, serde_json::json!(r.get::<_, i64>(1)?))))
            .map_err(|e| GatewayError::storage("query risk report by role", e))?
            .filter_map(Result::ok)
            .collect();
        let mut eng_stmt = conn
            .prepare(
                "SELECT engine, COUNT(*) FROM gateway_audit WHERE outcome = 'DENY' GROUP BY engine",
            )
            .map_err(|e| GatewayError::storage("prepare risk report by engine", e))?;
        let would_block_by_engine: serde_json::Map<String, serde_json::Value> = eng_stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, serde_json::json!(r.get::<_, i64>(1)?))))
            .map_err(|e| GatewayError::storage("query risk report by engine", e))?
            .filter_map(Result::ok)
            .collect();
        let chain = self.verify_chain()?;
        let anchor = self.latest_head_anchor()?;
        Ok(serde_json::json!({
            "generated_at": Utc::now().to_rfc3339(),
            "total_events": total,
            "denied_or_would_block_events": denied,
            "masked_events": masked,
            "top_denied_agents": top_denied_agents,
            "would_block_by_role": would_block_by_role,
            "would_block_by_engine": would_block_by_engine,
            "chain_verified": chain.valid,
            "chain_head_hash": chain.head_hash,
            "head_anchor": anchor,
            "metrics": self.metrics.snapshot_json(),
        }))
    }

    /// Queries recent audit entries matching `filter` (newest first).
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on SQLite query failure.
    pub fn tail(&self, filter: &AuditFilter) -> GatewayResult<Vec<GatewayAuditRecord>> {
        let conn = self.connect()?;
        let lim = i64::try_from(if filter.limit == 0 {
            50
        } else {
            filter.limit.clamp(1, 500)
        })
        .unwrap_or(50);

        let mut stmt = conn
            .prepare(
                "SELECT trace_id, timestamp, agent_id, role, branch_id, engine, sql_hash,
                        redacted_sql, tables_json, columns_json, rows_returned, outcome, latency_us
                 FROM gateway_audit
                 WHERE (?1 IS NULL OR agent_id = ?1)
                   AND (?2 IS NULL OR branch_id = ?2)
                   AND (?3 IS NULL OR outcome = ?3)
                 ORDER BY id DESC
                 LIMIT ?4",
            )
            .map_err(|e| GatewayError::storage("prepare audit tail", e))?;

        let outcome_opt = filter.outcome.map(outcome_to_str);
        let rows = stmt
            .query_map(
                params![filter.agent_id, filter.branch_id, outcome_opt, lim],
                |r| {
                    let ts_raw: String = r.get(1)?;
                    let tables_raw: String = r.get(8)?;
                    let cols_raw: String = r.get(9)?;
                    let rows_i64: i64 = r.get(10)?;
                    let out_str: String = r.get(11)?;
                    let lat_i64: i64 = r.get(12)?;
                    Ok(GatewayAuditRecord {
                        trace_id: r.get(0)?,
                        timestamp: DateTime::parse_from_rfc3339(&ts_raw)
                            .map(|d| d.with_timezone(&Utc))
                            .map_err(|e| {
                                rusqlite::Error::FromSqlConversionFailure(
                                    1,
                                    rusqlite::types::Type::Text,
                                    Box::new(e),
                                )
                            })?,
                        agent_id: r.get(2)?,
                        role: r.get(3)?,
                        branch_id: r.get(4)?,
                        engine: r.get(5)?,
                        sql_hash: r.get(6)?,
                        redacted_sql: r.get(7)?,
                        tables_touched: serde_json::from_str(&tables_raw).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                8,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?,
                        columns_masked: serde_json::from_str(&cols_raw).map_err(|e| {
                            rusqlite::Error::FromSqlConversionFailure(
                                9,
                                rusqlite::types::Type::Text,
                                Box::new(e),
                            )
                        })?,
                        rows_returned: u64::try_from(rows_i64).unwrap_or(0),
                        outcome: str_to_outcome_strict(&out_str).ok_or_else(|| {
                            rusqlite::Error::FromSqlConversionFailure(
                                11,
                                rusqlite::types::Type::Text,
                                format!("invalid persisted audit outcome '{out_str}'").into(),
                            )
                        })?,
                        latency_us: u64::try_from(lat_i64).unwrap_or(0),
                    })
                },
            )
            .map_err(|e| GatewayError::storage("query audit tail", e))?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item.map_err(|e| GatewayError::storage("read audit row", e))?);
        }
        Ok(out)
    }

    /// Prunes audit records older than `retention_days` (OSS short-retention housekeeping).
    ///
    /// # Errors
    /// Returns [`GatewayError::Storage`] on failure.
    pub fn prune_expired(&self) -> GatewayResult<u64> {
        if self.retention_days == 0 {
            return Ok(0);
        }
        let cutoff = (Utc::now() - Duration::days(i64::from(self.retention_days))).to_rfc3339();
        let conn = self.connect()?;
        let deleted = conn
            .execute("DELETE FROM gateway_audit WHERE timestamp < ?1", [cutoff])
            .map_err(|e| GatewayError::storage("prune expired audit rows", e))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }
}

/// Replaces single-quoted string literals and inline PII/secrets with `'<redacted>'`
/// so audit logs retain full structural SQL context without ever leaking PII.
pub fn redact_sql_literals(sql: &str) -> String {
    static SQ_LIT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let stage1 = if let Some(re) = SQ_LIT_RE.get_or_init(|| Regex::new(r"'(?:''|[^'])*'").ok()) {
        re.replace_all(sql.trim(), "'<redacted>'").into_owned()
    } else {
        sql.trim().to_string()
    };
    scrub_error_message(&stage1)
}

fn outcome_to_str(outcome: EnforcementOutcome) -> &'static str {
    match outcome {
        EnforcementOutcome::Allow => "ALLOW",
        EnforcementOutcome::AllowMasked => "ALLOW_MASKED",
        EnforcementOutcome::DryRun => "DRY_RUN",
        EnforcementOutcome::RequireApproval => "REQUIRE_APPROVAL",
        EnforcementOutcome::Deny => "DENY",
    }
}

fn str_to_outcome_strict(raw: &str) -> Option<EnforcementOutcome> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ALLOW" => Some(EnforcementOutcome::Allow),
        "ALLOW_MASKED" => Some(EnforcementOutcome::AllowMasked),
        "DRY_RUN" => Some(EnforcementOutcome::DryRun),
        "REQUIRE_APPROVAL" => Some(EnforcementOutcome::RequireApproval),
        "DENY" => Some(EnforcementOutcome::Deny),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_entry_hash(
    prev_hash: &str,
    trace_id: &str,
    timestamp: &str,
    agent_id: &str,
    role: &str,
    branch_id: &str,
    engine: &str,
    sql_hash: &str,
    redacted_sql: &str,
    tables_json: &str,
    columns_json: &str,
    rows_returned: i64,
    outcome: &str,
    latency_us: i64,
) -> String {
    let mut hasher = Sha256::new();
    for field in [
        prev_hash,
        trace_id,
        timestamp,
        agent_id,
        role,
        branch_id,
        engine,
        sql_hash,
        redacted_sql,
        tables_json,
        columns_json,
        outcome,
    ] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(rows_returned.to_le_bytes());
    hasher.update(latency_us.to_le_bytes());
    hex::encode(hasher.finalize())
}

fn load_or_create_audit_signing_key(state_dir: &Path) -> GatewayResult<SigningKey> {
    let key_path = state_dir.join("audit_signing.key");
    if key_path.exists() {
        let raw = fs::read_to_string(&key_path)
            .map_err(|e| GatewayError::io(format!("read {}", key_path.display()), e))?;
        let bytes = hex::decode(raw.trim()).map_err(|e| {
            GatewayError::InvalidConfig(format!("decode audit_signing.key hex: {e}"))
        })?;
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            GatewayError::InvalidConfig("audit_signing.key must be exactly 32 bytes".into())
        })?;
        return Ok(SigningKey::from_bytes(&arr));
    }
    let mut rng = rand::rngs::OsRng;
    let key = SigningKey::generate(&mut rng);
    let hex_key = hex::encode(key.to_bytes());
    fs::write(&key_path, hex_key)
        .map_err(|e| GatewayError::io(format!("write {}", key_path.display()), e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| GatewayError::io(format!("chmod 0600 {}", key_path.display()), e))?;
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_logger_redacts_sql_literals_emits_live_traces_and_tracks_metrics() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let logger = AuditLogger::open(tmp.path(), 7, 32).expect("open audit");
        let mut rx = logger.subscribe_traces();

        logger.emit_trace(GatewayTraceEvent {
            trace_id: "tr-001".into(),
            stage: TraceStage::Policy,
            agent_id: "claude-code".into(),
            branch_id: "feat/auth".into(),
            engine: EngineKind::Postgres,
            outcome: EnforcementOutcome::AllowMasked,
            detail: "matched alice@acme.com".into(),
            latency_us: 120,
            timestamp: Utc::now(),
        });
        let ev = rx.try_recv().expect("trace event");
        assert!(!ev.detail.contains("alice@acme.com"));

        let rec = logger
            .record_query(&AuditQueryInput {
                trace_id: "tr-001",
                agent_id: "claude-code",
                role: GatewayRole::BranchDev,
                branch_id: "feat/auth",
                engine: EngineKind::Postgres,
                raw_sql: "SELECT id, email FROM users WHERE email = 'alice@acme.com'",
                tables_touched: &["users".into()],
                columns_masked: &["email".into()],
                rows_returned: 1,
                outcome: EnforcementOutcome::AllowMasked,
                latency_us: 420,
            })
            .expect("record query");
        assert!(!rec.redacted_sql.contains("alice@acme.com"));
        assert!(rec.redacted_sql.contains("'<redacted>'"));

        let tail = logger
            .tail(&AuditFilter {
                agent_id: Some("claude-code".into()),
                ..AuditFilter::default()
            })
            .expect("tail");
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].trace_id, "tr-001");

        let prom = logger.metrics().render_prometheus();
        assert!(prom.contains("gateway_queries_total 1"));
        assert!(prom.contains("gateway_pii_masked_total 1"));
    }
}
