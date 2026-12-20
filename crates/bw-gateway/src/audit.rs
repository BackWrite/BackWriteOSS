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
use regex::Regex;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
}

impl GatewayMetrics {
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
        })
    }
}

/// Append-only SQLite audit store + live [`GatewayTraceEvent`] broadcaster + metrics.
#[derive(Clone)]
pub struct AuditLogger {
    db_path: PathBuf,
    retention_days: u32,
    trace_tx: broadcast::Sender<GatewayTraceEvent>,
    metrics: Arc<GatewayMetrics>,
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
        let (trace_tx, _) = broadcast::channel(trace_channel_capacity.max(32));
        let logger = Self {
            db_path,
            retention_days,
            trace_tx,
            metrics: Arc::new(GatewayMetrics::default()),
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
                 latency_us      INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_gw_audit_ts ON gateway_audit(timestamp);
             CREATE INDEX IF NOT EXISTS idx_gw_audit_agent ON gateway_audit(agent_id);",
        )
        .map_err(|e| GatewayError::storage("initialize gateway_audit.sqlite", e))?;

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
        let redacted_sql = redact_sql_literals(input.raw_sql);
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

        let conn = self.connect()?;
        conn.execute(
            "INSERT INTO gateway_audit (
                 trace_id, timestamp, agent_id, role, branch_id, engine, sql_hash,
                 redacted_sql, tables_json, columns_json, rows_returned, outcome, latency_us
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                rec.trace_id,
                rec.timestamp.to_rfc3339(),
                rec.agent_id,
                rec.role,
                rec.branch_id,
                rec.engine,
                rec.sql_hash,
                rec.redacted_sql,
                tables_json,
                columns_json,
                i64::try_from(rec.rows_returned).unwrap_or(i64::MAX),
                outcome_str,
                i64::try_from(rec.latency_us).unwrap_or(i64::MAX),
            ],
        )
        .map_err(|e| GatewayError::storage("insert gateway_audit row", e))?;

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
