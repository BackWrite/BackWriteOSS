// SPDX-License-Identifier: Apache-2.0

//! SIEM, OpenTelemetry (OTLP/HTTP JSON), RFC 5424 Syslog, Splunk HEC, Webhook/Slack Alert,
//! and Compliance Evidence Bundle (`pci-dss`, `iso27001`, `soc2`, `gdpr`) exporters.

use crate::audit::{AuditFilter, AuditLogger, GatewayAuditRecord};
use crate::error::{GatewayError, GatewayResult};
use chrono::Utc;
use serde::{Deserialize, Serialize};

/// Supported compliance frameworks for `backwrite audit export --standard <std>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComplianceStandard {
    PciDss,
    Iso27001,
    Soc2,
    Gdpr,
}

impl ComplianceStandard {
    /// Parses a CLI standard slug (`pci-dss`, `iso27001`, `soc2`, `gdpr`).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pci-dss" | "pci" | "pcidss" => Some(Self::PciDss),
            "iso27001" | "iso-27001" | "iso" => Some(Self::Iso27001),
            "soc2" | "soc-2" => Some(Self::Soc2),
            "gdpr" => Some(Self::Gdpr),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PciDss => "pci-dss",
            Self::Iso27001 => "iso27001",
            Self::Soc2 => "soc2",
            Self::Gdpr => "gdpr",
        }
    }
}

/// Formats one [`GatewayAuditRecord`] as an RFC 5424 Syslog line (PRI `134` = local0.info / `132` = local0.warning).
pub fn format_syslog_rfc5424(rec: &GatewayAuditRecord, hostname: &str) -> String {
    let pri = match rec.outcome {
        crate::policy::EnforcementOutcome::Deny => 132,
        _ => 134,
    };
    format!(
        "<{pri}>1 {} {hostname} backwrite-gateway - {} [bw@55555 agent=\"{}\" role=\"{}\" branch=\"{}\" engine=\"{}\" outcome=\"{:?}\" rows=\"{}\" latency_us=\"{}\"] {}",
        rec.timestamp.to_rfc3339(),
        rec.trace_id,
        rec.agent_id,
        rec.role,
        rec.branch_id,
        rec.engine,
        rec.outcome,
        rec.rows_returned,
        rec.latency_us,
        rec.redacted_sql
    )
}

/// Formats one [`GatewayAuditRecord`] as a Splunk HTTP Event Collector (HEC) JSON event.
pub fn format_splunk_hec_event(rec: &GatewayAuditRecord, index: &str) -> serde_json::Value {
    serde_json::json!({
        "time": rec.timestamp.timestamp(),
        "sourcetype": "backwrite:gateway:audit",
        "index": index,
        "event": rec,
    })
}

/// Formats a batch of [`GatewayAuditRecord`] entries as an OpenTelemetry OTLP/HTTP JSON
/// `ExportLogsServiceRequest` payload compatible with Datadog, Splunk, Loki, and OTel Collector.
pub fn format_otlp_logs_json(records: &[GatewayAuditRecord], service_name: &str) -> serde_json::Value {
    let log_records: Vec<serde_json::Value> = records
        .iter()
        .map(|r| {
            let sev_num = match r.outcome {
                crate::policy::EnforcementOutcome::Deny => 17, // ERROR
                crate::policy::EnforcementOutcome::RequireApproval => 13, // WARN
                _ => 9, // INFO
            };
            serde_json::json!({
                "timeUnixNano": r.timestamp.timestamp_nanos_opt().unwrap_or(0).to_string(),
                "severityNumber": sev_num,
                "body": { "stringValue": r.redacted_sql },
                "attributes": [
                    { "key": "bw.trace_id", "value": { "stringValue": r.trace_id } },
                    { "key": "bw.agent_id", "value": { "stringValue": r.agent_id } },
                    { "key": "bw.role", "value": { "stringValue": r.role } },
                    { "key": "bw.branch_id", "value": { "stringValue": r.branch_id } },
                    { "key": "bw.engine", "value": { "stringValue": r.engine } },
                    { "key": "bw.outcome", "value": { "stringValue": format!("{:?}", r.outcome) } },
                    { "key": "bw.rows_returned", "value": { "intValue": r.rows_returned } },
                    { "key": "bw.latency_us", "value": { "intValue": r.latency_us } },
                ]
            })
        })
        .collect();

    serde_json::json!({
        "resourceLogs": [{
            "resource": {
                "attributes": [
                    { "key": "service.name", "value": { "stringValue": service_name } },
                    { "key": "telemetry.sdk.name", "value": { "stringValue": "backwrite-bw-gateway" } }
                ]
            },
            "scopeLogs": [{
                "scope": { "name": "bw_gateway.audit" },
                "logRecords": log_records
            }]
        }]
    })
}

/// Builds a Slack/Webhook alert payload for security anomalies (repeated denials, row spikes, shadow-PII).
pub fn build_security_webhook_alert(
    alert_kind: &str,
    agent_id: &str,
    branch_id: &str,
    summary: &str,
) -> serde_json::Value {
    serde_json::json!({
        "text": format!("[Backwrite Security Alert: {alert_kind}] agent={agent_id} branch={branch_id} — {summary}"),
        "alert_kind": alert_kind,
        "agent_id": agent_id,
        "branch_id": branch_id,
        "summary": summary,
        "timestamp": Utc::now().to_rfc3339(),
    })
}

/// Exports a signed, tamper-evident compliance evidence bundle for `standard`
/// (`pci-dss`, `iso27001`, `soc2`, `gdpr`) combining chain verification proof,
/// control mapping, DLP counters, and redacted audit records.
///
/// # Errors
/// Returns [`GatewayError`] if audit log verification or query fails.
pub fn export_compliance_bundle(
    audit: &AuditLogger,
    standard: ComplianceStandard,
    limit: usize,
) -> GatewayResult<serde_json::Value> {
    let verification = audit.verify_chain()?;
    if !verification.valid {
        return Err(GatewayError::Storage {
            context: "compliance export integrity check".into(),
            detail: verification
                .reason
                .unwrap_or_else(|| "audit chain tampered".into()),
        });
    }
    let records = audit.tail(&AuditFilter {
        limit: limit.clamp(1, 500),
        ..AuditFilter::default()
    })?;
    let controls: &[&str] = match standard {
        ComplianceStandard::PciDss => &[
            "Req 3.4: Render PAN unreadable (AES-256-GCM + Luhn Streaming DLP)",
            "Req 4.2: Strong cryptography in transit (rustls TLS 1.3 + mTLS)",
            "Req 10.2/10.5: Immutable SHA-256 + Ed25519 hash-chained audit logs",
        ],
        ComplianceStandard::Iso27001 => &[
            "A.8.24: Use of cryptography & key management",
            "A.8.15: Tamper-evident security event logging",
            "A.5.15: RBAC/ABAC least-privilege database access control",
        ],
        ComplianceStandard::Soc2 => &[
            "CC6.1: Logical access controls & mTLS identity binding",
            "CC6.7: Encryption in transit & DLP redaction",
            "CC7.2: Continuous anomaly monitoring & audit chain verification",
        ],
        ComplianceStandard::Gdpr => &[
            "Art. 25: Data protection by design (PII masking & shadow-PII DLP)",
            "Art. 32: Pseudonymization, encryption, and tamper-evident access logs",
        ],
    };
    Ok(serde_json::json!({
        "standard": standard.as_str(),
        "exported_at": Utc::now().to_rfc3339(),
        "controls_attested": controls,
        "chain_verification": verification,
        "metrics_snapshot": audit.metrics().snapshot_json(),
        "records_count": records.len(),
        "records": records,
    }))
}

/// Non-blocking bounded async exporter pipeline with exponential backoff,
/// local JSONL dead-letter fallback, and dropped-event telemetry so slow
/// SIEM/Webhook sinks never stall the database proxy hot path.
#[derive(Clone)]
pub struct AsyncExporterPipeline {
    tx: tokio::sync::mpsc::Sender<serde_json::Value>,
    stats: std::sync::Arc<ExporterStats>,
}

/// Atomic delivery, retry, dead-letter, and dropped-event counters for [`AsyncExporterPipeline`].
#[derive(Debug, Default)]
pub struct ExporterStats {
    pub delivered_events: std::sync::atomic::AtomicU64,
    pub dropped_events: std::sync::atomic::AtomicU64,
    pub dead_letter_events: std::sync::atomic::AtomicU64,
}

/// Default maximum dead-letter JSONL file size before rotation (50 MiB).
pub const DEFAULT_MAX_DLQ_BYTES: u64 = 50 * 1024 * 1024;

impl AsyncExporterPipeline {
    /// Spawns a bounded background exporter worker (`capacity` buffered events) with default
    /// `50 MiB` DLQ rotation cap and `0o600` file permissions.
    pub fn spawn<F, Fut>(
        capacity: usize,
        max_retries: usize,
        dead_letter_path: std::path::PathBuf,
        deliver_fn: F,
    ) -> Self
    where
        F: FnMut(serde_json::Value) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        Self::spawn_with_dlq_cap(
            capacity,
            max_retries,
            dead_letter_path,
            DEFAULT_MAX_DLQ_BYTES,
            deliver_fn,
        )
    }

    /// Spawns a bounded background exporter worker with an explicit `max_dlq_bytes` rotation cap
    /// and strict `0o600` Unix permissions on the dead-letter JSONL file so prolonged SIEM outages
    /// can never exhaust disk or expose audit metadata.
    pub fn spawn_with_dlq_cap<F, Fut>(
        capacity: usize,
        max_retries: usize,
        dead_letter_path: std::path::PathBuf,
        max_dlq_bytes: u64,
        mut deliver_fn: F,
    ) -> Self
    where
        F: FnMut(serde_json::Value) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send,
    {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<serde_json::Value>(capacity.max(1));
        let stats = std::sync::Arc::new(ExporterStats::default());
        let bg_stats = std::sync::Arc::clone(&stats);
        let cap_bytes = max_dlq_bytes.max(128);

        tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                let mut delivered = false;
                let mut backoff_ms = 25u64;
                for _attempt in 0..=max_retries {
                    if deliver_fn(payload.clone()).await.is_ok() {
                        bg_stats
                            .delivered_events
                            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        delivered = true;
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(backoff_ms)).await;
                    backoff_ms = (backoff_ms * 2).min(2_000);
                }
                if !delivered {
                    bg_stats
                        .dead_letter_events
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Ok(line) = serde_json::to_string(&payload) {
                        write_bounded_dlq_line(&dead_letter_path, &line, cap_bytes);
                    }
                }
            }
        });

        Self { tx, stats }
    }

    /// Enqueues a JSON event without ever blocking the database proxy hot path.
    /// Returns `false` and increments `dropped_events` when the bounded queue is full.
    pub fn try_enqueue(&self, event: serde_json::Value) -> bool {
        match self.tx.try_send(event) {
            Ok(()) => true,
            Err(_) => {
                self.stats
                    .dropped_events
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                false
            }
        }
    }

    /// Returns a snapshot of `(delivered, dead_letter, dropped)` counters.
    pub fn stats_snapshot(&self) -> (u64, u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (
            self.stats.delivered_events.load(Relaxed),
            self.stats.dead_letter_events.load(Relaxed),
            self.stats.dropped_events.load(Relaxed),
        )
    }
}

/// Deduplicating / rate-limiting alert gate keyed by `(alert_kind, agent_id, branch_id)`.
/// Prevents a looping AI agent hitting 500 blocked queries/sec from flooding Slack/PagerDuty
/// by emitting 1 grouped alert per `cooldown` window with `suppressed_count`.
type AlertDedupMap = std::collections::HashMap<(String, String, String), (std::time::Instant, u64)>;

#[derive(Debug, Clone)]
pub struct AlertDeduplicator {
    cooldown: std::time::Duration,
    state: std::sync::Arc<std::sync::Mutex<AlertDedupMap>>,
}

impl AlertDeduplicator {
    /// Creates a new [`AlertDeduplicator`] with the given per-key `cooldown` window.
    pub fn new(cooldown: std::time::Duration) -> Self {
        Self {
            cooldown,
            state: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Evaluates whether an alert for `(alert_kind, agent_id, branch_id)` should fire now.
    /// Returns `Some(payload)` (including `suppressed_since_last`) when the cooldown elapsed,
    /// or `None` when suppressed within the active window.
    pub fn check_and_build(
        &self,
        alert_kind: &str,
        agent_id: &str,
        branch_id: &str,
        summary: &str,
    ) -> Option<serde_json::Value> {
        let key = (
            alert_kind.to_string(),
            agent_id.to_string(),
            branch_id.to_string(),
        );
        let now = std::time::Instant::now();
        let mut guard = self.state.lock().ok()?;
        if let Some((last_sent, suppressed)) = guard.get_mut(&key) {
            if now.duration_since(*last_sent) < self.cooldown {
                *suppressed += 1;
                return None;
            }
            let prev_suppressed = *suppressed;
            *last_sent = now;
            *suppressed = 0;
            let mut payload = build_security_webhook_alert(alert_kind, agent_id, branch_id, summary);
            payload["suppressed_since_last"] = serde_json::json!(prev_suppressed);
            return Some(payload);
        }
        guard.insert(key, (now, 0));
        let mut payload = build_security_webhook_alert(alert_kind, agent_id, branch_id, summary);
        payload["suppressed_since_last"] = serde_json::json!(0);
        Some(payload)
    }
}

fn write_bounded_dlq_line(path: &std::path::Path, line: &str, max_bytes: u64) {
    use std::io::Write;
    let next_len = (line.len() + 1) as u64;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len().saturating_add(next_len) > max_bytes {
            let rotated = path.with_extension("jsonl.1");
            let _ = std::fs::rename(path, &rotated);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&rotated, std::fs::Permissions::from_mode(0o600));
            }
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
}
