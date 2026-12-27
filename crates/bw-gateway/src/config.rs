// SPDX-License-Identifier: Apache-2.0

//! Declarative `backwrite.toml` configuration for `bw-gateway` covering network
//! port ranges, TLS, cryptography, SQL guardrails, rate limits, audit retention,
//! and approval timeouts, with `BACKWRITE_GATEWAY_*` environment overrides.

use crate::error::{GatewayError, GatewayResult};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

const fn default_idle_in_tx_timeout_ms() -> u64 {
    30_000
}

const fn default_max_explain_cost() -> f64 {
    100_000.0
}

const fn default_max_response_bytes() -> u64 {
    256 * 1024
}

const fn default_max_query_stream_ms() -> u64 {
    30_000
}

const fn default_tls_handshake_timeout_ms() -> u64 {
    5_000
}

const fn default_max_concurrent_tls_handshakes() -> usize {
    128
}

/// Gateway enforcement deployment mode for zero-risk enterprise onboarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeploymentMode {
    /// Shadow / Observe mode: allow queries, log every would-be policy block & shadow-PII hit.
    Observe,
    /// Warn / Soft-Mask mode: allow queries while masking PII and emitting real-time alerts.
    WarnSoftMask,
    /// Full Enforcement mode (default): actively block policy & AST guardrail violations.
    #[default]
    Enforce,
}

/// Top-level `bw-gateway` configuration block loaded from `~/.backwrite/backwrite.toml`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BackwriteGatewayConfig {
    /// Network listener, port range, and TLS settings (`[gateway]`).
    pub gateway: GatewayNetConfig,
    /// Field encryption and blind-index cryptography settings (`[crypto]`).
    pub crypto: CryptoConfig,
    /// SQL AST guardrail and cost-cap settings (`[guardrails]`).
    pub guardrails: GuardrailsConfig,
    /// Per-agent QPS, connection, exfiltration, and circuit-breaker limits (`[limits]`).
    pub limits: LimitsConfig,
    /// Audit log retention and trace-streaming settings (`[audit]`).
    pub audit: AuditConfig,
    /// Human-in-the-loop approval timeout settings (`[approvals]`, Enterprise seam).
    pub approvals: ApprovalsConfig,
}

/// Network and TLS configuration (`[gateway]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewayNetConfig {
    /// Bind IP address (default `"127.0.0.1"`).
    pub listen_addr: String,
    /// Inclusive PostgreSQL proxy port range (default `"6400-6499"`).
    pub pg_proxy_port_range: String,
    /// Inclusive MySQL/MariaDB proxy port range (default `"6500-6599"`).
    pub mysql_proxy_port_range: String,
    /// Whether TLS 1.3 is enabled when certificate/key files are provided (default `true`).
    pub tls_enabled: bool,
    /// When `true` (or when `mtls_enabled = true`), hard-reject plaintext STARTTLS/TCP connections before auth.
    #[serde(default)]
    pub require_tls: bool,
    /// Optional PEM certificate chain path for TLS termination.
    pub tls_cert_path: Option<String>,
    /// Optional PEM private key path for TLS termination.
    pub tls_key_path: Option<String>,
    /// Whether mutual TLS client verification is required (default `false`).
    pub mtls_enabled: bool,
    /// Optional PEM CA bundle path used to verify client certificates when `mtls_enabled = true`.
    #[serde(default)]
    pub mtls_ca_cert_path: Option<String>,
    /// Strict timeout for TLS handshakes in milliseconds (default `5_000`, mitigates slowloris).
    #[serde(default = "default_tls_handshake_timeout_ms")]
    pub tls_handshake_timeout_ms: u64,
    /// Maximum concurrent in-flight TLS handshakes (default `128`).
    #[serde(default = "default_max_concurrent_tls_handshakes")]
    pub max_concurrent_tls_handshakes: usize,
    /// Whether `Backwrite -> Upstream` TCP connections use TLS 1.3 (default `false` for local loopback).
    #[serde(default)]
    pub upstream_tls_enabled: bool,
    /// Optional PEM root CA path used to verify upstream database server certificates (RDS/Cloud SQL/internal PKI).
    #[serde(default)]
    pub upstream_tls_ca_path: Option<String>,
    /// Optional TLS SNI server name override when connecting to upstream over private VPC IPs / PrivateLink.
    #[serde(default)]
    pub upstream_tls_server_name: Option<String>,
    /// Optional PEM client certificate chain for upstream mTLS (`Backwrite -> DB`, e.g. Cloud SQL / banking PG).
    #[serde(default)]
    pub upstream_client_cert_path: Option<String>,
    /// Optional PEM client private key for upstream mTLS (`Backwrite -> DB`).
    #[serde(default)]
    pub upstream_client_key_path: Option<String>,
    /// Explicit opt-in to allow TLS 1.2 on upstream legs (default `false`: TLS 1.3 only).
    #[serde(default)]
    pub upstream_allow_tls_1_2: bool,
    /// Maximum wire packet payload in bytes to mitigate oversized-packet DoS (default `16 MiB`).
    pub max_packet_bytes: usize,
    /// Idle client read timeout in milliseconds to mitigate slow-loris attacks (default `30_000`).
    pub client_read_timeout_ms: u64,
    /// Explicit local development mode; never permits malformed supplied credentials.
    pub allow_anonymous_local: bool,
    /// Deployment enforcement mode (`observe`, `warn_soft_mask`, or `enforce`).
    #[serde(default)]
    pub deployment_mode: DeploymentMode,
    /// Scoped `DeploymentMode` overrides keyed by table/keyspace, branch/database, or engine
    /// (e.g., `{"payments": "enforce", "analytics": "observe"}`). Most-specific key wins.
    #[serde(default)]
    pub deployment_mode_overrides: std::collections::HashMap<String, DeploymentMode>,
}

impl GatewayNetConfig {
    /// Resolves the effective [`DeploymentMode`] for `(engine, branch_or_db, table)`,
    /// preferring the most specific override (`table` -> `branch_or_db` -> `engine` -> global default).
    pub fn effective_deployment_mode(
        &self,
        engine: &str,
        branch_or_db: &str,
        table: Option<&str>,
    ) -> DeploymentMode {
        if let Some(tbl) = table {
            let tbl_lc = tbl.trim().to_ascii_lowercase();
            if let Some(&mode) = self.deployment_mode_overrides.get(&tbl_lc) {
                return mode;
            }
            if let Some(bare) = tbl_lc.rsplit('.').next() {
                if let Some(&mode) = self.deployment_mode_overrides.get(bare) {
                    return mode;
                }
            }
        }
        if let Some(&mode) = self
            .deployment_mode_overrides
            .get(&branch_or_db.trim().to_ascii_lowercase())
        {
            return mode;
        }
        if let Some(&mode) = self
            .deployment_mode_overrides
            .get(&engine.trim().to_ascii_lowercase())
        {
            return mode;
        }
        self.deployment_mode
    }
}

impl Default for GatewayNetConfig {
    fn default() -> Self {
        Self {
            listen_addr: "127.0.0.1".to_string(),
            pg_proxy_port_range: "6400-6499".to_string(),
            mysql_proxy_port_range: "6500-6599".to_string(),
            tls_enabled: true,
            require_tls: false,
            tls_cert_path: None,
            tls_key_path: None,
            mtls_enabled: false,
            mtls_ca_cert_path: None,
            tls_handshake_timeout_ms: default_tls_handshake_timeout_ms(),
            max_concurrent_tls_handshakes: default_max_concurrent_tls_handshakes(),
            upstream_tls_enabled: false,
            upstream_tls_ca_path: None,
            upstream_tls_server_name: None,
            upstream_client_cert_path: None,
            upstream_client_key_path: None,
            upstream_allow_tls_1_2: false,
            max_packet_bytes: 16 * 1024 * 1024,
            client_read_timeout_ms: 30_000,
            allow_anonymous_local: false,
            deployment_mode: DeploymentMode::Enforce,
            deployment_mode_overrides: std::collections::HashMap::new(),
        }
    }
}

/// Cryptographic algorithm and key provider settings (`[crypto]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CryptoConfig {
    /// Authenticated field encryption cipher (default `"aes-256-gcm"`).
    pub algorithm: String,
    /// Blind-index MAC algorithm (default `"hmac-sha256"`).
    pub blind_index: String,
    /// Key provider backend (`"local"`, or Enterprise `"kms"` / `"hsm"`).
    pub key_provider: String,
    /// Active key version identifier used for new encryptions (default `1` -> `enc_v1`).
    pub active_key_version: u32,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            algorithm: "aes-256-gcm".to_string(),
            blind_index: "hmac-sha256".to_string(),
            key_provider: "local".to_string(),
            active_key_version: 1,
        }
    }
}

/// SQL AST guardrail settings (`[guardrails]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuardrailsConfig {
    /// Block writes targeting `env:prod` for non-admin agents (default `true`).
    pub block_prod_writes: bool,
    /// Block dangerous OS/filesystem/privilege-escalation functions (default `true`).
    pub block_dangerous_functions: bool,
    /// Require a non-tautological `WHERE` clause on `UPDATE` and `DELETE` (default `true`).
    pub require_where_on_dml: bool,
    /// Maximum rows injected/enforced on `SELECT` queries (default `1000`).
    pub max_rows: u64,
    /// Block `EXPLAIN` sequential scans exceeding this estimated row count (default `50_000`).
    pub block_seq_scan_over_rows: u64,
    /// Per-transaction `statement_timeout` injected via `SET LOCAL` in milliseconds (default `15_000`).
    pub statement_timeout_ms: u64,
    /// Per-transaction `lock_timeout` injected via `SET LOCAL` in milliseconds (default `5_000`).
    pub lock_timeout_ms: u64,
    /// Per-session `idle_in_transaction_session_timeout` in milliseconds (default `30_000`).
    #[serde(default = "default_idle_in_tx_timeout_ms")]
    pub idle_in_transaction_timeout_ms: u64,
    /// Maximum `EXPLAIN` planner total cost permitted before rejecting query (`0` = disabled, default `100_000.0`).
    #[serde(default = "default_max_explain_cost")]
    pub max_explain_cost: f64,
    /// Inject `SET app.agent_id / statement_timeout / lock_timeout / idle_in_transaction_session_timeout` on PG wire startup.
    #[serde(default)]
    pub inject_session_context: bool,
    /// Run live upstream `EXPLAIN` pre-flight check before forwarding `SELECT` queries when `block_seq_scan_over_rows > 0`.
    #[serde(default)]
    pub preflight_explain: bool,
}

impl Default for GuardrailsConfig {
    fn default() -> Self {
        Self {
            block_prod_writes: true,
            block_dangerous_functions: true,
            require_where_on_dml: true,
            max_rows: 1000,
            block_seq_scan_over_rows: 50_000,
            statement_timeout_ms: 15_000,
            lock_timeout_ms: 5_000,
            idle_in_transaction_timeout_ms: default_idle_in_tx_timeout_ms(),
            max_explain_cost: default_max_explain_cost(),
            inject_session_context: false,
            preflight_explain: false,
        }
    }
}

/// Per-agent rate limit, exfiltration cap, and circuit breaker settings (`[limits]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LimitsConfig {
    /// Maximum queries per second per agent (default `50`).
    pub max_qps_per_agent: u32,
    /// Maximum concurrent connections per agent (default `16`).
    pub max_connections_per_agent: u32,
    /// Maximum concurrent connections per branch (default `64`).
    pub max_connections_per_branch: u32,
    /// Maximum rows returned per minute per agent (default `100_000`).
    pub max_rows_per_minute: u64,
    /// Maximum bytes returned per minute per agent (default `64 MiB`).
    pub max_bytes_per_minute: u64,
    /// Hard per-response payload byte ceiling (default `256 KiB` = `262_144` bytes; `0` disables).
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: u64,
    /// Maximum streaming duration for a single query response in milliseconds (default `30_000`; `0` disables).
    #[serde(default = "default_max_query_stream_ms")]
    pub max_query_stream_ms: u64,
    /// Consecutive `DENY` violations before auto-tripping the agent circuit breaker (default `10`).
    pub circuit_breaker_denies: u32,
    /// Cooldown seconds before a tripped circuit breaker can reset (default `300`).
    pub circuit_breaker_cooldown_sec: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_qps_per_agent: 50,
            max_connections_per_agent: 16,
            max_connections_per_branch: 64,
            max_rows_per_minute: 100_000,
            max_bytes_per_minute: 64 * 1024 * 1024,
            max_response_bytes: default_max_response_bytes(),
            max_query_stream_ms: default_max_query_stream_ms(),
            circuit_breaker_denies: 10,
            circuit_breaker_cooldown_sec: 300,
        }
    }
}

/// Audit log retention and tracing configuration (`[audit]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    /// Local SQLite audit retention in days (`[OSS]` default `7`; `[ENT]` `365+`).
    pub retention_days: u32,
    /// Broadcast capacity for live `GatewayTraceEvent` Canvas subscribers (default `256`).
    pub trace_channel_capacity: usize,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            retention_days: 7,
            trace_channel_capacity: 256,
        }
    }
}

/// Approval gate timeout configuration (`[approvals]`, Enterprise seam).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ApprovalsConfig {
    /// Seconds before a pending human approval expires (default `300`).
    pub timeout_sec: u64,
}

impl Default for ApprovalsConfig {
    fn default() -> Self {
        Self { timeout_sec: 300 }
    }
}

impl BackwriteGatewayConfig {
    /// Loads `bw-gateway` configuration from `<bw_home>/backwrite.toml` (falling back
    /// cleanly to defaults when absent), applies `BACKWRITE_GATEWAY_*` environment
    /// overrides, and validates all invariants.
    ///
    /// # Errors
    /// Returns [`GatewayError::Io`] or [`GatewayError::InvalidConfig`] on malformed values.
    pub fn load(bw_home: &Path) -> GatewayResult<Self> {
        let cfg_path = bw_home.join("backwrite.toml");
        let mut cfg = if cfg_path.exists() {
            let raw = fs::read_to_string(&cfg_path)
                .map_err(|e| GatewayError::io(format!("read {}", cfg_path.display()), e))?;
            toml::from_str::<Self>(&raw).map_err(|e| {
                GatewayError::InvalidConfig(format!("parse {}: {e}", cfg_path.display()))
            })?
        } else {
            Self::default()
        };
        cfg.apply_env_overrides();
        cfg.validate()?;
        Ok(cfg)
    }

    fn apply_env_overrides(&mut self) {
        if let Ok(addr) = std::env::var("BACKWRITE_GATEWAY_LISTEN_ADDR") {
            if !addr.trim().is_empty() {
                self.gateway.listen_addr = addr.trim().to_string();
            }
        }
        if let Ok(raw) = std::env::var("BACKWRITE_GATEWAY_MAX_ROWS") {
            if let Ok(v) = raw.trim().parse::<u64>() {
                self.guardrails.max_rows = v;
            }
        }
        if let Ok(raw) = std::env::var("BACKWRITE_GATEWAY_MAX_QPS") {
            if let Ok(v) = raw.trim().parse::<u32>() {
                self.limits.max_qps_per_agent = v;
            }
        }
        if let Ok(raw) = std::env::var("BACKWRITE_GATEWAY_AUDIT_RETENTION_DAYS") {
            if let Ok(v) = raw.trim().parse::<u32>() {
                self.audit.retention_days = v;
            }
        }
    }

    /// Validates all port ranges, IP bindings, crypto algorithms, and guardrail caps.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] on any invalid setting.
    pub fn validate(&self) -> GatewayResult<()> {
        self.gateway.listen_addr.parse::<IpAddr>().map_err(|_| {
            GatewayError::InvalidConfig(format!(
                "gateway.listen_addr '{}' is not a valid IP address",
                self.gateway.listen_addr
            ))
        })?;
        if self.gateway.allow_anonymous_local
            && !self
                .gateway
                .listen_addr
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
        {
            return Err(GatewayError::InvalidConfig(
                "anonymous development mode requires a loopback listener".into(),
            ));
        }
        parse_port_range(&self.gateway.pg_proxy_port_range, "pg_proxy_port_range")?;
        parse_port_range(
            &self.gateway.mysql_proxy_port_range,
            "mysql_proxy_port_range",
        )?;
        if self.gateway.max_packet_bytes < 4096 {
            return Err(GatewayError::InvalidConfig(
                "gateway.max_packet_bytes must be >= 4096".to_string(),
            ));
        }
        if !self.crypto.algorithm.eq_ignore_ascii_case("aes-256-gcm") {
            return Err(GatewayError::InvalidConfig(format!(
                "unsupported crypto.algorithm '{}'; only 'aes-256-gcm' is permitted",
                self.crypto.algorithm
            )));
        }
        if !self.crypto.blind_index.eq_ignore_ascii_case("hmac-sha256") {
            return Err(GatewayError::InvalidConfig(format!(
                "unsupported crypto.blind_index '{}'; only 'hmac-sha256' is permitted",
                self.crypto.blind_index
            )));
        }
        if !matches!(
            self.crypto.key_provider.to_ascii_lowercase().as_str(),
            "local" | "kms" | "hsm"
        ) {
            return Err(GatewayError::InvalidConfig(format!(
                "unsupported crypto.key_provider '{}'; expected local, kms, or hsm",
                self.crypto.key_provider
            )));
        }
        if self.crypto.active_key_version == 0 {
            return Err(GatewayError::InvalidConfig(
                "crypto.active_key_version must be >= 1".to_string(),
            ));
        }
        if self.guardrails.max_rows == 0 {
            return Err(GatewayError::InvalidConfig(
                "guardrails.max_rows must be >= 1".to_string(),
            ));
        }
        if self.limits.max_qps_per_agent == 0 || self.limits.circuit_breaker_denies == 0 {
            return Err(GatewayError::InvalidConfig(
                "limits.max_qps_per_agent and circuit_breaker_denies must be >= 1".to_string(),
            ));
        }
        Ok(())
    }

    /// Parses and returns the inclusive PostgreSQL proxy port range `(start, end)`.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if malformed.
    pub fn pg_port_range(&self) -> GatewayResult<(u16, u16)> {
        parse_port_range(&self.gateway.pg_proxy_port_range, "pg_proxy_port_range")
    }

    /// Parses and returns the inclusive MySQL/MariaDB proxy port range `(start, end)`.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if malformed.
    pub fn mysql_port_range(&self) -> GatewayResult<(u16, u16)> {
        parse_port_range(
            &self.gateway.mysql_proxy_port_range,
            "mysql_proxy_port_range",
        )
    }
}

/// Parses an inclusive `"start-end"` TCP port range string.
///
/// # Errors
/// Returns [`GatewayError::InvalidConfig`] if invalid or inverted.
pub fn parse_port_range(spec: &str, field: &str) -> GatewayResult<(u16, u16)> {
    let Some((a, b)) = spec.trim().split_once('-') else {
        return Err(GatewayError::InvalidConfig(format!(
            "{field} '{spec}' must be in 'start-end' format"
        )));
    };
    let start: u16 = a
        .trim()
        .parse()
        .map_err(|_| GatewayError::InvalidConfig(format!("{field} start port '{a}' is invalid")))?;
    let end: u16 = b
        .trim()
        .parse()
        .map_err(|_| GatewayError::InvalidConfig(format!("{field} end port '{b}' is invalid")))?;
    if start < 1024 || end < start {
        return Err(GatewayError::InvalidConfig(format!(
            "{field} '{spec}' must satisfy 1024 <= start <= end"
        )));
    }
    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_matches_spec_and_validates() {
        let cfg = BackwriteGatewayConfig::default();
        cfg.validate().expect("default valid");
        assert_eq!(cfg.gateway.listen_addr, "127.0.0.1");
        assert_eq!(cfg.pg_port_range().expect("pg range"), (6400, 6499));
        assert_eq!(cfg.mysql_port_range().expect("mysql range"), (6500, 6599));
        assert_eq!(cfg.guardrails.max_rows, 1000);
        assert_eq!(cfg.guardrails.block_seq_scan_over_rows, 50_000);
        assert_eq!(cfg.limits.max_qps_per_agent, 50);
        assert_eq!(cfg.limits.circuit_breaker_denies, 10);
        assert_eq!(cfg.audit.retention_days, 7);
    }

    #[test]
    fn rejects_invalid_port_range_and_weak_cipher() {
        let mut cfg = BackwriteGatewayConfig::default();
        cfg.crypto.algorithm = "aes-128-ecb".to_string();
        assert!(cfg.validate().is_err());

        let mut cfg2 = BackwriteGatewayConfig::default();
        cfg2.gateway.pg_proxy_port_range = "80-90".to_string();
        assert!(cfg2.validate().is_err());
    }
}
