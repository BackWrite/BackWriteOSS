// SPDX-License-Identifier: Apache-2.0

//! Multi-engine wire-protocol proxy suite (`postgres`, `mysql`, `mariadb`,
//! `embedded` SQLite/DuckDB, `clickhouse`, `resp` Valkey) sharing a unified
//! [`GatewayPipeline`] and [`GatewayServer`] connection multiplexer.

pub mod clickhouse;
pub mod conn_tracker;
pub mod dynamodb;
pub mod embedded;
pub mod firestore;
pub mod mariadb;
pub mod mongo;
pub mod mssql;
pub mod mysql;
pub mod oracle;
pub mod parity;
pub mod postgres;
pub mod resp;
pub mod search_vector;
pub mod tier3_engines;
pub mod upstream;
pub mod warehouse;

use crate::ast_guard::{parse_and_guard_sql, rewrite_sql, ParsedSql, RewrittenSql, SqlDialect};
use crate::audit::{AuditLogger, AuditQueryInput, GatewayTraceEvent, TraceStage};
use crate::auth::{SessionContext, TokenAuthority};
use crate::config::BackwriteGatewayConfig;
use crate::crypto::{ColumnPolicy, CryptoEngine};
use crate::error::{GatewayError, GatewayResult};
use crate::limits::RateLimiter;
use crate::policy::{
    EnforcementOutcome, GatewayPolicyEngine, PolicyDecision, PolicyEvaluator, PolicyRequest,
    PolicyRuleSet, TargetEnvironment,
};
use async_trait::async_trait;
use bw_engine::catalog::EngineKind;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::watch;

/// Pluggable wire-protocol proxy server interface implemented by each engine proxy.
#[async_trait]
pub trait WireProxy: Send + Sync {
    /// Returns the canonical wire protocol identifier (e.g., `"postgres"`, `"mysql"`, `"resp"`).
    fn protocol_name(&self) -> &'static str;

    /// Runs the proxy listener until `shutdown_rx` signals `true`, draining active sockets cleanly.
    ///
    /// # Errors
    /// Returns [`GatewayError::Io`] or [`GatewayError::WireProtocol`] on fatal listener failure.
    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()>;
}

/// Active route entry mapping a branch proxy listener to its upstream engine target.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyRoute {
    /// Owning Backwrite instance name.
    pub instance: String,
    /// Target branch name or ID.
    pub branch_id: String,
    /// Target database engine family.
    pub engine: EngineKind,
    /// Target environment (`env:cow_branch`, `env:reconstruct_masked`, `env:prod`).
    pub environment: TargetEnvironment,
    /// Local address where the gateway proxy listens.
    pub listen_addr: SocketAddr,
    /// Upstream database TCP address (`127.0.0.1:<engine_port>`).
    pub upstream_addr: SocketAddr,
    /// Timestamp when this proxy listener started.
    pub started_at: DateTime<Utc>,
}

/// Result of preparing a SQL statement through Parse -> Policy -> Rewrite.
#[derive(Debug, Clone)]
pub struct PreparedQuery {
    /// Unique trace correlation ID (`tr-...`).
    pub trace_id: String,
    /// Parsed SQL metadata.
    pub parsed: ParsedSql,
    /// 7-layer policy decision.
    pub decision: PolicyDecision,
    /// Effective rule set used for column masking on response.
    pub rules: PolicyRuleSet,
    /// Final rewritten SQL ready for upstream execution.
    pub rewritten: RewrittenSql,
    /// Pipeline start timestamp for latency accounting.
    pub started: Instant,
}

/// Shared per-branch table -> columns metadata cache for live TCP wire proxies.
pub type BranchSchemaCache = Arc<RwLock<HashMap<String, HashMap<String, Vec<String>>>>>;

/// Runtime configuration for automatic Tailscale LocalAPI `WhoIs` session binding.
#[derive(Clone, Debug)]
pub struct TailscaleWhoIsBinding {
    /// LocalAPI client (Unix domain socket or loopback HTTP).
    pub client: Arc<bw_connectivity::tunnels::TailscaleWhoIsClient>,
    /// When true, also invoke `WhoIs` for non-Tailnet peer IPs (intended for local tests).
    pub force_non_tailnet: bool,
}

/// Thread-safe slot holding an optional [`TailscaleWhoIsBinding`].
pub type TailscaleWhoIsSlot = Arc<RwLock<Option<TailscaleWhoIsBinding>>>;

/// Unified security pipeline shared by all engine wire proxies and HTTP/MCP query routes.
#[derive(Clone, Debug)]
pub struct GatewayPipeline {
    /// Loaded gateway configuration.
    pub config: BackwriteGatewayConfig,
    /// Cryptography & PII engine (`AES-256-GCM` + `HMAC-SHA256`).
    pub crypto: CryptoEngine,
    /// 7-layer policy evaluator.
    pub policy: GatewayPolicyEngine,
    /// Ephemeral token & local JWT authority.
    pub auth: TokenAuthority,
    /// Rate limiter, concurrency cap, and circuit breaker.
    pub limits: RateLimiter,
    /// Append-only SQLite audit log + live canvas trace broadcaster.
    pub audit: AuditLogger,
    /// Live per-branch table -> columns metadata cache for `SELECT *` expansion on TCP wire proxies.
    pub schema_cache: BranchSchemaCache,
    /// Lock-free hot-synced certificate revocation list (full 64-hex SHA-256 fingerprints).
    pub revoked_certs: crate::auth::RevokedCertStore,
    /// Live TCP/HTTP connection tracker with `<100ms` kill-switch revocation.
    pub conn_tracker: conn_tracker::ProxyConnTracker,
    /// Durable wire-level HITL approval pause/hold queue (`gateway_hitl.sqlite`).
    pub hitl: crate::hitl::HitlApprovalQueue,
    /// Optional Tailscale LocalAPI `WhoIs` binding for automatic
    /// zero-token Tailnet peer identity binding on accepted TCP connections.
    pub tailscale_whois: TailscaleWhoIsSlot,
}

impl GatewayPipeline {
    /// Configures a Tailscale LocalAPI `WhoIs` client on the live gateway pipeline.
    /// Set `force_non_tailnet = true` only in tests where peers connect over `127.0.0.1`.
    pub fn set_tailscale_whois(
        &self,
        client: Option<Arc<bw_connectivity::tunnels::TailscaleWhoIsClient>>,
        force_non_tailnet: bool,
    ) {
        if let Ok(mut guard) = self.tailscale_whois.write() {
            *guard = client.map(|client| TailscaleWhoIsBinding {
                client,
                force_non_tailnet,
            });
        }
    }

    /// Resolves a peer TCP socket address through Tailscale `WhoIs` (when configured and
    /// `peer_addr` is a Tailnet IP `100.64.0.0/10` / `fd7a:115c:a1e0::/48`, or forced in tests)
    /// and binds `agent_id` + `role` directly onto the returned [`SessionContext`].
    pub async fn resolve_tailnet_session(
        &self,
        peer_addr: SocketAddr,
        mut fallback: SessionContext,
    ) -> SessionContext {
        let cfg = self.tailscale_whois.read().ok().and_then(|g| g.clone());
        let Some(binding) = cfg else {
            return fallback;
        };
        if !binding.force_non_tailnet && !bw_connectivity::tunnels::is_tailscale_ip(peer_addr.ip())
        {
            return fallback;
        }
        match binding.client.whois(peer_addr).await {
            Ok(bound) => {
                fallback.agent_id = bound.agent_id;
                if let Some(role) = crate::auth::GatewayRole::parse(&bound.role) {
                    fallback.role = role;
                }
                fallback
            }
            Err(err) => {
                tracing::warn!(%peer_addr, %err, "Tailscale WhoIs lookup failed; falling back to default session");
                fallback
            }
        }
    }
    /// Persists authorization before upstream execution so an unavailable audit store cannot be bypassed.
    pub fn record_admission(
        &self,
        session: &SessionContext,
        branch_id: &str,
        engine: EngineKind,
        raw_sql: &str,
        trace_id: &str,
        tables: &[String],
    ) -> GatewayResult<()> {
        self.audit.record_authorization(&AuditQueryInput {
            trace_id: &format!("{trace_id}-admitted"),
            agent_id: &session.agent_id,
            role: session.role,
            branch_id,
            engine,
            raw_sql,
            tables_touched: tables,
            columns_masked: &[],
            rows_returned: 0,
            outcome: EnforcementOutcome::Allow,
            latency_us: 0,
        })?;
        Ok(())
    }

    /// Registers or updates cached columns for `table` on `branch_id` so TCP wire proxies
    /// expand `SELECT *` cleanly without leaking `DENY_HIDDEN` columns.
    pub fn register_branch_schema(&self, branch_id: &str, table: &str, columns: Vec<String>) {
        if columns.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.schema_cache.write() {
            guard
                .entry(branch_id.to_string())
                .or_default()
                .insert(table.to_ascii_lowercase(), columns);
        }
    }

    /// Returns a cloned table -> columns schema map cached for `branch_id`.
    pub fn get_branch_schema(&self, branch_id: &str) -> HashMap<String, Vec<String>> {
        self.schema_cache
            .read()
            .ok()
            .and_then(|g| g.get(branch_id).cloned())
            .unwrap_or_default()
    }

    /// Authenticates an optional wire-supplied `bw_tok_...` or JWT bearer credential.
    ///
    /// When `presented_secret` is `Some` and looks like a Backwrite token (`bw_tok_...`)
    /// or JWT (`a.b.c`), verifies it fail-closed and returns the authenticated [`SessionContext`];
    /// otherwise returns `fallback` unchanged.
    ///
    /// # Errors
    /// Returns [`GatewayError::AuthFailed`] if a Backwrite token or JWT was presented
    /// and failed verification or was revoked.
    pub fn authenticate_wire_secret(
        &self,
        presented_secret: Option<&str>,
        branch_id: &str,
        fallback: &SessionContext,
    ) -> GatewayResult<SessionContext> {
        let Some(raw) = presented_secret.map(str::trim).filter(|s| !s.is_empty()) else {
            if fallback.token_id.is_some() || fallback.expires_at.is_some() {
                self.auth.validate_session(fallback, branch_id)?;
                return Ok(fallback.clone());
            }
            if self.config.gateway.allow_anonymous_local {
                return Ok(fallback.clone());
            }
            return Err(GatewayError::AuthFailed(
                "gateway credential required".into(),
            ));
        };
        let token = raw.strip_prefix("Bearer ").unwrap_or(raw).trim();
        if token.starts_with("bw_tok_") {
            let sess = self.auth.verify_proxy_token(token)?;
            if let Some(ref scope) = sess.branch_scope {
                if scope != branch_id {
                    return Err(GatewayError::AuthFailed(format!(
                        "token scoped to branch '{scope}', cannot access '{branch_id}'"
                    )));
                }
            }
            return Ok(sess);
        }
        if token.matches('.').count() == 2 && token.len() > 32 {
            let claims = self.auth.verify_test_jwt(token)?;
            let role = crate::auth::GatewayRole::parse(&claims.role)
                .ok_or_else(|| GatewayError::AuthFailed("invalid JWT role claim".into()))?;
            return Ok(SessionContext {
                agent_id: claims.sub,
                role,
                tenant_id: claims.tenant_id,
                branch_scope: Some(branch_id.to_string()),
                token_id: None,
                expires_at: chrono::DateTime::from_timestamp(claims.exp, 0),
            });
        }
        Err(GatewayError::AuthFailed(
            "unsupported or malformed gateway credential".into(),
        ))
    }
    /// Evaluates one incoming SQL query across Rate Limits -> Parse -> 7-Layer Policy -> Rewrite,
    /// emitting live [`GatewayTraceEvent`] frames and recording denials to SQLite audit.
    ///
    /// # Errors
    /// Returns [`GatewayError::RateLimited`], [`GatewayError::SqlGuardrailRejected`],
    /// [`GatewayError::PolicyDenied`], or [`GatewayError::ApprovalRequired`].
    pub fn prepare_sql(
        &self,
        session: &SessionContext,
        branch_id: &str,
        engine: EngineKind,
        environment: TargetEnvironment,
        raw_sql: &str,
        table_columns: &HashMap<String, Vec<String>>,
    ) -> GatewayResult<PreparedQuery> {
        self.auth.validate_session(session, branch_id)?;
        let started = Instant::now();
        let trace_id = format!("tr-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);

        // 1. Rate-limit & circuit-breaker gate.
        if let Err(err) = self.limits.check_query_rate(&session.agent_id) {
            self.audit.record_query(&AuditQueryInput {
                trace_id: &trace_id,
                agent_id: &session.agent_id,
                role: session.role,
                branch_id,
                engine,
                raw_sql,
                tables_touched: &[],
                columns_masked: &[],
                rows_returned: 0,
                outcome: EnforcementOutcome::Deny,
                latency_us: elapsed_us(started),
            })?;
            self.audit.emit_trace(GatewayTraceEvent {
                trace_id,
                stage: TraceStage::Alert,
                agent_id: session.agent_id.clone(),
                branch_id: branch_id.to_string(),
                engine,
                outcome: EnforcementOutcome::Deny,
                detail: err.to_string(),
                latency_us: elapsed_us(started),
                timestamp: Utc::now(),
            });
            return Err(err);
        }

        // 2. Stage: Parse + AST Guardrails.
        let dialect = SqlDialect::from_engine(engine);
        let parsed = match parse_and_guard_sql(
            raw_sql,
            dialect,
            self.config.guardrails.block_dangerous_functions,
        ) {
            Ok(p) => {
                self.audit.emit_trace(GatewayTraceEvent {
                    trace_id: trace_id.clone(),
                    stage: TraceStage::Parse,
                    agent_id: session.agent_id.clone(),
                    branch_id: branch_id.to_string(),
                    engine,
                    outcome: EnforcementOutcome::Allow,
                    detail: format!("parsed {:?} on tables {:?}", p.kind, p.tables),
                    latency_us: elapsed_us(started),
                    timestamp: Utc::now(),
                });
                p
            }
            Err(err) => {
                let reason = err.to_string();
                self.handle_deny(&DenyAuditCtx {
                    trace_id: &trace_id,
                    session,
                    branch_id,
                    engine,
                    raw_sql,
                    tables: &[],
                    reason: &reason,
                    started,
                });
                return Err(err);
            }
        };

        // 3. Stage: 7-Layer Policy Evaluation.
        let rules = self.policy.resolve_ruleset(&session.agent_id, session.role);
        let policy_req = PolicyRequest {
            agent_id: session.agent_id.clone(),
            role: session.role,
            environment,
            db_action: parsed.db_action,
            table_action: parsed.table_action,
            tables: parsed.tables.clone(),
            columns: parsed.columns.clone(),
            data_plane: parsed.data_plane,
            is_write: parsed.is_write,
        };
        let decision = self.policy.evaluate(&policy_req);
        self.audit.emit_trace(GatewayTraceEvent {
            trace_id: trace_id.clone(),
            stage: TraceStage::Policy,
            agent_id: session.agent_id.clone(),
            branch_id: branch_id.to_string(),
            engine,
            outcome: decision.outcome,
            detail: format!("layer={}: {}", decision.decided_by_layer, decision.reason),
            latency_us: elapsed_us(started),
            timestamp: Utc::now(),
        });

        match decision.outcome {
            EnforcementOutcome::Deny => {
                self.handle_deny(&DenyAuditCtx {
                    trace_id: &trace_id,
                    session,
                    branch_id,
                    engine,
                    raw_sql,
                    tables: &parsed.tables,
                    reason: &decision.reason,
                    started,
                });
                let eff_mode = self.config.gateway.effective_deployment_mode(
                    engine.as_str(),
                    branch_id,
                    parsed.tables.first().map(String::as_str),
                );
                if matches!(
                    eff_mode,
                    crate::config::DeploymentMode::Observe
                        | crate::config::DeploymentMode::WarnSoftMask
                ) {
                    tracing::warn!(
                        mode = ?eff_mode,
                        agent_id = %session.agent_id,
                        branch_id,
                        layer = decision.decided_by_layer,
                        reason = %decision.reason,
                        "deployment_mode shadow/warn: would-be policy deny logged without blocking"
                    );
                } else {
                    return Err(GatewayError::PolicyDenied {
                        layer: decision.decided_by_layer,
                        reason: decision.reason,
                    });
                }
            }
            EnforcementOutcome::RequireApproval => {
                let approval_id =
                    format!("apr-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
                self.audit.record_query(&AuditQueryInput {
                    trace_id: &trace_id,
                    agent_id: &session.agent_id,
                    role: session.role,
                    branch_id,
                    engine,
                    raw_sql,
                    tables_touched: &parsed.tables,
                    columns_masked: &[],
                    rows_returned: 0,
                    outcome: EnforcementOutcome::RequireApproval,
                    latency_us: elapsed_us(started),
                })?;
                return Err(GatewayError::ApprovalRequired {
                    approval_id,
                    reason: decision.reason,
                });
            }
            EnforcementOutcome::Allow
            | EnforcementOutcome::AllowMasked
            | EnforcementOutcome::DryRun => {}
        }

        // 4. Stage: AST Rewriting (`SELECT *`, RLS, `LIMIT`, Blind-Index, PII Encryption, `DRY_RUN`).
        let dry_run = decision.outcome == EnforcementOutcome::DryRun;
        let rewritten = match rewrite_sql(
            &parsed,
            &rules,
            session,
            &self.crypto,
            table_columns,
            dry_run,
        ) {
            Ok(rw) => {
                self.audit.emit_trace(GatewayTraceEvent {
                    trace_id: trace_id.clone(),
                    stage: TraceStage::Rewrite,
                    agent_id: session.agent_id.clone(),
                    branch_id: branch_id.to_string(),
                    engine,
                    outcome: decision.outcome,
                    detail: format!("rewrites={:?}", rw.rewrites_applied),
                    latency_us: elapsed_us(started),
                    timestamp: Utc::now(),
                });
                rw
            }
            Err(err) => {
                let reason = err.to_string();
                self.handle_deny(&DenyAuditCtx {
                    trace_id: &trace_id,
                    session,
                    branch_id,
                    engine,
                    raw_sql,
                    tables: &parsed.tables,
                    reason: &reason,
                    started,
                });
                return Err(err);
            }
        };

        self.limits.record_allow(&session.agent_id);
        self.record_admission(
            session,
            branch_id,
            engine,
            raw_sql,
            &trace_id,
            &parsed.tables,
        )?;
        Ok(PreparedQuery {
            trace_id,
            parsed,
            decision,
            rules,
            rewritten,
            started,
        })
    }

    /// Transforms an upstream result set (column names + string rows) according to
    /// Layer 4 column policies, enforces egress row/byte quotas, emits `Mask`/`Respond`
    /// traces, and appends the final audit record.
    ///
    /// # Errors
    /// Returns [`GatewayError::Crypto`] or [`GatewayError::RateLimited`].
    pub fn transform_and_audit_result(
        &self,
        ctx: &ResultAuditCtx<'_>,
        columns: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    ) -> GatewayResult<TransformedResult> {
        let prep = ctx.prep;
        let session = ctx.session;
        let branch_id = ctx.branch_id;
        let engine = ctx.engine;
        let raw_sql = ctx.raw_sql;
        let primary_table = prep.parsed.tables.first().map(String::as_str);
        let mut visible_indices = Vec::new();
        let mut visible_cols = Vec::new();
        let mut col_policies = Vec::new();
        let mut masked_col_names = Vec::new();

        for (idx, col) in columns.iter().enumerate() {
            let pol = prep.rules.column_policy(primary_table, col);
            if pol == ColumnPolicy::DenyHidden {
                if !masked_col_names.contains(col) {
                    masked_col_names.push(col.clone());
                }
                continue;
            }
            if matches!(
                pol,
                ColumnPolicy::MaskRead
                    | ColumnPolicy::CiphertextOnly
                    | ColumnPolicy::BlindIndexOnly
                    | ColumnPolicy::SyntheticSwap
            ) && !masked_col_names.contains(col)
            {
                masked_col_names.push(col.clone());
            }
            visible_indices.push(idx);
            visible_cols.push(col.clone());
            col_policies.push(pol);
        }

        let tbl_prefix = primary_table.unwrap_or("table");
        let mut out_rows = Vec::with_capacity(rows.len());
        let mut egress_bytes = 0u64;

        for row in rows {
            let mut out_row = Vec::with_capacity(visible_indices.len());
            for (slot, &orig_idx) in visible_indices.iter().enumerate() {
                let col_name = &visible_cols[slot];
                let pol = col_policies[slot];
                let cell = row.get(orig_idx).cloned().flatten();
                match cell {
                    None => out_row.push(None),
                    Some(raw_val) => {
                        let aad = format!("{tbl_prefix}.{col_name}");
                        let mut transformed = self
                            .crypto
                            .transform_for_read(&raw_val, pol, col_name, &aad)?;
                        if ctx.session.role != crate::auth::GatewayRole::Admin {
                            if let Some(s) = transformed {
                                let dlp = crate::dlp::redact_content_dlp(&s);
                                if !dlp.findings.is_empty() {
                                    self.audit.metrics().record_dlp_findings(&dlp.findings);
                                    transformed = Some(dlp.redacted);
                                } else {
                                    transformed = Some(s);
                                }
                            }
                        }
                        if let Some(ref s) = transformed {
                            egress_bytes =
                                egress_bytes.saturating_add(u64::try_from(s.len()).unwrap_or(0));
                        }
                        out_row.push(transformed);
                    }
                }
            }
            out_rows.push(out_row);
        }

        let row_count = u64::try_from(out_rows.len()).unwrap_or(0);
        self.limits
            .record_egress(&session.agent_id, row_count, egress_bytes)?;

        let lat = elapsed_us(prep.started);
        self.audit.emit_trace(GatewayTraceEvent {
            trace_id: prep.trace_id.clone(),
            stage: TraceStage::Mask,
            agent_id: session.agent_id.clone(),
            branch_id: branch_id.to_string(),
            engine,
            outcome: prep.decision.outcome,
            detail: format!(
                "masked_columns={:?} rows={row_count} egress_bytes={egress_bytes}",
                masked_col_names
            ),
            latency_us: lat,
            timestamp: Utc::now(),
        });

        self.audit.record_query(&AuditQueryInput {
            trace_id: &prep.trace_id,
            agent_id: &session.agent_id,
            role: session.role,
            branch_id,
            engine,
            raw_sql,
            tables_touched: &prep.parsed.tables,
            columns_masked: &masked_col_names,
            rows_returned: row_count,
            outcome: prep.decision.outcome,
            latency_us: lat,
        })?;

        self.audit.emit_trace(GatewayTraceEvent {
            trace_id: prep.trace_id.clone(),
            stage: TraceStage::Respond,
            agent_id: session.agent_id.clone(),
            branch_id: branch_id.to_string(),
            engine,
            outcome: prep.decision.outcome,
            detail: format!("completed in {lat}us"),
            latency_us: lat,
            timestamp: Utc::now(),
        });

        Ok(TransformedResult {
            columns: visible_cols,
            rows: out_rows,
            columns_masked: masked_col_names,
        })
    }

    fn handle_deny(&self, ctx: &DenyAuditCtx<'_>) {
        let tripped = self.limits.record_deny(&ctx.session.agent_id);
        if tripped {
            if let Some(ref tid) = ctx.session.token_id {
                if let Err(error) = self.auth.revoke_token(tid) {
                    tracing::error!(%error, "durable circuit-breaker revocation failed");
                }
            }
            self.audit.emit_trace(GatewayTraceEvent {
                trace_id: ctx.trace_id.to_string(),
                stage: TraceStage::Alert,
                agent_id: ctx.session.agent_id.clone(),
                branch_id: ctx.branch_id.to_string(),
                engine: ctx.engine,
                outcome: EnforcementOutcome::Deny,
                detail: format!(
                    "circuit_breaker.tripped for agent '{}' after repeated DENY violations",
                    ctx.session.agent_id
                ),
                latency_us: elapsed_us(ctx.started),
                timestamp: Utc::now(),
            });
        }
        let _ = self.audit.record_query(&AuditQueryInput {
            trace_id: ctx.trace_id,
            agent_id: &ctx.session.agent_id,
            role: ctx.session.role,
            branch_id: ctx.branch_id,
            engine: ctx.engine,
            raw_sql: ctx.raw_sql,
            tables_touched: ctx.tables,
            columns_masked: &[],
            rows_returned: 0,
            outcome: EnforcementOutcome::Deny,
            latency_us: elapsed_us(ctx.started),
        });
        self.audit.emit_trace(GatewayTraceEvent {
            trace_id: ctx.trace_id.to_string(),
            stage: TraceStage::Respond,
            agent_id: ctx.session.agent_id.clone(),
            branch_id: ctx.branch_id.to_string(),
            engine: ctx.engine,
            outcome: EnforcementOutcome::Deny,
            detail: ctx.reason.to_string(),
            latency_us: elapsed_us(ctx.started),
            timestamp: Utc::now(),
        });
    }
}

/// Context passed into [`GatewayPipeline::transform_and_audit_result`].
#[derive(Debug, Clone, Copy)]
pub struct ResultAuditCtx<'a> {
    /// Prepared query plan from [`GatewayPipeline::prepare_sql`].
    pub prep: &'a PreparedQuery,
    /// Authenticated session.
    pub session: &'a SessionContext,
    /// Target branch name or ID.
    pub branch_id: &'a str,
    /// Target engine family.
    pub engine: EngineKind,
    /// Original raw SQL statement.
    pub raw_sql: &'a str,
}

/// Masked and hidden-column-stripped query result returned by [`GatewayPipeline::transform_and_audit_result`].
#[derive(Debug, Clone)]
pub struct TransformedResult {
    /// Visible column names after stripping `DENY_HIDDEN`.
    pub columns: Vec<String>,
    /// Masked/decrypted rows.
    pub rows: Vec<Vec<Option<String>>>,
    /// Names of columns masked, encrypted, or stripped.
    pub columns_masked: Vec<String>,
}

/// Options for launching a branch wire proxy via [`GatewayServer::start_proxy`].
#[derive(Clone)]
pub struct StartProxyOptions {
    /// Owning Backwrite instance name.
    pub instance: String,
    /// Branch name or ID.
    pub branch_id: String,
    /// Target database engine.
    pub engine: EngineKind,
    /// Target environment (`env:cow_branch`, `env:reconstruct_masked`, `env:prod`).
    pub environment: TargetEnvironment,
    /// Local address for the gateway proxy listener.
    pub bind_addr: SocketAddr,
    /// Upstream database address.
    pub upstream_addr: SocketAddr,
    /// Default authenticated session applied to wire connections.
    pub default_session: SessionContext,
    /// Optional TLS 1.3 (or mTLS in ENT) server configuration for wire listeners.
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
}

impl std::fmt::Debug for StartProxyOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartProxyOptions")
            .field("instance", &self.instance)
            .field("branch_id", &self.branch_id)
            .field("engine", &self.engine)
            .field("environment", &self.environment)
            .field("bind_addr", &self.bind_addr)
            .field("upstream_addr", &self.upstream_addr)
            .field("tls_enabled", &self.tls_config.is_some())
            .finish()
    }
}

struct DenyAuditCtx<'a> {
    trace_id: &'a str,
    session: &'a SessionContext,
    branch_id: &'a str,
    engine: EngineKind,
    raw_sql: &'a str,
    tables: &'a [String],
    reason: &'a str,
    started: Instant,
}

struct RunningProxy {
    route: ProxyRoute,
    shutdown_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<GatewayResult<()>>,
}

/// Connection router & multiplexer supervising active per-branch wire proxies with graceful drain.
#[derive(Clone)]
pub struct GatewayServer {
    pipeline: GatewayPipeline,
    active: Arc<RwLock<HashMap<String, RunningProxy>>>,
}

impl std::fmt::Debug for GatewayServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GatewayServer")
            .field("active_count", &self.list_routes().len())
            .finish()
    }
}

impl GatewayServer {
    /// Creates a new [`GatewayServer`] backed by `pipeline`.
    pub fn new(pipeline: GatewayPipeline) -> Self {
        Self {
            pipeline,
            active: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Returns a reference to the shared [`GatewayPipeline`].
    pub fn pipeline(&self) -> &GatewayPipeline {
        &self.pipeline
    }

    /// Starts an engine-appropriate wire proxy for `opts.branch_id` listening on `opts.bind_addr`
    /// and forwarding inspected traffic to `opts.upstream_addr`.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] or [`GatewayError::Io`] on failure.
    pub async fn start_proxy(&self, opts: StartProxyOptions) -> GatewayResult<ProxyRoute> {
        let listener = tokio::net::TcpListener::bind(opts.bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind proxy {}", opts.bind_addr), e))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| GatewayError::io("resolve proxy local_addr", e))?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let route = ProxyRoute {
            instance: opts.instance,
            branch_id: opts.branch_id.clone(),
            engine: opts.engine,
            environment: opts.environment,
            listen_addr: actual_addr,
            upstream_addr: opts.upstream_addr,
            started_at: Utc::now(),
        };

        let pipeline = self.pipeline.clone();
        let route_bg = route.clone();
        let default_session = opts.default_session;
        let tls_cfg = if opts.tls_config.is_some() {
            opts.tls_config
        } else if self.pipeline.config.gateway.tls_enabled {
            match (
                self.pipeline.config.gateway.tls_cert_path.as_deref(),
                self.pipeline.config.gateway.tls_key_path.as_deref(),
            ) {
                (Some(cert), Some(key)) => {
                    let ca_path = if self.pipeline.config.gateway.mtls_enabled {
                        let ca = self
                            .pipeline
                            .config
                            .gateway
                            .mtls_ca_cert_path
                            .as_deref()
                            .ok_or_else(|| {
                                GatewayError::Tls(
                                    "gateway.mtls_enabled=true requires gateway.mtls_ca_cert_path"
                                        .into(),
                                )
                            })?;
                        Some(std::path::Path::new(ca))
                    } else {
                        None
                    };
                    Some(crate::auth::load_tls_server_config_with_mtls(
                        std::path::Path::new(cert),
                        std::path::Path::new(key),
                        ca_path,
                    )?)
                }
                (Some(_), None) | (None, Some(_)) => {
                    return Err(GatewayError::Tls(
                        "both gateway.tls_cert_path and gateway.tls_key_path must be set".into(),
                    ));
                }
                (None, None) => None,
            }
        } else {
            None
        };
        let engine = opts.engine;
        let task = tokio::spawn(async move {
            match engine {
                EngineKind::Postgres => {
                    postgres::serve_postgres_listener(
                        listener,
                        pipeline,
                        route_bg,
                        default_session,
                        tls_cfg,
                        shutdown_rx,
                    )
                    .await
                }
                EngineKind::Mysql => {
                    mysql::serve_mysql_listener_tls(
                        listener,
                        pipeline,
                        route_bg,
                        default_session,
                        SqlDialect::Mysql,
                        tls_cfg,
                        shutdown_rx,
                    )
                    .await
                }
                EngineKind::Mariadb => {
                    mariadb::serve_mariadb_listener_tls(
                        listener,
                        pipeline,
                        route_bg,
                        default_session,
                        tls_cfg,
                        shutdown_rx,
                    )
                    .await
                }
                EngineKind::Mongodb => {
                    mongo::serve_mongo_listener_tls(
                        listener,
                        pipeline,
                        route_bg,
                        default_session,
                        tls_cfg,
                        shutdown_rx,
                    )
                    .await
                }
                EngineKind::Clickhouse => {
                    clickhouse::serve_clickhouse_listener_tls(
                        listener,
                        pipeline,
                        route_bg,
                        default_session,
                        tls_cfg,
                        shutdown_rx,
                    )
                    .await
                }
                EngineKind::Valkey => {
                    resp::serve_resp_listener_tls(
                        listener,
                        pipeline,
                        route_bg,
                        default_session,
                        tls_cfg,
                        shutdown_rx,
                    )
                    .await
                }
                _ => Ok(()),
            }
        });

        if let Ok(mut guard) = self.active.write() {
            if guard
                .get(&opts.branch_id)
                .is_some_and(|running| !running.task.is_finished())
            {
                task.abort();
                return Err(GatewayError::InvalidConfig(
                    "branch already has a running gateway proxy".into(),
                ));
            }
            guard.insert(
                opts.branch_id,
                RunningProxy {
                    route: route.clone(),
                    shutdown_tx,
                    task,
                },
            );
        }
        Ok(route)
    }

    /// Stops the listener and waits for supervised connections to drain before confirming completion.
    pub async fn stop_proxy_and_wait(&self, branch_id: &str) -> GatewayResult<bool> {
        let running = self
            .active
            .write()
            .map_err(|_| GatewayError::InvalidConfig("gateway route lock poisoned".into()))?
            .remove(branch_id);
        let Some(mut running) = running else {
            return Ok(false);
        };
        let _ = running.shutdown_tx.send(true);
        match tokio::time::timeout(std::time::Duration::from_secs(10), &mut running.task).await {
            Ok(Ok(Ok(()))) => Ok(true),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(error)) => Err(GatewayError::InvalidConfig(format!(
                "gateway task failed during drain: {error}"
            ))),
            Err(_) => {
                running.task.abort();
                let _ = running.task.await;
                Err(GatewayError::InvalidConfig(
                    "gateway drain exceeded its deadline; task cancelled".into(),
                ))
            }
        }
    }

    /// Drains all routes, preserving failures rather than claiming every proxy stopped cleanly.
    pub async fn stop_all_and_wait(&self) -> GatewayResult<()> {
        let branches: Vec<_> = self
            .active
            .read()
            .map_err(|_| GatewayError::InvalidConfig("gateway route lock poisoned".into()))?
            .keys()
            .cloned()
            .collect();
        let mut error = None;
        for branch in branches {
            if let Err(failure) = self.stop_proxy_and_wait(&branch).await {
                error = Some(failure);
            }
        }
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    /// Requests listener shutdown; use `stop_proxy_and_wait` to confirm full drainage.
    pub fn stop_proxy(&self, branch_id: &str) -> bool {
        if let Ok(mut guard) = self.active.write() {
            if let Some(running) = guard.remove(branch_id) {
                let _ = running.shutdown_tx.send(true);
                tokio::spawn(async move {
                    let _ = running.task.await;
                });
                return true;
            }
        }
        false
    }

    /// Gracefully stops all active branch proxies.
    pub fn stop_all(&self) {
        if let Ok(mut guard) = self.active.write() {
            for (_, running) in guard.drain() {
                let _ = running.shutdown_tx.send(true);
            }
        }
    }

    /// Returns all currently active branch proxy routes.
    pub fn list_routes(&self) -> Vec<ProxyRoute> {
        self.active
            .read()
            .map(|g| g.values().map(|r| r.route.clone()).collect())
            .unwrap_or_default()
    }
}

pub(crate) fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    async fn server_with_result(
        root: &std::path::Path,
        result: GatewayResult<()>,
    ) -> GatewayServer {
        let pipeline = crate::open_gateway_pipeline(root).expect("test pipeline");
        let server = GatewayServer::new(pipeline);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            shutdown_rx.changed().await.expect("shutdown signal");
            assert!(*shutdown_rx.borrow());
            result
        });
        server.active.write().expect("route lock").insert(
            "shutdown-test".into(),
            RunningProxy {
                route: ProxyRoute {
                    instance: "test".into(),
                    branch_id: "shutdown-test".into(),
                    engine: EngineKind::Postgres,
                    environment: TargetEnvironment::Prod,
                    listen_addr: "127.0.0.1:0".parse().expect("listen address"),
                    upstream_addr: "127.0.0.1:1".parse().expect("upstream address"),
                    started_at: Utc::now(),
                },
                shutdown_tx,
                task,
            },
        );
        server
    }

    #[tokio::test]
    async fn stop_reports_listener_failure() {
        let root = tempfile::tempdir().expect("test directory");
        let server = server_with_result(
            root.path(),
            Err(GatewayError::WireProtocol {
                protocol: "postgres",
                detail: "listener failed".into(),
            }),
        )
        .await;
        let error = server
            .stop_proxy_and_wait("shutdown-test")
            .await
            .expect_err("failed listener");
        assert!(
            matches!(error, GatewayError::WireProtocol { protocol: "postgres", detail } if detail == "listener failed")
        );
    }

    #[tokio::test]
    async fn stop_confirms_completion_and_missing_route() {
        let root = tempfile::tempdir().expect("test directory");
        let server = server_with_result(root.path(), Ok(())).await;
        assert!(server
            .stop_proxy_and_wait("shutdown-test")
            .await
            .expect("clean shutdown"));
        assert!(!server
            .stop_proxy_and_wait("shutdown-test")
            .await
            .expect("missing route"));
    }
}
