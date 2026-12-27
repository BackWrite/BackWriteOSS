// SPDX-License-Identifier: Apache-2.0

//! Backwrite wire-level security gateway (`bw-gateway`):
//! - Authenticated `AES-256-GCM` field encryption & `HKDF-SHA256` + `HMAC-SHA256` blind indexes
//! - Format-preserving masking (`MASK_READ`), FK-consistent `SYNTHETIC_SWAP`, and side-channel
//!   DB error/`NOTICE`/schema-introspection PII leak prevention
//! - Fail-closed multi-dialect SQL lexer & AST guardrails (PostgreSQL, MySQL, MariaDB, SQLite,
//!   DuckDB, ClickHouse)
//! - Hot-reloadable 7-layer permissions & policy matrix (`Environment -> DB/Schema -> Table ->
//!   Column -> Row/RLS -> Query/Data-Plane -> Outcome`)
//! - Zero-password ephemeral proxy tokens (`bw_tok_...`) & local HS256 JWT/OIDC test stub
//! - Sliding-window QPS, concurrency, row/byte egress caps, and automatic circuit breakers
//! - Append-only `0o600` SQLite audit log + live `GatewayTraceEvent` Canvas broadcast + Prometheus metrics
//! - Multi-engine wire proxies (`postgres`, `mysql`, `mariadb`, `embedded` SQLite/DuckDB,
//!   `clickhouse`, and `resp` Valkey)

pub mod acl;
pub mod adapter;
pub mod ast_guard;
pub mod audit;
pub mod auth;
pub mod cedar_abac;
pub mod config;
pub mod control;
pub mod crypto;
pub mod dlp;
pub mod engines;
pub mod error;
pub mod exporters;
pub mod hitl;
pub mod limits;
pub mod policy;
pub mod wire;

pub use acl::{
    AclAction, AclDecision, AclEvalRequest, AclOpKind, ActionScopedAllowDeny, AgentAclPolicy,
    AllowDenyGlob, ColumnAclPolicy, CompiledAclStore, CompiledAgentPolicy, PolicyMode,
};
pub use adapter::{
    BranchProvider, EngineAdapter, MaskingStream, PolicySieve, SieveInspection, WireAdapter,
};
pub use ast_guard::{
    check_explain_plan, check_explain_seq_scan, parse_and_guard_sql, rewrite_sql,
    split_sql_statements, sql_has_select_star, ParsedSql, RewrittenSql, SqlDialect, StatementKind,
};
pub use audit::{
    redact_sql_literals, AuditChainVerification, AuditFilter, AuditHeadAnchor, AuditLogger,
    AuditQueryInput, GatewayAuditRecord, GatewayMetrics, GatewayTraceEvent, SignedChainCheckpoint,
    TraceStage, AUDIT_GENESIS_HASH,
};
pub use auth::{
    load_tls_client_config, load_tls_client_config_full, load_tls_server_config,
    load_tls_server_config_with_mtls, render_postgres_session_context_sql,
    render_postgres_session_context_sql_full, BreakGlassGrant, GatewayRole, IssuedProxyToken,
    LocalJwtClaims, ReloadableServerCertResolver, RevokedCertStore, SessionContext, TokenAuthority,
};
pub use cedar_abac::{
    cedar_starter_template, CedarAbacDecision, CedarAbacEngine, CedarEvalRequest,
    CEDAR_TEMPLATE_ONCALL_TIME_BOXED, CEDAR_TEMPLATE_READ_ONLY_ANALYST,
    CEDAR_TEMPLATE_STRICT_TENANT_ISOLATED,
};
pub use config::{BackwriteGatewayConfig, DeploymentMode};
pub use control::{
    evaluate_scan, lookup_clickhouse_op, lookup_cloud_nosql_op, lookup_cql_op, lookup_cypher_op,
    lookup_elastic_op, lookup_mongo_op, lookup_resp_op, lookup_sql_command_op,
    lookup_sql_function_op, scan_mongo_bson_deep, scan_resp_deep, scan_sql_deep, CatcherHit,
    CommandRegistry, ControlDecision, DataPointer, EngineFamily, PointerResolver, ScanReport,
    UniversalOp,
};
pub use crypto::{
    filter_introspection_rows, mask_pan_bin_preserving, mask_read_format, scrub_error_message,
    ColumnPolicy, CryptoEngine, KeyProvider, LocalKeyProvider, PiiTransformer,
};
pub use dlp::{
    is_valid_iban_mod97, is_valid_luhn, redact_content_dlp, scan_content_dlp,
    scan_content_dlp_with_options, shannon_entropy, DlpEntityKind, DlpFinding, DlpOptions,
    DlpScanResult, StreamingDlpRedactor,
};
pub use error::{GatewayError, GatewayResult};
pub use exporters::{
    build_security_webhook_alert, export_compliance_bundle, format_otlp_logs_json,
    format_splunk_hec_event, format_syslog_rfc5424, AlertDeduplicator, AsyncExporterPipeline,
    ComplianceStandard, ExporterStats,
};
pub use hitl::{
    build_slack_hitl_approval_card, generate_inverse_rollback_sql, sign_hitl_webhook_payload,
    verify_hitl_webhook_signature, HitlApprovalQueue, HitlApprovalRecord, HitlResolution,
    HitlStatus, ShadowDryRunDiff,
};
pub use limits::{ConnectionPermit, RateLimiter};
pub use policy::{
    DataPlaneAction, DbSchemaAction, EnforcementOutcome, GatewayPolicyEngine, PolicyDecision,
    PolicyDocument, PolicyEvaluator, PolicyRequest, PolicyRuleSet, RowScope, TableAction,
    TargetEnvironment,
};
pub use wire::conn_tracker::{ActiveConnectionInfo, ProxyConnTracker, TrackedConnGuard};
pub use wire::embedded::{
    execute_duckdb_through_gateway, execute_sqlite_through_gateway, extract_pragma_table_name,
    reflect_sqlite_schema_safe, GatewayQueryResult, SafeColumnInfo, SafeForeignKeyInfo,
    SafeIndexInfo, SafeTableSchema,
};
pub use wire::{
    GatewayPipeline, GatewayServer, PreparedQuery, ProxyRoute, ResultAuditCtx, StartProxyOptions,
    TransformedResult, WireProxy,
};

use std::path::Path;
use std::sync::Arc;

/// Convenience constructor initializing a complete persistent [`GatewayPipeline`]
/// rooted at `bw_home` (`~/.backwrite/backwrite.toml`, `state/gateway.key`,
/// and `state/gateway_audit.sqlite`).
///
/// # Errors
/// Returns [`GatewayError`] if config, keyring, or audit SQLite initialization fails.
pub fn open_gateway_pipeline(bw_home: &Path) -> GatewayResult<GatewayPipeline> {
    let config = BackwriteGatewayConfig::load(bw_home)?;
    let key_provider = Arc::new(LocalKeyProvider::load_or_create(bw_home)?);
    let crypto = CryptoEngine::new(key_provider);
    let policy_path = bw_home.join("state").join("policies.json");
    let policy = if policy_path.exists() {
        let doc = PolicyDocument::load_from_path(&policy_path)?;
        GatewayPolicyEngine::from_document(doc)?
    } else {
        GatewayPolicyEngine::new()
    };
    let auth = TokenAuthority::open(bw_home)?;
    let limits = RateLimiter::new(config.limits.clone());
    let audit = AuditLogger::open(
        bw_home,
        config.audit.retention_days,
        config.audit.trace_channel_capacity,
    )?;

    let hitl = HitlApprovalQueue::open(bw_home)?;

    let ts_client = if let Ok(sock) = std::env::var("BACKWRITE_TAILSCALE_SOCK") {
        bw_connectivity::tunnels::TailscaleWhoIsClient::from_unix_socket(&sock)
            .ok()
            .map(|c| wire::TailscaleWhoIsBinding {
                client: Arc::new(c),
                force_non_tailnet: false,
            })
    } else if let Ok(api) = std::env::var("BACKWRITE_TAILSCALE_LOCALAPI") {
        bw_connectivity::tunnels::TailscaleWhoIsClient::new(&api)
            .ok()
            .map(|c| wire::TailscaleWhoIsBinding {
                client: Arc::new(c),
                force_non_tailnet: false,
            })
    } else if std::env::var("BACKWRITE_TAILSCALE_WHOIS").is_ok_and(|v| v == "1" || v == "true") {
        bw_connectivity::tunnels::TailscaleWhoIsClient::from_unix_socket(
            "/var/run/tailscale/tailscaled.sock",
        )
        .ok()
        .map(|c| wire::TailscaleWhoIsBinding {
            client: Arc::new(c),
            force_non_tailnet: false,
        })
    } else {
        None
    };

    Ok(GatewayPipeline {
        config,
        crypto,
        policy,
        auth,
        limits,
        audit,
        schema_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
        revoked_certs: RevokedCertStore::new(),
        conn_tracker: ProxyConnTracker::new(),
        hitl,
        tailscale_whois: Arc::new(std::sync::RwLock::new(ts_client)),
    })
}
