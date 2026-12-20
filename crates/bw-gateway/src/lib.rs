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

pub mod ast_guard;
pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod error;
pub mod limits;
pub mod policy;
pub mod wire;

pub use ast_guard::{
    check_explain_seq_scan, parse_and_guard_sql, rewrite_sql, split_sql_statements,
    sql_has_select_star, ParsedSql, RewrittenSql, SqlDialect, StatementKind,
};
pub use audit::{
    redact_sql_literals, AuditFilter, AuditLogger, AuditQueryInput, GatewayAuditRecord,
    GatewayMetrics, GatewayTraceEvent, TraceStage,
};
pub use auth::{
    load_tls_server_config, render_postgres_session_context_sql, GatewayRole, IssuedProxyToken,
    LocalJwtClaims, SessionContext, TokenAuthority,
};
pub use config::BackwriteGatewayConfig;
pub use crypto::{
    filter_introspection_rows, mask_read_format, scrub_error_message, ColumnPolicy, CryptoEngine,
    KeyProvider, LocalKeyProvider, PiiTransformer,
};
pub use error::{GatewayError, GatewayResult};
pub use limits::{ConnectionPermit, RateLimiter};
pub use policy::{
    DataPlaneAction, DbSchemaAction, EnforcementOutcome, GatewayPolicyEngine, PolicyDecision,
    PolicyDocument, PolicyEvaluator, PolicyRequest, PolicyRuleSet, RowScope, TableAction,
    TargetEnvironment,
};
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

    Ok(GatewayPipeline {
        config,
        crypto,
        policy,
        auth,
        limits,
        audit,
        schema_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
    })
}
