// SPDX-License-Identifier: Apache-2.0

//! Local HTTP + Server-Sent Events (SSE) + Unix Domain Socket control-plane daemon
//! connecting `bw-engine` and `bw-cow` for the Backwrite CLI, `@backwrite/mcp`, and Studio UI.
//!
//! Production reliability features:
//! - Strictly localhost (`127.0.0.1`) or `0o600` Unix domain socket binding
//! - Optional Bearer token authentication (`BACKWRITE_DAEMON_TOKEN` / `with_auth_token`)
//! - Live `CowPolicyEngine` enforcement via `X-Backwrite-Role` & `X-Backwrite-Enterprise`
//! - True asynchronous `202 Accepted` `Prod Reconstruct` jobs with live SSE + cancellation
//! - Observability endpoints: `/v1/metrics` and `/v1/audit` (redacted SQLite audit log)
//! - Background TTL/idle reaper supervision, startup crash reconciliation, and graceful shutdown

mod accounts;
mod agent_control_routes;
mod auth_routes;
mod branch_routes;
mod cdc_routes;
pub mod cf_access;
mod change_routes;
mod gateway_routes;
mod harness_routes;
mod instance_routes;
mod lifecycle;
mod migrations;
mod multiplayer_routes;
mod snapshot_routes;
mod ui_routes;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use bw_cow::{
    AuditLogEntry, BranchAssignedRole, BranchAstMode, BranchPiiMode, BranchSafetyPolicy,
    BranchScopeMode, CowAction, CowError, CowManager, CreateBranchOptions, ImportMode,
    MaskRulesConfig, PolicyRole, ReconstructRequest, StageEvent,
};
use bw_engine::catalog::{list_catalog, resolve_spec, CatalogEntryView, MirrorConfig};
use bw_engine::installer::{InstallOptions, InstallProgress, ProgressCallback};
use bw_engine::{EngineManager, UpOptions};
use chrono::Utc;
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio_stream::wrappers::ReceiverStream;

/// Live atomic observability counters exposed on `GET /v1/metrics`.
#[derive(Debug, Default)]
pub struct DaemonMetrics {
    branches_created: AtomicU64,
    branches_deleted: AtomicU64,
    imports_completed: AtomicU64,
    import_bytes_total: AtomicU64,
    reconstructs_started: AtomicU64,
    reconstructs_cancelled: AtomicU64,
    lock_contentions: AtomicU64,
    policy_denials: AtomicU64,
}

/// Shared state held by all `bw-daemon` HTTP, SSE, and Unix socket route handlers.
#[derive(Clone)]
pub struct DaemonState {
    bw_home: PathBuf,
    default_instance: String,
    auth_token: Option<String>,
    pub(crate) public_base_url: Option<String>,
    policy_role: PolicyRole,
    reconstruct_channels: Arc<Mutex<HashMap<String, broadcast::Sender<StageEvent>>>>,
    reconstruct_cancels: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
    reconstruct_payloads: Arc<Mutex<HashMap<String, ReconstructPayload>>>,
    engine_progress: Arc<Mutex<HashMap<String, InstallProgress>>>,
    gateway_server: Arc<Mutex<Option<bw_gateway::GatewayServer>>>,
    release_store: Arc<Mutex<Option<bw_git::ReleaseStore>>>,
    cf_access: Arc<Mutex<Option<cf_access::CloudflareAccessGuard>>>,
    mesh_webhook_secret: Option<String>,
    metrics: Arc<DaemonMetrics>,
}

impl DaemonState {
    /// Creates a new [`DaemonState`] rooted at `bw_home` with a default instance name.
    /// Automatically reads `BACKWRITE_DAEMON_TOKEN` if set in the environment.
    pub fn new(bw_home: impl Into<PathBuf>, default_instance: impl Into<String>) -> Self {
        let env_token = std::env::var("BACKWRITE_DAEMON_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let public_base_url = std::env::var("BACKWRITE_PUBLIC_URL")
            .ok()
            .map(|value| value.trim().trim_end_matches('/').to_string())
            .filter(|value| !value.is_empty());
        let mesh_webhook_secret = std::env::var("BACKWRITE_MESH_WEBHOOK_SECRET")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Self {
            bw_home: bw_home.into(),
            default_instance: default_instance.into(),
            auth_token: env_token,
            public_base_url,
            policy_role: PolicyRole::SoloOss,
            reconstruct_channels: Arc::new(Mutex::new(HashMap::new())),
            reconstruct_cancels: Arc::new(Mutex::new(HashMap::new())),
            reconstruct_payloads: Arc::new(Mutex::new(HashMap::new())),
            engine_progress: Arc::new(Mutex::new(HashMap::new())),
            gateway_server: Arc::new(Mutex::new(None)),
            release_store: Arc::new(Mutex::new(None)),
            cf_access: Arc::new(Mutex::new(None)),
            mesh_webhook_secret,
            metrics: Arc::new(DaemonMetrics::default()),
        }
    }

    /// Attaches a Cloudflare Access JWT verifier guard to verify `Cf-Access-Jwt-Assertion`
    /// headers on incoming HTTP and MCP requests.
    pub fn with_cloudflare_access(
        self,
        verifier: Arc<bw_connectivity::tunnels::CloudflareAccessVerifier>,
        required: bool,
    ) -> Self {
        if let Ok(mut guard) = self.cf_access.lock() {
            *guard = Some(cf_access::CloudflareAccessGuard { verifier, required });
        }
        self
    }

    /// Returns the active Cloudflare Access guard if configured.
    pub(crate) fn cloudflare_access_guard(&self) -> Option<cf_access::CloudflareAccessGuard> {
        self.cf_access.lock().ok().and_then(|g| g.clone())
    }

    /// Sets the HMAC-SHA256 secret used to authenticate NetBird / Headscale peer-identity webhooks.
    pub fn with_mesh_webhook_secret(mut self, secret: impl Into<String>) -> Self {
        let s = secret.into();
        self.mesh_webhook_secret = if s.trim().is_empty() { None } else { Some(s) };
        self
    }

    pub(crate) fn mesh_webhook_secret(&self) -> Option<&str> {
        self.mesh_webhook_secret.as_deref()
    }

    /// Enables the legacy explicit development `Authorization: Bearer <token>`
    /// path (except `/v1/health`). Normal onboarding uses accounts and registered
    /// devices instead of this option.
    pub fn with_auth_token(mut self, token: impl Into<String>) -> Self {
        let t = token.into();
        self.auth_token = if t.trim().is_empty() { None } else { Some(t) };
        self
    }

    /// Configures the HTTPS/HTTP public base URL used for authenticated remote-access
    /// proxy links. Without it, routes remain loopback-only local URLs.
    pub fn with_public_base_url(mut self, url: impl Into<String>) -> Self {
        let value = url.into().trim().trim_end_matches('/').to_string();
        self.public_base_url = if value.is_empty() { None } else { Some(value) };
        self
    }

    pub(crate) fn home(&self) -> &std::path::Path {
        &self.bw_home
    }

    pub(crate) fn accounts_store(&self) -> Result<accounts::AccountStore, ApiError> {
        accounts::AccountStore::open(&self.bw_home)
    }

    pub(crate) fn actor_label(&self, headers: &HeaderMap) -> String {
        if let Ok(context) = self.auth_context(headers) {
            if !context.principal.username.trim().is_empty() {
                return context.principal.username;
            }
            if !context.principal.account_id.trim().is_empty() {
                return context.principal.account_id;
            }
        }
        "local-system".to_string()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_audit_event(
        &self,
        cow: &CowManager,
        instance: &str,
        actor: &str,
        action: &str,
        target: &str,
        outcome: &str,
        detail: &str,
    ) {
        let _ = cow.record_audit(&AuditLogEntry {
            instance: instance.to_string(),
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            outcome: outcome.to_string(),
            detail: detail.to_string(),
            timestamp: Utc::now(),
        });
    }

    /// Sets policy authority at server construction, never from request headers.
    pub fn with_policy_role(mut self, role: PolicyRole) -> Self {
        self.policy_role = role;
        self
    }

    pub(crate) fn auth_context(
        &self,
        headers: &HeaderMap,
    ) -> Result<accounts::AuthContext, ApiError> {
        let bearer = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(supplied) = bearer {
            if let Some(ref expected) = self.auth_token {
                if supplied.len() == expected.len()
                    && bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
                {
                    return Ok(accounts::AuthContext {
                        principal: accounts::Principal {
                            account_id: "legacy-local-dev".into(),
                            username: "local-dev".into(),
                            email: "local-dev-token".into(),
                            display_name: "Local development token".into(),
                            account_role: "owner".into(),
                            session_id: "legacy".into(),
                            device_id: None,
                            device_name: None,
                            session_kind: "legacy".into(),
                            scope: "legacy".into(),
                            csrf_token: String::new(),
                        },
                        source: accounts::CredentialSource::LegacyToken,
                    });
                }
            }
            if supplied.starts_with("bw_dev_") || supplied.starts_with("bw_sess_") {
                let source = if supplied.starts_with("bw_dev_") {
                    accounts::CredentialSource::BearerDevice
                } else {
                    accounts::CredentialSource::BearerSession
                };
                return self.accounts_store()?.authenticate_token(supplied, source);
            }
            return Err(ApiError::Unauthorized(
                "missing or invalid credentials".to_string(),
            ));
        }
        if let Some(cookie) = auth_routes::cookie_value(headers, "bw_session") {
            return self
                .accounts_store()?
                .authenticate_token(&cookie, accounts::CredentialSource::Cookie);
        }
        if self.auth_token.is_some() {
            return Err(ApiError::Unauthorized(
                "missing or invalid Bearer token".to_string(),
            ));
        }
        let store = self.accounts_store()?;
        if store.setup_required()? {
            Err(ApiError::Unauthorized(
                "owner setup is required; run `bw account setup-code` on the local machine".into(),
            ))
        } else {
            Err(ApiError::Unauthorized(
                "sign in or register this device".to_string(),
            ))
        }
    }

    fn check_auth(&self, headers: &HeaderMap) -> Result<(), ApiError> {
        self.auth_context(headers).map(|_| ())
    }

    /// Instance this daemon serves by default.
    pub(crate) fn default_instance(&self) -> &str {
        &self.default_instance
    }

    fn resolve_instance(&self, requested: Option<&str>) -> String {
        requested
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&self.default_instance)
            .to_string()
    }

    fn open_cow(&self) -> Result<CowManager, ApiError> {
        CowManager::open(&self.bw_home).map_err(ApiError::from)
    }

    fn open_engine(&self) -> EngineManager {
        EngineManager::with_config(
            &self.bw_home,
            MirrorConfig::from_env().unwrap_or_default(),
            true,
        )
    }

    pub(crate) fn gateway(&self) -> Result<bw_gateway::GatewayServer, ApiError> {
        let mut guard = self
            .gateway_server
            .lock()
            .map_err(|_| ApiError::Internal("gateway lock poisoned".to_string()))?;
        if let Some(ref srv) = *guard {
            return Ok(srv.clone());
        }
        let pipeline = bw_gateway::open_gateway_pipeline(&self.bw_home)?;
        let srv = bw_gateway::GatewayServer::new(pipeline);
        *guard = Some(srv.clone());
        Ok(srv)
    }

    pub(crate) fn change_store(&self) -> Result<bw_git::ChangeStore, ApiError> {
        bw_git::ChangeStore::open(&self.bw_home, bw_git::ChangeEngineConfig::default())
            .map_err(ApiError::from)
    }

    pub(crate) fn release_store(&self) -> Result<bw_git::ReleaseStore, ApiError> {
        let mut guard = self
            .release_store
            .lock()
            .map_err(|_| ApiError::Internal("release_store lock poisoned".to_string()))?;
        if let Some(ref rs) = *guard {
            return Ok(rs.clone());
        }
        let store = self.change_store()?;
        let rs = store.releases();
        *guard = Some(rs.clone());
        Ok(rs)
    }
}

/// Typed HTTP error returned by `bw-daemon` handlers as structured JSON.
#[derive(Debug)]
pub enum ApiError {
    /// Missing or invalid Bearer authentication token (`401`).
    Unauthorized(String),
    /// Action denied by [`bw_cow::CowPolicyEngine`] or `bw-gateway` (`403`).
    Forbidden(String),
    /// Requested branch, instance, or job does not exist (`404`).
    NotFound(String),
    /// Conflicting branch name, active multiplayer lock, or Enterprise approval required (`409`).
    Conflict(String),
    /// Per-agent rate limit or circuit breaker tripped (`429`).
    TooManyRequests(String),
    /// Invalid request payload, branch name, or quota limit (`400`).
    BadRequest(String),
    /// Internal runtime or I/O error (`500`).
    Internal(String),
}

impl From<bw_git::GitError> for ApiError {
    fn from(err: bw_git::GitError) -> Self {
        match err {
            bw_git::GitError::InvalidConfig(_)
            | bw_git::GitError::InvalidSql { .. }
            | bw_git::GitError::AmbiguousPrefix { .. } => ApiError::BadRequest(err.to_string()),
            bw_git::GitError::NotFound { .. } | bw_git::GitError::NothingCaptured { .. } => {
                ApiError::NotFound(err.to_string())
            }
            bw_git::GitError::IrreversibleDdl { .. }
            | bw_git::GitError::SeedTableBlocked { .. }
            | bw_git::GitError::MissingRollbackSql { .. } => ApiError::Forbidden(err.to_string()),
            bw_git::GitError::CaptureDrift { .. }
            | bw_git::GitError::TargetSchemaDrift { .. }
            | bw_git::GitError::StateConflict { .. } => ApiError::Conflict(err.to_string()),
            _ => ApiError::Internal(err.to_string()),
        }
    }
}

impl From<bw_gateway::GatewayError> for ApiError {
    fn from(err: bw_gateway::GatewayError) -> Self {
        match err {
            bw_gateway::GatewayError::AuthFailed(_) => ApiError::Unauthorized(err.to_string()),
            bw_gateway::GatewayError::PolicyDenied { .. } => ApiError::Forbidden(err.to_string()),
            bw_gateway::GatewayError::ApprovalRequired { .. } => {
                ApiError::Conflict(err.to_string())
            }
            bw_gateway::GatewayError::RateLimited(_) => ApiError::TooManyRequests(err.to_string()),
            bw_gateway::GatewayError::InvalidConfig(_)
            | bw_gateway::GatewayError::SqlGuardrailRejected(_) => {
                ApiError::BadRequest(err.to_string())
            }
            _ => ApiError::Internal(err.to_string()),
        }
    }
}

fn map_engine_error(err: bw_engine::error::EngineError) -> ApiError {
    match err {
        bw_engine::error::EngineError::PolicyDenied { .. } => ApiError::Forbidden(err.to_string()),
        bw_engine::error::EngineError::InstanceNotFound { .. } => {
            ApiError::NotFound(err.to_string())
        }
        bw_engine::error::EngineError::SinglePrimaryActive { .. }
        | bw_engine::error::EngineError::InstanceRunning { .. } => {
            ApiError::Conflict(err.to_string())
        }
        bw_engine::error::EngineError::EmptySpec
        | bw_engine::error::EngineError::MissingEngine(_)
        | bw_engine::error::EngineError::MissingVersion { .. }
        | bw_engine::error::EngineError::UnknownEngine(_)
        | bw_engine::error::EngineError::UnsupportedVersion { .. }
        | bw_engine::error::EngineError::UnsupportedPlatform { .. }
        | bw_engine::error::EngineError::InsecureMirrorUrl { .. }
        | bw_engine::error::EngineError::MissingChecksum { .. }
        | bw_engine::error::EngineError::ChecksumMismatch { .. }
        | bw_engine::error::EngineError::SignatureVerificationFailed { .. }
        | bw_engine::error::EngineError::BundleNotFound { .. }
        | bw_engine::error::EngineError::ArchiveTooLarge { .. }
        | bw_engine::error::EngineError::UnsafeArchivePath { .. }
        | bw_engine::error::EngineError::MissingBinary { .. }
        | bw_engine::error::EngineError::VersionMismatch { .. }
        | bw_engine::error::EngineError::InvalidInstanceName(_)
        | bw_engine::error::EngineError::PortInUse { .. } => ApiError::BadRequest(err.to_string()),
        _ => ApiError::Internal(err.to_string()),
    }
}

impl From<CowError> for ApiError {
    fn from(err: CowError) -> Self {
        match err {
            CowError::PolicyDenied { .. } => ApiError::Forbidden(err.to_string()),
            CowError::BranchNotFound { .. }
            | CowError::SnapshotNotFound { .. }
            | CowError::Engine(bw_engine::error::EngineError::InstanceNotFound { .. }) => {
                ApiError::NotFound(err.to_string())
            }
            CowError::BranchAlreadyExists { .. }
            | CowError::BranchLocked { .. }
            | CowError::BranchHasChildren { .. }
            | CowError::ApprovalRequired(_) => ApiError::Conflict(err.to_string()),
            CowError::InvalidBranchName(_)
            | CowError::ProtectedBranch(_)
            | CowError::QuotaExceeded(_)
            | CowError::InvalidSourceUri { .. }
            | CowError::InvalidImportSpec(_)
            | CowError::InvalidConfig(_)
            | CowError::ChecksumMismatch { .. } => ApiError::BadRequest(err.to_string()),
            _ => ApiError::Internal(err.to_string()),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Unauthorized(message)
            | ApiError::Forbidden(message)
            | ApiError::NotFound(message)
            | ApiError::Conflict(message)
            | ApiError::TooManyRequests(message)
            | ApiError::BadRequest(message)
            | ApiError::Internal(message) => f.write_str(message),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            ApiError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, "policy_denied", m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
            ApiError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
            ApiError::TooManyRequests(m) => (StatusCode::TOO_MANY_REQUESTS, "rate_limited", m),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            ApiError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", m),
        };
        let body = serde_json::json!({
            "error": code,
            "message": message,
        });
        (status, Json(body)).into_response()
    }
}

#[derive(Debug, Deserialize)]
struct InstanceQuery {
    instance: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    instance: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct DeleteBranchQuery {
    instance: Option<String>,
    #[serde(default)]
    force: bool,
    #[serde(default = "default_true_val")]
    is_owner: bool,
}

fn default_true_val() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct DiffQuery {
    instance: Option<String>,
    against: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateInstancePayload {
    name: String,
    engine_spec: Option<String>,
    engine: Option<String>,
    version: Option<String>,
    port: Option<u16>,
    #[serde(default = "default_true_val")]
    auto_port: bool,
    memory_mb: Option<u32>,
    #[serde(default)]
    extensions: Vec<String>,
    #[serde(default)]
    config_overrides: BTreeMap<String, String>,
    #[serde(default)]
    auto_switch: bool,
    #[serde(default)]
    progress_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateBranchPayload {
    instance: Option<String>,
    name: String,
    from: Option<String>,
    ttl_minutes: Option<u32>,
    idle_sleep_minutes: Option<u32>,
    port: Option<u16>,
    claim_agent: Option<String>,
    from_snapshot: Option<String>,
    #[serde(default)]
    pinned: bool,
    #[serde(default)]
    scope_mode: Option<String>,
    #[serde(default)]
    selected_tables: Vec<String>,
    #[serde(default)]
    schema_only_tables: Vec<String>,
    #[serde(default)]
    keep_unselected_empty: bool,
    #[serde(default)]
    auto_fk: Option<bool>,
    row_limit: Option<u64>,
    row_filter: Option<String>,
    #[serde(default)]
    pii_mode: Option<String>,
    #[serde(default)]
    ast_mode: Option<String>,
    #[serde(default)]
    assigned_role: Option<String>,
}

fn parse_branch_safety(payload: &CreateBranchPayload) -> Result<BranchSafetyPolicy, ApiError> {
    let scope_mode = match payload.scope_mode.as_deref().map(str::trim) {
        None | Some("") => BranchScopeMode::FullCow,
        Some(raw) => BranchScopeMode::parse(raw).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "unsupported scope_mode '{raw}': use full-cow, schema-only, selected-with-data, selected-without-data, subset, or synthetic-seed"
            ))
        })?,
    };
    let pii_mode = match payload.pii_mode.as_deref().map(str::trim) {
        None | Some("") => BranchPiiMode::MaskWire,
        Some(raw) => BranchPiiMode::parse(raw).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "unsupported pii_mode '{raw}': use mask-wire, scrub-clone, or unmasked"
            ))
        })?,
    };
    let ast_mode = match payload.ast_mode.as_deref().map(str::trim) {
        None | Some("") => BranchAstMode::Strict,
        Some(raw) => BranchAstMode::parse(raw).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "unsupported ast_mode '{raw}': use strict or permissive"
            ))
        })?,
    };
    let assigned_role = match payload.assigned_role.as_deref().map(str::trim) {
        None | Some("") => BranchAssignedRole::MaskedAgent,
        Some(raw) => BranchAssignedRole::parse(raw).ok_or_else(|| {
            ApiError::BadRequest(format!(
                "unsupported assigned_role '{raw}': use masked_agent, read_write, or read_only"
            ))
        })?,
    };
    let row_filter = payload
        .row_filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(BranchSafetyPolicy {
        scope_mode,
        selected_tables: payload
            .selected_tables
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        schema_only_tables: payload
            .schema_only_tables
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        keep_unselected_empty: payload.keep_unselected_empty,
        auto_fk: payload.auto_fk.unwrap_or(true),
        row_limit: payload.row_limit,
        row_filter,
        pii_mode,
        ast_mode,
        assigned_role,
        ..BranchSafetyPolicy::default()
    })
}

#[derive(Debug, Deserialize)]
struct ResetBranchPayload {
    instance: Option<String>,
    to: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SnapshotPayload {
    instance: Option<String>,
    tag: Option<String>,
    wal_coordinate: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ExecSqlPayload {
    instance: Option<String>,
    sql: String,
    agent_id: Option<String>,
    role: Option<String>,
    environment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ClaimPayload {
    instance: Option<String>,
    agent_id: String,
    #[serde(default)]
    tables: Vec<String>,
    ttl_sec: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct RenewPayload {
    instance: Option<String>,
    agent_id: String,
    ttl_sec: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct ReleasePayload {
    instance: Option<String>,
    agent_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HandoffPayload {
    instance: Option<String>,
    to_agent: String,
    note: Option<String>,
    ttl_sec: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct BroadcastPayload {
    instance: Option<String>,
    event_type: String,
    actor: Option<String>,
    summary: String,
}

#[derive(Debug, Deserialize)]
struct ImportPayload {
    instance: Option<String>,
    source_uri: String,
    mode: ImportMode,
    mask_rules: Option<MaskRulesConfig>,
    expected_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct ReconstructPayload {
    instance: Option<String>,
    #[serde(default = "default_main")]
    source_branch: String,
    source_uri: Option<String>,
    snapshot_id: Option<String>,
    target_branch: String,
    target_point_in_time: Option<String>,
    #[serde(default)]
    pii_columns: Vec<String>,
    #[serde(default)]
    require_pii_rules: bool,
    ttl_minutes: Option<u32>,
    #[serde(default)]
    sync: bool,
}

fn default_main() -> String {
    "main".to_string()
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    default_instance: String,
    auth_enabled: bool,
    setup_required: bool,
    public_base_url_configured: bool,
}

/// Builds the complete `axum::Router` exposing all `bw-engine`, `bw-cow`,
/// observability (`/v1/metrics`, `/v1/audit`), and live SSE routes.
pub fn build_router(state: DaemonState) -> Router {
    let inner: Router = routes().with_state(state.clone());
    let layered = tower::ServiceBuilder::new()
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            cf_access::cf_access_middleware,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state,
            auth_routes::access_guard,
        ))
        .service(inner);
    Router::new().fallback_service(layered)
}

fn routes() -> Router<DaemonState> {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/ready", get(lifecycle::ready))
        .route("/v1/auth/status", get(auth_routes::auth_status))
        .route("/v1/auth/setup", post(auth_routes::auth_setup))
        .route("/v1/auth/register", post(auth_routes::auth_register))
        .route("/v1/auth/login", post(auth_routes::auth_login))
        .route("/v1/auth/session", get(auth_routes::auth_session))
        .route(
            "/v1/auth/accounts",
            get(auth_routes::auth_list_accounts).post(auth_routes::auth_create_account),
        )
        .route(
            "/v1/auth/accounts/{id}",
            delete(auth_routes::auth_delete_account),
        )
        .route("/v1/auth/logout", post(auth_routes::auth_logout))
        .route(
            "/v1/auth/accounts/{id}/status",
            post(auth_routes::auth_account_status),
        )
        .route("/v1/auth/logout-all", post(auth_routes::auth_logout_all))
        .route("/v1/auth/password", post(auth_routes::auth_change_password))
        .route(
            "/v1/auth/recovery-codes",
            post(auth_routes::auth_recovery_codes),
        )
        .route("/v1/auth/recover", post(auth_routes::auth_recover))
        .route(
            "/v1/auth/security-events",
            get(auth_routes::auth_security_events),
        )
        .route("/v1/auth/devices", get(auth_routes::auth_list_devices))
        .route(
            "/v1/auth/devices/revoke-others",
            post(auth_routes::auth_revoke_other_devices),
        )
        .route(
            "/v1/auth/devices/request",
            post(auth_routes::auth_device_request),
        )
        .route(
            "/v1/auth/devices/approve",
            post(auth_routes::auth_device_approve),
        )
        .route(
            "/v1/auth/devices/token",
            post(auth_routes::auth_device_token),
        )
        .route(
            "/v1/auth/devices/requests",
            get(auth_routes::auth_pending_devices),
        )
        .route(
            "/v1/auth/devices/{id}",
            patch(auth_routes::auth_rename_device),
        )
        .route(
            "/v1/auth/devices/{id}/revoke",
            post(auth_routes::auth_revoke_device),
        )
        .route(
            "/v1/remote-access/routes",
            get(auth_routes::remote_list_routes).post(auth_routes::remote_create_route),
        )
        .route(
            "/v1/remote-access/routes/{id}/actions",
            post(auth_routes::remote_route_action),
        )
        .route("/v1/metrics", get(get_metrics))
        .route("/v1/audit", get(get_audit_logs))
        .route("/v1/audit/unified", get(get_unified_audit))
        .route(
            "/v1/migrations",
            get(migrations::list).post(migrations::create),
        )
        .route("/v1/migrations/drift/repair", post(migrations::repair_diff))
        .route("/v1/migrations/{id}/preflight", post(migrations::preflight))
        .route("/v1/migrations/{id}/dry-run", post(migrations::dry_run))
        .route("/v1/migrations/{id}/apply", post(migrations::apply))
        .route("/v1/migrations/{id}/rollback", post(migrations::rollback))
        .route("/v1/agents/overview", get(agent_control_routes::overview))
        .route("/v1/agents", post(agent_control_routes::create_agent))
        .route(
            "/v1/agents/{id}",
            axum::routing::patch(agent_control_routes::update_agent)
                .delete(agent_control_routes::delete_agent),
        )
        .route(
            "/v1/agents/{id}/tokens",
            post(agent_control_routes::mint_agent_tokens),
        )
        .route(
            "/v1/agents/tokens/{token_id}/revoke",
            post(agent_control_routes::revoke_token),
        )
        .route(
            "/v1/agents/tokens/{token_id}/test",
            post(agent_control_routes::test_token_handshake),
        )
        .route(
            "/v1/agents/emergency-pause",
            post(agent_control_routes::emergency_pause),
        )
        .route(
            "/v1/agents/chains",
            post(agent_control_routes::create_chain),
        )
        .route(
            "/v1/agents/chains/{id}/advance",
            post(agent_control_routes::advance_chain),
        )
        .route(
            "/v1/agents/chains/{id}",
            axum::routing::delete(agent_control_routes::delete_chain),
        )
        .route("/v1/agents/tasks", post(agent_control_routes::create_task))
        .route(
            "/v1/agents/tasks/{id}/checklist/{item_id}",
            post(agent_control_routes::check_todo),
        )
        .route(
            "/v1/agents/tasks/{id}/done",
            post(agent_control_routes::mark_task_done),
        )
        .route(
            "/v1/mcp/agents/handshake",
            post(agent_control_routes::mcp_handshake),
        )
        .route(
            "/v1/mcp/agents/whoami",
            get(agent_control_routes::mcp_whoami),
        )
        .route(
            "/v1/mcp/agents/tasks",
            get(agent_control_routes::mcp_list_tasks),
        )
        .route(
            "/v1/mcp/agents/tasks/{id}/checklist",
            get(agent_control_routes::mcp_get_checklist),
        )
        .route(
            "/v1/mcp/agents/tasks/{id}/checklist/{item_id}",
            post(agent_control_routes::check_todo),
        )
        .route(
            "/v1/mcp/agents/tasks/{id}/done",
            post(agent_control_routes::mark_task_done),
        )
        .route("/v1/locks", get(list_locks))
        .route("/v1/engines/catalog", get(engines_catalog))
        .route(
            "/v1/engines/instances",
            get(engines_instances).post(create_engine_instance),
        )
        .route(
            "/v1/engines/create-progress/{id}",
            get(get_engine_create_progress),
        )
        .route("/v1/snapshots/restore", post(snapshot_routes::restore))
        .route("/v1/snapshots/{id}", get(snapshot_routes::inspect))
        .route(
            "/v1/snapshots",
            get(snapshot_routes::list).post(snapshot_routes::create),
        )
        .route("/v1/snapshots/{id}/actions", post(snapshot_routes::operate))
        .route(
            "/v1/engines/instances/{name}/actions",
            post(instance_routes::operate),
        )
        .route("/v1/branches", post(create_branch).get(list_branches))
        .route("/v1/branches/overview", get(branch_routes::overview))
        .route("/v1/branches/{name}/sleep", post(branch_routes::sleep))
        .route("/v1/branches/{name}/wake", post(branch_routes::wake))
        .route(
            "/v1/branches/{name}/retention",
            post(branch_routes::retention),
        )
        .route(
            "/v1/branches/{name}",
            get(inspect_branch).delete(delete_branch),
        )
        .route("/v1/branches/{name}/reset", post(reset_branch))
        .route("/v1/branches/{name}/snapshot", post(snapshot_branch))
        .route("/v1/branches/{name}/diff", get(diff_branch))
        .route("/v1/branches/{name}/exec", post(exec_branch_sql))
        .route("/v1/branches/{name}/claim", post(claim_branch))
        .route("/v1/branches/{name}/renew", post(renew_branch))
        .route("/v1/branches/{name}/release", post(release_branch))
        .route("/v1/branches/{name}/handoff", post(handoff_branch))
        .route("/v1/branches/{name}/broadcast", post(broadcast_event))
        .route("/v1/import", post(run_import))
        .route("/v1/import/{job_id}", get(get_import))
        .route("/v1/reconstruct", post(start_reconstruct))
        .route(
            "/v1/reconstruct/{job_id}/events",
            get(stream_reconstruct_events),
        )
        .route("/v1/reconstruct/{job_id}/ws", get(ws_reconstruct_events))
        .route("/v1/reconstruct/{job_id}/cancel", post(cancel_reconstruct))
        .route("/v1/reconstruct/{job_id}/retry", post(retry_reconstruct))
        .route("/v1/gateway/status", get(gateway_routes::gateway_status))
        .route(
            "/v1/gateway/proxy/stop",
            post(gateway_routes::gateway_proxy_stop),
        )
        .route("/v1/gateway/query", post(gateway_routes::gateway_query))
        .route(
            "/v1/gateway/schema",
            post(gateway_routes::gateway_schema_safe),
        )
        .route(
            "/v1/gateway/pii-preview",
            post(gateway_routes::gateway_pii_preview),
        )
        .route(
            "/v1/gateway/tokens",
            post(gateway_routes::gateway_mint_token),
        )
        .route("/v1/policies", get(gateway_routes::list_policies))
        .route(
            "/v1/policies/{agent_id}",
            put(gateway_routes::put_agent_policy).delete(gateway_routes::delete_agent_policy),
        )
        .route("/v1/policies/check", post(gateway_routes::check_policy))
        .route("/v1/gateway/audit", get(gateway_routes::tail_gateway_audit))
        .route("/v1/gateway/revoke", post(gateway_routes::gateway_revoke))
        .route(
            "/v1/gateway/approvals",
            get(gateway_routes::list_hitl_approvals),
        )
        .route(
            "/v1/gateway/approvals/{id}/approve",
            post(gateway_routes::approve_hitl_request),
        )
        .route(
            "/v1/gateway/approvals/{id}/reject",
            post(gateway_routes::reject_hitl_request),
        )
        .route(
            "/v1/gateway/audit/risk-report",
            get(gateway_routes::audit_risk_report),
        )
        .route(
            "/v1/gateway/audit/verify",
            get(gateway_routes::audit_verify_chain),
        )
        .route("/v1/gateway/dba/explain", post(gateway_routes::dba_explain))
        .route(
            "/v1/gateway/dba/lint-locks",
            post(gateway_routes::dba_lint_locks),
        )
        .route(
            "/v1/gateway/dba/schema-discover",
            post(gateway_routes::dba_schema_discover),
        )
        .route(
            "/v1/gateway/dba/verify-ledger",
            post(gateway_routes::dba_verify_ledger),
        )
        .route(
            "/v1/gateway/engines",
            get(gateway_routes::list_advanced_engines),
        )
        .route(
            "/v1/gateway/sync/mesh-peers",
            post(gateway_routes::sync_mesh_peers),
        )
        .route("/v1/audit/ws", get(gateway_routes::ws_audit_traces))
        .route(
            "/v1/changes/pending",
            get(change_routes::get_pending_changes).delete(change_routes::clear_pending_changes),
        )
        .route(
            "/v1/changes/pending/{change_id}/rollback",
            patch(change_routes::override_pending_rollback),
        )
        .route("/v1/changes/capture", post(change_routes::capture_changes))
        .route(
            "/v1/changesets",
            get(change_routes::list_changesets).post(change_routes::save_changeset),
        )
        .route(
            "/v1/changesets/tags",
            get(change_routes::list_changeset_tags).post(change_routes::create_changeset_tag),
        )
        .route("/v1/changesets/{id}", get(change_routes::inspect_changeset))
        .route(
            "/v1/changesets/{id}/apply",
            post(change_routes::apply_changeset_route),
        )
        .route(
            "/v1/releases",
            get(change_routes::list_releases).post(change_routes::create_release),
        )
        .route("/v1/releases/{id}", get(change_routes::inspect_release))
        .route("/v1/releases/{id}/diff", get(change_routes::release_diff))
        .route("/v1/releases/{id}/checks", post(change_routes::run_checks))
        .route(
            "/v1/releases/{id}/comments",
            post(change_routes::add_release_comment),
        )
        .route(
            "/v1/releases/{id}/close",
            post(change_routes::close_release_route),
        )
        .route(
            "/v1/releases/{id}/events",
            get(change_routes::stream_release_events_sse),
        )
        .route(
            "/v1/releases/{id}/ws",
            get(change_routes::stream_release_events_ws),
        )
        .route(
            "/v1/releases/{id}/promote",
            post(change_routes::promote_release_route),
        )
        .route(
            "/v1/releases/{id}/rollback",
            post(change_routes::rollback_release_route),
        )
        .route(
            "/v1/mutation-fences/claim",
            post(change_routes::claim_mutation_fence),
        )
        .route(
            "/v1/mutation-fences/renew",
            post(change_routes::renew_mutation_fence),
        )
        .route(
            "/v1/mutation-fences/release",
            post(change_routes::release_mutation_fence),
        )
        .route("/", get(ui_routes::serve_index))
        .route("/studio", get(ui_routes::serve_index))
        .route("/studio/", get(ui_routes::serve_index))
        .route("/studio/{*path}", get(ui_routes::serve_index))
        .route("/console", get(ui_routes::serve_index))
        .route("/console/", get(ui_routes::serve_index))
        .route("/console/{*path}", get(ui_routes::serve_index))
        .route("/favicon.ico", get(ui_routes::serve_favicon_ico))
        .route("/favicon_32.png", get(ui_routes::serve_favicon_32))
        .route("/favicon_192.png", get(ui_routes::serve_favicon_192))
        .route("/favicon_512.png", get(ui_routes::serve_favicon_512))
        .route(
            "/assets/backwrite_icon.svg",
            get(ui_routes::serve_brand_icon),
        )
        .route("/assets/favicon.ico", get(ui_routes::serve_favicon_ico))
        .route("/assets/favicon_32.png", get(ui_routes::serve_favicon_32))
        .route("/assets/favicon_192.png", get(ui_routes::serve_favicon_192))
        .route("/assets/favicon_512.png", get(ui_routes::serve_favicon_512))
        .route("/assets/styles.css", get(ui_routes::serve_styles))
        .route("/assets/bw_ui.js", get(ui_routes::serve_app_js))
        .route("/assets/bw_ui_bg.wasm", get(ui_routes::serve_app_wasm))
        .route("/assets/snippets/{*path}", get(ui_routes::serve_snippet))
        .route("/v1/metrics/prometheus", get(ui_routes::prometheus_metrics))
        .route(
            "/v1/cdc/streams",
            get(cdc_routes::list_streams).post(cdc_routes::register_stream),
        )
        .route("/v1/cdc/ingest", post(cdc_routes::ingest_event))
        .route("/v1/cdc/events", get(cdc_routes::tail_events))
        .route(
            "/v1/cdc/checkpoints/{stream_id}",
            get(cdc_routes::get_checkpoint),
        )
        .route("/v1/cdc/sqlite/poll", post(cdc_routes::poll_sqlite))
        .route("/v1/multiplayer/locks", get(multiplayer_routes::list_locks))
        .route(
            "/v1/multiplayer/locks/claim",
            post(multiplayer_routes::claim_locks),
        )
        .route(
            "/v1/multiplayer/locks/renew",
            post(multiplayer_routes::renew_locks),
        )
        .route(
            "/v1/multiplayer/locks/release",
            post(multiplayer_routes::release_locks),
        )
        .route(
            "/v1/multiplayer/locks/reap",
            post(multiplayer_routes::reap_locks),
        )
        .route(
            "/v1/multiplayer/handoff",
            post(multiplayer_routes::handoff_branch),
        )
        .route(
            "/v1/multiplayer/notes",
            post(multiplayer_routes::publish_note),
        )
        .route(
            "/v1/multiplayer/notes/search",
            get(multiplayer_routes::search_notes),
        )
        .route(
            "/v1/multiplayer/events",
            get(multiplayer_routes::list_events),
        )
        .route(
            "/v1/multiplayer/events/broadcast",
            post(multiplayer_routes::broadcast_event),
        )
        .route("/v1/harnesses/status", get(harness_routes::status))
        .route(
            "/v1/harnesses/mail",
            get(harness_routes::list_mail)
                .post(harness_routes::capture_mail)
                .delete(harness_routes::clear_mail),
        )
        .route(
            "/v1/harnesses/webhooks",
            get(harness_routes::list_webhooks).post(harness_routes::capture_webhook),
        )
        .route(
            "/v1/harnesses/webhooks/{id}/replay",
            post(harness_routes::replay_webhook),
        )
        .route(
            "/v1/harnesses/sms",
            get(harness_routes::list_sms).post(harness_routes::capture_sms),
        )
        .route("/v1/harnesses/s3/{bucket}", get(harness_routes::list_s3))
        .route(
            "/v1/harnesses/s3/{bucket}/{*key}",
            get(harness_routes::get_s3).put(harness_routes::put_s3),
        )
        .route("/v1/harnesses/seed", post(harness_routes::seed_pii))
        .route("/v1/harnesses/jwt/issue", post(harness_routes::issue_jwt))
        .route("/v1/harnesses/jwt/verify", post(harness_routes::verify_jwt))
        .route("/v1/harnesses/jwt/jwks", get(harness_routes::jwks))
        .route(
            "/v1/harnesses/cassettes",
            get(harness_routes::list_cassettes).post(harness_routes::record_cassette),
        )
        .route(
            "/v1/harnesses/cassettes/match",
            post(harness_routes::match_cassette),
        )
        .route(
            "/v1/harnesses/shadow/replay",
            post(harness_routes::shadow_replay),
        )
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

/// Runs startup crash-recovery reconciliation, supervises the background idle/TTL
/// reaper, binds `bw-daemon` on `bind_addr`, and shuts down gracefully on `Ctrl-C`.
///
/// # Errors
/// Returns an error on bind, startup reconciliation, or fatal server I/O failure.
pub async fn serve(state: DaemonState, bind_addr: SocketAddr) -> Result<(), std::io::Error> {
    let listener = TcpListener::bind(bind_addr).await?;
    let _ = state.accounts_store();
    lifecycle::recover(&state).await?;
    let _reaper = lifecycle::spawn_reaper(state.clone());
    let router = build_router(state);
    let res = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;
    res
}

/// Serves `bw-daemon` over a `0o600` Unix domain socket on Unix hosts with
/// startup crash recovery, background idle reaper, and graceful shutdown.
///
/// # Errors
/// Returns an error if the socket path cannot be created or bound.
#[cfg(unix)]
pub async fn serve_unix(
    state: DaemonState,
    socket_path: &std::path::Path,
) -> Result<(), std::io::Error> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if socket_path.exists() {
        use std::os::unix::fs::FileTypeExt;
        if !std::fs::symlink_metadata(socket_path)?
            .file_type()
            .is_socket()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "socket path is not a socket",
            ));
        }
        match tokio::net::UnixStream::connect(socket_path).await {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "daemon socket is active",
                ))
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                ) =>
            {
                match std::fs::remove_file(socket_path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    let listener = tokio::net::UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))?;
    let _ = state.accounts_store();
    lifecycle::recover(&state).await?;
    let _reaper = lifecycle::spawn_reaper(state.clone());
    let router = build_router(state).layer(axum::Extension(axum::extract::ConnectInfo(
        SocketAddr::from(([127, 0, 0, 1], 0)),
    )));
    let res = axum::serve(listener, router)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    let _ = std::fs::remove_file(socket_path);
    res
}

async fn health(State(state): State<DaemonState>) -> Json<HealthResponse> {
    let setup_required = state
        .accounts_store()
        .and_then(|store| store.setup_required())
        .unwrap_or(false);
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        default_instance: state.default_instance,
        auth_enabled: state.auth_token.is_some() || !setup_required,
        setup_required,
        public_base_url_configured: state.public_base_url.is_some(),
    })
}

fn read_proc_rss_bytes() -> u64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct ProcessMemoryCounters {
            cb: u32,
            page_fault_count: u32,
            peak_working_set_size: usize,
            working_set_size: usize,
            quota_peak_paged_pool_usage: usize,
            quota_paged_pool_usage: usize,
            quota_peak_non_paged_pool_usage: usize,
            quota_non_paged_pool_usage: usize,
            pagefile_usage: usize,
            peak_pagefile_usage: usize,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetCurrentProcess() -> *mut std::ffi::c_void;
            fn K32GetProcessMemoryInfo(
                process: *mut std::ffi::c_void,
                ppsmem_counters: *mut ProcessMemoryCounters,
                cb: u32,
            ) -> i32;
        }
        // SAFETY: `ProcessMemoryCounters` is a plain C struct safe to zero-initialize.
        let mut counters: ProcessMemoryCounters = unsafe { std::mem::zeroed() };
        counters.cb = std::mem::size_of::<ProcessMemoryCounters>() as u32;
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle valid for the current process; `counters` is valid writable storage.
        let ok =
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        if ok != 0 {
            return counters.working_set_size as u64;
        }
        return 0;
    }
    #[cfg(not(windows))]
    {
        let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
            return 0;
        };
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                return kb.saturating_mul(1024);
            }
        }
        0
    }
}

fn read_host_memory_bytes() -> (u64, u64) {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct MemoryStatusEx {
            dw_length: u32,
            dw_memory_load: u32,
            ull_total_phys: u64,
            ull_avail_phys: u64,
            ull_total_page_file: u64,
            ull_avail_page_file: u64,
            ull_total_virtual: u64,
            ull_avail_virtual: u64,
            ull_avail_extended_virtual: u64,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        }
        // SAFETY: `MemoryStatusEx` is a plain C struct safe to zero-initialize before setting `dw_length`.
        let mut mem: MemoryStatusEx = unsafe { std::mem::zeroed() };
        mem.dw_length = std::mem::size_of::<MemoryStatusEx>() as u32;
        // SAFETY: `mem` points to valid writable storage with `dw_length` initialized.
        let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
        if ok != 0 {
            let total = mem.ull_total_phys;
            let used = total.saturating_sub(mem.ull_avail_phys);
            return (total, used);
        }
        return (0, 0);
    }
    #[cfg(not(windows))]
    {
        let Ok(text) = std::fs::read_to_string("/proc/meminfo") else {
            return (0, 0);
        };
        let mut total_kb = 0u64;
        let mut avail_kb = 0u64;
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
        let total = total_kb.saturating_mul(1024);
        let used = total_kb.saturating_sub(avail_kb).saturating_mul(1024);
        (total, used)
    }
}

fn read_cpu_load_1m() -> f64 {
    #[cfg(windows)]
    {
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct FileTime {
            dw_low_date_time: u32,
            dw_high_date_time: u32,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetSystemTimes(
                lp_idle_time: *mut FileTime,
                lp_kernel_time: *mut FileTime,
                lp_user_time: *mut FileTime,
            ) -> i32;
        }
        let to_u64 =
            |ft: FileTime| (u64::from(ft.dw_high_date_time) << 32) | u64::from(ft.dw_low_date_time);
        let sample = || -> Option<(u64, u64)> {
            let mut idle = FileTime {
                dw_low_date_time: 0,
                dw_high_date_time: 0,
            };
            let mut kernel = idle;
            let mut user = idle;
            // SAFETY: `idle`, `kernel`, and `user` are valid writable `FileTime` pointers.
            let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
            if ok == 0 {
                return None;
            }
            let idle_t = to_u64(idle);
            let total_t = to_u64(kernel).saturating_add(to_u64(user));
            Some((idle_t, total_t))
        };
        if let Some((i1, t1)) = sample() {
            std::thread::sleep(std::time::Duration::from_millis(60));
            if let Some((i2, t2)) = sample() {
                let dt = t2.saturating_sub(t1);
                let di = i2.saturating_sub(i1);
                if dt > 0 {
                    let busy_ratio = (dt.saturating_sub(di) as f64) / (dt as f64);
                    let cores = std::thread::available_parallelism()
                        .map(|n| n.get() as f64)
                        .unwrap_or(1.0);
                    return (busy_ratio * cores * 100.0).round() / 100.0;
                }
            }
        }
        return 0.0;
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| {
                s.split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<f64>().ok())
            })
            .unwrap_or(0.0)
    }
}

fn dir_size_bytes(path: &std::path::Path, depth: u8) -> u64 {
    if depth > 6 {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_file() {
            total = total.saturating_add(meta.len());
        } else if meta.is_dir() {
            total = total.saturating_add(dir_size_bytes(&entry.path(), depth + 1));
        }
    }
    total
}

pub(crate) fn collect_persisted_counters(state: &DaemonState) -> (u64, u64, u64, u64, u64, u64) {
    let daemon_rss_bytes = read_proc_rss_bytes();
    let backwrite_storage_bytes = dir_size_bytes(&state.bw_home, 0);
    let mut persisted_branches_created = 0u64;
    let mut persisted_branches_deleted = 0u64;
    let mut persisted_imports = 0u64;
    let mut persisted_denials = 0u64;

    if let Ok(cow) = state.open_cow() {
        let mut names: Vec<String> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(state.bw_home.join("instances")) {
            for entry in entries.flatten() {
                if entry.path().is_dir() {
                    if let Some(name) = entry.file_name().to_str() {
                        names.push(name.to_string());
                    }
                }
            }
        }
        names.push("control-plane".to_string());
        for inst_name in names {
            if let Ok(logs) = cow.list_audit_logs(&inst_name, 500) {
                for log in logs {
                    let act = log.action.to_ascii_lowercase();
                    if act.contains("branch:create") {
                        persisted_branches_created += 1;
                    } else if act.contains("branch:delete") {
                        persisted_branches_deleted += 1;
                    } else if act.contains("import") {
                        persisted_imports += 1;
                    }
                    if log.outcome.eq_ignore_ascii_case("deny")
                        || log.outcome.eq_ignore_ascii_case("blocked")
                    {
                        persisted_denials += 1;
                    }
                }
            }
        }
    }
    if let Ok(gw) = state.gateway() {
        if let Ok(gw_logs) = gw.pipeline().audit.tail(&bw_gateway::AuditFilter {
            limit: 500,
            ..bw_gateway::AuditFilter::default()
        }) {
            for entry in gw_logs {
                let out = format!("{:?}", entry.outcome).to_ascii_uppercase();
                if out.contains("DENY") || out.contains("BLOCK") {
                    persisted_denials += 1;
                }
            }
        }
    }

    let branches_created = state
        .metrics
        .branches_created
        .load(Ordering::Relaxed)
        .max(persisted_branches_created);
    let branches_deleted = state
        .metrics
        .branches_deleted
        .load(Ordering::Relaxed)
        .max(persisted_branches_deleted);
    let imports_completed = state
        .metrics
        .imports_completed
        .load(Ordering::Relaxed)
        .max(persisted_imports);
    let policy_denials = state
        .metrics
        .policy_denials
        .load(Ordering::Relaxed)
        .max(persisted_denials);

    (
        branches_created,
        branches_deleted,
        imports_completed,
        policy_denials,
        daemon_rss_bytes,
        backwrite_storage_bytes,
    )
}

async fn get_metrics(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let free_disk = bw_cow::storage::available_disk_bytes(&state.bw_home).unwrap_or(0);
    let (host_ram_total_bytes, host_ram_used_bytes) = read_host_memory_bytes();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1);
    let cpu_load_1m = read_cpu_load_1m();
    let (
        branches_created,
        branches_deleted,
        imports_completed,
        policy_denials,
        daemon_rss_bytes,
        backwrite_storage_bytes,
    ) = collect_persisted_counters(&state);

    Ok(Json(serde_json::json!({
        "branches_created": branches_created,
        "branches_deleted": branches_deleted,
        "imports_completed": imports_completed,
        "import_bytes_total": state.metrics.import_bytes_total.load(Ordering::Relaxed),
        "reconstructs_started": state.metrics.reconstructs_started.load(Ordering::Relaxed),
        "reconstructs_cancelled": state.metrics.reconstructs_cancelled.load(Ordering::Relaxed),
        "lock_contentions": state.metrics.lock_contentions.load(Ordering::Relaxed),
        "policy_denials": policy_denials,
        "available_disk_bytes": free_disk,
        "daemon_rss_bytes": daemon_rss_bytes,
        "host_ram_total_bytes": host_ram_total_bytes,
        "host_ram_used_bytes": host_ram_used_bytes,
        "cpu_cores": cpu_cores,
        "cpu_load_1m": cpu_load_1m,
        "backwrite_storage_bytes": backwrite_storage_bytes,
    })))
}

async fn get_audit_logs(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<AuditLogEntry>>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let logs = cow.list_audit_logs(&instance, q.limit.unwrap_or(100))?;
    Ok(Json(logs))
}

async fn get_unified_audit(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> Result<Json<Vec<serde_json::Value>>, ApiError> {
    let context = state.auth_context(&headers)?;
    let mut events: Vec<serde_json::Value> = Vec::new();

    if let Ok(store) = state.accounts_store() {
        if let Ok(security) = store.security_events(&context.principal) {
            for event in security {
                let outcome = if matches!(
                    event.event.as_str(),
                    "login_failed" | "setup_rejected" | "device_denied" | "device_revoked"
                ) {
                    "deny"
                } else {
                    "allow"
                };
                let target = if event.detail.starts_with("device ") {
                    event.detail.clone()
                } else {
                    event
                        .account_id
                        .clone()
                        .map(|id| format!("account {id}"))
                        .unwrap_or_else(|| event.detail.clone())
                };
                let actor = event
                    .detail
                    .rsplit_once(" by ")
                    .map(|(_, by)| by.trim().to_string())
                    .filter(|value| !value.is_empty())
                    .unwrap_or_else(|| event.actor.clone());
                events.push(serde_json::json!({
                    "timestamp": event.timestamp,
                    "actor": actor,
                    "action": format!("account:{}", event.event),
                    "target": target,
                    "outcome": outcome,
                    "detail": event.detail,
                    "source": "accounts"
                }));
            }
        }
    }

    let gw = state.gateway()?;
    if let Ok(records) = gw.pipeline().audit.tail(&bw_gateway::AuditFilter {
        limit: 200,
        ..bw_gateway::AuditFilter::default()
    }) {
        for record in records {
            if record.trace_id.ends_with("-admitted") {
                continue;
            }
            let outcome = serde_json::to_value(record.outcome)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_else(|| "UNKNOWN".to_string());
            let action = if outcome == "DENY" {
                "query:blocked"
            } else {
                "query:execute"
            };
            let tables = if record.tables_touched.is_empty() {
                String::new()
            } else {
                format!(" tables={}", record.tables_touched.join(","))
            };
            events.push(serde_json::json!({
                "timestamp": record.timestamp.to_rfc3339(),
                "actor": record.agent_id,
                "action": action,
                "target": format!("branch:{} ({}{})", record.branch_id, record.engine, tables),
                "outcome": outcome,
                "detail": record.redacted_sql,
                "source": "gateway"
            }));
        }
    }

    let instances_dir = state.bw_home.join("instances");
    if let Ok(cow) = state.open_cow() {
        if let Ok(entries) = std::fs::read_dir(&instances_dir) {
            for entry in entries.flatten() {
                if !entry.path().is_dir() {
                    continue;
                }
                let instance = entry.file_name().to_string_lossy().to_string();
                if let Ok(logs) = cow.list_audit_logs(&instance, 200) {
                    for log in logs {
                        events.push(serde_json::json!({
                            "timestamp": log.timestamp.to_rfc3339(),
                            "actor": log.actor,
                            "action": log.action,
                            "target": log.target,
                            "outcome": log.outcome,
                            "detail": log.detail,
                            "source": "daemon",
                            "instance": instance
                        }));
                    }
                }
            }
        }
    }

    events.sort_by(|left, right| {
        let l = left
            .get("timestamp")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let r = right
            .get("timestamp")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        r.cmp(l)
    });
    events.truncate(q.limit.unwrap_or(200).clamp(1, 500));
    Ok(Json(events))
}

async fn list_locks(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<InstanceQuery>,
) -> Result<Json<Vec<bw_cow::BranchLockRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let locks = cow.list_locks(&instance)?;
    Ok(Json(locks))
}

async fn engines_catalog(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<Vec<CatalogEntryView>>, ApiError> {
    state.check_auth(&headers)?;
    let mgr = state.open_engine();
    let views: Vec<CatalogEntryView> = list_catalog()
        .iter()
        .map(|r| r.to_view(mgr.is_installed(r)))
        .collect();
    Ok(Json(views))
}

async fn engines_instances(
    State(state): State<DaemonState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let mgr = state.open_engine();
    let list = mgr
        .ls()
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let val = serde_json::to_value(list).map_err(|e| ApiError::Internal(e.to_string()))?;
    Ok(Json(val))
}

async fn create_engine_instance(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<CreateInstancePayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    state.check_auth(&headers)?;
    let spec = if let Some(spec) = payload
        .engine_spec
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        spec.to_string()
    } else {
        let engine = payload.engine.unwrap_or_default();
        let version = payload.version.unwrap_or_default();
        if engine.trim().is_empty() || version.trim().is_empty() {
            return Err(ApiError::BadRequest(
                "engine and version are required to create a database".into(),
            ));
        }
        format!("{}@{}", engine.trim(), version.trim())
    };
    let release = resolve_spec(&spec).map_err(map_engine_error)?;
    let name = payload.name.trim().to_string();
    bw_engine::supervisor::validate_instance_name(&name).map_err(map_engine_error)?;
    let paths = bw_engine::drivers::InstancePaths::for_instance(&state.bw_home, &name);
    if paths.config_json.exists() {
        return Err(ApiError::Conflict(format!(
            "database instance '{name}' already exists; choose a different name, or open the existing database from the Databases list"
        )));
    }
    let progress_id = payload
        .progress_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);
    if let Some(id) = &progress_id {
        if id.len() > 96
            || !id
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        {
            return Err(ApiError::BadRequest(
                "progress_id must use 1-96 ASCII letters, digits, '-' or '_'".into(),
            ));
        }
        if let Ok(mut map) = state.engine_progress.lock() {
            if map.len() > 128 {
                map.clear();
            }
            map.insert(
                id.clone(),
                InstallProgress::new("resolving", 1, "Starting database creation..."),
            );
        }
    }
    let progress: Option<ProgressCallback> = progress_id.as_ref().map(|id| {
        let store = state.engine_progress.clone();
        let key = id.clone();
        let callback: ProgressCallback = Arc::new(move |event| {
            if let Ok(mut map) = store.lock() {
                map.insert(key.clone(), event);
            }
        });
        callback
    });
    let mgr = state.open_engine();
    let audit_name = name.clone();
    let audit_spec = release.spec();
    let audit_actor = state.actor_label(&headers);
    let status = match mgr
        .up(UpOptions {
            name,
            engine_spec: audit_spec.clone(),
            port: payload.port,
            auto_port: payload.auto_port,
            memory_mb: payload.memory_mb,
            extensions: payload.extensions,
            config_overrides: payload.config_overrides,
            init_scripts: Vec::new(),
            install: InstallOptions {
                force: false,
                progress,
                ..Default::default()
            },
            auto_switch: payload.auto_switch,
            readiness_timeout_ms: 30_000,
        })
        .await
    {
        Ok(status) => status,
        Err(error) => {
            let detail = error.to_string();
            if let (Some(id), Ok(mut map)) = (&progress_id, state.engine_progress.lock()) {
                map.insert(id.clone(), InstallProgress::new("error", 100, detail));
            }
            return Err(map_engine_error(error));
        }
    };
    if let (Some(id), Ok(mut map)) = (&progress_id, state.engine_progress.lock()) {
        let ready = if status.port == 0 {
            "Database provisioned and ready in embedded mode".to_string()
        } else {
            format!("Database provisioned and ready on :{}", status.port)
        };
        map.insert(id.clone(), InstallProgress::new("ready", 100, ready));
    }
    if let Ok(cow) = state.open_cow() {
        state.record_audit_event(
            &cow,
            &audit_name,
            &audit_actor,
            "database:create",
            &audit_name,
            "allow",
            &format!("engine={} port={}", audit_spec, status.port),
        );
    }
    let mut value = serde_json::to_value(status).map_err(|e| ApiError::Internal(e.to_string()))?;
    value["branch_limit"] = serde_json::json!(50);
    Ok((StatusCode::CREATED, Json(value)))
}

async fn get_engine_create_progress(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<InstallProgress>, ApiError> {
    state.check_auth(&headers)?;
    let map = state
        .engine_progress
        .lock()
        .map_err(|_| ApiError::Internal("engine progress lock poisoned".to_string()))?;
    let progress = map
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::NotFound(format!("creation progress '{id}' not found")))?;
    Ok(Json(progress))
}

async fn create_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<CreateBranchPayload>,
) -> Result<(StatusCode, Json<bw_cow::BranchRecord>), ApiError> {
    let actor = state.actor_label(&headers);
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    if let Err(err) = cow.enforce_policy(&instance, role, &CowAction::BranchCreate, ent) {
        state.metrics.policy_denials.fetch_add(1, Ordering::Relaxed);
        state.record_audit_event(
            &cow,
            &instance,
            &actor,
            "branch:create",
            &payload.name,
            "deny",
            &err.to_string(),
        );
        return Err(ApiError::from(err));
    }

    let safety = parse_branch_safety(&payload)?;
    if safety.pii_mode == BranchPiiMode::Unmasked {
        cow.enforce_policy(&instance, role, &CowAction::BranchUnmasked, false)?;
    }
    let mut opts = CreateBranchOptions::from_main(instance.clone(), payload.name.clone());
    if let Some(parent) = payload.from {
        opts.parent = parent;
    }
    opts.ttl_minutes = payload.ttl_minutes;
    opts.idle_sleep_minutes = payload.idle_sleep_minutes;
    opts.port = payload.port;
    opts.claim_agent = payload.claim_agent;
    opts.from_snapshot = payload.from_snapshot;
    opts.safety = safety;

    let rec = cow.create_branch(&opts).await?;
    let mut wake_result = cow.wake_branch(&instance, &rec.name).await;
    for _ in 0..3 {
        if !matches!(wake_result, Err(bw_cow::CowError::BranchLocked { .. })) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        wake_result = cow.wake_branch(&instance, &rec.name).await;
    }
    if let Err(error) = wake_result {
        let _ = cow.delete_branch(&instance, &rec.name, true).await;
        return Err(error.into());
    }
    if payload.pinned {
        cow.set_branch_retention(&instance, &rec.name, 0, Some(true))?;
    }

    state
        .metrics
        .branches_created
        .fetch_add(1, Ordering::Relaxed);
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "branch:create",
        &rec.name,
        "allow",
        &format!(
            "branch_id={} port={} scope={} pii={} ast={} role={}",
            rec.branch_id,
            rec.port,
            opts.safety.scope_mode.as_str(),
            opts.safety.pii_mode.as_str(),
            opts.safety.ast_mode.as_str(),
            opts.safety.assigned_role.as_str()
        ),
    );
    Ok((StatusCode::CREATED, Json(rec)))
}

async fn list_branches(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Query(q): Query<InstanceQuery>,
) -> Result<Json<Vec<bw_cow::BranchRecord>>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let config =
        bw_engine::drivers::InstancePaths::for_instance(&state.bw_home, &instance).config_json;
    if !config.exists() {
        return Ok(Json(Vec::new()));
    }
    let branches = cow.list_branches(&instance)?;
    Ok(Json(branches))
}

async fn inspect_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<InstanceQuery>,
) -> Result<Json<bw_cow::BranchInspect>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let info = cow.inspect_branch(&instance, &name)?;
    Ok(Json(info))
}

async fn delete_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<DeleteBranchQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let actor = state.actor_label(&headers);
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    if let Err(err) = cow.enforce_policy(
        &instance,
        role,
        &CowAction::BranchDelete {
            is_owner: q.is_owner,
        },
        ent,
    ) {
        state.metrics.policy_denials.fetch_add(1, Ordering::Relaxed);
        return Err(ApiError::from(err));
    }
    branch_routes::require_unlocked(&state, &cow, &instance, &name)?;
    cow.delete_branch(&instance, &name, q.force).await?;
    state
        .metrics
        .branches_deleted
        .fetch_add(1, Ordering::Relaxed);
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "branch:delete",
        &name,
        "allow",
        &format!("force={}", q.force),
    );
    Ok(Json(serde_json::json!({
        "deleted": true,
        "instance": instance,
        "branch": name,
    })))
}

async fn reset_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ResetBranchPayload>,
) -> Result<Json<bw_cow::BranchRecord>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    cow.enforce_policy(&instance, role, &CowAction::BranchReset, ent)?;
    branch_routes::require_unlocked(&state, &cow, &instance, &name)?;
    let rec = cow
        .reset_branch(&instance, &name, payload.to.as_deref())
        .await?;
    Ok(Json(rec))
}

async fn snapshot_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<SnapshotPayload>,
) -> Result<(StatusCode, Json<bw_cow::SnapshotRecord>), ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    cow.enforce_policy(&instance, role, &CowAction::BranchSnapshot, ent)?;
    let snap = cow
        .create_snapshot(&instance, &name, payload.tag, payload.wal_coordinate)
        .await?;
    Ok((StatusCode::CREATED, Json(snap)))
}

async fn diff_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<DiffQuery>,
) -> Result<Json<bw_cow::BranchDiff>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());
    let base = q.against.as_deref().unwrap_or("main");
    let diff = cow.diff_branches_live(&instance, base, &name).await?;
    Ok(Json(diff))
}

async fn exec_branch_sql(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ExecSqlPayload>,
) -> Result<Json<bw_cow::SqlExecResult>, ApiError> {
    let actor = state.actor_label(&headers);
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let agent_id = payload
        .agent_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(actor.as_str());
    let upper = payload.sql.trim_start().to_ascii_uppercase();
    let action = if upper.starts_with("ALTER")
        || upper.starts_with("CREATE")
        || upper.starts_with("DROP")
        || upper.starts_with("RENAME")
    {
        "migration:apply"
    } else {
        "branch:exec"
    };
    match gateway_routes::execute_branch_sql_with_policy(
        &state,
        &cow,
        &instance,
        &name,
        agent_id,
        payload.role.as_deref(),
        payload.environment.as_deref(),
        &payload.sql,
    )
    .await
    {
        Ok(res) => {
            state.record_audit_event(
                &cow,
                &instance,
                &actor,
                action,
                &name,
                "allow",
                &format!("agent={} rows_affected={}", agent_id, res.rows_affected),
            );
            Ok(Json(res))
        }
        Err(error) => {
            state.record_audit_event(
                &cow,
                &instance,
                &actor,
                action,
                &name,
                "deny",
                &error.to_string(),
            );
            Err(error)
        }
    }
}

async fn claim_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ClaimPayload>,
) -> Result<Json<bw_cow::LockReceipt>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    cow.enforce_policy(&instance, role, &CowAction::BranchClaimLock, ent)?;
    let receipt = match cow
        .claim_branch(
            &instance,
            &name,
            &payload.agent_id,
            &payload.tables,
            payload.ttl_sec,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => {
            if matches!(err, CowError::BranchLocked { .. }) {
                state
                    .metrics
                    .lock_contentions
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err(ApiError::from(err));
        }
    };
    Ok(Json(receipt))
}

async fn renew_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<RenewPayload>,
) -> Result<Json<bw_cow::LockReceipt>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let receipt = cow
        .renew_lock(&instance, &name, &payload.agent_id, payload.ttl_sec)
        .await?;
    Ok(Json(receipt))
}

async fn release_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<ReleasePayload>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let released = cow
        .release_lock(&instance, &name, payload.agent_id.as_deref())
        .await?;
    Ok(Json(serde_json::json!({
        "released": released,
        "instance": instance,
        "branch": name,
    })))
}

async fn handoff_branch(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<HandoffPayload>,
) -> Result<Json<bw_cow::LockReceipt>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let receipt = cow
        .handoff_branch(
            &instance,
            &name,
            &payload.to_agent,
            payload.note,
            payload.ttl_sec,
        )
        .await?;
    Ok(Json(receipt))
}

async fn broadcast_event(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(payload): Json<BroadcastPayload>,
) -> Result<Json<bw_cow::BroadcastReceipt>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let actor = payload.actor.as_deref().unwrap_or("agent");
    let receipt = cow
        .broadcast_branch_event(
            &instance,
            &name,
            &payload.event_type,
            actor,
            &payload.summary,
        )
        .await?;
    Ok(Json(receipt))
}

async fn run_import(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<ImportPayload>,
) -> Result<(StatusCode, Json<bw_cow::ImportReceipt>), ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    cow.enforce_policy(&instance, role, &CowAction::ImportExternalSource, ent)?;
    let receipt = cow
        .run_import(
            &instance,
            &payload.source_uri,
            payload.mode,
            payload.mask_rules.as_ref(),
            payload.expected_sha256.as_deref(),
        )
        .await?;
    state
        .metrics
        .imports_completed
        .fetch_add(1, Ordering::Relaxed);
    state
        .metrics
        .import_bytes_total
        .fetch_add(receipt.clone_stats.logical_bytes, Ordering::Relaxed);
    let actor = state.actor_label(&headers);
    state.record_audit_event(
        &cow,
        &instance,
        &actor,
        "import:external_source",
        &receipt.redacted_uri,
        "completed",
        &format!(
            "tables={} rows={}",
            receipt.tables_imported, receipt.rows_imported
        ),
    );
    Ok((StatusCode::CREATED, Json(receipt)))
}

async fn get_import(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Result<Json<bw_cow::ImportHistoryRecord>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let rec = cow
        .get_import(&job_id)?
        .ok_or_else(|| ApiError::NotFound(format!("import job '{job_id}' not found")))?;
    Ok(Json(rec))
}

async fn start_reconstruct(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(payload): Json<ReconstructPayload>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(payload.instance.as_deref());
    let (role, ent) = (state.policy_role, false);
    let pii_masked = !payload.pii_columns.is_empty();
    if let Err(err) = cow.enforce_policy(
        &instance,
        role,
        &CowAction::ReconstructStart { pii_masked },
        ent,
    ) {
        state.metrics.policy_denials.fetch_add(1, Ordering::Relaxed);
        return Err(ApiError::from(err));
    }

    let run_id = format!("rec-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let (tx, _rx) = broadcast::channel::<StageEvent>(64);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut map) = state.reconstruct_channels.lock() {
        map.insert(run_id.clone(), tx.clone());
    }
    if let Ok(mut cmap) = state.reconstruct_cancels.lock() {
        cmap.insert(run_id.clone(), Arc::clone(&cancel_flag));
    }
    if let Ok(mut pmap) = state.reconstruct_payloads.lock() {
        pmap.insert(run_id.clone(), payload.clone());
    }
    state
        .metrics
        .reconstructs_started
        .fetch_add(1, Ordering::Relaxed);

    let req = ReconstructRequest {
        run_id: Some(run_id.clone()),
        source_branch: payload.source_branch,
        source_uri: payload.source_uri,
        snapshot_id: payload.snapshot_id,
        target_branch: payload.target_branch.clone(),
        target_point_in_time: payload.target_point_in_time,
        pii_columns: payload.pii_columns,
        require_pii_rules: payload.require_pii_rules,
        branch_port: 0,
        ttl_minutes: payload.ttl_minutes.unwrap_or(1440),
        cancel: Some(cancel_flag),
    };

    if payload.sync {
        let report = cow.reconstruct_prod(&instance, req, Some(&tx)).await?;
        let val = serde_json::to_value(report).map_err(|e| ApiError::Internal(e.to_string()))?;
        return Ok((StatusCode::CREATED, Json(val)));
    }

    let state_bg = state.clone();
    let run_id_bg = run_id.clone();
    let inst_bg = instance.clone();
    tokio::spawn(async move {
        let _ = cow.reconstruct_prod(&inst_bg, req, Some(&tx)).await;
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        if let Ok(mut map) = state_bg.reconstruct_channels.lock() {
            map.remove(&run_id_bg);
        }
        if let Ok(mut cmap) = state_bg.reconstruct_cancels.lock() {
            cmap.remove(&run_id_bg);
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "run_id": run_id,
            "job_id": run_id,
            "instance": instance,
            "target_branch": payload.target_branch,
            "status": "running",
            "events_url": format!("/v1/reconstruct/{run_id}/events"),
            "ws_url": format!("/v1/reconstruct/{run_id}/ws"),
            "cancel_url": format!("/v1/reconstruct/{run_id}/cancel"),
            "retry_url": format!("/v1/reconstruct/{run_id}/retry"),
        })),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct RetryReconstructPayload {
    target_branch: Option<String>,
    #[serde(default)]
    sync: bool,
}

async fn retry_reconstruct(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    body: Option<Json<RetryReconstructPayload>>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    state.check_auth(&headers)?;
    let mut payload = state
        .reconstruct_payloads
        .lock()
        .ok()
        .and_then(|map| map.get(&job_id).cloned())
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "reconstruct job '{job_id}' not found in daemon history for retry"
            ))
        })?;
    if let Some(Json(overrides)) = body {
        if let Some(branch) = overrides.target_branch {
            payload.target_branch = branch;
        }
        payload.sync = overrides.sync;
    }
    start_reconstruct(State(state), headers, Json(payload)).await
}

async fn ws_reconstruct_events(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(q): Query<InstanceQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());

    let live_rx = state
        .reconstruct_channels
        .lock()
        .ok()
        .and_then(|map| map.get(&job_id).map(broadcast::Sender::subscribe));

    let stored = cow.list_reconstruct_events(&instance, Some(&job_id))?;
    if stored.is_empty() && live_rx.is_none() {
        return Err(ApiError::NotFound(format!(
            "reconstruct run '{job_id}' not found"
        )));
    }

    Ok(ws.on_upgrade(move |socket| serve_reconstruct_ws(socket, stored, live_rx)))
}

async fn serve_reconstruct_ws(
    mut socket: WebSocket,
    stored: Vec<bw_cow::StoredStageEvent>,
    live_rx: Option<broadcast::Receiver<StageEvent>>,
) {
    let mut terminal = false;
    for ev in stored {
        if (ev.stage == "ready_verified" && ev.status == "passed") || ev.status == "failed" {
            terminal = true;
        }
        let data = match serde_json::to_string(&ev) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "failed to serialize stored reconstruct WS event");
                continue;
            }
        };
        if socket.send(Message::Text(data.into())).await.is_err() {
            return;
        }
    }
    if terminal {
        let _ = socket.send(Message::Close(None)).await;
        return;
    }
    if let Some(mut rx) = live_rx {
        while let Ok(ev) = rx.recv().await {
            let stage_slug = ev.stage.slug();
            let status_str = ev.status.as_str();
            let is_end = (stage_slug == "ready_verified" && status_str == "passed")
                || status_str == "failed";
            let data = match serde_json::to_string(&ev) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to serialize live reconstruct WS event");
                    continue;
                }
            };
            if socket.send(Message::Text(data.into())).await.is_err() {
                return;
            }
            if is_end {
                break;
            }
        }
    }
    let _ = socket.send(Message::Close(None)).await;
}

async fn cancel_reconstruct(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    state.check_auth(&headers)?;
    let flag = state
        .reconstruct_cancels
        .lock()
        .ok()
        .and_then(|map| map.get(&job_id).cloned())
        .ok_or_else(|| {
            ApiError::NotFound(format!("active reconstruct job '{job_id}' not found"))
        })?;
    flag.store(true, Ordering::Relaxed);
    state
        .metrics
        .reconstructs_cancelled
        .fetch_add(1, Ordering::Relaxed);
    Ok(Json(serde_json::json!({
        "job_id": job_id,
        "cancelled": true,
    })))
}

async fn stream_reconstruct_events(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(q): Query<InstanceQuery>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    state.check_auth(&headers)?;
    let cow = state.open_cow()?;
    let instance = state.resolve_instance(q.instance.as_deref());

    let live_rx = state
        .reconstruct_channels
        .lock()
        .ok()
        .and_then(|map| map.get(&job_id).map(broadcast::Sender::subscribe));

    let stored = cow.list_reconstruct_events(&instance, Some(&job_id))?;
    if stored.is_empty() && live_rx.is_none() {
        return Err(ApiError::NotFound(format!(
            "reconstruct run '{job_id}' not found"
        )));
    }

    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    tokio::spawn(async move {
        let mut terminal = false;
        for ev in stored {
            if (ev.stage == "ready_verified" && ev.status == "passed") || ev.status == "failed" {
                terminal = true;
            }
            let data = match serde_json::to_string(&ev) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to serialize stored reconstruct SSE event");
                    continue;
                }
            };
            if out_tx
                .send(Ok(Event::default().event(ev.stage).data(data)))
                .await
                .is_err()
            {
                return;
            }
        }
        if terminal {
            return;
        }
        if let Some(mut rx) = live_rx {
            while let Ok(ev) = rx.recv().await {
                let stage_slug = ev.stage.slug().to_string();
                let status_str = ev.status.as_str();
                let is_end = (stage_slug == "ready_verified" && status_str == "passed")
                    || status_str == "failed";
                let data = match serde_json::to_string(&ev) {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "failed to serialize live reconstruct SSE event");
                        continue;
                    }
                };
                if out_tx
                    .send(Ok(Event::default().event(stage_slug).data(data)))
                    .await
                    .is_err()
                {
                    return;
                }
                if is_end {
                    break;
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(out_rx)).keep_alive(KeepAlive::default()))
}

/// Returns the local one-time first-owner setup code while setup is still required.
/// The code lives in a `0o600` file under the local Backwrite home, so a remote
/// visitor cannot read it from the API.
pub fn owner_setup_code(home: &std::path::Path) -> Result<Option<String>, String> {
    accounts::AccountStore::setup_code(home).map_err(|error| match error {
        ApiError::Unauthorized(message)
        | ApiError::Forbidden(message)
        | ApiError::NotFound(message)
        | ApiError::Conflict(message)
        | ApiError::TooManyRequests(message)
        | ApiError::BadRequest(message)
        | ApiError::Internal(message) => message,
    })
}

#[cfg(test)]
mod api_error_tests {
    use super::*;

    #[test]
    fn missing_instance_wrapped_by_cow_maps_to_http_404() {
        let error = CowError::Engine(bw_engine::error::EngineError::InstanceNotFound {
            name: "missing_test".into(),
        });
        assert_eq!(
            ApiError::from(error).into_response().status(),
            StatusCode::NOT_FOUND
        );
    }
}
