// SPDX-License-Identifier: Apache-2.0

//! Zero-password ephemeral agent proxy authentication (`bw_tok_...`), local
//! HS256 JWT/OIDC test token minting for Row-Level Security testing, per-transaction
//! `SET LOCAL` session context SQL generation, and `rustls` TLS 1.3 server loading.

use crate::error::{GatewayError, GatewayResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rusqlite::OptionalExtension;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

fn token_store_error(error: rusqlite::Error) -> GatewayError {
    GatewayError::AuthFailed(format!("token store unavailable: {error}"))
}

/// Built-in OSS gateway role assigned to an authenticated agent or developer session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum GatewayRole {
    /// Read-only analyst: SELECT with masking/blind-index; no DML/DDL writes.
    ReadOnlyAnalyst,
    /// Branch developer / AI coding agent: read/write on CoW branches; prod denied.
    BranchDev,
    /// Migration proposer: read + DDL dry-run on CoW branches with human approval for destructive DDL.
    MigrationProposer,
    /// Incident/ops responder: masked read + EXPLAIN diagnostics on branches/staging; zero writes.
    OpsResponder,
    /// Human administrator: full schema/plaintext access subject to audit.
    Admin,
}

impl GatewayRole {
    /// Parses a CLI or HTTP header role slug cleanly.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "read_only_analyst" | "readonly" | "analyst" | "read-only" => {
                Some(Self::ReadOnlyAnalyst)
            }
            "branch_dev" | "dev" | "agent" | "branch-dev" => Some(Self::BranchDev),
            "migration_proposer" | "migration-proposer" | "migrator" => {
                Some(Self::MigrationProposer)
            }
            "ops_responder" | "ops-responder" | "oncall" | "ops" => Some(Self::OpsResponder),
            "admin" | "human_admin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Returns the canonical snake_case role slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyAnalyst => "read_only_analyst",
            Self::BranchDev => "branch_dev",
            Self::MigrationProposer => "migration_proposer",
            Self::OpsResponder => "ops_responder",
            Self::Admin => "admin",
        }
    }
}

/// Authenticated session context propagated through every gateway layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionContext {
    /// Authenticated agent or developer identifier (e.g., `"claude-code"`, `"cursor"`).
    pub agent_id: String,
    /// Effective RBAC role.
    pub role: GatewayRole,
    /// Optional tenant scope injected into `SET LOCAL app.tenant_id` for RLS.
    pub tenant_id: Option<String>,
    /// Optional branch restriction (`None` allows any non-prod branch).
    pub branch_scope: Option<String>,
    /// Token identifier (if issued via ephemeral proxy token or JWT).
    pub token_id: Option<String>,
    /// Token expiration timestamp (UTC).
    pub expires_at: Option<DateTime<Utc>>,
}

/// Issued ephemeral zero-password proxy token (`bw_tok_<id>_<sig>`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedProxyToken {
    /// Stable token identifier (`tok-<short-uuid>`).
    pub token_id: String,
    /// Bearer / wire-password token presented by the agent (`bw_tok_...`).
    pub token: String,
    /// Bound session context.
    pub session: SessionContext,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Expiration timestamp (UTC).
    pub expires_at: DateTime<Utc>,
}

/// Claims encoded into a local HS256 test JWT for offline Row-Level Security testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalJwtClaims {
    /// Subject (`agent_id` or user ID).
    pub sub: String,
    /// Effective gateway role (`"admin"`, `"branch_dev"`, `"read_only_analyst"`).
    pub role: String,
    /// Optional tenant ID (`"tenant_a"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Issuer (`"https://local.backwrite.dev"`).
    pub iss: String,
    /// Issued-at Unix timestamp (seconds).
    pub iat: i64,
    /// Expiration Unix timestamp (seconds).
    pub exp: i64,
}

/// Thread-safe ephemeral proxy token issuer, verifier, revocation list, and local JWT stub.
#[derive(Clone)]
pub struct TokenAuthority {
    signing_secret: Arc<Zeroizing<[u8; 32]>>,
    issued: Arc<RwLock<HashMap<String, SessionContext>>>,
    revoked: Arc<RwLock<HashSet<String>>>,
    store: Option<Arc<Mutex<rusqlite::Connection>>>,
}

impl std::fmt::Debug for TokenAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenAuthority")
            .field("signing_secret", &"<redacted>")
            .finish()
    }
}

impl TokenAuthority {
    /// Creates a new [`TokenAuthority`] from a 32-byte signing key (zeroized on drop).
    pub fn new(signing_secret: [u8; 32]) -> Self {
        Self {
            signing_secret: Arc::new(Zeroizing::new(signing_secret)),
            issued: Arc::new(RwLock::new(HashMap::new())),
            revoked: Arc::new(RwLock::new(HashSet::new())),
            store: None,
        }
    }

    /// Opens durable local issuance and revocation shared by CLI and daemon processes.
    pub fn open(home: &Path) -> GatewayResult<Self> {
        use rand::RngCore;
        let state = home.join("state");
        std::fs::create_dir_all(&state).map_err(|e| GatewayError::io("create token state", e))?;
        let path = state.join("gateway_tokens.sqlite");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| GatewayError::io("protect token state", e))?;
            options.mode(0o600);
        }
        if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.is_file()) {
            return Err(GatewayError::InvalidConfig(
                "token store must be a regular file".into(),
            ));
        }
        let file = options
            .open(&path)
            .map_err(|e| GatewayError::io("open token state", e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| GatewayError::io("protect token store", e))?;
        }
        let db = rusqlite::Connection::open(&path).map_err(token_store_error)?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(token_store_error)?;
        db.execute_batch("PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS authority (id INTEGER PRIMARY KEY CHECK(id=1), secret BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, session TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);")
            .map_err(token_store_error)?;
        let mut candidate = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut candidate[..]);
        db.execute(
            "INSERT OR IGNORE INTO authority(id,secret) VALUES(1,?1)",
            [&candidate[..]],
        )
        .map_err(token_store_error)?;
        let secret = Zeroizing::new(
            db.query_row("SELECT secret FROM authority WHERE id=1", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })
            .map_err(token_store_error)?,
        );
        let key: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| GatewayError::Crypto("invalid persisted token signing key".into()))?;
        let mut authority = Self::new(key);
        authority.store = Some(Arc::new(Mutex::new(db)));
        Ok(authority)
    }

    fn stored_session(&self, id: &str) -> GatewayResult<SessionContext> {
        if let Some(store) = &self.store {
            let db = store
                .lock()
                .map_err(|_| GatewayError::AuthFailed("token store poisoned".into()))?;
            let record: Option<String> = db
                .query_row(
                    "SELECT session FROM tokens WHERE id=?1 AND revoked=0",
                    [id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(token_store_error)?;
            return serde_json::from_str(
                &record
                    .ok_or_else(|| GatewayError::AuthFailed("unknown or revoked token".into()))?,
            )
            .map_err(|_| GatewayError::AuthFailed("invalid stored token session".into()));
        }
        self.issued
            .read()
            .map_err(|_| GatewayError::AuthFailed("issuance state unavailable".into()))?
            .get(id)
            .cloned()
            .ok_or_else(|| GatewayError::AuthFailed("unknown token".into()))
    }

    /// Creates a new [`TokenAuthority`] using a CSPRNG random 32-byte signing key.
    pub fn generate_ephemeral() -> Self {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        Self::new(key)
    }

    /// Issues a short-lived, scoped zero-password proxy token (`bw_tok_...`).
    ///
    /// Agents authenticate to the wire proxy with this token instead of ever
    /// receiving the underlying database superuser credentials.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if `agent_id` is empty or `ttl_sec == 0`.
    pub fn issue_proxy_token(
        &self,
        agent_id: impl Into<String>,
        role: GatewayRole,
        tenant_id: Option<String>,
        branch_scope: Option<String>,
        ttl_sec: u64,
    ) -> GatewayResult<IssuedProxyToken> {
        let agent = agent_id.into();
        if agent.trim().is_empty() {
            return Err(GatewayError::InvalidConfig(
                "agent_id must not be empty".to_string(),
            ));
        }
        if ttl_sec == 0 {
            return Err(GatewayError::InvalidConfig(
                "token ttl_sec must be >= 1".to_string(),
            ));
        }

        let now = Utc::now();
        let ttl = i64::try_from(ttl_sec)
            .ok()
            .and_then(Duration::try_seconds)
            .ok_or_else(|| GatewayError::InvalidConfig("token TTL out of range".into()))?;
        let expires_at = now
            .checked_add_signed(ttl)
            .ok_or_else(|| GatewayError::InvalidConfig("token expiration out of range".into()))?;
        let token_id = format!("tok-{}", uuid::Uuid::new_v4().simple());

        let session = SessionContext {
            agent_id: agent,
            role,
            tenant_id,
            branch_scope,
            token_id: Some(token_id.clone()),
            expires_at: Some(expires_at),
        };
        let payload = serde_json::to_vec(&session)
            .map_err(|e| GatewayError::serialization("sign token session", e))?;
        let token = format!(
            "bw_tok_{token_id}_{}",
            URL_SAFE_NO_PAD.encode(self.sign_bytes(&payload)?)
        );
        if let Some(store) = &self.store {
            let payload_str = String::from_utf8(payload)
                .map_err(|_| GatewayError::AuthFailed("token payload is not UTF-8".into()))?;
            store
                .lock()
                .map_err(|_| GatewayError::AuthFailed("token store poisoned".into()))?
                .execute(
                    "INSERT INTO tokens(id,session) VALUES(?1,?2)",
                    rusqlite::params![token_id, payload_str],
                )
                .map_err(token_store_error)?;
        } else {
            self.issued
                .write()
                .map_err(|_| GatewayError::AuthFailed("issuance state unavailable".into()))?
                .insert(token_id.clone(), session.clone());
        }

        Ok(IssuedProxyToken {
            token_id,
            token,
            session,
            created_at: now,
            expires_at,
        })
    }

    /// Verifies a `bw_tok_...` proxy token, checking HMAC signature, revocation, and TTL.
    ///
    /// # Errors
    /// Returns [`GatewayError::AuthFailed`] if invalid, expired, or revoked.
    pub fn verify_proxy_token(&self, raw_token: &str) -> GatewayResult<SessionContext> {
        let Some(rest) = raw_token.trim().strip_prefix("bw_tok_") else {
            return Err(GatewayError::AuthFailed(
                "token must begin with 'bw_tok_'".to_string(),
            ));
        };
        let Some((token_id, sig_b64)) = rest.split_once('_') else {
            return Err(GatewayError::AuthFailed(
                "malformed proxy token".to_string(),
            ));
        };
        if self
            .revoked
            .read()
            .map_err(|_| GatewayError::AuthFailed("revocation state unavailable".into()))?
            .contains(token_id)
        {
            return Err(GatewayError::AuthFailed(format!(
                "token '{token_id}' has been revoked"
            )));
        }
        let session = self.stored_session(token_id)?;

        let exp_ts = session
            .expires_at
            .ok_or_else(|| GatewayError::AuthFailed("token missing expiration".to_string()))?;
        if Utc::now() >= exp_ts {
            return Err(GatewayError::AuthFailed(format!(
                "token '{token_id}' expired"
            )));
        }
        let payload = serde_json::to_vec(&session)
            .map_err(|e| GatewayError::serialization("verify token session", e))?;
        let expected_sig = self.sign_bytes(&payload)?;
        let supplied_sig = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| GatewayError::AuthFailed("corrupted token signature".to_string()))?;
        if supplied_sig.len() != expected_sig.len()
            || !bool::from(supplied_sig.as_slice().ct_eq(expected_sig.as_slice()))
        {
            return Err(GatewayError::AuthFailed(
                "invalid proxy token signature".to_string(),
            ));
        }
        Ok(session)
    }

    /// Revalidates the authenticated identity on every operation, including long-lived connections.
    pub fn validate_session(&self, session: &SessionContext, branch_id: &str) -> GatewayResult<()> {
        if session
            .branch_scope
            .as_deref()
            .is_some_and(|scope| scope != branch_id)
            || session
                .expires_at
                .is_some_and(|expiry| Utc::now() >= expiry)
        {
            return Err(GatewayError::AuthFailed(
                "session expired or outside branch scope".into(),
            ));
        }
        if let Some(id) = &session.token_id {
            let current = self.stored_session(id)?;
            if serde_json::to_value(&current).ok() != serde_json::to_value(session).ok() {
                return Err(GatewayError::AuthFailed(
                    "session differs from issued identity".into(),
                ));
            }
            let revoked = self
                .revoked
                .read()
                .map_err(|_| GatewayError::AuthFailed("revocation state unavailable".into()))?;
            if revoked.contains(id) {
                return Err(GatewayError::AuthFailed("session revoked".into()));
            }
        }
        Ok(())
    }

    /// Revokes an issued proxy token immediately (used by circuit breakers and logout).
    pub fn revoke_token(&self, token_id: &str) -> GatewayResult<()> {
        self.revoked
            .write()
            .map_err(|_| GatewayError::AuthFailed("revocation state unavailable".into()))?
            .insert(token_id.to_string());
        if let Some(store) = &self.store {
            store
                .lock()
                .map_err(|_| GatewayError::AuthFailed("token store poisoned".into()))?
                .execute("UPDATE tokens SET revoked=1 WHERE id=?1", [token_id])
                .map_err(token_store_error)?;
        }
        Ok(())
    }

    /// Mints a signed local HS256 test JWT (`header.payload.signature`) for offline
    /// PostgreSQL RLS & tenant-isolation testing without Okta, Auth0, or Supabase Auth.
    ///
    /// # Errors
    /// Returns [`GatewayError::Serialization`] or [`GatewayError::Crypto`] on failure.
    pub fn mint_test_jwt(
        &self,
        subject: impl Into<String>,
        role: GatewayRole,
        tenant_id: Option<String>,
        ttl_sec: u64,
    ) -> GatewayResult<String> {
        let now = Utc::now().timestamp();
        let ttl_i64 = i64::try_from(ttl_sec.max(1)).unwrap_or(3600);
        let header_json = r#"{"alg":"HS256","typ":"JWT"}"#;
        let claims = LocalJwtClaims {
            sub: subject.into(),
            role: role.as_str().to_string(),
            tenant_id,
            iss: "https://local.backwrite.dev".to_string(),
            iat: now,
            exp: now.saturating_add(ttl_i64),
        };
        let claims_json = serde_json::to_vec(&claims)
            .map_err(|e| GatewayError::serialization("encode jwt claims", e))?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json.as_bytes()),
            URL_SAFE_NO_PAD.encode(claims_json)
        );
        let sig = self.sign_bytes(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }

    /// Verifies a local HS256 test JWT and returns its decoded [`LocalJwtClaims`].
    ///
    /// # Errors
    /// Returns [`GatewayError::AuthFailed`] if signature is invalid or token is expired.
    pub fn verify_test_jwt(&self, jwt: &str) -> GatewayResult<LocalJwtClaims> {
        let parts: Vec<&str> = jwt.trim().split('.').collect();
        if parts.len() != 3 {
            return Err(GatewayError::AuthFailed(
                "JWT must contain 3 dot-separated segments".to_string(),
            ));
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let expected_sig = self.sign_bytes(signing_input.as_bytes())?;
        let supplied_sig = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| GatewayError::AuthFailed("malformed JWT signature".to_string()))?;
        if supplied_sig.len() != expected_sig.len()
            || !bool::from(supplied_sig.as_slice().ct_eq(expected_sig.as_slice()))
        {
            return Err(GatewayError::AuthFailed(
                "JWT signature verification failed".to_string(),
            ));
        }
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| GatewayError::AuthFailed("malformed JWT payload".to_string()))?;
        let claims: LocalJwtClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|_| GatewayError::AuthFailed("invalid JWT claims JSON".to_string()))?;
        if Utc::now().timestamp() > claims.exp {
            return Err(GatewayError::AuthFailed("JWT has expired".to_string()));
        }
        Ok(claims)
    }

    fn sign_bytes(&self, data: &[u8]) -> GatewayResult<Vec<u8>> {
        let mut mac = HmacSha256::new_from_slice(&self.signing_secret[..])
            .map_err(|e| GatewayError::Crypto(format!("init HMAC: {e}")))?;
        mac.update(data);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

/// Renders safe, single-quote-escaped PostgreSQL `SET LOCAL` session context statements
/// injected at transaction start so database RLS policies and timeouts enforce automatically.
pub fn render_postgres_session_context_sql(
    session: &SessionContext,
    statement_timeout_ms: u64,
    lock_timeout_ms: u64,
) -> Vec<String> {
    render_postgres_session_context_sql_full(session, statement_timeout_ms, lock_timeout_ms, 0)
}

/// Renders PostgreSQL `SET LOCAL` session context including `idle_in_transaction_session_timeout`
/// when `idle_in_transaction_timeout_ms > 0`.
pub fn render_postgres_session_context_sql_full(
    session: &SessionContext,
    statement_timeout_ms: u64,
    lock_timeout_ms: u64,
    idle_in_transaction_timeout_ms: u64,
) -> Vec<String> {
    let mut stmts = vec![
        format!(
            "SET LOCAL app.agent_id = '{}'",
            escape_pg_literal(&session.agent_id)
        ),
        format!(
            "SET LOCAL app.agent_role = '{}'",
            escape_pg_literal(session.role.as_str())
        ),
        format!("SET LOCAL statement_timeout = '{statement_timeout_ms}ms'"),
        format!("SET LOCAL lock_timeout = '{lock_timeout_ms}ms'"),
    ];
    if idle_in_transaction_timeout_ms > 0 {
        stmts.push(format!(
            "SET LOCAL idle_in_transaction_session_timeout = '{idle_in_transaction_timeout_ms}ms'"
        ));
    }
    if let Some(ref tenant) = session.tenant_id {
        stmts.push(format!(
            "SET LOCAL app.tenant_id = '{}'",
            escape_pg_literal(tenant)
        ));
    }
    stmts
}

fn escape_pg_literal(val: &str) -> String {
    val.chars()
        .filter(|c| !c.is_control() && *c != '\0')
        .flat_map(|c| if c == '\'' { vec!['\'', '\''] } else { vec![c] })
        .collect()
}

/// PostgreSQL backend transaction state (mirrors wire `ReadyForQuery` status byte `'I'`/`'T'`/`'E'`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostgresTxState {
    /// Idle (not in a transaction block, `'I'`).
    Idle,
    /// Inside an active transaction block (`'T'`).
    InTransaction,
    /// Inside a failed transaction block (`'E'`; only `ROLLBACK` is valid).
    FailedTransaction,
}

/// Strictly validates a verified tenant ID against a safe identifier charset
/// (`[A-Za-z0-9._:@/-]`, 1..=128 chars) so SQL injection is impossible even before quoting.
pub fn validate_tenant_id_charset(tenant_id: &str) -> GatewayResult<()> {
    if tenant_id.is_empty() || tenant_id.len() > 128 {
        return Err(GatewayError::AuthFailed(
            "tenant_id must be 1..=128 characters".into(),
        ));
    }
    if !tenant_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'@' | b'/'))
    {
        return Err(GatewayError::AuthFailed(format!(
            "tenant_id contains prohibited characters: '{tenant_id}'"
        )));
    }
    Ok(())
}

/// Renders transaction-local `SELECT set_config(..., true)` statements for PostgreSQL RLS
/// and timeouts. Safe inside existing `BEGIN ... COMMIT` blocks AND extended queries.
pub fn render_postgres_set_config_rls(
    session: &SessionContext,
    statement_timeout_ms: u64,
    lock_timeout_ms: u64,
) -> GatewayResult<Vec<String>> {
    let mut stmts = vec![
        format!(
            "SELECT set_config('app.agent_id', '{}', true)",
            escape_pg_literal(&session.agent_id)
        ),
        format!(
            "SELECT set_config('app.agent_role', '{}', true)",
            escape_pg_literal(session.role.as_str())
        ),
        format!("SELECT set_config('statement_timeout', '{statement_timeout_ms}ms', true)"),
        format!("SELECT set_config('lock_timeout', '{lock_timeout_ms}ms', true)"),
    ];
    if let Some(ref tenant) = session.tenant_id {
        validate_tenant_id_charset(tenant)?;
        stmts.push(format!(
            "SELECT set_config('app.tenant_id', '{}', true)",
            escape_pg_literal(tenant)
        ));
    }
    Ok(stmts)
}

/// Transaction-aware PostgreSQL RLS wrapper:
/// - Validates `tenant_id` charset strictly before emitting `set_config(..., true)`.
/// - When `tx_state == InTransaction` or `sql` is already a transaction-control statement
///   (`BEGIN`/`START TRANSACTION`/`COMMIT`/`ROLLBACK`/`SAVEPOINT`), **never** emits nested
///   `BEGIN`/`COMMIT` (preventing broken `psql`/Prisma/Drizzle multi-statement transactions).
/// - When `tx_state == Idle` on a standalone statement, wraps in `BEGIN; SELECT set_config(...); <sql>; COMMIT`.
pub fn wrap_postgres_transaction_rls_with_state(
    session: &SessionContext,
    sql: &str,
    tx_state: PostgresTxState,
    statement_timeout_ms: u64,
    lock_timeout_ms: u64,
) -> GatewayResult<String> {
    let trimmed = sql.trim().trim_end_matches(';');
    let upper = trimmed.to_ascii_uppercase();
    let is_tx_control = upper.starts_with("BEGIN")
        || upper.starts_with("START TRANSACTION")
        || upper.starts_with("COMMIT")
        || upper.starts_with("END")
        || upper.starts_with("ROLLBACK")
        || upper.starts_with("SAVEPOINT")
        || upper.starts_with("RELEASE SAVEPOINT");

    if tx_state == PostgresTxState::FailedTransaction {
        return Ok(trimmed.to_string());
    }

    let cfg_stmts =
        render_postgres_set_config_rls(session, statement_timeout_ms, lock_timeout_ms)?;

    if tx_state == PostgresTxState::InTransaction {
        if is_tx_control {
            return Ok(trimmed.to_string());
        }
        return Ok(format!("{}; {trimmed}", cfg_stmts.join("; ")));
    }

    // Idle state
    if is_tx_control {
        if upper.starts_with("BEGIN") || upper.starts_with("START TRANSACTION") {
            return Ok(format!("{trimmed}; {}", cfg_stmts.join("; ")));
        }
        return Ok(trimmed.to_string());
    }

    Ok(format!("BEGIN; {}; {trimmed}; COMMIT", cfg_stmts.join("; ")))
}

/// Convenience wrapper for standalone idle-state PostgreSQL statements.
pub fn wrap_postgres_transaction_rls(
    session: &SessionContext,
    sql: &str,
    statement_timeout_ms: u64,
    lock_timeout_ms: u64,
) -> String {
    wrap_postgres_transaction_rls_with_state(
        session,
        sql,
        PostgresTxState::Idle,
        statement_timeout_ms,
        lock_timeout_ms,
    )
    .unwrap_or_else(|_| sql.to_string())
}

/// Enforces tenant isolation on SQL statements (blocking `SET app.tenant_id` tampering,
/// cross-tenant `INSERT` values, and cross-tenant `WHERE`/CTE/subquery predicates).
pub fn validate_sql_tenant_isolation(sql: &str, verified_tenant_id: &str) -> GatewayResult<()> {
    use sqlparser::ast::{BinaryOperator, Expr, SetExpr, Statement, Value};
    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    let upper = sql.to_ascii_uppercase();
    if upper.contains("APP.TENANT_ID") || upper.contains("SET_CONFIG") {
        return Err(GatewayError::PolicyDenied {
            layer: "tenant_rls",
            reason: "tenant isolation violation: agents cannot mutate app.tenant_id".into(),
        });
    }

    let stmts = Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap_or_default();
    fn check_expr(expr: &Expr, verified: &str) -> GatewayResult<()> {
        match expr {
            Expr::BinaryOp { left, op, right } => {
                if matches!(op, BinaryOperator::Eq) {
                    if let (Expr::Identifier(id), Expr::Value(v))
                    | (Expr::Value(v), Expr::Identifier(id)) = (left.as_ref(), right.as_ref())
                    {
                        if id.value.eq_ignore_ascii_case("tenant_id") {
                            if let Value::SingleQuotedString(lit) = &v.value {
                                if lit != verified {
                                    return Err(GatewayError::PolicyDenied {
                                        layer: "tenant_rls",
                                        reason: format!(
                                            "cross-tenant predicate denied: tenant_id='{lit}' does not match verified claim '{verified}'"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                    if let (Expr::CompoundIdentifier(ids), Expr::Value(v))
                    | (Expr::Value(v), Expr::CompoundIdentifier(ids)) =
                        (left.as_ref(), right.as_ref())
                    {
                        if ids
                            .last()
                            .is_some_and(|i| i.value.eq_ignore_ascii_case("tenant_id"))
                        {
                            if let Value::SingleQuotedString(lit) = &v.value {
                                if lit != verified {
                                    return Err(GatewayError::PolicyDenied {
                                        layer: "tenant_rls",
                                        reason: format!(
                                            "cross-tenant predicate denied: tenant_id='{lit}' does not match verified claim '{verified}'"
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
                check_expr(left, verified)?;
                check_expr(right, verified)?;
            }
            Expr::Nested(inner) => check_expr(inner, verified)?,
            Expr::Subquery(q) | Expr::Exists { subquery: q, .. } => check_query(q, verified)?,
            _ => {}
        }
        Ok(())
    }

    fn check_query(query: &sqlparser::ast::Query, verified: &str) -> GatewayResult<()> {
        if let Some(with) = &query.with {
            for cte in &with.cte_tables {
                check_query(&cte.query, verified)?;
            }
        }
        match query.body.as_ref() {
            SetExpr::Select(sel) => {
                if let Some(w) = &sel.selection {
                    check_expr(w, verified)?;
                }
            }
            SetExpr::Query(q) => check_query(q, verified)?,
            SetExpr::SetOperation { left, right, .. } => {
                if let SetExpr::Select(s) = left.as_ref() {
                    if let Some(w) = &s.selection {
                        check_expr(w, verified)?;
                    }
                }
                if let SetExpr::Select(s) = right.as_ref() {
                    if let Some(w) = &s.selection {
                        check_expr(w, verified)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    for stmt in &stmts {
        match stmt {
            Statement::Query(q) => check_query(q, verified_tenant_id)?,
            Statement::Insert(ins) => {
                if let Some(col_idx) = ins
                    .columns
                    .iter()
                    .position(|c| c.to_string().trim_matches('"').eq_ignore_ascii_case("tenant_id"))
                {
                    if let Some(src) = &ins.source {
                        if let SetExpr::Values(vals) = src.body.as_ref() {
                            for row in &vals.rows {
                                if let Some(Expr::Value(v)) = row.get(col_idx) {
                                    if let Value::SingleQuotedString(lit) = &v.value {
                                        if lit != verified_tenant_id {
                                            return Err(GatewayError::PolicyDenied {
                                                layer: "tenant_rls",
                                                reason: format!(
                                                    "cross-tenant INSERT denied: tenant_id='{lit}' does not match verified claim '{verified_tenant_id}'"
                                                ),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Statement::Update(upd) => {
                if let Some(sel) = &upd.selection {
                    check_expr(sel, verified_tenant_id)?;
                }
            }
            Statement::Delete(del) => {
                if let Some(sel) = &del.selection {
                    check_expr(sel, verified_tenant_id)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Loads a `rustls::ServerConfig` (TLS 1.3 + TLS 1.2) from PEM certificate chain and
/// private key files for wire proxy TLS termination.
///
/// # Errors
/// Returns [`GatewayError::Tls`] or [`GatewayError::Io`] if files are missing or invalid.
pub fn load_tls_server_config(
    cert_path: &Path,
    key_path: &Path,
) -> GatewayResult<Arc<rustls::ServerConfig>> {
    load_tls_server_config_with_mtls(cert_path, key_path, None)
}

/// Loads a `rustls::ServerConfig` with optional mutual TLS (mTLS) client certificate
/// verification via `rustls::server::WebPkiClientVerifier` when `mtls_ca_cert_path` is provided.
///
/// # Errors
/// Returns [`GatewayError::Tls`] or [`GatewayError::Io`] if certificate, key, or CA files are invalid.
pub fn load_tls_server_config_with_mtls(
    cert_path: &Path,
    key_path: &Path,
    mtls_ca_cert_path: Option<&Path>,
) -> GatewayResult<Arc<rustls::ServerConfig>> {
    let cert_file = File::open(cert_path)
        .map_err(|e| GatewayError::io(format!("open TLS cert {}", cert_path.display()), e))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| GatewayError::Tls(format!("parse TLS cert chain: {e}")))?;
    if certs.is_empty() {
        return Err(GatewayError::Tls(format!(
            "no certificates found in {}",
            cert_path.display()
        )));
    }

    let key_file = File::open(key_path)
        .map_err(|e| GatewayError::io(format!("open TLS key {}", key_path.display()), e))?;
    let mut key_reader = BufReader::new(key_file);
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| GatewayError::Tls(format!("parse TLS private key: {e}")))?
        .ok_or_else(|| {
            GatewayError::Tls(format!("no private key found in {}", key_path.display()))
        })?;

    let config = if let Some(ca_path) = mtls_ca_cert_path {
        let ca_file = File::open(ca_path)
            .map_err(|e| GatewayError::io(format!("open mTLS CA {}", ca_path.display()), e))?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut roots = rustls::RootCertStore::empty();
        let mut loaded = 0usize;
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            let cert = cert.map_err(|e| GatewayError::Tls(format!("parse mTLS CA cert: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| GatewayError::Tls(format!("add mTLS CA cert: {e}")))?;
            loaded += 1;
        }
        if loaded == 0 {
            return Err(GatewayError::Tls(format!(
                "no CA certificates found in {}",
                ca_path.display()
            )));
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|e| GatewayError::Tls(format!("build mTLS client verifier: {e}")))?;
        rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| GatewayError::Tls(format!("configure mTLS server certificate: {e}")))?
    } else {
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| GatewayError::Tls(format!("configure TLS server certificate: {e}")))?
    };

    Ok(Arc::new(config))
}

/// Loads a `rustls::ClientConfig` for verified `Backwrite -> Upstream` TLS 1.3 connections.
/// Uses `ca_cert_path` when supplied (for self-signed/internal VPC CAs), or system WebPKI roots.
///
/// # Errors
/// Returns [`GatewayError::Tls`] or [`GatewayError::Io`] if CA certificates cannot be loaded.
pub fn load_tls_client_config(
    ca_cert_path: Option<&Path>,
) -> GatewayResult<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(ca_path) = ca_cert_path {
        let ca_file = File::open(ca_path).map_err(|e| {
            GatewayError::io(format!("open upstream TLS CA {}", ca_path.display()), e)
        })?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut loaded = 0usize;
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            let cert =
                cert.map_err(|e| GatewayError::Tls(format!("parse upstream TLS CA cert: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| GatewayError::Tls(format!("add upstream TLS CA cert: {e}")))?;
            loaded += 1;
        }
        if loaded == 0 {
            return Err(GatewayError::Tls(format!(
                "no CA certificates found in {}",
                ca_path.display()
            )));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }

    let config = load_tls_client_config_full(ca_cert_path, None, None, false)?;
    Ok(config)
}

/// Loads a `rustls::ClientConfig` for verified `Backwrite -> Upstream` TLS connections with:
/// - TLS 1.3 only by default (`allow_tls_1_2 = true` opts into TLS 1.2 for legacy RDS/MariaDB)
/// - Custom per-target CA bundle (`ca_cert_path`) merged with WebPKI roots
/// - Optional upstream mTLS client certificate (`client_cert_path` + `client_key_path`)
///
/// # Errors
/// Returns [`GatewayError::Tls`] or [`GatewayError::Io`] if certificates or keys are invalid.
pub fn load_tls_client_config_full(
    ca_cert_path: Option<&Path>,
    client_cert_path: Option<&Path>,
    client_key_path: Option<&Path>,
    allow_tls_1_2: bool,
) -> GatewayResult<Arc<rustls::ClientConfig>> {
    let mut roots = rustls::RootCertStore::empty();
    // Always include WebPKI roots; merge custom enterprise/RDS/Cloud SQL CA bundle when provided.
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_path) = ca_cert_path {
        let ca_file = File::open(ca_path).map_err(|e| {
            GatewayError::io(format!("open upstream TLS CA {}", ca_path.display()), e)
        })?;
        let mut ca_reader = BufReader::new(ca_file);
        let mut loaded = 0usize;
        for cert in rustls_pemfile::certs(&mut ca_reader) {
            let cert =
                cert.map_err(|e| GatewayError::Tls(format!("parse upstream TLS CA cert: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| GatewayError::Tls(format!("add upstream TLS CA cert: {e}")))?;
            loaded += 1;
        }
        if loaded == 0 {
            return Err(GatewayError::Tls(format!(
                "no CA certificates found in {}",
                ca_path.display()
            )));
        }
    }

    let versions: &[&'static rustls::SupportedProtocolVersion] = if allow_tls_1_2 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };

    let builder =
        rustls::ClientConfig::builder_with_protocol_versions(versions).with_root_certificates(roots);

    let config = match (client_cert_path, client_key_path) {
        (Some(cert_p), Some(key_p)) => {
            let certs = load_pem_certs(cert_p, "upstream client cert")?;
            let key = load_pem_private_key(key_p, "upstream client key")?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| GatewayError::Tls(format!("configure upstream mTLS client cert: {e}")))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(GatewayError::Tls(
                "upstream mTLS requires both upstream_client_cert_path and upstream_client_key_path"
                    .to_string(),
            ));
        }
    };
    Ok(Arc::new(config))
}

fn load_pem_certs(path: &Path, label: &str) -> GatewayResult<Vec<CertificateDer<'static>>> {
    let file = File::open(path)
        .map_err(|e| GatewayError::io(format!("open {label} {}", path.display()), e))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| GatewayError::Tls(format!("parse {label}: {e}")))?;
    if certs.is_empty() {
        return Err(GatewayError::Tls(format!(
            "no certificates found in {}",
            path.display()
        )));
    }
    Ok(certs)
}

fn load_pem_private_key(path: &Path, label: &str) -> GatewayResult<PrivateKeyDer<'static>> {
    let file = File::open(path)
        .map_err(|e| GatewayError::io(format!("open {label} {}", path.display()), e))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| GatewayError::Tls(format!("parse {label}: {e}")))?
        .ok_or_else(|| GatewayError::Tls(format!("no private key found in {}", path.display())))
}

/// Zero-downtime hot-reloadable `rustls::server::ResolvesServerCert` backed by an atomic swap lock.
#[derive(Debug)]
pub struct ReloadableServerCertResolver {
    current: RwLock<Arc<rustls::sign::CertifiedKey>>,
}

impl ReloadableServerCertResolver {
    /// Creates a new resolver initialized from PEM cert/key files on disk.
    ///
    /// # Errors
    /// Returns [`GatewayError::Tls`] or [`GatewayError::Io`] if cert/key cannot be loaded.
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> GatewayResult<Arc<Self>> {
        let certified = Self::build_certified_key(cert_path, key_path)?;
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(certified)),
        }))
    }

    /// Atomically reloads the active server certificate and private key without dropping live pools.
    ///
    /// # Errors
    /// Returns [`GatewayError::Tls`] or [`GatewayError::Io`]; on error, the previous cert remains active.
    pub fn reload_from_pem(&self, cert_path: &Path, key_path: &Path) -> GatewayResult<()> {
        let next = Arc::new(Self::build_certified_key(cert_path, key_path)?);
        let mut guard = self
            .current
            .write()
            .map_err(|_| GatewayError::Tls("cert resolver lock poisoned".into()))?;
        *guard = next;
        Ok(())
    }

    fn build_certified_key(
        cert_path: &Path,
        key_path: &Path,
    ) -> GatewayResult<rustls::sign::CertifiedKey> {
        let certs = load_pem_certs(cert_path, "TLS server cert")?;
        let key = load_pem_private_key(key_path, "TLS server key")?;
        #[allow(deprecated)]
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
        let signing_key = provider
            .key_provider
            .load_private_key(key)
            .map_err(|e| GatewayError::Tls(format!("load server signing key: {e}")))?;
        Ok(rustls::sign::CertifiedKey::new(certs, signing_key))
    }
}

impl rustls::server::ResolvesServerCert for ReloadableServerCertResolver {
    fn resolve(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.current.read().ok().map(|g| Arc::clone(&g))
    }
}

/// Time-bound break-glass (JIT) elevation record requiring an explicit reason and ticket ID.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakGlassGrant {
    pub agent_id: String,
    pub elevated_role: GatewayRole,
    pub reason: String,
    pub ticket_id: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub token: IssuedProxyToken,
}

impl BreakGlassGrant {
    /// Returns `true` if this break-glass grant has not yet expired.
    pub fn is_active(&self) -> bool {
        Utc::now() < self.expires_at
    }
}

impl TokenAuthority {
    /// Issues a time-bound break-glass (JIT) elevation token for `Admin` or `OpsResponder`,
    /// requiring a non-empty `reason` and `ticket_id`, capping TTL to `<= 3600s`, and writing
    /// the elevation event directly into the tamper-evident `gateway_audit` ledger.
    ///
    /// # Errors
    /// Returns [`GatewayError::InvalidConfig`] if `reason`/`ticket_id` is empty or TTL exceeds 1 hour.
    pub fn issue_break_glass_grant(
        &self,
        agent_id: &str,
        elevated_role: GatewayRole,
        reason: &str,
        ticket_id: &str,
        ttl_sec: u64,
        audit: &crate::audit::AuditLogger,
    ) -> GatewayResult<BreakGlassGrant> {
        if reason.trim().is_empty() || ticket_id.trim().is_empty() {
            return Err(GatewayError::InvalidConfig(
                "break-glass elevation requires both a non-empty reason and ticket_id".into(),
            ));
        }
        if ttl_sec == 0 || ttl_sec > 3600 {
            return Err(GatewayError::InvalidConfig(
                "break-glass TTL must be between 1 and 3600 seconds".into(),
            ));
        }
        let issued = self.issue_proxy_token(agent_id, elevated_role, None, None, ttl_sec)?;
        let now = Utc::now();
        let audit_sql = format!(
            "BREAK_GLASS_GRANT role={} ticket={} reason={} ttl_sec={}",
            elevated_role.as_str(),
            ticket_id.trim(),
            reason.trim(),
            ttl_sec
        );
        let _ = audit.record_query(&crate::audit::AuditQueryInput {
            trace_id: &format!("bg-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]),
            agent_id,
            role: elevated_role,
            branch_id: "break-glass",
            engine: bw_engine::catalog::EngineKind::Postgres,
            raw_sql: &audit_sql,
            tables_touched: &[],
            columns_masked: &[],
            rows_returned: 0,
            outcome: crate::policy::EnforcementOutcome::Allow,
            latency_us: 0,
        })?;
        Ok(BreakGlassGrant {
            agent_id: agent_id.to_string(),
            elevated_role,
            reason: reason.trim().to_string(),
            ticket_id: ticket_id.trim().to_string(),
            granted_at: now,
            expires_at: issued.expires_at,
            token: issued,
        })
    }
}

/// Lock-minimized certificate revocation store keyed by full lowercase 64-hex SHA-256 fingerprint.
#[derive(Debug, Clone, Default)]
pub struct RevokedCertStore {
    fingerprints: Arc<RwLock<HashSet<String>>>,
}

impl RevokedCertStore {
    /// Creates an empty [`RevokedCertStore`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Immediately revokes a client certificate by full SHA-256 hex fingerprint.
    pub fn revoke_fingerprint(&self, sha256_hex: &str) {
        if let Ok(mut g) = self.fingerprints.write() {
            g.insert(sha256_hex.trim().to_ascii_lowercase());
        }
    }

    /// Atomically replaces the entire revoked fingerprint set (for daemon / CRL hot-sync).
    pub fn replace_all<I, S>(&self, fingerprints: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let next: HashSet<String> = fingerprints
            .into_iter()
            .map(|s| s.as_ref().trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if let Ok(mut g) = self.fingerprints.write() {
            *g = next;
        }
    }

    /// Returns `true` if the full SHA-256 fingerprint is revoked.
    pub fn is_revoked(&self, sha256_hex: &str) -> bool {
        self.fingerprints
            .read()
            .map(|g| g.contains(&sha256_hex.trim().to_ascii_lowercase()))
            .unwrap_or(true) // fail-closed on lock poison
    }

    /// Returns the count of currently revoked certificate fingerprints.
    pub fn len(&self) -> usize {
        self.fingerprints.read().map(|g| g.len()).unwrap_or(0)
    }

    /// Returns `true` if no fingerprints are revoked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_token_issues_verifies_and_revokes_cleanly() {
        let auth = TokenAuthority::generate_ephemeral();
        let issued = auth
            .issue_proxy_token(
                "claude-code",
                GatewayRole::BranchDev,
                Some("tenant_acme".into()),
                Some("feat/auth".into()),
                300,
            )
            .expect("issue token");
        assert!(issued.token.starts_with("bw_tok_tok-"));

        let verified = auth
            .verify_proxy_token(&issued.token)
            .expect("verify token");
        assert_eq!(verified.agent_id, "claude-code");
        assert_eq!(verified.tenant_id.as_deref(), Some("tenant_acme"));

        // Tampered token must fail verification.
        let tampered = format!("{}X", issued.token);
        assert!(auth.verify_proxy_token(&tampered).is_err());

        // Revoked token must fail verification immediately.
        auth.revoke_token(&issued.token_id).expect("revoke token");
        assert!(auth.verify_proxy_token(&issued.token).is_err());
    }

    #[test]
    fn persistent_tokens_cross_process() {
        if let Some(home) = std::env::var_os("BW_AUTH_TEST_HOME") {
            let auth = TokenAuthority::open(Path::new(&home)).expect("child authority");
            let token = std::env::var("BW_AUTH_TEST_TOKEN").expect("fixture token");
            let session = auth
                .verify_proxy_token(&token)
                .expect("cross-process verification");
            assert_eq!(session.branch_scope.as_deref(), Some("feat/auth"));
            auth.revoke_token(session.token_id.as_ref().expect("token id"))
                .expect("durable revoke");
            return;
        }
        let root = tempfile::tempdir().expect("test home");
        let auth = TokenAuthority::open(root.path()).expect("persistent authority");
        let issued = auth
            .issue_proxy_token(
                "local-test",
                GatewayRole::BranchDev,
                Some("tenant-a".into()),
                Some("feat/auth".into()),
                60,
            )
            .expect("issue");
        let reopened = TokenAuthority::open(root.path()).expect("reopen authority");
        assert!(reopened.verify_proxy_token(&issued.token).is_ok());
        assert!(auth
            .issue_proxy_token("test", GatewayRole::Admin, None, None, u64::MAX)
            .is_err());
        let child = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", "auth::tests::persistent_tokens_cross_process"])
            .env("BW_AUTH_TEST_HOME", root.path())
            .env("BW_AUTH_TEST_TOKEN", &issued.token)
            .output()
            .expect("child process");
        assert!(
            child.status.success(),
            "child verification failed: {}",
            String::from_utf8_lossy(&child.stderr)
        );
        assert!(auth.verify_proxy_token(&issued.token).is_err());
        assert!(auth.validate_session(&issued.session, "feat/auth").is_err());
        assert!(TokenAuthority::open(root.path())
            .expect("restart")
            .verify_proxy_token(&issued.token)
            .is_err());
    }

    #[test]
    fn local_jwt_stub_mints_and_verifies_rls_claims() {
        let auth = TokenAuthority::generate_ephemeral();
        let jwt = auth
            .mint_test_jwt(
                "cursor-agent",
                GatewayRole::BranchDev,
                Some("tenant_42".into()),
                600,
            )
            .expect("mint jwt");
        let claims = auth.verify_test_jwt(&jwt).expect("verify jwt");
        assert_eq!(claims.sub, "cursor-agent");
        assert_eq!(claims.role, "branch_dev");
        assert_eq!(claims.tenant_id.as_deref(), Some("tenant_42"));
        assert!(auth.verify_test_jwt(&format!("{jwt}tamper")).is_err());
    }

    #[test]
    fn session_context_sql_escapes_quotes_and_sets_timeouts() {
        let session = SessionContext {
            agent_id: "claude'drop".into(),
            role: GatewayRole::BranchDev,
            tenant_id: Some("org_1".into()),
            branch_scope: None,
            token_id: None,
            expires_at: None,
        };
        let stmts = render_postgres_session_context_sql(&session, 15_000, 5_000);
        assert_eq!(stmts[0], "SET LOCAL app.agent_id = 'claude''drop'");
        assert!(stmts
            .iter()
            .any(|s| s.contains("statement_timeout = '15000ms'")));
        assert!(stmts.iter().any(|s| s.contains("app.tenant_id = 'org_1'")));
    }
}
