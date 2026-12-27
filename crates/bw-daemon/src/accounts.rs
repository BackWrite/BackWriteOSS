// SPDX-License-Identifier: Apache-2.0

//! Durable local accounts, registered devices, browser/device sessions, and
//! authenticated remote-access routes for the OSS control-plane daemon.
//!
//! State is stored in `state/accounts.sqlite` with `0o600` permissions. Passwords
//! use Argon2id. Session tokens are stored as SHA-256 hashes, browser sessions
//! use an HttpOnly cookie plus a per-session CSRF token, and device
//! authorization uses a bounded single-use code bound to an Ed25519 key.

use crate::ApiError;
use argon2::password_hash::{
    rand_core::OsRng as PasswordOsRng, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand::RngCore;
use ring::signature::{UnparsedPublicKey, ED25519};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

pub const SESSION_IDLE_SECONDS: i64 = 12 * 60 * 60;
pub const SESSION_ABSOLUTE_SECONDS: i64 = 7 * 24 * 60 * 60;
pub const DEVICE_TOKEN_SECONDS: i64 = 12 * 60 * 60;
pub const DEVICE_REQUEST_SECONDS: i64 = 10 * 60;
pub const SETUP_CODE_FILE: &str = "owner-setup-code";

#[derive(Debug, Clone, Serialize)]
pub struct AccountView {
    pub id: String,
    pub username: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub status: String,
    pub created_at: String,
    pub updated_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub account_id: Option<String>,
    pub name: String,
    pub status: String,
    pub public_key_fingerprint: Option<String>,
    pub created_at: String,
    pub approved_at: Option<String>,
    pub last_used_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingDeviceView {
    pub request_id: String,
    pub device_id: String,
    pub user_code: String,
    pub name: String,
    pub public_key_fingerprint: Option<String>,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteRouteView {
    pub id: String,
    pub account_id: String,
    pub name: String,
    pub service: String,
    pub scope: String,
    pub instance: Option<String>,
    pub status: String,
    pub url: String,
    pub local_only: bool,
    pub created_at: String,
    pub expires_at: Option<String>,
    pub stopped_at: Option<String>,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityEventView {
    pub id: i64,
    pub account_id: Option<String>,
    pub actor: String,
    pub event: String,
    pub detail: String,
    pub timestamp: String,
}

#[derive(Debug, Clone)]
pub struct Principal {
    pub account_id: String,
    pub username: String,
    pub email: String,
    pub display_name: String,
    pub account_role: String,
    pub session_id: String,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub session_kind: String,
    pub scope: String,
    pub csrf_token: String,
}

impl Principal {
    pub fn can_manage_access(&self) -> bool {
        self.scope == "owner" && matches!(self.account_role.as_str(), "owner" | "admin")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialSource {
    Cookie,
    BearerSession,
    BearerDevice,
    LegacyToken,
}

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub principal: Principal,
    pub source: CredentialSource,
}

#[derive(Debug, Clone)]
pub struct IssuedSession {
    pub token: String,
    pub csrf_token: String,
    pub account: AccountView,
    pub device: DeviceView,
    pub principal: Principal,
    pub expires_at: String,
    pub idle_expires_at: String,
    pub max_age_seconds: i64,
}

#[derive(Debug, Clone)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub expires_at: String,
}

#[derive(Debug, Clone)]
pub struct RemoteRouteRecord {
    pub account_id: String,
    pub scope: String,
    pub instance: Option<String>,
}

pub struct DeviceTokenOutcome {
    pub status: String,
    pub expires_at: String,
    pub session: Option<IssuedSession>,
}

fn now_ts() -> i64 {
    Utc::now().timestamp()
}

fn fmt_ts(ts: i64) -> String {
    DateTime::<Utc>::from_timestamp(ts, 0)
        .map(|value| value.to_rfc3339())
        .unwrap_or_else(|| ts.to_string())
}

fn random_token(prefix: &str, bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    format!("{prefix}{}", URL_SAFE_NO_PAD.encode(raw))
}

fn hash_hex(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fingerprint(public_key: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(public_key).ok()?;
    let digest = Sha256::digest(&bytes);
    let short: String = digest
        .iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Some(format!("ed25519:{short}"))
}

fn decode_public_key(public_key: &str) -> Result<Vec<u8>, ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(public_key.trim())
        .map_err(|_| ApiError::BadRequest("device public key must be base64url".into()))?;
    if bytes.len() != 32 {
        return Err(ApiError::BadRequest(
            "device public key must be a 32-byte Ed25519 key".into(),
        ));
    }
    Ok(bytes)
}

pub fn ensure_state_dir(home: &Path) -> Result<PathBuf, ApiError> {
    let state = home.join("state");
    fs::create_dir_all(&state)
        .map_err(|error| ApiError::Internal(format!("create account state directory: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).map_err(|error| {
            ApiError::Internal(format!("protect account state directory: {error}"))
        })?;
    }
    Ok(state)
}

pub fn setup_code_path(home: &Path) -> PathBuf {
    home.join("state").join(SETUP_CODE_FILE)
}

fn password_hash(password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut PasswordOsRng);
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|error| ApiError::Internal(format!("configure password hashing: {error}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|error| ApiError::Internal(format!("hash password: {error}")))
}

fn password_matches(password: &str, encoded: &str) -> bool {
    let parsed = argon2::password_hash::PasswordHash::new(encoded);
    match parsed {
        Ok(hash) => Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok(),
        Err(_) => false,
    }
}

fn validate_email(email: &str) -> Result<String, ApiError> {
    let clean = email.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 320
        || !clean.contains('@')
        || clean.starts_with('@')
        || clean.ends_with('@')
        || clean.chars().any(char::is_whitespace)
    {
        return Err(ApiError::BadRequest("enter a valid email address".into()));
    }
    Ok(clean)
}

fn validate_username(username: &str) -> Result<String, ApiError> {
    let clean = username.trim().to_ascii_lowercase();
    let valid = clean.len() >= 3
        && clean.len() <= 64
        && clean.as_bytes()[0].is_ascii_alphanumeric()
        && clean.chars().all(|ch| {
            ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')
        });
    if !valid {
        return Err(ApiError::BadRequest(
            "username must be 3-64 characters of letters, numbers, dot, underscore or hyphen"
                .into(),
        ));
    }
    Ok(clean)
}

fn validate_name(value: &str, label: &str) -> Result<String, ApiError> {
    let clean = value.trim();
    if clean.is_empty() || clean.len() > 128 || clean.chars().any(char::is_control) {
        return Err(ApiError::BadRequest(format!(
            "{label} must be between 1 and 128 characters"
        )));
    }
    Ok(clean.to_string())
}

fn validate_password(password: &str) -> Result<(), ApiError> {
    let count = password.chars().count();
    if !(10..=512).contains(&count) {
        return Err(ApiError::BadRequest(
            "password must be between 10 and 512 characters".into(),
        ));
    }
    Ok(())
}

fn user_code() -> String {
    const ALPHABET: &[u8] = b"BCDFGHJKLMNPQRSTVWXYZ23456789";
    let mut raw = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let code: String = raw
        .iter()
        .map(|byte| ALPHABET[(*byte as usize) % ALPHABET.len()] as char)
        .collect();
    format!("{}-{}", &code[..4], &code[4..])
}

fn migrate_account_usernames(conn: &rusqlite::Connection) -> Result<(), ApiError> {
    let has_username = {
        let mut stmt = conn
            .prepare("PRAGMA table_info(accounts)")
            .map_err(store_error)?;
        let mut rows = stmt.query([]).map_err(store_error)?;
        let mut found = false;
        while let Some(row) = rows.next().map_err(store_error)? {
            let name: String = row.get(1).map_err(store_error)?;
            if name == "username" {
                found = true;
                break;
            }
        }
        found
    };
    if !has_username {
        conn.execute("ALTER TABLE accounts ADD COLUMN username TEXT", [])
            .map_err(store_error)?;
    }
    let rows: Vec<(String, String)> = {
        let mut stmt = conn
            .prepare("SELECT id,email FROM accounts WHERE username IS NULL OR trim(username)=''")
            .map_err(store_error)?;
        let mapped = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(store_error)?;
        mapped.collect::<Result<Vec<_>, _>>().map_err(store_error)?
    };
    for (id, email) in rows {
        let local = email.split('@').next().unwrap_or("user");
        let mut base: String = local
            .chars()
            .map(|ch| {
                let lower = ch.to_ascii_lowercase();
                if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
                    lower
                } else {
                    '.'
                }
            })
            .collect();
        if base.len() > 50 {
            base.truncate(50);
        }
        if base.len() < 3 {
            let suffix: String = id.chars().rev().take(4).collect();
            base = format!("user{suffix}");
        }
        let mut candidate = base.clone();
        let mut attempt = 1;
        loop {
            let exists: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM accounts WHERE lower(username)=lower(?1) AND id<>?2",
                    params![candidate, id],
                    |row| row.get(0),
                )
                .map_err(store_error)?;
            if exists == 0 {
                break;
            }
            let stem = &base[..base.len().min(50)];
            candidate = format!("{stem}-{attempt}");
            attempt += 1;
        }
        conn.execute(
            "UPDATE accounts SET username=?1 WHERE id=?2",
            params![candidate, id],
        )
        .map_err(store_error)?;
    }
    conn.execute_batch(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_accounts_username ON accounts(username COLLATE NOCASE);",
    )
    .map_err(store_error)?;
    Ok(())
}

pub struct AccountStore {
    conn: rusqlite::Connection,
}

impl AccountStore {
    pub fn open(home: &Path) -> Result<Self, ApiError> {
        let state = ensure_state_dir(home)?;
        let path = state.join("accounts.sqlite");
        if fs::symlink_metadata(&path).is_ok_and(|meta| !meta.is_file()) {
            return Err(ApiError::Internal(
                "account store must be a regular file".into(),
            ));
        }
        let db = rusqlite::Connection::open(&path)
            .map_err(|error| ApiError::Internal(format!("open account store: {error}")))?;
        db.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|error| ApiError::Internal(format!("configure account store: {error}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|error| ApiError::Internal(format!("protect account store: {error}")))?;
        }
        db.execute_batch(
            "PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS accounts (
               id TEXT PRIMARY KEY,
               username TEXT,
               email TEXT NOT NULL UNIQUE,
               display_name TEXT NOT NULL,
               role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
               status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
               password_hash TEXT NOT NULL,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL,
               last_login_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS devices (
               id TEXT PRIMARY KEY,
               account_id TEXT REFERENCES accounts(id) ON DELETE CASCADE,
               name TEXT NOT NULL,
               public_key TEXT,
               status TEXT NOT NULL CHECK(status IN ('pending','approved','revoked')),
               created_at INTEGER NOT NULL,
               approved_at INTEGER,
               last_used_at INTEGER,
               revoked_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS device_requests (
               request_id TEXT PRIMARY KEY,
               device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
               device_code_hash TEXT NOT NULL UNIQUE,
               user_code TEXT NOT NULL UNIQUE,
               account_id TEXT,
               status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','expired','consumed')),
               created_at INTEGER NOT NULL,
               expires_at INTEGER NOT NULL,
               approved_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS sessions (
               id TEXT PRIMARY KEY,
               token_hash TEXT NOT NULL UNIQUE,
               account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
               device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
               kind TEXT NOT NULL CHECK(kind IN ('browser','device')),
               scope TEXT NOT NULL,
               csrf_token TEXT NOT NULL,
               created_at INTEGER NOT NULL,
               last_used_at INTEGER NOT NULL,
               idle_expires_at INTEGER NOT NULL,
               absolute_expires_at INTEGER NOT NULL,
               revoked_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS remote_routes (
               id TEXT PRIMARY KEY,
               account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
               name TEXT NOT NULL,
               service TEXT NOT NULL,
               scope TEXT NOT NULL CHECK(scope IN ('read_only','full')),
               instance TEXT,
               status TEXT NOT NULL CHECK(status IN ('active','stopped','revoked')),
               public_url TEXT NOT NULL,
               local_only INTEGER NOT NULL DEFAULT 0,
               created_at INTEGER NOT NULL,
               expires_at INTEGER,
               stopped_at INTEGER,
               revoked_at INTEGER
             );
             CREATE TABLE IF NOT EXISTS recovery_codes (
                code_hash TEXT PRIMARY KEY,
                account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                created_at INTEGER NOT NULL
              );
              CREATE TABLE IF NOT EXISTS security_events (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               account_id TEXT,
               event TEXT NOT NULL,
               detail TEXT NOT NULL,
               timestamp INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS throttle (
               key TEXT PRIMARY KEY,
               window_start INTEGER NOT NULL,
               attempts INTEGER NOT NULL
             );",
        )
        .map_err(|error| ApiError::Internal(format!("initialize account store: {error}")))?;
        migrate_account_usernames(&db)?;
        let store = Self { conn: db };
        store.ensure_setup_code(home)?;
        Ok(store)
    }

    fn ensure_setup_code(&self, home: &Path) -> Result<(), ApiError> {
        let setup_required = self.setup_required()?;
        let path = setup_code_path(home);
        if setup_required {
            if !path.exists() {
                let code = random_token("bw_setup_", 24);
                write_private_file(&path, &code)?;
            }
        } else if path.exists() {
            let _ = fs::remove_file(&path);
        }
        Ok(())
    }

    pub fn setup_required(&self) -> Result<bool, ApiError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM accounts", [], |row| row.get(0))
            .map_err(store_error)?;
        Ok(count == 0)
    }

    pub fn setup_code(home: &Path) -> Result<Option<String>, ApiError> {
        let store = Self::open(home)?;
        if !store.setup_required()? {
            return Ok(None);
        }
        let path = setup_code_path(home);
        let code = fs::read_to_string(&path)
            .map_err(|error| ApiError::Internal(format!("read local setup code: {error}")))?;
        Ok(Some(code.trim().to_string()))
    }

    fn record_event(&self, account_id: Option<&str>, event: &str, detail: &str) {
        let _ = self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,?2,?3,?4)",
            params![account_id, event, detail, now_ts()],
        );
    }

    fn throttle_check(
        &self,
        key: &str,
        max_attempts: i64,
        window_seconds: i64,
    ) -> Result<(), ApiError> {
        let now = now_ts();
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT window_start, attempts FROM throttle WHERE key=?1",
                [key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(store_error)?;
        if let Some((start, attempts)) = row {
            if now.saturating_sub(start) < window_seconds && attempts >= max_attempts {
                return Err(ApiError::TooManyRequests(
                    "too many attempts; wait a minute and try again".into(),
                ));
            }
        }
        Ok(())
    }

    fn throttle_fail(&self, key: &str) {
        let now = now_ts();
        let current: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT window_start, attempts FROM throttle WHERE key=?1",
                [key],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .ok()
            .flatten();
        match current {
            Some((start, attempts)) if now.saturating_sub(start) < 300 => {
                let _ = self.conn.execute(
                    "UPDATE throttle SET attempts=?1 WHERE key=?2",
                    params![attempts + 1, key],
                );
            }
            _ => {
                let _ = self.conn.execute(
                    "INSERT INTO throttle(key,window_start,attempts) VALUES(?1,?2,1)
                     ON CONFLICT(key) DO UPDATE SET window_start=?2, attempts=1",
                    params![key, now],
                );
            }
        }
    }

    fn throttle_clear(&self, key: &str) {
        let _ = self
            .conn
            .execute("DELETE FROM throttle WHERE key=?1", [key]);
    }

    fn account_by_id(&self, id: &str) -> Result<AccountView, ApiError> {
        self.conn
            .query_row(
                "SELECT id,username,email,display_name,role,status,created_at,updated_at,last_login_at
                 FROM accounts WHERE id=?1",
                [id],
                |row| {
                    Ok(AccountView {
                        id: row.get(0)?,
                        username: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        email: row.get(2)?,
                        display_name: row.get(3)?,
                        role: row.get(4)?,
                        status: row.get(5)?,
                        created_at: fmt_ts(row.get(6)?),
                        updated_at: fmt_ts(row.get(7)?),
                        last_login_at: row.get::<_, Option<i64>>(8)?.map(fmt_ts),
                    })
                },
            )
            .map_err(|_| ApiError::NotFound("account not found".into()))
    }

    fn insert_account_row(
        &self,
        username: &str,
        email: Option<&str>,
        display_name: Option<&str>,
        password: &str,
        role: &str,
    ) -> Result<AccountView, ApiError> {
        let username = validate_username(username)?;
        let display_name = match display_name
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => validate_name(value, "display name")?,
            None => username.clone(),
        };
        let email = match email.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value) => validate_email(value)?,
            None => format!("{username}@local.invalid"),
        };
        validate_password(password)?;
        let exists: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE lower(username)=lower(?1) OR lower(email)=lower(?2)",
                params![username, email],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        if exists > 0 {
            return Err(ApiError::Conflict(
                "username or email already exists".into(),
            ));
        }
        let account_id = format!("acct-{}", uuid::Uuid::new_v4().simple());
        let now = now_ts();
        let hash = password_hash(password)?;
        self.conn
            .execute(
                "INSERT INTO accounts(id,username,email,display_name,role,status,password_hash,created_at,updated_at,last_login_at)
                 VALUES(?1,?2,?3,?4,?5,'active',?6,?7,?7,NULL)",
                params![account_id, username, email, display_name, role, hash, now],
            )
            .map_err(store_error)?;
        self.account_by_id(&account_id)
    }

    pub fn create_account(
        &mut self,
        principal: &Principal,
        username: &str,
        display_name: Option<&str>,
        password: &str,
        role: Option<&str>,
    ) -> Result<AccountView, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to create accounts".into(),
            ));
        }
        let role = role
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("member")
            .to_ascii_lowercase();
        if !matches!(role.as_str(), "owner" | "admin" | "member") {
            return Err(ApiError::BadRequest(
                "account role must be owner, admin, or member".into(),
            ));
        }
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        let actor_role = self.management_role(principal, now)?;
        if actor_role != "owner" && role != "member" {
            return Err(ApiError::Forbidden(
                "only the owner can create admin or owner accounts".into(),
            ));
        }
        let account = self.insert_account_row(username, None, display_name, password, &role)?;
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'account_created',?2,?3)",
            params![account.id, format!("role {role} created by account {}", principal.account_id), now],
        ).map_err(store_error)?;
        transaction.commit().map_err(store_error)?;
        Ok(account)
    }

    pub fn register_local_account(
        &mut self,
        username: &str,
        display_name: Option<&str>,
        password: &str,
    ) -> Result<AccountView, ApiError> {
        if self.setup_required()? {
            return Err(ApiError::Conflict(
                "complete owner setup before creating another account".into(),
            ));
        }
        let account = self.insert_account_row(username, None, display_name, password, "member")?;
        self.record_event(
            Some(&account.id),
            "account_registered",
            "local self-registration",
        );
        Ok(account)
    }

    // Call under the mutation's IMMEDIATE transaction so revocation cannot race authority.
    fn management_role(&self, principal: &Principal, now: i64) -> Result<String, ApiError> {
        if principal.session_kind == "legacy" || !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "account owner or admin access required".into(),
            ));
        }
        let actor_role: Option<String> = self
            .conn
            .query_row(
                "SELECT a.role FROM accounts a JOIN sessions s ON s.account_id=a.id
             LEFT JOIN devices d ON d.id=s.device_id
             WHERE a.id=?1 AND s.id=?2 AND a.status='active' AND s.scope='owner'
               AND a.role IN ('owner','admin') AND s.revoked_at IS NULL
               AND s.idle_expires_at>?3 AND s.absolute_expires_at>?3
               AND (s.device_id IS NULL OR d.status='approved')",
                params![principal.account_id, principal.session_id, now],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_error)?;
        actor_role.ok_or_else(|| ApiError::Unauthorized("sign in again to manage access".into()))
    }

    pub fn set_account_status(
        &self,
        principal: &Principal,
        id_or_username: &str,
        status: &str,
    ) -> Result<AccountView, ApiError> {
        if !matches!(status, "active" | "disabled") {
            return Err(ApiError::BadRequest(
                "account status must be active or disabled".into(),
            ));
        }
        if principal.session_kind == "legacy" || !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "account owner or admin access required".into(),
            ));
        }
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        let actor_role = self.management_role(principal, now)?;
        let needle = id_or_username.trim();
        let target_id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM accounts WHERE id=?1 OR lower(username)=lower(?1)
             ORDER BY CASE WHEN id=?1 THEN 0 ELSE 1 END LIMIT 1",
                [needle],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_error)?;
        let target_id = target_id.ok_or_else(|| ApiError::NotFound("account not found".into()))?;
        let target = self.account_by_id(&target_id)?;
        if target.id == principal.account_id && status == "disabled" {
            return Err(ApiError::BadRequest(
                "you cannot disable the account you are signed in with".into(),
            ));
        }
        if target.role != "member" && actor_role != "owner" {
            return Err(ApiError::Forbidden(
                "only an owner can manage owner or admin accounts".into(),
            ));
        }
        if status == "disabled" && target.role == "owner" && target.status == "active" {
            let owners: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM accounts WHERE role='owner' AND status='active'",
                    [],
                    |row| row.get(0),
                )
                .map_err(store_error)?;
            if owners <= 1 {
                return Err(ApiError::Conflict(
                    "cannot disable the last active owner account".into(),
                ));
            }
        }
        if target.status == status {
            transaction.commit().map_err(store_error)?;
            return Ok(target);
        }
        self.conn
            .execute(
                "UPDATE accounts SET status=?1,updated_at=?2 WHERE id=?3",
                params![status, now, target.id],
            )
            .map_err(store_error)?;
        // Apply on both transitions: re-enabling must never resurrect old credentials.
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE account_id=?2 AND revoked_at IS NULL",
                params![now, target.id],
            )
            .map_err(store_error)?;
        self.conn.execute(
            "UPDATE device_requests SET status='denied' WHERE account_id=?1 AND status IN ('pending','approved')",
            [&target.id],
        ).map_err(store_error)?;
        let event = if status == "disabled" {
            "account_disabled"
        } else {
            "account_enabled"
        };
        self.conn
            .execute(
                "DELETE FROM recovery_codes WHERE account_id=?1",
                [&target.id],
            )
            .map_err(store_error)?;
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,?2,?3,?4)",
            params![target.id,event,format!("changed by account {}",principal.account_id),now],
        ).map_err(store_error)?;
        let updated = self.account_by_id(&target.id)?;
        transaction.commit().map_err(store_error)?;
        Ok(updated)
    }

    pub fn delete_account(
        &mut self,
        principal: &Principal,
        id_or_username: &str,
    ) -> Result<AccountView, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to delete accounts".into(),
            ));
        }
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        let actor_role = self.management_role(principal, now)?;
        let needle = id_or_username.trim();
        let target_id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM accounts WHERE id=?1 OR lower(username)=lower(?1) ORDER BY CASE WHEN id=?1 THEN 0 ELSE 1 END LIMIT 1",
                [needle],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_error)?;
        let target_id = target_id.ok_or_else(|| ApiError::NotFound("account not found".into()))?;
        let target = self.account_by_id(&target_id)?;
        if target.id == principal.account_id {
            return Err(ApiError::BadRequest(
                "you cannot delete the account you are signed in with".into(),
            ));
        }
        if target.role == "owner" && actor_role != "owner" {
            return Err(ApiError::Forbidden(
                "only the owner can delete an owner account".into(),
            ));
        }
        if target.role == "admin" && actor_role != "owner" {
            return Err(ApiError::Forbidden(
                "only the owner can delete an admin account".into(),
            ));
        }
        if target.role == "owner" && target.status == "active" {
            let owners: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM accounts WHERE role='owner' AND status='active'",
                    [],
                    |row| row.get(0),
                )
                .map_err(store_error)?;
            if owners <= 1 {
                return Err(ApiError::Conflict(
                    "cannot delete the last remaining owner account".into(),
                ));
            }
        }
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'account_deleted',?2,?3)",
            params![principal.account_id, format!("deleted account {} by account {}", target.id, principal.account_id), now],
        ).map_err(store_error)?;
        self.conn
            .execute("DELETE FROM accounts WHERE id=?1", [&target.id])
            .map_err(store_error)?;
        transaction.commit().map_err(store_error)?;
        Ok(target)
    }

    pub fn list_accounts(&self, principal: &Principal) -> Result<Vec<AccountView>, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to list accounts".into(),
            ));
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id,username,email,display_name,role,status,created_at,updated_at,last_login_at
                 FROM accounts ORDER BY created_at ASC",
            )
            .map_err(store_error)?;
        let rows = stmt
            .query_map([], |row| {
                Ok(AccountView {
                    id: row.get(0)?,
                    username: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    email: row.get(2)?,
                    display_name: row.get(3)?,
                    role: row.get(4)?,
                    status: row.get(5)?,
                    created_at: fmt_ts(row.get(6)?),
                    updated_at: fmt_ts(row.get(7)?),
                    last_login_at: row.get::<_, Option<i64>>(8)?.map(fmt_ts),
                })
            })
            .map_err(store_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
    }

    fn device_by_id(&self, id: &str) -> Result<DeviceView, ApiError> {
        self.conn
            .query_row(
                "SELECT id,account_id,name,public_key,status,created_at,approved_at,last_used_at,revoked_at
                 FROM devices WHERE id=?1",
                [id],
                |row| {
                    let public_key: Option<String> = row.get(3)?;
                    Ok(DeviceView {
                        id: row.get(0)?,
                        account_id: row.get(1)?,
                        name: row.get(2)?,
                        status: row.get(4)?,
                        public_key_fingerprint: public_key.as_deref().and_then(fingerprint),
                        created_at: fmt_ts(row.get(5)?),
                        approved_at: row.get::<_, Option<i64>>(6)?.map(fmt_ts),
                        last_used_at: row.get::<_, Option<i64>>(7)?.map(fmt_ts),
                        revoked_at: row.get::<_, Option<i64>>(8)?.map(fmt_ts),
                    })
                },
            )
            .map_err(|_| ApiError::NotFound("device not found".into()))
    }

    fn insert_device(
        &self,
        account_id: Option<&str>,
        name: &str,
        public_key: Option<&str>,
        status: &str,
    ) -> Result<String, ApiError> {
        let id = format!("dev-{}", uuid::Uuid::new_v4().simple());
        let now = now_ts();
        let approved_at = (status == "approved").then_some(now);
        self.conn
            .execute(
                "INSERT INTO devices(id,account_id,name,public_key,status,created_at,approved_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![id, account_id, name, public_key, status, now, approved_at],
            )
            .map_err(store_error)?;
        Ok(id)
    }

    fn issue_session(
        &self,
        account_id: &str,
        device_id: &str,
        kind: &str,
        scope: &str,
        ttl_seconds: i64,
    ) -> Result<(String, String, String, i64, i64), ApiError> {
        let prefix = if kind == "device" {
            "bw_dev_"
        } else {
            "bw_sess_"
        };
        let token = random_token(prefix, 32);
        let csrf_token = random_token("bw_csrf_", 24);
        let session_id = format!("ses-{}", uuid::Uuid::new_v4().simple());
        let now = now_ts();
        let absolute = now + ttl_seconds.min(SESSION_ABSOLUTE_SECONDS);
        let idle = (now + SESSION_IDLE_SECONDS).min(absolute);
        self.conn
            .execute(
                "INSERT INTO sessions(id,token_hash,account_id,device_id,kind,scope,csrf_token,created_at,last_used_at,idle_expires_at,absolute_expires_at)
                 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8,?9,?10)",
                params![
                    session_id,
                    hash_hex(&token),
                    account_id,
                    device_id,
                    kind,
                    scope,
                    csrf_token,
                    now,
                    idle,
                    absolute,
                ],
            )
            .map_err(store_error)?;
        Ok((token, csrf_token, session_id, absolute, idle))
    }

    fn issued_session(
        &self,
        account_id: &str,
        device_id: &str,
        kind: &str,
        scope: &str,
        ttl_seconds: i64,
    ) -> Result<IssuedSession, ApiError> {
        let (token, csrf_token, session_id, absolute, idle) =
            self.issue_session(account_id, device_id, kind, scope, ttl_seconds)?;
        let account = self.account_by_id(account_id)?;
        let device = self.device_by_id(device_id)?;
        let principal = Principal {
            account_id: account.id.clone(),
            username: account.username.clone(),
            email: account.email.clone(),
            display_name: account.display_name.clone(),
            account_role: account.role.clone(),
            session_id,
            device_id: Some(device.id.clone()),
            device_name: Some(device.name.clone()),
            session_kind: kind.to_string(),
            scope: scope.to_string(),
            csrf_token: csrf_token.clone(),
        };
        Ok(IssuedSession {
            token,
            csrf_token,
            account,
            device,
            principal,
            expires_at: fmt_ts(absolute),
            idle_expires_at: fmt_ts(idle),
            max_age_seconds: SESSION_IDLE_SECONDS,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn setup_owner(
        &mut self,
        home: &Path,
        setup_code: Option<&str>,
        username: Option<&str>,
        email: Option<&str>,
        display_name: Option<&str>,
        password: &str,
        local_proof: bool,
        cli_device: Option<(&str, &str)>,
    ) -> Result<IssuedSession, ApiError> {
        if !self.setup_required()? {
            return Err(ApiError::Conflict(
                "owner setup is already complete; sign in instead".into(),
            ));
        }
        let path = setup_code_path(home);
        let supplied = setup_code.map(str::trim).filter(|value| !value.is_empty());
        if let Some(supplied) = supplied {
            let expected = fs::read_to_string(&path)
                .map_err(|_| ApiError::Unauthorized("local setup code is unavailable".into()))?;
            let expected = expected.trim();
            if supplied.len() != expected.len()
                || !bool::from(supplied.as_bytes().ct_eq(expected.as_bytes()))
            {
                self.record_event(None, "setup_rejected", "invalid local setup code");
                return Err(ApiError::Unauthorized(
                    "invalid local setup code; run `bw account setup-code` on the local machine"
                        .into(),
                ));
            }
        } else if !local_proof {
            self.record_event(None, "setup_rejected", "missing local setup proof");
            return Err(ApiError::Unauthorized(
                "first owner setup is allowed only on the local machine or with a local setup code"
                    .into(),
            ));
        }
        let username_source = username
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or_else(|| {
                email
                    .map(|value| value.split('@').next().unwrap_or(""))
                    .filter(|value| !value.is_empty())
            })
            .ok_or_else(|| ApiError::BadRequest("username is required".into()))?;
        let username = validate_username(username_source)?;
        let display_name = match display_name
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => validate_name(value, "display name")?,
            None => username.clone(),
        };
        let email = match email.map(str::trim).filter(|value| !value.is_empty()) {
            Some(value) => validate_email(value)?,
            None => format!("{username}@local.invalid"),
        };
        validate_password(password)?;
        let cli_device = match cli_device {
            Some((name, public_key)) => {
                let name = validate_name(name, "device name")?;
                decode_public_key(public_key)?;
                Some((name, public_key.trim().to_string()))
            }
            None => None,
        };
        let exists: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM accounts WHERE lower(username)=lower(?1) OR lower(email)=lower(?2)",
                params![username, email],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        if exists > 0 {
            return Err(ApiError::Conflict(
                "username or email already exists".into(),
            ));
        }
        let account_id = format!("acct-{}", uuid::Uuid::new_v4().simple());
        let now = now_ts();
        let hash = password_hash(password)?;
        let tx = self.conn.transaction().map_err(store_error)?;
        tx.execute(
            "INSERT INTO accounts(id,username,email,display_name,role,status,password_hash,created_at,updated_at,last_login_at)
             VALUES(?1,?2,?3,?4,'owner','active',?5,?6,?6,?6)",
            params![account_id, username, email, display_name, hash, now],
        )
        .map_err(store_error)?;
        tx.commit().map_err(store_error)?;
        let _ = fs::remove_file(&path);
        let (device_id, kind, scope) = if let Some((name, public_key)) = cli_device {
            let id = self.insert_device(
                Some(&account_id),
                &name,
                Some(public_key.as_str()),
                "approved",
            )?;
            (id, "device", "owner")
        } else {
            let id = self.insert_device(Some(&account_id), "Owner browser", None, "approved")?;
            (id, "browser", "owner")
        };
        self.record_event(
            Some(&account_id),
            "owner_setup",
            &format!("device {device_id}"),
        );
        self.issued_session(
            &account_id,
            &device_id,
            kind,
            scope,
            SESSION_ABSOLUTE_SECONDS,
        )
    }

    pub fn login(
        &mut self,
        identifier: &str,
        password: &str,
        device_name: Option<&str>,
    ) -> Result<IssuedSession, ApiError> {
        let identifier = identifier.trim().to_ascii_lowercase();
        if identifier.is_empty() {
            return Err(ApiError::BadRequest("username is required".into()));
        }
        let throttle_key = format!("login:{identifier}");
        self.throttle_check(&throttle_key, 8, 300)?;
        let record: Option<(String, String, String)> = self
            .conn
            .query_row(
                "SELECT id,password_hash,status FROM accounts
                 WHERE lower(username)=?1 OR lower(email)=?1
                 ORDER BY CASE WHEN lower(username)=?1 THEN 0 ELSE 1 END
                 LIMIT 1",
                [&identifier],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(store_error)?;
        let Some((account_id, hash, status)) = record else {
            self.throttle_fail(&throttle_key);
            self.record_event(None, "login_failed", "unknown account");
            return Err(ApiError::Unauthorized(
                "invalid username or password".into(),
            ));
        };
        if !password_matches(password, &hash) || status != "active" {
            self.throttle_fail(&throttle_key);
            self.record_event(Some(&account_id), "login_failed", "bad credentials");
            return Err(ApiError::Unauthorized(
                "invalid username or password".into(),
            ));
        }
        let name = device_name
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("Browser session");
        let name = validate_name(name, "device name")?;
        // Hash verification stays outside the global write lock. Recheck its exact
        // credential version under that lock before issuing any new session.
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let unchanged: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM accounts WHERE id=?1 AND password_hash=?2 AND status='active')",
            params![account_id, hash],
            |row| row.get(0),
        ).map_err(store_error)?;
        if !unchanged {
            return Err(ApiError::Unauthorized(
                "invalid username or password".into(),
            ));
        }
        self.throttle_clear(&throttle_key);
        let device_id = self.insert_device(Some(&account_id), &name, None, "approved")?;
        let role: String = self
            .conn
            .query_row(
                "SELECT role FROM accounts WHERE id=?1",
                [&account_id],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        let scope = if matches!(role.as_str(), "owner" | "admin") {
            "owner"
        } else {
            "member"
        };
        self.conn
            .execute(
                "UPDATE accounts SET last_login_at=?1 WHERE id=?2",
                params![now_ts(), account_id],
            )
            .map_err(store_error)?;
        self.record_event(
            Some(&account_id),
            "login_success",
            &format!("device {device_id}"),
        );
        let session = self.issued_session(
            &account_id,
            &device_id,
            "browser",
            scope,
            SESSION_ABSOLUTE_SECONDS,
        )?;
        transaction.commit().map_err(store_error)?;
        Ok(session)
    }

    pub fn authenticate_token(
        &self,
        raw_token: &str,
        source: CredentialSource,
    ) -> Result<AuthContext, ApiError> {
        let token_hash = hash_hex(raw_token.trim());
        let now = now_ts();
        let row = self
            .conn
            .query_row(
                "SELECT s.id,s.account_id,s.device_id,s.kind,s.scope,s.csrf_token,
                        s.idle_expires_at,s.absolute_expires_at,s.revoked_at,
                        a.email,a.username,a.display_name,a.role,a.status,
                        d.name,d.status
                 FROM sessions s
                 JOIN accounts a ON a.id=s.account_id
                 LEFT JOIN devices d ON d.id=s.device_id
                 WHERE s.token_hash=?1",
                [&token_hash],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, Option<i64>>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, Option<String>>(10)?,
                        row.get::<_, String>(11)?,
                        row.get::<_, String>(12)?,
                        row.get::<_, String>(13)?,
                        row.get::<_, Option<String>>(14)?,
                        row.get::<_, Option<String>>(15)?,
                    ))
                },
            )
            .optional()
            .map_err(store_error)?;
        let Some((
            session_id,
            account_id,
            device_id,
            kind,
            scope,
            csrf_token,
            idle_expires_at,
            absolute_expires_at,
            revoked_at,
            email,
            username,
            display_name,
            role,
            status,
            device_name,
            device_status,
        )) = row
        else {
            return Err(ApiError::Unauthorized("missing or invalid session".into()));
        };
        if revoked_at.is_some()
            || status != "active"
            || now >= absolute_expires_at
            || now >= idle_expires_at
        {
            return Err(ApiError::Unauthorized("session expired or revoked".into()));
        }
        if let Some(ref device_id) = device_id {
            let device_ok = device_status.as_deref() == Some("approved");
            if !device_ok {
                return Err(ApiError::Unauthorized(
                    "device is pending, revoked, or not approved".into(),
                ));
            }
            let _ = self.conn.execute(
                "UPDATE devices SET last_used_at=?1 WHERE id=?2",
                params![now, device_id],
            );
        }
        let new_idle = (now + SESSION_IDLE_SECONDS).min(absolute_expires_at);
        let _ = self.conn.execute(
            "UPDATE sessions SET last_used_at=?1, idle_expires_at=?2 WHERE id=?3",
            params![now, new_idle, session_id],
        );
        let effective_source = if kind == "device" {
            CredentialSource::BearerDevice
        } else {
            source
        };
        Ok(AuthContext {
            principal: Principal {
                account_id,
                username: username.unwrap_or_default(),
                email,
                display_name,
                account_role: role,
                session_id,
                device_id,
                device_name,
                session_kind: kind,
                scope,
                csrf_token,
            },
            source: effective_source,
        })
    }

    fn active_password_hash(&self, principal: &Principal) -> Result<Option<String>, ApiError> {
        self.conn
            .query_row(
                "SELECT a.password_hash FROM accounts a
             JOIN sessions s ON s.account_id=a.id
             LEFT JOIN devices d ON d.id=s.device_id
             WHERE a.id=?1 AND s.id=?2 AND a.status='active'
               AND s.revoked_at IS NULL AND s.idle_expires_at>?3 AND s.absolute_expires_at>?3
               AND (s.device_id IS NULL OR d.status='approved')
               AND (s.kind='browser' OR (s.scope='owner' AND a.role IN ('owner','admin')))",
                params![principal.account_id, principal.session_id, now_ts()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(store_error)
    }

    fn reserve_credential_attempt(&self, key: &str) -> Result<(), ApiError> {
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        self.throttle_check(key, 8, 300)?;
        self.conn.execute(
            "INSERT INTO throttle(key,window_start,attempts) VALUES(?1,?2,1)
             ON CONFLICT(key) DO UPDATE SET
               attempts=CASE WHEN ?2-throttle.window_start<300 THEN throttle.attempts+1 ELSE 1 END,
               window_start=CASE WHEN ?2-throttle.window_start<300 THEN throttle.window_start ELSE ?2 END",
            params![key, now_ts()],
        ).map_err(store_error)?;
        transaction.commit().map_err(store_error)
    }

    pub fn generate_recovery_codes(
        &self,
        principal: &Principal,
        current_password: &str,
    ) -> Result<Vec<String>, ApiError> {
        let hash = self
            .active_password_hash(principal)?
            .ok_or_else(|| ApiError::Unauthorized("sign in again".into()))?;
        let throttle = format!("recovery-enroll:{}", principal.account_id);
        self.reserve_credential_attempt(&throttle)?;
        if !password_matches(current_password, &hash) {
            return Err(ApiError::Unauthorized("invalid current password".into()));
        }
        let codes: Vec<String> = (0..8).map(|_| random_token("bw_recovery_", 24)).collect();
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        if self.active_password_hash(principal)?.as_deref() != Some(hash.as_str()) {
            return Err(ApiError::Unauthorized("sign in again".into()));
        }
        let now = now_ts();
        self.conn
            .execute(
                "DELETE FROM recovery_codes WHERE account_id=?1",
                [&principal.account_id],
            )
            .map_err(store_error)?;
        for code in &codes {
            self.conn
                .execute(
                    "INSERT INTO recovery_codes(code_hash,account_id,created_at) VALUES(?1,?2,?3)",
                    params![hash_hex(code), principal.account_id, now],
                )
                .map_err(store_error)?;
        }
        self.conn.execute("INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'recovery_codes_rotated','previous recovery codes invalidated',?2)", params![principal.account_id,now]).map_err(store_error)?;
        self.throttle_clear(&throttle);
        transaction.commit().map_err(store_error)?;
        Ok(codes)
    }

    pub fn recover_password(
        &self,
        username: &str,
        recovery_code: &str,
        new_password: &str,
    ) -> Result<(), ApiError> {
        let denied = || ApiError::Unauthorized("invalid account or recovery code".into());
        if username.is_empty() || username.len() > 128 || recovery_code.len() > 128 {
            return Err(denied());
        }
        let username = username.trim().to_ascii_lowercase();
        let throttle = format!("account-recovery:{}", hash_hex(&username));
        self.reserve_credential_attempt(&throttle)?;
        let digest = hash_hex(recovery_code.trim());
        let lookup = || {
            self.conn.query_row(
            "SELECT a.id,a.password_hash FROM accounts a JOIN recovery_codes r ON r.account_id=a.id
             WHERE lower(a.username)=?1 AND r.code_hash=?2 AND a.status='active'",
            params![username,digest], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)),
        ).optional().map_err(store_error)
        };
        let (account_id, old_hash) = lookup()?.ok_or_else(denied)?;
        validate_password(new_password)?;
        if password_matches(new_password, &old_hash) {
            return Err(ApiError::BadRequest(
                "new password must differ from the current password".into(),
            ));
        }
        let new_hash = password_hash(new_password)?;
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        if lookup()?.as_ref() != Some(&(account_id.clone(), old_hash)) {
            return Err(denied());
        }
        let now = now_ts();
        self.conn
            .execute(
                "UPDATE accounts SET password_hash=?1,updated_at=?2 WHERE id=?3",
                params![new_hash, now, account_id],
            )
            .map_err(store_error)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE account_id=?2 AND revoked_at IS NULL",
                params![now, account_id],
            )
            .map_err(store_error)?;
        self.conn.execute("UPDATE device_requests SET status='denied' WHERE account_id=?1 AND status IN ('pending','approved')",[&account_id]).map_err(store_error)?;
        // A recovered bundle is retired in full; sign in and save a fresh bundle.
        self.conn
            .execute(
                "DELETE FROM recovery_codes WHERE account_id=?1",
                [&account_id],
            )
            .map_err(store_error)?;
        self.conn.execute("INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'password_recovered','all sessions, approvals and recovery codes invalidated',?2)",params![account_id,now]).map_err(store_error)?;
        self.throttle_clear(&throttle);
        transaction.commit().map_err(store_error)
    }

    pub fn change_password(
        &self,
        principal: &Principal,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), ApiError> {
        if principal.session_kind == "legacy"
            || !(principal.session_kind == "browser" || principal.can_manage_access())
        {
            return Err(ApiError::Forbidden(
                "account browser or owner session required to change password".into(),
            ));
        }
        validate_password(new_password)?;
        if current_password == new_password {
            return Err(ApiError::BadRequest(
                "new password must differ from the current password".into(),
            ));
        }
        let throttle_key = format!("password-change:{}", principal.account_id);
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        self.throttle_check(&throttle_key, 8, 300)?;
        let hash = self
            .active_password_hash(principal)?
            .ok_or_else(|| ApiError::Unauthorized("sign in again to change password".into()))?;
        // Reserve a rate-limit attempt atomically before doing expensive hashing.
        let now = now_ts();
        self.conn.execute(
            "INSERT INTO throttle(key,window_start,attempts) VALUES(?1,?2,1)
             ON CONFLICT(key) DO UPDATE SET
               attempts=CASE WHEN ?2-throttle.window_start<300 THEN throttle.attempts+1 ELSE 1 END,
               window_start=CASE WHEN ?2-throttle.window_start<300 THEN throttle.window_start ELSE ?2 END",
            params![throttle_key, now],
        ).map_err(store_error)?;
        transaction.commit().map_err(store_error)?;
        if !password_matches(current_password, &hash) {
            self.record_event(
                Some(&principal.account_id),
                "password_change_failed",
                "invalid current password",
            );
            return Err(ApiError::Unauthorized("invalid current password".into()));
        }
        let new_hash = password_hash(new_password)?;
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        if self.active_password_hash(principal)?.as_deref() != Some(hash.as_str()) {
            return Err(ApiError::Unauthorized(
                "sign in again to change password".into(),
            ));
        }
        let now = now_ts();
        self.conn
            .execute(
                "UPDATE accounts SET password_hash=?1,updated_at=?2 WHERE id=?3",
                params![new_hash, now, principal.account_id],
            )
            .map_err(store_error)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE account_id=?2 AND revoked_at IS NULL",
                params![now, principal.account_id],
            )
            .map_err(store_error)?;
        // An approval granted before the password change must not mint a new session afterward.
        self.conn.execute(
            "UPDATE device_requests SET status='denied' WHERE account_id=?1 AND status IN ('pending','approved')",
            [&principal.account_id],
        ).map_err(store_error)?;
        self.conn
            .execute(
                "DELETE FROM recovery_codes WHERE account_id=?1",
                [&principal.account_id],
            )
            .map_err(store_error)?;
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'password_changed','all sessions revoked',?2)",
            params![principal.account_id, now],
        ).map_err(store_error)?;
        self.throttle_clear(&throttle_key);
        transaction.commit().map_err(store_error)?;
        Ok(())
    }

    pub fn logout(&self, principal: &Principal) -> Result<(), ApiError> {
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE id=?2",
                params![now_ts(), principal.session_id],
            )
            .map_err(store_error)?;
        self.record_event(
            Some(&principal.account_id),
            "logout",
            &format!("session {}", principal.session_id),
        );
        Ok(())
    }

    pub fn logout_all(&self, principal: &Principal) -> Result<(), ApiError> {
        if principal.session_kind == "legacy"
            || !(principal.can_manage_access() || principal.session_kind == "browser")
        {
            return Err(ApiError::Forbidden(
                "account browser or owner session required".into(),
            ));
        }
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        let active: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions s JOIN accounts a ON a.id=s.account_id
             LEFT JOIN devices d ON d.id=s.device_id
             WHERE s.id=?1 AND a.id=?2 AND a.status='active' AND s.revoked_at IS NULL
               AND s.idle_expires_at>?3 AND s.absolute_expires_at>?3
               AND s.kind=?4 AND s.scope=?5 AND (s.device_id IS NULL OR d.status='approved'))",
                params![
                    principal.session_id,
                    principal.account_id,
                    now,
                    principal.session_kind,
                    principal.scope
                ],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        if !active {
            return Err(ApiError::Unauthorized("sign in again".into()));
        }
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE account_id=?2 AND revoked_at IS NULL",
                params![now, principal.account_id],
            )
            .map_err(store_error)?;
        self.conn.execute(
            "UPDATE device_requests SET status='denied' WHERE account_id=?1 AND status IN ('pending','approved')",
            [&principal.account_id],
        ).map_err(store_error)?;
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'logout_all','all sessions and unexchanged approvals invalidated',?2)",
            params![principal.account_id, now],
        ).map_err(store_error)?;
        transaction.commit().map_err(store_error)
    }

    pub fn list_devices(&self, principal: &Principal) -> Result<Vec<DeviceView>, ApiError> {
        if !principal.can_manage_access() && principal.device_id.is_none() {
            return Err(ApiError::Forbidden("owner access required".into()));
        }
        let account_id = principal.account_id.clone();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id,account_id,name,public_key,status,created_at,approved_at,last_used_at,revoked_at
                 FROM devices WHERE account_id=?1 ORDER BY created_at DESC",
            )
            .map_err(store_error)?;
        let rows = stmt
            .query_map([account_id], |row| {
                let public_key: Option<String> = row.get(3)?;
                Ok(DeviceView {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    name: row.get(2)?,
                    status: row.get(4)?,
                    public_key_fingerprint: public_key.as_deref().and_then(fingerprint),
                    created_at: fmt_ts(row.get(5)?),
                    approved_at: row.get::<_, Option<i64>>(6)?.map(fmt_ts),
                    last_used_at: row.get::<_, Option<i64>>(7)?.map(fmt_ts),
                    revoked_at: row.get::<_, Option<i64>>(8)?.map(fmt_ts),
                })
            })
            .map_err(store_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
    }

    pub fn rename_device(
        &self,
        principal: &Principal,
        device_id: &str,
        name: &str,
    ) -> Result<DeviceView, ApiError> {
        let name = validate_name(name, "device name")?;
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        self.management_role(principal, now)?;
        let changed = self
            .conn
            .execute(
                "UPDATE devices SET name=?1 WHERE id=?2 AND account_id=?3",
                params![name, device_id, principal.account_id],
            )
            .map_err(store_error)?;
        if changed == 0 {
            return Err(ApiError::NotFound("device not found".into()));
        }
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'device_renamed',?2,?3)",
            params![principal.account_id, format!("device {device_id}"), now],
        ).map_err(store_error)?;
        let device = self.device_by_id(device_id)?;
        transaction.commit().map_err(store_error)?;
        Ok(device)
    }

    pub fn revoke_device(
        &self,
        principal: &Principal,
        device_id: &str,
    ) -> Result<DeviceView, ApiError> {
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        self.management_role(principal, now)?;
        let device = self.device_by_id(device_id)?;
        if device.account_id.as_deref() != Some(principal.account_id.as_str()) {
            return Err(ApiError::NotFound("device not found".into()));
        }
        self.conn
            .execute(
                "UPDATE devices SET status='revoked', revoked_at=?1 WHERE id=?2",
                params![now, device_id],
            )
            .map_err(store_error)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE device_id=?2 AND revoked_at IS NULL",
                params![now, device_id],
            )
            .map_err(store_error)?;
        self.conn.execute(
            "UPDATE device_requests SET status='denied' WHERE device_id=?1 AND status IN ('pending','approved')",
            [device_id],
        ).map_err(store_error)?;
        self.conn.execute(
            "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'device_revoked',?2,?3)",
            params![principal.account_id, format!("device {device_id}"), now],
        ).map_err(store_error)?;
        let device = self.device_by_id(device_id)?;
        transaction.commit().map_err(store_error)?;
        Ok(device)
    }

    pub fn revoke_other_devices(&self, principal: &Principal) -> Result<usize, ApiError> {
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let now = now_ts();
        self.management_role(principal, now)?;
        // Derive the retained device from the live session, never from a request body.
        let keep: Option<String> = self
            .conn
            .query_row(
                "SELECT device_id FROM sessions WHERE id=?1 AND account_id=?2",
                params![principal.session_id, principal.account_id],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        let keep =
            keep.ok_or_else(|| ApiError::Forbidden("registered device session required".into()))?;
        let count = self
            .conn
            .execute(
                "UPDATE devices SET status='revoked',revoked_at=?1
             WHERE account_id=?2 AND id<>?3 AND status<>'revoked'",
                params![now, principal.account_id, keep],
            )
            .map_err(store_error)?;
        self.conn
            .execute(
                "UPDATE sessions SET revoked_at=?1 WHERE account_id=?2 AND revoked_at IS NULL
             AND (device_id IS NULL OR device_id<>?3)",
                params![now, principal.account_id, keep],
            )
            .map_err(store_error)?;
        self.conn
            .execute(
                "UPDATE device_requests SET status='denied' WHERE account_id=?1 AND device_id<>?2
             AND status IN ('pending','approved')",
                params![principal.account_id, keep],
            )
            .map_err(store_error)?;
        if count > 0 {
            self.conn.execute(
                "INSERT INTO security_events(account_id,event,detail,timestamp) VALUES(?1,'other_devices_revoked',?2,?3)",
                params![principal.account_id, format!("revoked {count} other devices"), now],
            ).map_err(store_error)?;
        }
        transaction.commit().map_err(store_error)?;
        Ok(count)
    }

    pub fn request_device(
        &mut self,
        name: &str,
        public_key: &str,
    ) -> Result<DeviceAuthorization, ApiError> {
        if self.setup_required()? {
            return Err(ApiError::Conflict(
                "complete owner setup before registering devices".into(),
            ));
        }
        let name = validate_name(name, "device name")?;
        decode_public_key(public_key)?;
        let device_id = self.insert_device(None, &name, Some(public_key.trim()), "pending")?;
        let request_id = format!("dr-{}", uuid::Uuid::new_v4().simple());
        let device_code = random_token("bw_devcode_", 24);
        let user_code = loop {
            let candidate = user_code();
            let exists: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM device_requests WHERE user_code=?1",
                    [&candidate],
                    |row| row.get(0),
                )
                .map_err(store_error)?;
            if exists == 0 {
                break candidate;
            }
        };
        let now = now_ts();
        let expires = now + DEVICE_REQUEST_SECONDS;
        self.conn
            .execute(
                "INSERT INTO device_requests(request_id,device_id,device_code_hash,user_code,status,created_at,expires_at)
                 VALUES(?1,?2,?3,?4,'pending',?5,?6)",
                params![request_id, device_id, hash_hex(&device_code), user_code, now, expires],
            )
            .map_err(store_error)?;
        self.record_event(None, "device_requested", &format!("device {device_id}"));
        Ok(DeviceAuthorization {
            device_code,
            user_code,
            expires_at: fmt_ts(expires),
        })
    }

    pub fn pending_devices(
        &self,
        principal: &Principal,
    ) -> Result<Vec<PendingDeviceView>, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden("owner access required".into()));
        }
        let now = now_ts();
        let _ = self.conn.execute(
            "UPDATE device_requests SET status='expired' WHERE status='pending' AND expires_at<=?1",
            [now],
        );
        let mut stmt = self
            .conn
            .prepare(
                "SELECT r.request_id,r.device_id,r.user_code,r.status,r.created_at,r.expires_at,d.name,d.public_key
                 FROM device_requests r JOIN devices d ON d.id=r.device_id
                 WHERE r.status='pending' ORDER BY r.created_at DESC",
            )
            .map_err(store_error)?;
        let rows = stmt
            .query_map([], |row| {
                let public_key: Option<String> = row.get(7)?;
                Ok(PendingDeviceView {
                    request_id: row.get(0)?,
                    device_id: row.get(1)?,
                    user_code: row.get(2)?,
                    name: row.get(6)?,
                    public_key_fingerprint: public_key.as_deref().and_then(fingerprint),
                    status: row.get(3)?,
                    created_at: fmt_ts(row.get(4)?),
                    expires_at: fmt_ts(row.get(5)?),
                })
            })
            .map_err(store_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
    }

    pub fn approve_device(
        &mut self,
        principal: &Principal,
        user_code: &str,
        approve: bool,
    ) -> Result<DeviceView, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to approve devices".into(),
            ));
        }
        let throttle_key = format!("approve:{}", principal.account_id);
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let active: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions s JOIN accounts a ON a.id=s.account_id
             LEFT JOIN devices d ON d.id=s.device_id
             WHERE s.id=?1 AND s.account_id=?2 AND s.revoked_at IS NULL
               AND s.idle_expires_at>?3 AND s.absolute_expires_at>?3
               AND a.status='active' AND a.role IN ('owner','admin') AND s.scope='owner'
               AND (s.device_id IS NULL OR d.status='approved'))",
                params![principal.session_id, principal.account_id, now_ts()],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        if !active {
            return Err(ApiError::Unauthorized(
                "sign in again to approve devices".into(),
            ));
        }
        self.throttle_check(&throttle_key, 20, 300)?;
        let code = user_code.trim().to_ascii_uppercase();
        let row: Option<(String, String, String, i64, String)> = self
            .conn
            .query_row(
                "SELECT r.request_id,r.device_id,r.status,r.expires_at,d.name
                 FROM device_requests r JOIN devices d ON d.id=r.device_id
                 WHERE r.user_code=?1",
                [&code],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()
            .map_err(store_error)?;
        let Some((request_id, device_id, status, expires_at, name)) = row else {
            self.throttle_fail(&throttle_key);
            transaction.commit().map_err(store_error)?;
            return Err(ApiError::NotFound("unknown or expired device code".into()));
        };
        if status != "pending" || now_ts() >= expires_at {
            if status == "pending" {
                let _ = self.conn.execute(
                    "UPDATE device_requests SET status='expired' WHERE request_id=?1",
                    [&request_id],
                );
            }
            transaction.commit().map_err(store_error)?;
            return Err(ApiError::Conflict(
                "device request is expired or already decided".into(),
            ));
        }
        let now = now_ts();
        if approve {
            self.conn
                .execute(
                    "UPDATE devices SET account_id=?1, status='approved', approved_at=?2 WHERE id=?3 AND status='pending'",
                    params![principal.account_id, now, device_id],
                )
                .map_err(store_error)?;
            self.conn
                .execute(
                    "UPDATE device_requests SET status='approved', account_id=?1, approved_at=?2 WHERE request_id=?3",
                    params![principal.account_id, now, request_id],
                )
                .map_err(store_error)?;
            self.record_event(
                Some(&principal.account_id),
                "device_approved",
                &format!("device {device_id} ({name})"),
            );
        } else {
            self.conn
                .execute(
                    "UPDATE devices SET status='revoked', revoked_at=?1 WHERE id=?2",
                    params![now, device_id],
                )
                .map_err(store_error)?;
            self.conn
                .execute(
                    "UPDATE device_requests SET status='denied' WHERE request_id=?1",
                    [&request_id],
                )
                .map_err(store_error)?;
            self.record_event(
                Some(&principal.account_id),
                "device_denied",
                &format!("device {device_id} ({name})"),
            );
        }
        self.throttle_clear(&throttle_key);
        let device = self.device_by_id(&device_id)?;
        transaction.commit().map_err(store_error)?;
        Ok(device)
    }

    pub fn device_token(
        &mut self,
        device_code: &str,
        signature: &str,
    ) -> Result<DeviceTokenOutcome, ApiError> {
        let code_hash = hash_hex(device_code.trim());
        #[allow(clippy::type_complexity)]
        let row: Option<(String, String, String, i64, Option<String>, Option<String>, Option<String>)> = self
            .conn
            .query_row(
                "SELECT r.request_id,r.device_id,r.status,r.expires_at,r.account_id,d.public_key,d.name
                 FROM device_requests r JOIN devices d ON d.id=r.device_id
                 WHERE r.device_code_hash=?1",
                [code_hash],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                },
            )
            .optional()
            .map_err(store_error)?;
        let Some((request_id, device_id, status, expires_at, account_id, public_key, _name)) = row
        else {
            self.record_event(None, "device_token_failed", "unknown device code");
            return Err(ApiError::Unauthorized("invalid device code".into()));
        };
        let public_key =
            public_key.ok_or_else(|| ApiError::Unauthorized("device has no key".into()))?;
        let key_bytes = decode_public_key(&public_key)?;
        let signature_bytes = URL_SAFE_NO_PAD
            .decode(signature.trim())
            .map_err(|_| ApiError::Unauthorized("invalid device proof".into()))?;
        UnparsedPublicKey::new(&ED25519, &key_bytes)
            .verify(device_code.as_bytes(), &signature_bytes)
            .map_err(|_| {
                self.record_event(None, "device_token_failed", "bad device proof");
                ApiError::Unauthorized("device proof is invalid".into())
            })?;
        if status == "pending" {
            if now_ts() >= expires_at {
                return Err(ApiError::Conflict("device request expired".into()));
            }
            return Ok(DeviceTokenOutcome {
                status: "pending".into(),
                expires_at: fmt_ts(expires_at),
                session: None,
            });
        }
        if status == "denied" || status == "expired" {
            return Err(ApiError::Forbidden(
                "device request was denied or expired".into(),
            ));
        }
        if status != "approved" {
            return Err(ApiError::Conflict("device code was already used".into()));
        }
        let account_id = account_id
            .ok_or_else(|| ApiError::Unauthorized("device is not linked to an account".into()))?;
        let transaction = rusqlite::Transaction::new_unchecked(
            &self.conn,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(store_error)?;
        let active: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM device_requests r
             JOIN devices d ON d.id=r.device_id JOIN accounts a ON a.id=r.account_id
             WHERE r.request_id=?1 AND r.status='approved' AND r.expires_at>?2
               AND d.status='approved' AND a.status='active')",
                params![request_id, now_ts()],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        if !active {
            return Err(ApiError::Forbidden(
                "device approval is no longer valid".into(),
            ));
        }
        let session = self.issued_session(
            &account_id,
            &device_id,
            "device",
            "app",
            DEVICE_TOKEN_SECONDS,
        )?;
        self.conn
            .execute(
                "UPDATE device_requests SET status='consumed' WHERE request_id=?1",
                [&request_id],
            )
            .map_err(store_error)?;
        self.record_event(
            Some(&account_id),
            "device_token_issued",
            &format!("device {device_id}"),
        );
        transaction.commit().map_err(store_error)?;
        Ok(DeviceTokenOutcome {
            status: "approved".into(),
            expires_at: session.expires_at.clone(),
            session: Some(session),
        })
    }

    pub fn security_events(
        &self,
        principal: &Principal,
    ) -> Result<Vec<SecurityEventView>, ApiError> {
        let see_all = principal.can_manage_access();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT e.id,e.account_id,COALESCE(a.username,'system'),e.event,e.detail,e.timestamp
                 FROM security_events e LEFT JOIN accounts a ON a.id=e.account_id
                 WHERE (?1=1 OR e.account_id=?2)
                 ORDER BY e.id DESC LIMIT 200",
            )
            .map_err(store_error)?;
        let rows = stmt
            .query_map(params![see_all as i64, &principal.account_id], |row| {
                Ok(SecurityEventView {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    actor: row.get(2)?,
                    event: row.get(3)?,
                    detail: row.get(4)?,
                    timestamp: fmt_ts(row.get(5)?),
                })
            })
            .map_err(store_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_route(
        &mut self,
        principal: &Principal,
        name: &str,
        service: &str,
        scope: &str,
        instance: Option<&str>,
        ttl_minutes: Option<u32>,
        public_base_url: Option<&str>,
        local_origin: Option<&str>,
    ) -> Result<RemoteRouteView, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to create proxy URLs".into(),
            ));
        }
        let name = validate_name(name, "route name")?;
        let service = service.trim();
        if service != "studio_api" {
            return Err(ApiError::BadRequest(
                "HTTP proxy routes support only the studio_api HTTP service; native database TCP protocols need a protocol-aware authenticated transport".into(),
            ));
        }
        let scope = match scope.trim() {
            "" | "read_only" => "read_only",
            "full" => "full",
            other => {
                return Err(ApiError::BadRequest(format!(
                    "route scope must be read_only or full, got '{other}'"
                )));
            }
        };
        let instance = instance
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| validate_name(value, "instance"));
        let instance = match instance {
            Some(Ok(value)) => Some(value),
            Some(Err(error)) => return Err(error),
            None => None,
        };
        let (base, local_only) = match public_base_url
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(base) => (base.trim_end_matches('/').to_string(), false),
            None => {
                let origin = local_origin
                    .unwrap_or("http://127.0.0.1")
                    .trim_end_matches('/');
                (origin.to_string(), true)
            }
        };
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(ApiError::BadRequest(
                "public base URL must start with http:// or https://".into(),
            ));
        }
        let ttl = i64::from(ttl_minutes.unwrap_or(120).clamp(5, 7 * 24 * 60)) * 60;
        let now = now_ts();
        let expires_at = now + ttl;
        let id = format!("rt-{}", uuid::Uuid::new_v4().simple());
        let url = format!("{base}/proxy/{id}/studio");
        self.conn
            .execute(
                "INSERT INTO remote_routes(id,account_id,name,service,scope,instance,status,public_url,local_only,created_at,expires_at)
                 VALUES(?1,?2,?3,?4,?5,?6,'active',?7,?8,?9,?10)",
                params![
                    id,
                    principal.account_id,
                    name,
                    service,
                    scope,
                    instance,
                    url,
                    if local_only { 1 } else { 0 },
                    now,
                    expires_at
                ],
            )
            .map_err(store_error)?;
        self.record_event(
            Some(&principal.account_id),
            "remote_route_created",
            &format!("route {id} ({service}, {scope}, local_only={local_only})"),
        );
        self.route_view(&id)
    }

    fn route_view(&self, route_id: &str) -> Result<RemoteRouteView, ApiError> {
        self.conn
            .query_row(
                "SELECT id,account_id,name,service,scope,instance,status,public_url,local_only,
                        created_at,expires_at,stopped_at,revoked_at
                 FROM remote_routes WHERE id=?1",
                [route_id],
                |row| {
                    Ok(RemoteRouteView {
                        id: row.get(0)?,
                        account_id: row.get(1)?,
                        name: row.get(2)?,
                        service: row.get(3)?,
                        scope: row.get(4)?,
                        instance: row.get(5)?,
                        status: row.get(6)?,
                        url: row.get(7)?,
                        local_only: row.get::<_, i64>(8)? != 0,
                        created_at: fmt_ts(row.get(9)?),
                        expires_at: row.get::<_, Option<i64>>(10)?.map(fmt_ts),
                        stopped_at: row.get::<_, Option<i64>>(11)?.map(fmt_ts),
                        revoked_at: row.get::<_, Option<i64>>(12)?.map(fmt_ts),
                    })
                },
            )
            .map_err(|_| ApiError::NotFound("remote access route not found".into()))
    }

    pub fn list_routes(&self, principal: &Principal) -> Result<Vec<RemoteRouteView>, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to list proxy URLs".into(),
            ));
        }
        let mut stmt = self
            .conn
            .prepare(
                "SELECT id,account_id,name,service,scope,instance,status,public_url,local_only,
                        created_at,expires_at,stopped_at,revoked_at
                 FROM remote_routes WHERE account_id=?1 ORDER BY created_at DESC",
            )
            .map_err(store_error)?;
        let rows = stmt
            .query_map([&principal.account_id], |row| {
                Ok(RemoteRouteView {
                    id: row.get(0)?,
                    account_id: row.get(1)?,
                    name: row.get(2)?,
                    service: row.get(3)?,
                    scope: row.get(4)?,
                    instance: row.get(5)?,
                    status: row.get(6)?,
                    url: row.get(7)?,
                    local_only: row.get::<_, i64>(8)? != 0,
                    created_at: fmt_ts(row.get(9)?),
                    expires_at: row.get::<_, Option<i64>>(10)?.map(fmt_ts),
                    stopped_at: row.get::<_, Option<i64>>(11)?.map(fmt_ts),
                    revoked_at: row.get::<_, Option<i64>>(12)?.map(fmt_ts),
                })
            })
            .map_err(store_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(store_error)
    }

    pub fn route_action(
        &self,
        principal: &Principal,
        route_id: &str,
        action: &str,
    ) -> Result<RemoteRouteView, ApiError> {
        if !principal.can_manage_access() {
            return Err(ApiError::Forbidden(
                "owner access required to control proxy URLs".into(),
            ));
        }
        let owned: Option<String> = self
            .conn
            .query_row(
                "SELECT account_id FROM remote_routes WHERE id=?1",
                [route_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(store_error)?;
        if owned.as_deref() != Some(principal.account_id.as_str()) {
            return Err(ApiError::NotFound("remote access route not found".into()));
        }
        let now = now_ts();
        match action.trim().to_ascii_lowercase().as_str() {
            "stop" => {
                self.conn
                    .execute(
                        "UPDATE remote_routes SET status='stopped', stopped_at=?1 WHERE id=?2 AND status!='revoked'",
                        params![now, route_id],
                    )
                    .map_err(store_error)?;
                self.record_event(
                    Some(&principal.account_id),
                    "remote_route_stopped",
                    &format!("route {route_id}"),
                );
            }
            "start" => {
                let row: (String, Option<i64>) = self
                    .conn
                    .query_row(
                        "SELECT status,expires_at FROM remote_routes WHERE id=?1",
                        [route_id],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .map_err(store_error)?;
                if row.0 == "revoked" {
                    return Err(ApiError::Conflict(
                        "revoked routes cannot be restarted".into(),
                    ));
                }
                if row.1.is_some_and(|expiry| now >= expiry) {
                    return Err(ApiError::Conflict(
                        "route expiry has passed; create a new route".into(),
                    ));
                }
                self.conn
                    .execute(
                        "UPDATE remote_routes SET status='active', stopped_at=NULL WHERE id=?1",
                        [route_id],
                    )
                    .map_err(store_error)?;
                self.record_event(
                    Some(&principal.account_id),
                    "remote_route_started",
                    &format!("route {route_id}"),
                );
            }
            "revoke" => {
                self.conn
                    .execute(
                        "UPDATE remote_routes SET status='revoked', revoked_at=?1 WHERE id=?2",
                        params![now, route_id],
                    )
                    .map_err(store_error)?;
                self.record_event(
                    Some(&principal.account_id),
                    "remote_route_revoked",
                    &format!("route {route_id}"),
                );
            }
            other => {
                return Err(ApiError::BadRequest(format!(
                    "route action must be start, stop, or revoke, got '{other}'"
                )));
            }
        }
        self.route_view(route_id)
    }

    pub fn active_route(&self, route_id: &str) -> Result<RemoteRouteRecord, ApiError> {
        let row = self
            .conn
            .query_row(
                "SELECT id,account_id,service,scope,instance,status,public_url,local_only,expires_at
                 FROM remote_routes WHERE id=?1",
                [route_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)? != 0,
                        row.get::<_, Option<i64>>(8)?,
                    ))
                },
            )
            .optional()
            .map_err(store_error)?;
        let Some((
            _id,
            account_id,
            _service,
            scope,
            instance,
            status,
            _public_url,
            _local_only,
            expires_at,
        )) = row
        else {
            return Err(ApiError::NotFound("remote access route not found".into()));
        };
        if status != "active" {
            return Err(ApiError::Forbidden(format!(
                "remote access route is {status}"
            )));
        }
        if expires_at.is_some_and(|expiry| now_ts() >= expiry) {
            return Err(ApiError::Forbidden(
                "remote access route has expired".into(),
            ));
        }
        Ok(RemoteRouteRecord {
            account_id,
            scope,
            instance,
        })
    }
}

fn store_error(error: rusqlite::Error) -> ApiError {
    ApiError::Internal(format!("account store error: {error}"))
}

fn write_private_file(path: &Path, content: &str) -> Result<(), ApiError> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|error| ApiError::Internal(format!("write local setup code: {error}")))?;
        file.write_all(content.as_bytes())
            .map_err(|error| ApiError::Internal(format!("write local setup code: {error}")))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|error| ApiError::Internal(format!("protect local setup code: {error}")))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content)
            .map_err(|error| ApiError::Internal(format!("write local setup code: {error}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creation_owner(store: &mut AccountStore) -> IssuedSession {
        store
            .insert_account_row("owner", None, None, "owner-password-for-test", "owner")
            .expect("create owner fixture");
        store
            .login("owner", "owner-password-for-test", None)
            .expect("sign in owner fixture")
    }

    #[test]
    fn account_creation_revalidates_live_actor_and_session() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AccountStore::open(dir.path()).unwrap();
        let owner = creation_owner(&mut store);
        let principal = &owner.principal;
        // These mutations model revocation committed after authentication but before creation.
        for invalidate in [
            "UPDATE accounts SET status='disabled' WHERE username='owner'",
            "UPDATE accounts SET role='member' WHERE username='owner'",
            "UPDATE sessions SET revoked_at=1",
            "UPDATE sessions SET scope='read_only'",
            "UPDATE sessions SET idle_expires_at=1",
            "UPDATE sessions SET absolute_expires_at=1",
            "UPDATE devices SET status='revoked'",
        ] {
            store.conn.execute_batch(invalidate).unwrap();
            assert!(matches!(
                store.create_account(principal, "blocked", None, "new-member-password", None),
                Err(ApiError::Unauthorized(_))
            ), "stale actor accepted: {invalidate}");
            let count: i64 = store.conn.query_row(
                "SELECT COUNT(*) FROM accounts WHERE username='blocked'", [], |row| row.get(0),
            ).unwrap();
            assert_eq!(count, 0);
            store.conn.execute("UPDATE accounts SET status='active',role='owner'", []).unwrap();
            store.conn.execute(
                "UPDATE sessions SET revoked_at=NULL,scope='owner',idle_expires_at=?1,absolute_expires_at=?1",
                [now_ts() + 3600],
            ).unwrap();
            store.conn.execute("UPDATE devices SET status='approved'", []).unwrap();
        }
        let mut legacy = principal.clone();
        legacy.session_kind = "legacy".into();
        assert!(matches!(store.create_account(
            &legacy, "blocked", None, "new-member-password", None,
        ), Err(ApiError::Forbidden(_))));
        store.create_account(principal, "allowed", None, "new-member-password", None).unwrap();
    }

    #[test]
    fn account_creation_uses_current_role_not_cached_owner_role() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AccountStore::open(dir.path()).unwrap();
        let owner = creation_owner(&mut store);
        store.conn.execute("UPDATE accounts SET role='admin' WHERE id=?1", [&owner.account.id]).unwrap();
        for role in ["owner", "admin"] {
            assert!(matches!(store.create_account(
                &owner.principal, "blocked", None, "new-member-password", Some(role),
            ), Err(ApiError::Forbidden(_))));
        }
        let member = store.create_account(
            &owner.principal, "teammate", None, "new-member-password", None,
        ).unwrap();
        assert_eq!(member.role, "member");
        assert!(store.login("teammate", "new-member-password", None).is_ok());
    }

    #[test]
    fn account_creation_rolls_back_when_audit_insert_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = AccountStore::open(dir.path()).unwrap();
        let owner = creation_owner(&mut store);
        store.conn.execute_batch(
            "CREATE TRIGGER fail_creation_audit BEFORE INSERT ON security_events
             WHEN NEW.event='account_created' BEGIN SELECT RAISE(ABORT,'test audit failure'); END;",
        ).unwrap();
        assert!(matches!(store.create_account(
            &owner.principal, "teammate", None, "new-member-password", None,
        ), Err(ApiError::Internal(_))));
        let count: i64 = store.conn.query_row(
            "SELECT COUNT(*) FROM accounts WHERE username='teammate'", [], |row| row.get(0),
        ).unwrap();
        assert_eq!(count, 0, "unaudited account must not survive");
        store.conn.execute_batch("DROP TRIGGER fail_creation_audit").unwrap();
        let created = store.create_account(
            &owner.principal, "teammate", None, "new-member-password", None,
        ).unwrap();
        drop(store);
        let reopened = AccountStore::open(dir.path()).unwrap();
        let (count, detail): (i64, String) = reopened.conn.query_row(
            "SELECT COUNT(*),detail FROM security_events WHERE event='account_created' AND account_id=?1",
            [&created.id], |row| Ok((row.get(0)?, row.get(1)?)),
        ).unwrap();
        assert_eq!(count, 1);
        assert!(detail.contains(&owner.account.id));
        assert!(!detail.contains("new-member-password"));
        assert!(reopened.account_by_id(&created.id).is_ok());
    }

    #[test]
    fn argon2id_hashes_and_verifies_passwords() {
        let hash = password_hash("correct horse battery staple").expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(password_matches("correct horse battery staple", &hash));
        assert!(!password_matches("wrong password", &hash));
    }

    #[test]
    fn migrates_old_account_database_without_usernames() {
        use rusqlite::Connection;

        let dir = tempfile::tempdir().expect("tempdir");
        let state_dir = dir.path().join("state");
        fs::create_dir_all(&state_dir).expect("state dir");
        let db_path = state_dir.join("accounts.sqlite");
        {
            let conn = Connection::open(&db_path).expect("old db");
            conn.execute_batch(
                "CREATE TABLE accounts (
                   id TEXT PRIMARY KEY,
                   email TEXT NOT NULL UNIQUE,
                   display_name TEXT NOT NULL,
                   role TEXT NOT NULL CHECK(role IN ('owner','admin','member')),
                   status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','disabled')),
                   password_hash TEXT NOT NULL,
                   created_at INTEGER NOT NULL,
                   updated_at INTEGER NOT NULL,
                   last_login_at INTEGER
                 );",
            )
            .expect("old schema");
            let hash = password_hash("legacy-pass-1234").expect("hash");
            let now = now_ts();
            conn.execute(
                "INSERT INTO accounts(id,email,display_name,role,status,password_hash,created_at,updated_at,last_login_at)
                 VALUES(?1,?2,?3,?4,'active',?5,?6,?6,NULL)",
                params!["acct-old-1", "owner@old.test", "Old Owner", "owner", hash, now],
            )
            .expect("old owner");
            conn.execute(
                "INSERT INTO accounts(id,email,display_name,role,status,password_hash,created_at,updated_at,last_login_at)
                 VALUES(?1,?2,?3,?4,'active',?5,?6,?6,NULL)",
                params!["acct-old-2", "owner@other.test", "Old Teammate", "member", hash, now],
            )
            .expect("old teammate");
        }

        let mut store = AccountStore::open(dir.path()).expect("migrate old database");
        assert!(!store.setup_required().expect("setup check"));
        let owner = store
            .login("owner", "legacy-pass-1234", None)
            .expect("login with migrated username");
        assert_eq!(owner.account.username, "owner");
        assert_eq!(owner.account.email, "owner@old.test");
        assert_eq!(owner.account.role, "owner");
        let teammate = store
            .login("owner@other.test", "legacy-pass-1234", None)
            .expect("login with old email fallback");
        assert_eq!(teammate.account.username, "owner-1");
        assert_eq!(teammate.account.email, "owner@other.test");

        let has_username: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('accounts') WHERE name='username'",
                [],
                |row| row.get(0),
            )
            .expect("column check");
        assert_eq!(has_username, 1);
        let has_index: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_accounts_username'",
                [],
                |row| row.get(0),
            )
            .expect("index check");
        assert_eq!(has_index, 1);
        drop(store);

        let mut reopened = AccountStore::open(dir.path()).expect("reopen migrated database");
        let owner_again = reopened
            .login("owner", "legacy-pass-1234", None)
            .expect("login after reopen");
        assert_eq!(owner_again.account.username, "owner");
        let duplicate = reopened
            .create_account(
                &owner_again.principal,
                "OWNER",
                None,
                "another-pass-123",
                Some("member"),
            )
            .expect_err("migrated username must stay unique");
        assert!(matches!(duplicate, ApiError::Conflict(_)));
    }

    #[test]
    fn setup_code_file_is_created_privately_and_removed_after_setup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut store = AccountStore::open(dir.path()).expect("open");
        assert!(store.setup_required().expect("setup check"));
        let code = AccountStore::setup_code(dir.path())
            .expect("code")
            .expect("setup code");
        assert!(code.starts_with("bw_setup_"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(setup_code_path(dir.path()))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let session = store
            .setup_owner(
                dir.path(),
                Some(&code),
                Some("owner"),
                Some("owner@example.com"),
                Some("Owner"),
                "super-secret-pass",
                false,
                None,
            )
            .expect("setup");
        assert_eq!(session.account.role, "owner");
        assert!(!setup_code_path(dir.path()).exists());
        assert!(!AccountStore::open(dir.path())
            .expect("reopen")
            .setup_required()
            .expect("check"));
    }
}
