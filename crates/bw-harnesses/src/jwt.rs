// SPDX-License-Identifier: Apache-2.0

//! Local JWT / OIDC test stub issuing and verifying deterministic HS256 test tokens
//! (with `sub`, `role`, `org_id`, `tenant_id`, and `exp`) for offline RLS policy testing.

use crate::error::{HarnessError, HarnessResult};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Claims embedded in a local RLS/OIDC test JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestJwtClaims {
    /// Subject (e.g., `"user_42"` or `"agent:claude-code"`).
    pub sub: String,
    /// Application or Postgres RLS role (e.g., `"authenticated"`, `"admin"`, `"readonly"`).
    pub role: String,
    /// Organization ID for multi-tenant RLS policies.
    pub org_id: String,
    /// Tenant ID for row-scoped RLS policies.
    pub tenant_id: String,
    /// Issuer string (`"https://backwrite-jwt.local"`).
    pub iss: String,
    /// Issued-at UNIX timestamp (seconds).
    pub iat: i64,
    /// Expiration UNIX timestamp (seconds).
    pub exp: i64,
}

/// Issued test JWT bundle including PostgreSQL `SET LOCAL` claims snippet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IssuedTestJwt {
    /// Compact `header.payload.signature` HS256 JWT.
    pub token: String,
    /// Key ID published in the local JWKS document.
    pub kid: String,
    /// Decoded claims.
    pub claims: TestJwtClaims,
    /// Ready-to-run PostgreSQL `SET LOCAL` statement to simulate RLS in a branch session.
    pub pg_rls_sql: String,
}

/// Local offline JWT / OIDC stub backed by a deterministic per-workspace HMAC signing secret.
#[derive(Debug, Clone)]
pub struct LocalJwtStub {
    kid: String,
    secret: [u8; 32],
}

impl LocalJwtStub {
    /// Derives a workspace-scoped local JWT signing key from `seed_material`.
    pub fn from_seed(seed_material: &[u8]) -> Self {
        let digest = Sha256::digest(seed_material);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&digest);
        let kid = format!("bw-local-{}", hex::encode(&digest[..6]));
        Self { kid, secret }
    }

    /// Issues an HS256 JWT for local RLS testing.
    ///
    /// # Errors
    /// Returns [`HarnessError::InvalidInput`] if `sub` is empty, or [`HarnessError::Crypto`].
    pub fn issue(
        &self,
        sub: &str,
        role: &str,
        org_id: &str,
        tenant_id: &str,
        ttl_secs: u64,
    ) -> HarnessResult<IssuedTestJwt> {
        if sub.trim().is_empty() {
            return Err(HarnessError::InvalidInput("JWT sub cannot be empty".into()));
        }
        let now = Utc::now().timestamp();
        let ttl = i64::try_from(ttl_secs.clamp(30, 86_400)).unwrap_or(3600);
        let claims = TestJwtClaims {
            sub: sub.trim().to_string(),
            role: if role.trim().is_empty() {
                "authenticated".to_string()
            } else {
                role.trim().to_string()
            },
            org_id: org_id.trim().to_string(),
            tenant_id: tenant_id.trim().to_string(),
            iss: "https://backwrite-jwt.local".to_string(),
            iat: now,
            exp: now + ttl,
        };
        let header_json = serde_json::to_vec(&json!({
            "alg": "HS256",
            "typ": "JWT",
            "kid": self.kid,
        }))
        .map_err(|e| HarnessError::Crypto(e.to_string()))?;
        let payload_json =
            serde_json::to_vec(&claims).map_err(|e| HarnessError::Crypto(e.to_string()))?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(&header_json),
            URL_SAFE_NO_PAD.encode(&payload_json)
        );
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret)
            .map_err(|e| HarnessError::Crypto(e.to_string()))?;
        mac.update(signing_input.as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let token = format!("{signing_input}.{sig}");

        let safe_claims_json = serde_json::to_string(&claims)
            .unwrap_or_default()
            .replace('\'', "''");
        let pg_rls_sql = format!(
            "SELECT set_config('request.jwt.claims', '{safe_claims_json}', true), \
             set_config('request.jwt.claim.sub', '{}', true), \
             set_config('request.jwt.claim.role', '{}', true);",
            claims.sub.replace('\'', "''"),
            claims.role.replace('\'', "''"),
        );

        Ok(IssuedTestJwt {
            token,
            kid: self.kid.clone(),
            claims,
            pg_rls_sql,
        })
    }

    /// Verifies an HS256 token issued by this local stub and checks expiration.
    ///
    /// # Errors
    /// Returns [`HarnessError::Crypto`] if signature or expiration fails.
    pub fn verify(&self, token: &str) -> HarnessResult<TestJwtClaims> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(HarnessError::Crypto(
                "malformed JWT (expected 3 dot-separated segments)".into(),
            ));
        }
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let provided_sig = URL_SAFE_NO_PAD
            .decode(parts[2])
            .map_err(|_| HarnessError::Crypto("invalid base64url JWT signature".into()))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.secret)
            .map_err(|e| HarnessError::Crypto(e.to_string()))?;
        mac.update(signing_input.as_bytes());
        mac.verify_slice(&provided_sig)
            .map_err(|_| HarnessError::Crypto("JWT signature verification failed".into()))?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| HarnessError::Crypto("invalid base64url JWT payload".into()))?;
        let claims: TestJwtClaims = serde_json::from_slice(&payload_bytes)
            .map_err(|e| HarnessError::Crypto(format!("invalid JWT claims JSON: {e}")))?;
        if claims.exp <= Utc::now().timestamp() {
            return Err(HarnessError::Crypto("JWT token is expired".into()));
        }
        Ok(claims)
    }

    /// Returns a local OIDC JWKS metadata document for test clients.
    pub fn jwks_document(&self) -> Value {
        json!({
            "issuer": "https://backwrite-jwt.local",
            "keys": [
                {
                    "kty": "oct",
                    "alg": "HS256",
                    "use": "sig",
                    "kid": self.kid
                }
            ]
        })
    }
}
