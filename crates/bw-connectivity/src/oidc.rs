// SPDX-License-Identifier: Apache-2.0
//! OIDC/PKCE (`RFC 7636`) authorization flow + external JWKS (`RS256` & `ES256`)
//! JWT verification for authoritative developer & AI agent identity binding.

use crate::egress::EgressGuard;
use anyhow::{bail, ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::Utc;
use rand::RngCore;
use ring::signature::{
    RsaPublicKeyComponents, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED, RSA_PKCS1_2048_8192_SHA256,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use url::Url;

/// PKCE S256 challenge pair (`backwrite login`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkceChallenge {
    pub code_verifier: String,
    pub code_challenge: String,
    pub state: String,
}

impl PkceChallenge {
    /// Generates a cryptographically random 256-bit PKCE verifier, S256 challenge, and CSRF state.
    pub fn generate() -> Self {
        let mut verifier_bytes = [0u8; 32];
        let mut state_bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut verifier_bytes);
        rand::thread_rng().fill_bytes(&mut state_bytes);
        let code_verifier = B64URL.encode(verifier_bytes);
        let digest = Sha256::digest(code_verifier.as_bytes());
        let code_challenge = B64URL.encode(digest);
        let state = B64URL.encode(state_bytes);
        Self {
            code_verifier,
            code_challenge,
            state,
        }
    }

    /// Builds an OIDC Authorization Code + PKCE (`S256`) URL.
    pub fn build_authorize_url(
        &self,
        authorization_endpoint: &str,
        client_id: &str,
        redirect_uri: &str,
        scopes: &[&str],
    ) -> Result<String> {
        let mut url =
            Url::parse(authorization_endpoint).context("invalid OIDC authorization endpoint")?;
        ensure!(
            matches!(url.scheme(), "https" | "http"),
            "OIDC endpoint must use https or http"
        );
        let scope_str = if scopes.is_empty() {
            "openid profile email".to_string()
        } else {
            scopes.join(" ")
        };
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code");
            q.append_pair("client_id", client_id);
            q.append_pair("redirect_uri", redirect_uri);
            q.append_pair("scope", &scope_str);
            q.append_pair("state", &self.state);
            q.append_pair("code_challenge", &self.code_challenge);
            q.append_pair("code_challenge_method", "S256");
        }
        Ok(url.to_string())
    }
}

/// Standard JWK Set document (`/.well-known/jwks.json`).
#[derive(Debug, Clone, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<JwkKey>,
}

/// Individual RSA or EC P-256 JSON Web Key.
#[derive(Debug, Clone, Deserialize)]
pub struct JwkKey {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    /// RSA modulus (base64url)
    #[serde(default)]
    pub n: Option<String>,
    /// RSA public exponent (base64url)
    #[serde(default)]
    pub e: Option<String>,
    /// EC curve (`"P-256"`)
    #[serde(default)]
    pub crv: Option<String>,
    /// EC x-coordinate (base64url)
    #[serde(default)]
    pub x: Option<String>,
    /// EC y-coordinate (base64url)
    #[serde(default)]
    pub y: Option<String>,
}

/// Verified OIDC / Cloudflare Access / IdP JWT claims.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedOidcClaims {
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub iss: String,
    pub exp: i64,
    #[serde(default)]
    pub nbf: Option<i64>,
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
struct RawClaims {
    sub: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    iss: String,
    #[serde(default)]
    aud: Option<serde_json::Value>,
    exp: i64,
    #[serde(default)]
    nbf: Option<i64>,
}

/// Cryptographic JWKS verifier supporting `RS256` (RSA PKCS#1 v1.5 + SHA-256)
/// and `ES256` (ECDSA P-256 + SHA-256).
#[derive(Debug, Clone)]
pub struct JwksVerifier {
    expected_issuer: String,
    expected_audience: String,
    clock_skew_secs: i64,
    keys_by_kid: HashMap<String, JwkKey>,
    fallback_keys: Vec<JwkKey>,
}

impl JwksVerifier {
    pub fn from_jwk_set(
        jwk_set: JwkSet,
        expected_issuer: impl Into<String>,
        expected_audience: impl Into<String>,
    ) -> Result<Self> {
        ensure!(!jwk_set.keys.is_empty(), "JWKS contains zero keys");
        let mut keys_by_kid = HashMap::new();
        let mut fallback_keys = Vec::new();
        for key in jwk_set.keys {
            if let Some(kid) = &key.kid {
                keys_by_kid.insert(kid.clone(), key.clone());
            }
            fallback_keys.push(key);
        }
        Ok(Self {
            expected_issuer: expected_issuer.into(),
            expected_audience: expected_audience.into(),
            clock_skew_secs: 60,
            keys_by_kid,
            fallback_keys,
        })
    }

    /// Fetches a remote JWKS document over an SSRF-pinned HTTPS endpoint (zero DNS-rebinding TOCTOU).
    pub async fn fetch_remote(
        jwks_url: &str,
        expected_issuer: impl Into<String>,
        expected_audience: impl Into<String>,
        egress: &EgressGuard,
    ) -> Result<Self> {
        let (_, http) = egress
            .pinned_http_client(jwks_url, std::time::Duration::from_secs(10))
            .await?;
        let resp = http
            .get(jwks_url)
            .send()
            .await
            .context("fetch remote JWKS")?;
        ensure!(
            resp.status().is_success(),
            "JWKS endpoint returned HTTP {}",
            resp.status()
        );
        let body = resp.text().await.context("read remote JWKS body")?;
        let jwk_set: JwkSet = serde_json::from_str(&body).context("parse remote JWKS JSON")?;
        Self::from_jwk_set(jwk_set, expected_issuer, expected_audience)
    }

    /// Verifies a compact JWS (`header.payload.signature`) using `RS256` or `ES256`,
    /// rejecting `"none"` or symmetric algorithm downgrade attempts.
    pub fn verify_jwt(&self, token: &str) -> Result<VerifiedOidcClaims> {
        let mut parts = token.trim().split('.');
        let header_b64 = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("JWT missing header"))?;
        let payload_b64 = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("JWT missing payload"))?;
        let sig_b64 = parts
            .next()
            .ok_or_else(|| anyhow::anyhow!("JWT missing signature"))?;
        ensure!(parts.next().is_none(), "JWT has trailing segments");

        let header_bytes = B64URL
            .decode(header_b64)
            .context("decode JWT header base64url")?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).context("parse JWT header JSON")?;
        ensure!(
            matches!(header.alg.as_str(), "RS256" | "ES256"),
            "unsupported or prohibited JWT alg '{}' (only RS256/ES256 permitted)",
            header.alg
        );

        let key = if let Some(kid) = &header.kid {
            self.keys_by_kid
                .get(kid)
                .with_context(|| format!("unknown JWK kid '{kid}'"))?
        } else if self.fallback_keys.len() == 1 {
            &self.fallback_keys[0]
        } else {
            bail!("JWT missing kid header when multiple JWKS keys are present");
        };

        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_bytes = B64URL
            .decode(sig_b64)
            .context("decode JWT signature base64url")?;

        match header.alg.as_str() {
            "RS256" => verify_rs256(key, signing_input.as_bytes(), &sig_bytes)?,
            "ES256" => verify_es256(key, signing_input.as_bytes(), &sig_bytes)?,
            _ => unreachable!(),
        }

        let payload_bytes = B64URL
            .decode(payload_b64)
            .context("decode JWT payload base64url")?;
        let raw: RawClaims =
            serde_json::from_slice(&payload_bytes).context("parse JWT claims JSON")?;

        ensure!(
            raw.iss == self.expected_issuer,
            "JWT issuer mismatch: expected '{}', got '{}'",
            self.expected_issuer,
            raw.iss
        );
        ensure!(
            audience_matches(raw.aud.as_ref(), &self.expected_audience),
            "JWT audience mismatch: expected '{}'",
            self.expected_audience
        );
        let now = Utc::now().timestamp();
        ensure!(
            raw.exp + self.clock_skew_secs >= now,
            "JWT expired at {} (now={now})",
            raw.exp
        );
        if let Some(nbf) = raw.nbf {
            ensure!(
                nbf - self.clock_skew_secs <= now,
                "JWT not yet valid until {nbf} (now={now})"
            );
        }

        Ok(VerifiedOidcClaims {
            sub: raw.sub,
            email: raw.email,
            tenant_id: raw.tenant_id,
            role: raw.role,
            groups: raw.groups,
            iss: raw.iss,
            exp: raw.exp,
            nbf: raw.nbf,
        })
    }
}

fn audience_matches(aud: Option<&serde_json::Value>, expected: &str) -> bool {
    match aud {
        Some(serde_json::Value::String(s)) => s == expected,
        Some(serde_json::Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    }
}

fn verify_rs256(key: &JwkKey, signing_input: &[u8], signature: &[u8]) -> Result<()> {
    ensure!(key.kty == "RSA", "RS256 requires an RSA JWK");
    let n_b64 = key
        .n
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("RSA JWK missing modulus 'n'"))?;
    let e_b64 = key
        .e
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("RSA JWK missing exponent 'e'"))?;
    let n = B64URL.decode(n_b64).context("decode RSA n")?;
    let e = B64URL.decode(e_b64).context("decode RSA e")?;
    RsaPublicKeyComponents { n, e }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, signature)
        .map_err(|_| anyhow::anyhow!("RS256 JWT signature verification failed"))
}

fn verify_es256(key: &JwkKey, signing_input: &[u8], signature: &[u8]) -> Result<()> {
    ensure!(
        key.kty == "EC" && key.crv.as_deref() == Some("P-256"),
        "ES256 requires an EC P-256 JWK"
    );
    let x = B64URL
        .decode(
            key.x
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("EC JWK missing 'x'"))?,
        )
        .context("decode EC x")?;
    let y = B64URL
        .decode(
            key.y
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("EC JWK missing 'y'"))?,
        )
        .context("decode EC y")?;
    ensure!(
        x.len() == 32 && y.len() == 32,
        "EC P-256 coordinates must be 32 bytes each"
    );
    let mut uncompressed = Vec::with_capacity(65);
    uncompressed.push(0x04);
    uncompressed.extend_from_slice(&x);
    uncompressed.extend_from_slice(&y);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &uncompressed)
        .verify(signing_input, signature)
        .map_err(|_| anyhow::anyhow!("ES256 JWT signature verification failed"))
}

/// Rate-limited auto-refreshing JWKS verifier preventing unknown-`kid` IdP DDoS storms.
pub struct RefreshableJwksVerifier {
    jwks_url: String,
    expected_issuer: String,
    expected_audience: String,
    egress: EgressGuard,
    min_refresh_interval: std::time::Duration,
    current: std::sync::RwLock<JwksVerifier>,
    last_refresh: std::sync::Mutex<Option<std::time::Instant>>,
}

impl RefreshableJwksVerifier {
    pub fn new(
        jwks_url: impl Into<String>,
        expected_issuer: impl Into<String>,
        expected_audience: impl Into<String>,
        egress: EgressGuard,
        initial: JwksVerifier,
        min_refresh_interval: std::time::Duration,
    ) -> Self {
        Self {
            jwks_url: jwks_url.into(),
            expected_issuer: expected_issuer.into(),
            expected_audience: expected_audience.into(),
            egress,
            min_refresh_interval: min_refresh_interval.max(std::time::Duration::from_secs(5)),
            current: std::sync::RwLock::new(initial),
            last_refresh: std::sync::Mutex::new(Some(std::time::Instant::now())),
        }
    }

    /// Verifies `token`, refetching the remote JWKS on unknown `kid` ONLY if
    /// `min_refresh_interval` has elapsed since the previous fetch.
    pub async fn verify_jwt_with_refresh(&self, token: &str) -> Result<VerifiedOidcClaims> {
        let first_attempt = self
            .current
            .read()
            .map_err(|_| anyhow::anyhow!("JWKS lock poisoned"))?
            .verify_jwt(token);
        match first_attempt {
            Ok(claims) => Ok(claims),
            Err(err) if err.to_string().contains("unknown JWK kid") => {
                let can_refresh = {
                    let mut guard = self
                        .last_refresh
                        .lock()
                        .map_err(|_| anyhow::anyhow!("JWKS refresh lock poisoned"))?;
                    let allowed = guard
                        .map(|t| t.elapsed() >= self.min_refresh_interval)
                        .unwrap_or(true);
                    if allowed {
                        *guard = Some(std::time::Instant::now());
                    }
                    allowed
                };
                if !can_refresh {
                    bail!(
                        "unknown JWK kid rejected (JWKS refresh rate-limited; retry after {}s)",
                        self.min_refresh_interval.as_secs()
                    );
                }
                let updated = JwksVerifier::fetch_remote(
                    &self.jwks_url,
                    self.expected_issuer.clone(),
                    self.expected_audience.clone(),
                    &self.egress,
                )
                .await?;
                let res = updated.verify_jwt(token);
                if let Ok(mut w) = self.current.write() {
                    *w = updated;
                }
                res
            }
            Err(other) => Err(other),
        }
    }
}
