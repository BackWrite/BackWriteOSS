// SPDX-License-Identifier: Apache-2.0
//! Zero-exposure credential vaulting (`OpenBao`/`Vault`, `AWS Secrets Manager`,
//! `GCP Secret Manager`, `Env`/`File`) and server-side SCRAM-SHA-256 (`RFC 7677`)
//! authentication termination for upstream credential substitution.

use crate::egress::EgressGuard;
use anyhow::{bail, ensure, Context, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Vaulted upstream database credentials (password is zeroized on drop and never logged).
#[derive(Clone)]
pub struct ResolvedCredentials {
    pub username: String,
    pub password: Zeroizing<String>,
    pub lease_id: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

impl std::fmt::Debug for ResolvedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedCredentials")
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .field("lease_id", &self.lease_id)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl ResolvedCredentials {
    pub fn is_fresh(&self) -> bool {
        match self.expires_at {
            Some(exp) => Utc::now() + Duration::seconds(30) < exp,
            None => true,
        }
    }
}

/// Pluggable async secret resolver backend.
pub trait SecretResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedCredentials>> + Send + 'a>>;
}

/// OpenBao / HashiCorp Vault HTTP API client supporting both dynamic DB roles
/// (`openbao://database/creds/<role>`) and KV v2 secrets (`openbao://secret/data/<path>`).
#[derive(Clone)]
pub struct OpenBaoSecretResolver {
    base_url: String,
    token: Zeroizing<String>,
    namespace: Option<String>,
    egress: EgressGuard,
}

impl OpenBaoSecretResolver {
    pub fn new(
        base_url: impl Into<String>,
        token: impl Into<String>,
        namespace: Option<String>,
        egress: EgressGuard,
    ) -> Result<Self> {
        let base_url = base_url.into().trim().trim_end_matches('/').to_string();
        ensure!(!base_url.is_empty(), "OpenBao base_url must not be empty");
        let token = Zeroizing::new(token.into());
        ensure!(!token.trim().is_empty(), "OpenBao token must not be empty");
        Ok(Self {
            base_url,
            token,
            namespace,
            egress,
        })
    }
}

#[derive(Deserialize)]
struct VaultApiResponse {
    lease_id: Option<String>,
    lease_duration: Option<i64>,
    data: serde_json::Value,
}

impl SecretResolver for OpenBaoSecretResolver {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedCredentials>> + Send + 'a>> {
        Box::pin(async move {
            let path = secret_ref
                .strip_prefix("openbao://")
                .or_else(|| secret_ref.strip_prefix("vault://"))
                .unwrap_or(secret_ref)
                .trim_start_matches('/');
            ensure!(!path.is_empty(), "OpenBao secret path must not be empty");
            let url = format!("{}/v1/{path}", self.base_url);
            let (_, http) = self
                .egress
                .pinned_http_client(&url, std::time::Duration::from_secs(10))
                .await?;

            let mut req = http.get(&url).header("X-Vault-Token", self.token.as_str());
            if let Some(ns) = &self.namespace {
                req = req.header("X-Vault-Namespace", ns.as_str());
            }
            let resp = req.send().await.context("OpenBao HTTP request failed")?;
            let status = resp.status();
            let body = resp.text().await.context("read OpenBao response")?;
            ensure!(
                status.is_success(),
                "OpenBao returned HTTP {status} for path '{path}'"
            );
            let parsed: VaultApiResponse =
                serde_json::from_str(&body).context("parse OpenBao JSON response")?;
            // Support both dynamic DB leases (`data.username`/`data.password`) and KV v2 (`data.data.*`).
            let obj = parsed
                .data
                .get("data")
                .filter(|v| v.is_object())
                .unwrap_or(&parsed.data);
            let username = obj
                .get("username")
                .or_else(|| obj.get("user"))
                .and_then(|v| v.as_str())
                .unwrap_or("backwrite")
                .to_string();
            let password = obj
                .get("password")
                .or_else(|| obj.get("secret"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    anyhow::anyhow!("OpenBao secret '{path}' missing 'password' or 'secret' field")
                })?;
            let expires_at = parsed
                .lease_duration
                .filter(|&d| d > 0)
                .map(|d| Utc::now() + Duration::seconds(d));
            Ok(ResolvedCredentials {
                username,
                password: Zeroizing::new(password.to_string()),
                lease_id: parsed.lease_id.filter(|s| !s.is_empty()),
                expires_at,
            })
        })
    }
}

/// AWS Secrets Manager SigV4 client (`aws-sm://<secret_id>`).
#[derive(Clone)]
pub struct AwsSecretsManagerResolver {
    region: String,
    endpoint_override: Option<String>,
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Option<Zeroizing<String>>,
    egress: EgressGuard,
}

impl AwsSecretsManagerResolver {
    pub fn new(
        region: impl Into<String>,
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: Option<String>,
        endpoint_override: Option<String>,
        egress: EgressGuard,
    ) -> Result<Self> {
        Ok(Self {
            region: region.into(),
            endpoint_override,
            access_key_id: access_key_id.into(),
            secret_access_key: Zeroizing::new(secret_access_key.into()),
            session_token: session_token.map(Zeroizing::new),
            egress,
        })
    }
}

impl SecretResolver for AwsSecretsManagerResolver {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedCredentials>> + Send + 'a>> {
        Box::pin(async move {
            let secret_id = secret_ref.strip_prefix("aws-sm://").unwrap_or(secret_ref);
            ensure!(!secret_id.is_empty(), "AWS secret_id must not be empty");
            let url = self
                .endpoint_override
                .clone()
                .unwrap_or_else(|| format!("https://secretsmanager.{}.amazonaws.com/", self.region));
            let (parsed_url, http) = self
                .egress
                .pinned_http_client(&url, std::time::Duration::from_secs(10))
                .await?;
            let host = parsed_url
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("AWS endpoint missing host"))?;
            let body = serde_json::json!({ "SecretId": secret_id }).to_string();
            let now = Utc::now();
            let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
            let date_stamp = now.format("%Y%m%d").to_string();
            let payload_hash = hex_sha256(body.as_bytes());
            let canonical_headers = format!(
                "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-target:secretsmanager.GetSecretValue\n"
            );
            let signed_headers = "content-type;host;x-amz-date;x-amz-target";
            let canonical_req =
                format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
            let scope = format!("{date_stamp}/{}/secretsmanager/aws4_request", self.region);
            let string_to_sign = format!(
                "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
                hex_sha256(canonical_req.as_bytes())
            );
            let sig = aws_sigv4_sign(
                self.secret_access_key.as_bytes(),
                &date_stamp,
                &self.region,
                "secretsmanager",
                string_to_sign.as_bytes(),
            )?;
            let auth_header = format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
                self.access_key_id
            );

            let mut req = http
                .post(&url)
                .header("content-type", "application/x-amz-json-1.1")
                .header("x-amz-date", &amz_date)
                .header("x-amz-target", "secretsmanager.GetSecretValue")
                .header("authorization", auth_header)
                .body(body);
            if let Some(tok) = &self.session_token {
                req = req.header("x-amz-security-token", tok.as_str());
            }
            let resp = req.send().await.context("AWS Secrets Manager request failed")?;
            let status = resp.status();
            let text = resp.text().await.context("read AWS SM response")?;
            ensure!(status.is_success(), "AWS Secrets Manager HTTP {status}");
            let val: serde_json::Value =
                serde_json::from_str(&text).context("parse AWS SM JSON")?;
            let secret_str = val
                .get("SecretString")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("AWS secret '{secret_id}' missing SecretString"))?;
            parse_secret_json_or_raw(secret_str)
        })
    }
}

/// GCP Secret Manager client (`gcp-sm://projects/<p>/secrets/<s>/versions/<v>`).
#[derive(Clone)]
pub struct GcpSecretManagerResolver {
    base_url: String,
    bearer_token: Zeroizing<String>,
    egress: EgressGuard,
}

impl GcpSecretManagerResolver {
    pub fn new(
        bearer_token: impl Into<String>,
        base_url_override: Option<String>,
        egress: EgressGuard,
    ) -> Result<Self> {
        Ok(Self {
            base_url: base_url_override
                .unwrap_or_else(|| "https://secretmanager.googleapis.com".to_string())
                .trim_end_matches('/')
                .to_string(),
            bearer_token: Zeroizing::new(bearer_token.into()),
            egress,
        })
    }
}

impl SecretResolver for GcpSecretManagerResolver {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedCredentials>> + Send + 'a>> {
        Box::pin(async move {
            let resource = secret_ref
                .strip_prefix("gcp-sm://")
                .unwrap_or(secret_ref)
                .trim_start_matches('/');
            ensure!(!resource.is_empty(), "GCP secret resource must not be empty");
            let url = format!("{}/v1/{resource}:access", self.base_url);
            let (_, http) = self
                .egress
                .pinned_http_client(&url, std::time::Duration::from_secs(10))
                .await?;
            let resp = http
                .get(&url)
                .bearer_auth(self.bearer_token.as_str())
                .send()
                .await
                .context("GCP Secret Manager request failed")?;
            let status = resp.status();
            let text = resp.text().await.context("read GCP SM response")?;
            ensure!(status.is_success(), "GCP Secret Manager HTTP {status}");
            let val: serde_json::Value =
                serde_json::from_str(&text).context("parse GCP SM JSON")?;
            let b64 = val
                .pointer("/payload/data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("GCP secret '{resource}' missing payload.data"))?;
            let raw = B64.decode(b64).context("decode GCP secret base64")?;
            let secret_str = String::from_utf8(raw).context("GCP secret payload is not UTF-8")?;
            parse_secret_json_or_raw(&secret_str)
        })
    }
}

/// Environment/file secret resolver (`env://VAR` or `file:///path`) for zero-external-infra local dev.
#[derive(Debug, Default, Clone)]
pub struct EnvFileSecretResolver;

impl SecretResolver for EnvFileSecretResolver {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedCredentials>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(var) = secret_ref.strip_prefix("env://") {
                let val = std::env::var(var)
                    .with_context(|| format!("environment secret '{var}' is not set"))?;
                return parse_secret_json_or_raw(&val);
            }
            if let Some(path) = secret_ref.strip_prefix("file://") {
                let raw = std::fs::read_to_string(path)
                    .with_context(|| format!("failed to read secret file '{path}'"))?;
                return parse_secret_json_or_raw(raw.trim());
            }
            bail!("EnvFileSecretResolver only supports env:// and file:// schemes")
        })
    }
}

/// Multi-backend secret router with lease-aware in-memory caching.
#[derive(Default)]
pub struct ChainedSecretResolver {
    openbao: Option<Arc<OpenBaoSecretResolver>>,
    aws: Option<Arc<AwsSecretsManagerResolver>>,
    gcp: Option<Arc<GcpSecretManagerResolver>>,
    env_file: EnvFileSecretResolver,
    cache: RwLock<HashMap<String, ResolvedCredentials>>,
}

impl ChainedSecretResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_openbao(mut self, resolver: Arc<OpenBaoSecretResolver>) -> Self {
        self.openbao = Some(resolver);
        self
    }

    pub fn with_aws(mut self, resolver: Arc<AwsSecretsManagerResolver>) -> Self {
        self.aws = Some(resolver);
        self
    }

    pub fn with_gcp(mut self, resolver: Arc<GcpSecretManagerResolver>) -> Self {
        self.gcp = Some(resolver);
        self
    }
}

impl SecretResolver for ChainedSecretResolver {
    fn resolve<'a>(
        &'a self,
        secret_ref: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ResolvedCredentials>> + Send + 'a>> {
        Box::pin(async move {
            if let Ok(cache) = self.cache.read() {
                if let Some(hit) = cache.get(secret_ref) {
                    if hit.is_fresh() {
                        return Ok(hit.clone());
                    }
                }
            }
            let creds = if secret_ref.starts_with("openbao://") || secret_ref.starts_with("vault://")
            {
                let backend = self
                    .openbao
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("OpenBao/Vault backend is not configured"))?;
                backend.resolve(secret_ref).await?
            } else if secret_ref.starts_with("aws-sm://") {
                let backend = self
                    .aws
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("AWS Secrets Manager backend is not configured"))?;
                backend.resolve(secret_ref).await?
            } else if secret_ref.starts_with("gcp-sm://") {
                let backend = self
                    .gcp
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("GCP Secret Manager backend is not configured"))?;
                backend.resolve(secret_ref).await?
            } else if secret_ref.starts_with("env://") || secret_ref.starts_with("file://") {
                self.env_file.resolve(secret_ref).await?
            } else {
                bail!("unsupported secret reference scheme in '{secret_ref}'");
            };

            if let Ok(mut cache) = self.cache.write() {
                cache.insert(secret_ref.to_string(), creds.clone());
            }
            Ok(creds)
        })
    }
}

fn parse_secret_json_or_raw(raw: &str) -> Result<ResolvedCredentials> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        if let Some(obj) = val.as_object() {
            let username = obj
                .get("username")
                .or_else(|| obj.get("user"))
                .and_then(|v| v.as_str())
                .unwrap_or("backwrite")
                .to_string();
            let password = obj
                .get("password")
                .or_else(|| obj.get("secret"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("JSON secret missing 'password' field"))?;
            return Ok(ResolvedCredentials {
                username,
                password: Zeroizing::new(password.to_string()),
                lease_id: None,
                expires_at: None,
            });
        }
    }
    Ok(ResolvedCredentials {
        username: "backwrite".to_string(),
        password: Zeroizing::new(raw.to_string()),
        lease_id: None,
        expires_at: None,
    })
}

fn hex_sha256(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let out = h.finalize();
    let mut s = String::with_capacity(64);
    for b in out {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = HmacSha256::new_from_slice(key).context("invalid HMAC key")?;
    mac.update(data);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn aws_sigv4_sign(
    secret_key: &[u8],
    date_stamp: &str,
    region: &str,
    service: &str,
    string_to_sign: &[u8],
) -> Result<String> {
    let mut k_secret = Zeroizing::new(Vec::with_capacity(4 + secret_key.len()));
    k_secret.extend_from_slice(b"AWS4");
    k_secret.extend_from_slice(secret_key);
    let k_date = Zeroizing::new(hmac_sha256(&k_secret, date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(&*k_date, region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(&*k_region, service.as_bytes())?);
    let k_signing = Zeroizing::new(hmac_sha256(&*k_service, b"aws4_request")?);
    let sig = hmac_sha256(&*k_signing, string_to_sign)?;
    let mut hex = String::with_capacity(64);
    for b in sig {
        hex.push_str(&format!("{b:02x}"));
    }
    Ok(hex)
}

// ============================================================================
// Server-Side SCRAM-SHA-256 (RFC 7677) Termination for Client -> Backwrite Auth
// ============================================================================

/// Server-side SCRAM-SHA-256 state machine allowing Backwrite to authenticate
/// PostgreSQL clients against ephemeral `bw_tok_*` tokens without ever exposing
/// upstream database passwords.
#[derive(Clone)]
pub struct ScramChallengeState {
    pub gs2_header: String,
    pub client_first_bare: String,
    pub server_first_message: String,
    pub combined_nonce: String,
    pub salt: Zeroizing<Vec<u8>>,
    pub iterations: u32,
}

impl std::fmt::Debug for ScramChallengeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramChallengeState")
            .field("gs2_header", &self.gs2_header)
            .field("combined_nonce", &self.combined_nonce)
            .field("salt", &"<redacted>")
            .field("iterations", &self.iterations)
            .finish()
    }
}

/// PBKDF2-HMAC-SHA256 (`Hi(str, salt, i)` from RFC 5802).
pub fn scram_hi(password: &[u8], salt: &[u8], iterations: u32) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(iterations >= 4096, "SCRAM iterations must be >= 4096");
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = Zeroizing::new(hmac_sha256(password, &salt_block)?);
    let mut result = Zeroizing::new(*u);
    for _ in 1..iterations {
        *u = hmac_sha256(password, &*u)?;
        for (r, b) in result.iter_mut().zip(u.iter()) {
            *r ^= *b;
        }
    }
    Ok(result)
}

/// Step 1 (Server): parses PostgreSQL `client-first-message` (`n,,n=<user>,r=<c_nonce>` or `y,,...`)
/// and produces `server-first-message` (`r=<c_nonce><s_nonce>,s=<b64_salt>,i=4096`).
pub fn scram_server_first(
    client_first_message: &str,
    iterations: u32,
) -> Result<(String, ScramChallengeState)> {
    let (gs2_header, bare) = if let Some(b) = client_first_message.strip_prefix("n,,") {
        ("n,,", b)
    } else if let Some(b) = client_first_message.strip_prefix("y,,") {
        ("y,,", b)
    } else if client_first_message.starts_with("p=") {
        bail!("SASL error: channel-binding-not-supported (use SCRAM-SHA-256 without -PLUS)");
    } else {
        bail!("SASL error: invalid SCRAM client-first-message GS2 header");
    };

    let mut client_nonce = None;
    for part in bare.split(',') {
        if let Some(r) = part.strip_prefix("r=") {
            client_nonce = Some(r);
        }
    }
    let client_nonce =
        client_nonce.ok_or_else(|| anyhow::anyhow!("SCRAM client-first-message missing nonce"))?;
    ensure!(client_nonce.len() >= 8, "SCRAM client nonce too short");

    let mut server_nonce_raw = [0u8; 18];
    let mut salt = Zeroizing::new(vec![0u8; 16]);
    rand::thread_rng().fill_bytes(&mut server_nonce_raw);
    rand::thread_rng().fill_bytes(&mut salt);

    let combined_nonce = format!("{client_nonce}{}", B64.encode(server_nonce_raw));
    let server_first_message = format!(
        "r={combined_nonce},s={},i={}",
        B64.encode(&*salt),
        iterations.max(4096)
    );
    let state = ScramChallengeState {
        gs2_header: gs2_header.to_string(),
        client_first_bare: bare.to_string(),
        server_first_message: server_first_message.clone(),
        combined_nonce,
        salt,
        iterations: iterations.max(4096),
    };
    Ok((server_first_message, state))
}

/// Step 2 (Server): verifies `client-final-message` (`c=biws,r=<nonce>,p=<b64_proof>`)
/// in constant time against `expected_secret` (e.g., ephemeral `bw_tok_*`), validates
/// channel-binding consistency (`n,,` -> `c=biws`, `y,,` -> `c=eSws`), and returns
/// `server-final-message` (`v=<b64_server_sig>`).
pub fn scram_server_verify_final(
    state: &ScramChallengeState,
    client_final_message: &str,
    expected_secret: &str,
) -> Result<String> {
    let (without_proof, proof_b64) = client_final_message
        .rsplit_once(",p=")
        .ok_or_else(|| anyhow::anyhow!("SASL error: SCRAM client-final-message missing proof"))?;

    let expected_cb = B64.encode(state.gs2_header.as_bytes());
    let mut received_cb = None;
    let mut received_nonce = None;
    for part in without_proof.split(',') {
        if let Some(c) = part.strip_prefix("c=") {
            received_cb = Some(c);
        } else if let Some(r) = part.strip_prefix("r=") {
            received_nonce = Some(r);
        }
    }
    ensure!(
        received_cb == Some(expected_cb.as_str()),
        "SASL error: SCRAM channel-binding header mismatch"
    );
    ensure!(
        received_nonce == Some(state.combined_nonce.as_str()),
        "SASL error: SCRAM nonce mismatch"
    );

    let client_proof = Zeroizing::new(
        B64.decode(proof_b64.trim())
            .context("invalid base64 in SCRAM client proof")?,
    );
    ensure!(client_proof.len() == 32, "invalid SCRAM-SHA-256 proof length");

    let salted_password = scram_hi(expected_secret.as_bytes(), &state.salt, state.iterations)?;
    let client_key = Zeroizing::new(hmac_sha256(&*salted_password, b"Client Key")?);
    let stored_key_digest = Sha256::digest(*client_key);
    let auth_message = format!(
        "{},{},{}",
        state.client_first_bare, state.server_first_message, without_proof
    );
    let client_signature = Zeroizing::new(hmac_sha256(&stored_key_digest, auth_message.as_bytes())?);

    let mut expected_proof = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        expected_proof[i] = client_key[i] ^ client_signature[i];
    }
    ensure!(
        bool::from(expected_proof.ct_eq(client_proof.as_slice())),
        "SASL error: SCRAM-SHA-256 client proof verification failed"
    );

    let server_key = Zeroizing::new(hmac_sha256(&*salted_password, b"Server Key")?);
    let server_sig = hmac_sha256(&*server_key, auth_message.as_bytes())?;
    Ok(format!("v={}", B64.encode(server_sig)))
}
