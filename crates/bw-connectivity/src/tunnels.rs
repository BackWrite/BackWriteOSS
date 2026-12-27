// SPDX-License-Identifier: Apache-2.0
//! Zero-trust tunnel & mesh identity connectors:
//! - Tailscale LocalAPI `WhoIs` identity-to-RBAC binding
//! - Cloudflare Tunnel + `Cf-Access-Jwt-Assertion` JWKS verification
//! - zrok / OpenZiti dark-port private share & `/mcp` OAuth share helpers
//! - Sovereign WireGuard (NetBird / Headscale) & Cloud Peering (AWS PrivateLink/SSM, GCP PSC/IAP, Azure Private Link)

use crate::egress::EgressGuard;
use crate::oidc::{JwksVerifier, VerifiedOidcClaims};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Authoritative identity resolved from a zero-trust mesh or tunnel layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundTunnelIdentity {
    pub provider: String,
    pub agent_id: String,
    pub role: String,
    pub email: Option<String>,
    pub magic_dns: Option<String>,
    pub tags: Vec<String>,
}

// ============================================================================
// 1. Tailscale LocalAPI WhoIs Connector
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TailscaleWhoIsResponse {
    node: TailscaleNode,
    user_profile: TailscaleUserProfile,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TailscaleNode {
    name: String,
    #[serde(default)]
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TailscaleUserProfile {
    login_name: String,
    #[serde(default)]
    #[allow(dead_code)]
    display_name: String,
}

/// Transport used by [`TailscaleWhoIsClient`] to reach `tailscaled` LocalAPI.
#[derive(Debug, Clone)]
pub enum TailscaleTransport {
    /// Loopback HTTP endpoint (e.g. `http://127.0.0.1:41112` or `tsnet` sidecar).
    LoopbackHttp(String),
    /// Unix domain socket (default `/var/run/tailscale/tailscaled.sock` on Linux/macOS).
    UnixSocket(PathBuf),
}

/// Returns `true` if `ip` belongs to Tailscale's CGNAT (`100.64.0.0/10`) or
/// Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`) address space.
pub fn is_tailscale_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 100 && (b & 0b1100_0000) == 64
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
        }
    }
}

/// Tailscale LocalAPI `WhoIs` client binding peer Tailnet sockets to RBAC roles
/// over either `/var/run/tailscale/tailscaled.sock` (Unix domain socket) or loopback HTTP.
#[derive(Debug, Clone)]
pub struct TailscaleWhoIsClient {
    transport: TailscaleTransport,
    http: reqwest::Client,
}

impl TailscaleWhoIsClient {
    /// Creates a client pointing at a local Tailscale LocalAPI HTTP endpoint
    /// (e.g. `http://127.0.0.1:41112` or `tsnet` sidecar).
    pub fn new(localapi_base: impl Into<String>) -> Result<Self> {
        let base = localapi_base
            .into()
            .trim()
            .trim_end_matches('/')
            .to_string();
        ensure!(
            base.starts_with("http://127.0.0.1")
                || base.starts_with("http://localhost")
                || base.starts_with("http://[::1]"),
            "Tailscale LocalAPI endpoint must be loopback-only"
        );
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .context("build Tailscale LocalAPI client")?;
        Ok(Self {
            transport: TailscaleTransport::LoopbackHttp(base),
            http,
        })
    }

    /// Creates a client talking directly to `tailscaled` over a Unix domain socket
    /// (typically `/var/run/tailscale/tailscaled.sock`).
    pub fn from_unix_socket(socket_path: impl AsRef<Path>) -> Result<Self> {
        let path = socket_path.as_ref().to_path_buf();
        ensure!(
            !path.as_os_str().is_empty(),
            "Tailscale Unix socket path must not be empty"
        );
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .context("build Tailscale LocalAPI client")?;
        Ok(Self {
            transport: TailscaleTransport::UnixSocket(path),
            http,
        })
    }

    /// Queries `/localapi/v0/whois?addr=<peer_addr>` over Unix socket or loopback HTTP
    /// and maps Tailnet user/tags into an authoritative [`BoundTunnelIdentity`].
    pub async fn whois(&self, peer_addr: SocketAddr) -> Result<BoundTunnelIdentity> {
        let body = match &self.transport {
            TailscaleTransport::LoopbackHttp(base) => {
                let url = format!("{base}/localapi/v0/whois?addr={peer_addr}");
                let resp = self
                    .http
                    .get(&url)
                    .header("Sec-Tailscale", "localapi")
                    .send()
                    .await
                    .context("Tailscale LocalAPI WhoIs HTTP request failed")?;
                ensure!(
                    resp.status().is_success(),
                    "Tailscale LocalAPI WhoIs returned HTTP {}",
                    resp.status()
                );
                resp.text()
                    .await
                    .context("read Tailscale WhoIs HTTP response")?
            }
            TailscaleTransport::UnixSocket(sock_path) => {
                whois_over_unix_socket(sock_path, peer_addr).await?
            }
        };
        let parsed: TailscaleWhoIsResponse =
            serde_json::from_str(&body).context("parse Tailscale WhoIs JSON response")?;
        Ok(map_tailscale_identity(&parsed))
    }
}

#[cfg(unix)]
async fn whois_over_unix_socket(sock_path: &Path, peer_addr: SocketAddr) -> Result<String> {
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::UnixStream::connect(sock_path),
    )
    .await
    .context("connect to Tailscale Unix socket timed out")?
    .with_context(|| format!("connect to Tailscale Unix socket '{}'", sock_path.display()))?;

    let req = format!(
        "GET /localapi/v0/whois?addr={peer_addr} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nSec-Tailscale: localapi\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .context("write HTTP request to Tailscale Unix socket")?;

    let mut raw = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(3),
        stream.read_to_end(&mut raw),
    )
    .await
    .context("read Tailscale Unix socket response timed out")?
    .context("read Tailscale Unix socket response")?;

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP response from Tailscale Unix socket"))?;
    let headers = String::from_utf8_lossy(&raw[..split]);
    let status_line = headers.lines().next().unwrap_or("");
    ensure!(
        status_line.contains(" 200 "),
        "Tailscale LocalAPI Unix socket returned non-200 status: {status_line}"
    );
    let body_bytes = &raw[split + 4..];
    // Handle chunked transfer encoding if `tailscaled` responds chunked over HTTP/1.1
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        return decode_http_chunked(body_bytes);
    }
    String::from_utf8(body_bytes.to_vec()).context("Tailscale WhoIs body is not UTF-8")
}

#[cfg(not(unix))]
async fn whois_over_unix_socket(_sock_path: &Path, _peer_addr: SocketAddr) -> Result<String> {
    anyhow::bail!("Tailscale Unix domain socket transport is only supported on Unix platforms; use loopback HTTP on Windows")
}

#[cfg(unix)]
fn decode_http_chunked(raw: &[u8]) -> Result<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_str = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .context("invalid chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16).context("parse hex chunk size")?;
        pos += rel_crlf + 2;
        if size == 0 {
            break;
        }
        ensure!(pos + size <= raw.len(), "truncated HTTP chunked body");
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2; // skip trailing \r\n
    }
    String::from_utf8(out).context("decoded chunked body is not UTF-8")
}

fn map_tailscale_identity(resp: &TailscaleWhoIsResponse) -> BoundTunnelIdentity {
    let tags = resp.node.tags.clone();
    let role = if tags.iter().any(|t| t == "tag:backwrite-admin") {
        "admin"
    } else if tags.iter().any(|t| t == "tag:backwrite-ops") {
        "ops_responder"
    } else if tags.iter().any(|t| t == "tag:backwrite-dev") {
        "branch_dev"
    } else {
        // Default least-privilege role for tagged or personal Tailnet peers.
        "read_only_analyst"
    };
    let agent_id = if !resp.user_profile.login_name.trim().is_empty() {
        format!("ts:{}", resp.user_profile.login_name.trim())
    } else {
        format!("ts:{}", resp.node.name.trim_end_matches('.'))
    };
    BoundTunnelIdentity {
        provider: "tailscale-whois".to_string(),
        agent_id,
        role: role.to_string(),
        email: Some(resp.user_profile.login_name.clone()).filter(|s| s.contains('@')),
        magic_dns: Some(resp.node.name.trim_end_matches('.').to_string()),
        tags,
    }
}

// ============================================================================
// 2. Cloudflare Tunnel + Access (`Cf-Access-Jwt-Assertion`) Connector
// ============================================================================

/// Verifies Cloudflare Access `Cf-Access-Jwt-Assertion` headers against a team's JWKS.
#[derive(Debug, Clone)]
pub struct CloudflareAccessVerifier {
    jwks: JwksVerifier,
}

impl CloudflareAccessVerifier {
    pub fn new(jwks: JwksVerifier) -> Self {
        Self { jwks }
    }

    /// Fetches `https://<team_domain>/cdn-cgi/access/certs` through `EgressGuard`.
    pub async fn from_team_domain(
        team_domain: &str,
        policy_aud: impl Into<String>,
        egress: &EgressGuard,
    ) -> Result<Self> {
        let domain = team_domain.trim().trim_end_matches('/');
        ensure!(
            !domain.is_empty(),
            "Cloudflare team domain must not be empty"
        );
        let issuer = if domain.starts_with("https://") {
            domain.to_string()
        } else {
            format!("https://{domain}")
        };
        let jwks_url = format!("{issuer}/cdn-cgi/access/certs");
        let jwks = JwksVerifier::fetch_remote(&jwks_url, issuer, policy_aud, egress).await?;
        Ok(Self { jwks })
    }

    pub fn verify_assertion(
        &self,
        cf_jwt: &str,
    ) -> Result<(VerifiedOidcClaims, BoundTunnelIdentity)> {
        let claims = self.jwks.verify_jwt(cf_jwt)?;
        let role = claims
            .role
            .clone()
            .unwrap_or_else(|| "read_only_analyst".to_string());
        let id = BoundTunnelIdentity {
            provider: "cloudflare-access".to_string(),
            agent_id: format!(
                "cf:{}",
                claims.email.as_deref().unwrap_or(claims.sub.as_str())
            ),
            role,
            email: claims.email.clone(),
            magic_dns: None,
            tags: claims.groups.clone(),
        };
        Ok((claims, id))
    }
}

/// Renders an outbound-only `cloudflared` ingress config routing TCP/MCP traffic to
/// loopback Backwrite without opening any public inbound ports.
pub fn render_cloudflared_ingress_yaml(
    tunnel_id: &str,
    hostname: &str,
    local_service_url: &str,
) -> String {
    format!(
        "tunnel: {tunnel_id}\ningress:\n  - hostname: {hostname}\n    service: {local_service_url}\n    originRequest:\n      noTLSVerify: false\n  - service: http_status:404\n"
    )
}

// ============================================================================
// 3. zrok / OpenZiti & Sovereign / Cloud Peering Helpers
// ============================================================================

/// zrok / OpenZiti dark-port private share descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZrokShareSpec {
    pub unique_name: String,
    pub backend_mode: String,
    pub target_loopback: String,
    pub oauth_provider: Option<String>,
}

impl ZrokShareSpec {
    /// Returns the exact CLI arguments for `zrok share private` (or OAuth-gated public share for `/mcp`).
    pub fn share_args(&self) -> Vec<String> {
        if let Some(provider) = &self.oauth_provider {
            vec![
                "share".into(),
                "public".into(),
                "--backend-mode".into(),
                self.backend_mode.clone(),
                "--oauth-provider".into(),
                provider.clone(),
                self.target_loopback.clone(),
            ]
        } else {
            vec![
                "share".into(),
                "private".into(),
                "--backend-mode".into(),
                self.backend_mode.clone(),
                self.target_loopback.clone(),
            ]
        }
    }

    /// Returns the client-side `zrok access private` arguments binding a local dark-port.
    pub fn access_args(&self, share_token: &str, local_bind: &str) -> Vec<String> {
        vec![
            "access".into(),
            "private".into(),
            "--bind".into(),
            local_bind.to_string(),
            share_token.to_string(),
        ]
    }
}

/// Sovereign WireGuard (NetBird / Headscale) and Cloud Private Peering descriptor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "kebab-case")]
pub enum CloudPeeringAdapter {
    AwsPrivateLink {
        vpc_endpoint_service: String,
        region: String,
        ssm_target_instance: Option<String>,
    },
    GcpPsc {
        service_attachment: String,
        project: String,
        iap_tunnel_instance: Option<String>,
    },
    AzurePrivateLink {
        private_link_service_id: String,
        resource_group: String,
    },
    HeadscaleMesh {
        control_url: String,
        namespace: String,
        acl_tag: String,
    },
    NetBirdMesh {
        management_url: String,
        peer_group: String,
    },
}

impl CloudPeeringAdapter {
    /// Returns the human-auditable command or endpoint URI used to establish the private peering leg.
    pub fn dial_hint(&self) -> String {
        match self {
            Self::AwsPrivateLink {
                vpc_endpoint_service,
                region,
                ssm_target_instance,
            } => {
                if let Some(inst) = ssm_target_instance {
                    format!(
                        "aws ssm start-session --region {region} --target {inst} --document-name AWS-StartPortForwardingSession"
                    )
                } else {
                    format!("vpce://{vpc_endpoint_service}.{region}.vpce.amazonaws.com")
                }
            }
            Self::GcpPsc {
                service_attachment,
                project,
                iap_tunnel_instance,
            } => {
                if let Some(inst) = iap_tunnel_instance {
                    format!("gcloud compute start-iap-tunnel {inst} 5432 --project={project}")
                } else {
                    format!("psc://{project}/{service_attachment}")
                }
            }
            Self::AzurePrivateLink {
                private_link_service_id,
                resource_group,
            } => format!("az-privatelink://{resource_group}/{private_link_service_id}"),
            Self::HeadscaleMesh {
                control_url,
                namespace,
                acl_tag,
            } => format!("tailscale up --login-server={control_url} --advertise-tags={acl_tag} # ns={namespace}"),
            Self::NetBirdMesh {
                management_url,
                peer_group,
            } => format!("netbird up --management-url={management_url} # group={peer_group}"),
        }
    }
}

/// Parses a `zrok` share token from `zrok share private` / `zrok share public` stdout/stderr lines.
/// Recognizes:
/// - `access your zrok share: zrok access private <token>`
/// - JSON output `{"token":"<token>"}` or `{"share_token":"<token>"}`
/// - `share token: <token>` / `token=<token>`
pub fn parse_zrok_share_token(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            for key in ["share_token", "token", "shrToken"] {
                if let Some(tok) = v
                    .get(key)
                    .and_then(|x| x.as_str())
                    .filter(|s| is_valid_zrok_token(s))
                {
                    return Some(tok.to_string());
                }
            }
        }
    }
    if let Some(idx) = trimmed.find("zrok access private ") {
        let rest = &trimmed[idx + "zrok access private ".len()..];
        let tok = rest
            .split_whitespace()
            .next()
            .map(|s| s.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
            .unwrap_or("");
        if is_valid_zrok_token(tok) {
            return Some(tok.to_string());
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    for prefix in ["share token:", "share_token=", "token="] {
        if let Some(idx) = lower.find(prefix) {
            let rest = &trimmed[idx + prefix.len()..];
            let tok = rest
                .split_whitespace()
                .next()
                .map(|s| s.trim_matches(|c: char| !c.is_ascii_alphanumeric()))
                .unwrap_or("");
            if is_valid_zrok_token(tok) {
                return Some(tok.to_string());
            }
        }
    }
    None
}

fn is_valid_zrok_token(tok: &str) -> bool {
    (8..=64).contains(&tok.len()) && tok.bytes().all(|b| b.is_ascii_alphanumeric())
}

// ============================================================================
// 4. NetBird & Headscale Peer-Identity Webhook Sync
// ============================================================================

/// Peer entry pushed by a NetBird management webhook or API sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetBirdPeer {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub connected: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub user_email: Option<String>,
}

/// NetBird peer-identity webhook payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetBirdWebhookPayload {
    #[serde(default = "default_mesh_version")]
    pub policy_version: u64,
    pub peers: Vec<NetBirdPeer>,
}

/// Node entry pushed by a Headscale control-plane webhook or API sync.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadscaleNode {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub forced_tags: Vec<String>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
}

/// Headscale peer-identity webhook payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadscaleWebhookPayload {
    #[serde(default = "default_mesh_version")]
    pub policy_version: u64,
    pub nodes: Vec<HeadscaleNode>,
}

fn default_mesh_version() -> u64 {
    1
}

/// Unified NetBird / Headscale mesh peer webhook envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "kebab-case")]
pub enum MeshPeerWebhook {
    Netbird(NetBirdWebhookPayload),
    Headscale(HeadscaleWebhookPayload),
}

/// Deterministic ACL sync action derived from a NetBird or Headscale peer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MeshPeerAclDelta {
    pub provider: String,
    pub agent_id: String,
    pub policy_version: u64,
    pub active: bool,
    pub role: String,
    pub allowed_schemas: Vec<String>,
    pub blocked_tables: Vec<String>,
    pub tags: Vec<String>,
}

/// Constant-time HMAC-SHA256 verification for NetBird / Headscale webhook payloads.
/// Accepts hex digest with optional `sha256=` prefix.
pub fn verify_mesh_webhook_hmac(secret: &str, raw_body: &[u8], signature_header: &str) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use subtle::ConstantTimeEq;

    if secret.trim().is_empty() || signature_header.trim().is_empty() {
        return false;
    }
    let hex_sig = signature_header
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(signature_header.trim());
    let Ok(provided) = decode_hex(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(raw_body);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(provided.as_slice()).into()
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    ensure!(s.len() & 1 == 0, "odd hex length");
    let mut out = Vec::with_capacity(s.len() / 2);
    for chunk in s.as_bytes().chunks(2) {
        let hi = std::str::from_utf8(chunk).context("utf8")?;
        out.push(u8::from_str_radix(hi, 16).context("hex")?);
    }
    Ok(out)
}

/// Translates a NetBird or Headscale peer webhook into deterministic `AgentAclPolicy` deltas.
/// Offline/disconnected peers emit `active: false` so the gateway revokes their active sessions
/// and removes their policy immediately.
pub fn translate_mesh_webhook(payload: &MeshPeerWebhook) -> Vec<MeshPeerAclDelta> {
    match payload {
        MeshPeerWebhook::Netbird(nb) => nb
            .peers
            .iter()
            .map(|p| {
                let (role, allowed_schemas, blocked_tables) = map_mesh_tags_to_acl(&p.groups);
                let principal = p
                    .user_email
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(p.name.as_str());
                MeshPeerAclDelta {
                    provider: "netbird".to_string(),
                    agent_id: format!("nb:{}", principal.trim()),
                    policy_version: nb.policy_version.max(1),
                    active: p.connected,
                    role,
                    allowed_schemas,
                    blocked_tables,
                    tags: p.groups.clone(),
                }
            })
            .collect(),
        MeshPeerWebhook::Headscale(hs) => hs
            .nodes
            .iter()
            .map(|n| {
                let (role, allowed_schemas, blocked_tables) = map_mesh_tags_to_acl(&n.forced_tags);
                let principal = if !n.user.trim().is_empty() {
                    format!("{}@{}", n.name.trim(), n.user.trim())
                } else {
                    n.name.trim().to_string()
                };
                MeshPeerAclDelta {
                    provider: "headscale".to_string(),
                    agent_id: format!("hs:{principal}"),
                    policy_version: hs.policy_version.max(1),
                    active: n.online,
                    role,
                    allowed_schemas,
                    blocked_tables,
                    tags: n.forced_tags.clone(),
                }
            })
            .collect(),
    }
}

fn map_mesh_tags_to_acl(tags: &[String]) -> (String, Vec<String>, Vec<String>) {
    let lower: Vec<String> = tags.iter().map(|t| t.to_ascii_lowercase()).collect();
    let role = if lower.iter().any(|t| t.contains("backwrite-admin")) {
        "admin"
    } else if lower.iter().any(|t| t.contains("backwrite-ops")) {
        "ops_responder"
    } else if lower.iter().any(|t| t.contains("backwrite-dev")) {
        "branch_dev"
    } else {
        "read_only_analyst"
    };

    let mut allowed_schemas = Vec::new();
    let mut blocked_tables = vec!["auth.*".to_string(), "secrets.*".to_string()];
    for t in &lower {
        if let Some(schema) = t
            .strip_prefix("schema:")
            .or_else(|| t.strip_prefix("tag:schema-"))
        {
            if !schema.is_empty() {
                allowed_schemas.push(schema.to_string());
            }
        }
        if let Some(tbl) = t
            .strip_prefix("deny-table:")
            .or_else(|| t.strip_prefix("tag:deny-"))
        {
            if !tbl.is_empty() {
                blocked_tables.push(tbl.to_string());
            }
        }
    }
    (role.to_string(), allowed_schemas, blocked_tables)
}
