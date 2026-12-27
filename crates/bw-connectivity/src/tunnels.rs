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
use std::net::SocketAddr;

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

/// Tailscale LocalAPI `WhoIs` client binding peer Tailnet sockets to RBAC roles.
#[derive(Clone)]
pub struct TailscaleWhoIsClient {
    localapi_base: String,
    http: reqwest::Client,
}

impl TailscaleWhoIsClient {
    /// Creates a client pointing at a local Tailscale LocalAPI endpoint
    /// (e.g. `http://127.0.0.1:41112` or `tsnet` sidecar).
    pub fn new(localapi_base: impl Into<String>) -> Result<Self> {
        let base = localapi_base.into().trim().trim_end_matches('/').to_string();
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
            localapi_base: base,
            http,
        })
    }

    /// Queries `/localapi/v0/whois?addr=<peer_addr>` and maps Tailnet user/tags
    /// into an authoritative [`BoundTunnelIdentity`].
    pub async fn whois(&self, peer_addr: SocketAddr) -> Result<BoundTunnelIdentity> {
        let url = format!("{}/localapi/v0/whois?addr={peer_addr}", self.localapi_base);
        let resp = self
            .http
            .get(&url)
            .header("Sec-Tailscale", "localapi")
            .send()
            .await
            .context("Tailscale LocalAPI WhoIs request failed")?;
        ensure!(
            resp.status().is_success(),
            "Tailscale LocalAPI WhoIs returned HTTP {}",
            resp.status()
        );
        let body = resp
            .text()
            .await
            .context("read Tailscale WhoIs response")?;
        let parsed: TailscaleWhoIsResponse =
            serde_json::from_str(&body).context("parse Tailscale WhoIs JSON response")?;
        Ok(map_tailscale_identity(&parsed))
    }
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
        ensure!(!domain.is_empty(), "Cloudflare team domain must not be empty");
        let issuer = if domain.starts_with("https://") {
            domain.to_string()
        } else {
            format!("https://{domain}")
        };
        let jwks_url = format!("{issuer}/cdn-cgi/access/certs");
        let jwks = JwksVerifier::fetch_remote(&jwks_url, issuer, policy_aud, egress).await?;
        Ok(Self { jwks })
    }

    pub fn verify_assertion(&self, cf_jwt: &str) -> Result<(VerifiedOidcClaims, BoundTunnelIdentity)> {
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
