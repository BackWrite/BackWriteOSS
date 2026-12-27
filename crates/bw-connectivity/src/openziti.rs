// SPDX-License-Identifier: Apache-2.0
//! Native pure-Rust OpenZiti dark-port SDK listener (no external `zrok` binary).
//!
//! Implements the OpenZiti Edge Controller + Edge Router zero-trust dark-port flow:
//! 1. Loads a standard enrolled OpenZiti identity JSON (`ztAPI`, `id.cert`, `id.key`, `id.ca`).
//! 2. Authenticates via mutual TLS (`POST /edge/client/v1/authenticate?method=cert`) against
//!    the Edge Controller to obtain an ephemeral `zt-session` API token.
//! 3. Resolves the target OpenZiti service (`GET /edge/client/v1/services`) and creates a
//!    `Bind` session (`POST /edge/client/v1/sessions`) returning authorized Edge Router URLs.
//! 4. Opens an outbound-only mTLS connection to an authorized Edge Router (zero open inbound
//!    ports on the host) and relays accepted dark-port streams to Backwrite's loopback gateway.

use crate::egress::EgressGuard;
use anyhow::{anyhow, bail, ensure, Context, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;
use zeroize::Zeroizing;

/// Standard OpenZiti enrolled identity JSON structure (compatible with `ziti edge enroll`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenZitiIdentity {
    /// Edge Controller base URL (e.g. `https://ctrl.ziti.example.com:1280`).
    #[serde(rename = "ztAPI")]
    pub zt_api: String,
    /// Embedded mTLS certificate, private key, and CA bundle (`pem:` prefix or raw PEM).
    pub id: OpenZitiKeyMaterial,
}

/// Embedded PEM key material from an enrolled OpenZiti identity file.
#[derive(Clone, Serialize, Deserialize)]
pub struct OpenZitiKeyMaterial {
    pub cert: String,
    pub key: String,
    pub ca: String,
}

impl std::fmt::Debug for OpenZitiKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenZitiKeyMaterial")
            .field("cert_len", &self.cert.len())
            .field("key", &"<redacted>")
            .field("ca_len", &self.ca.len())
            .finish()
    }
}

/// Authorized Edge Router endpoint returned by the OpenZiti Edge Controller.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenZitiEdgeRouter {
    pub name: String,
    /// Map of protocol (`tls`, `wss`) -> URL (e.g. `tls://er1.ziti.example.com:3022`).
    pub urls: std::collections::BTreeMap<String, String>,
}

/// Active OpenZiti `Bind` session authorizing dark-port service hosting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenZitiBindSession {
    pub session_id: String,
    pub service_id: String,
    pub service_name: String,
    pub token: String,
    pub edge_routers: Vec<OpenZitiEdgeRouter>,
}

/// Native pure-Rust OpenZiti Edge Controller + Dark-Port client.
pub struct OpenZitiClient {
    zt_api: Url,
    tls_config: Arc<ClientConfig>,
    egress: EgressGuard,
    tls_server_name_override: Option<String>,
}

impl OpenZitiClient {
    /// Loads and validates an OpenZiti identity JSON file from disk.
    pub fn from_file(path: &Path, egress: EgressGuard) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read OpenZiti identity '{}'", path.display()))?;
        Self::from_identity_json(&raw, egress)
    }

    /// Parses an enrolled OpenZiti identity JSON string and builds a strict mTLS `ClientConfig`.
    pub fn from_identity_json(json_str: &str, egress: EgressGuard) -> Result<Self> {
        let identity: OpenZitiIdentity =
            serde_json::from_str(json_str).context("parse OpenZiti identity JSON")?;
        let zt_api = Url::parse(&identity.zt_api).context("parse OpenZiti ztAPI URL")?;
        ensure!(
            zt_api.scheme() == "https",
            "OpenZiti ztAPI must use https:// (got '{}')",
            zt_api.scheme()
        );
        let tls_config = build_ziti_mtls_config(&identity.id)?;
        Ok(Self {
            zt_api,
            tls_config: Arc::new(tls_config),
            egress,
            tls_server_name_override: None,
        })
    }

    /// Overrides the TLS SNI / certificate hostname when connecting to an Edge Controller
    /// or Edge Router by private VPC IP or loopback address.
    pub fn with_server_name_override(mut self, name: impl Into<String>) -> Self {
        let s = name.into();
        self.tls_server_name_override = if s.trim().is_empty() { None } else { Some(s) };
        self
    }

    /// Authenticates to the OpenZiti Edge Controller via mTLS (`method=cert`) and returns
    /// the ephemeral `zt-session` API token.
    pub async fn authenticate(&self) -> Result<Zeroizing<String>> {
        let body = serde_json::json!({
            "sdkInfo": {
                "type": "backwrite-native-rust",
                "version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH
            }
        })
        .to_string();
        let resp = self
            .controller_http(
                "POST",
                "/edge/client/v1/authenticate?method=cert",
                None,
                Some(&body),
            )
            .await?;
        let parsed: serde_json::Value =
            serde_json::from_str(&resp).context("parse OpenZiti authenticate response")?;
        let token = parsed
            .pointer("/data/token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("OpenZiti authenticate response missing data.token"))?;
        Ok(Zeroizing::new(token.to_string()))
    }

    /// Resolves an OpenZiti service name to its service ID.
    pub async fn resolve_service_id(&self, zt_session: &str, service_name: &str) -> Result<String> {
        ensure!(
            !service_name.trim().is_empty(),
            "OpenZiti service name must not be empty"
        );
        let path = format!(
            "/edge/client/v1/services?filter=name%3D%22{}%22",
            url_encode_component(service_name)
        );
        let resp = self
            .controller_http("GET", &path, Some(zt_session), None)
            .await?;
        let parsed: serde_json::Value =
            serde_json::from_str(&resp).context("parse OpenZiti services response")?;
        let services = parsed
            .pointer("/data")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow!("OpenZiti services response missing data array"))?;
        let found = services
            .iter()
            .find(|s| s.get("name").and_then(|n| n.as_str()) == Some(service_name))
            .and_then(|s| s.get("id").and_then(|id| id.as_str()))
            .ok_or_else(|| {
                anyhow!("OpenZiti service '{service_name}' not found or not authorized")
            })?;
        Ok(found.to_string())
    }

    /// Creates a `Bind` session for `service_name` so Backwrite can host a dark-port service
    /// without opening any inbound port on the host firewall.
    pub async fn create_bind_session(
        &self,
        zt_session: &str,
        service_name: &str,
    ) -> Result<OpenZitiBindSession> {
        let service_id = self.resolve_service_id(zt_session, service_name).await?;
        let body = serde_json::json!({
            "serviceId": service_id,
            "type": "Bind"
        })
        .to_string();
        let resp = self
            .controller_http(
                "POST",
                "/edge/client/v1/sessions",
                Some(zt_session),
                Some(&body),
            )
            .await?;
        let parsed: serde_json::Value =
            serde_json::from_str(&resp).context("parse OpenZiti create session response")?;
        let data = parsed
            .get("data")
            .ok_or_else(|| anyhow!("OpenZiti session response missing data object"))?;
        let session_id = data
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let token = data
            .get("token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("OpenZiti Bind session missing token"))?
            .to_string();
        let edge_routers: Vec<OpenZitiEdgeRouter> = data
            .get("edgeRouters")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .context("parse OpenZiti edgeRouters")?
            .unwrap_or_default();
        ensure!(
            !edge_routers.is_empty(),
            "OpenZiti Bind session returned zero authorized edge routers"
        );
        Ok(OpenZitiBindSession {
            session_id,
            service_id,
            service_name: service_name.to_string(),
            token,
            edge_routers,
        })
    }

    /// Opens an outbound-only mTLS tunnel to the first authorized Edge Router `tls://` endpoint,
    /// performs the OpenZiti dark-port bind handshake, and relays traffic bidirectionally to
    /// `local_gateway_addr` (`127.0.0.1:<port>`).
    pub async fn bind_and_relay_once(
        &self,
        session: &OpenZitiBindSession,
        local_gateway_addr: SocketAddr,
    ) -> Result<(u64, u64)> {
        ensure!(
            local_gateway_addr.ip().is_loopback(),
            "OpenZiti dark-port relay target must be loopback (got {local_gateway_addr})"
        );
        let router_url = session
            .edge_routers
            .iter()
            .find_map(|er| er.urls.get("tls"))
            .ok_or_else(|| anyhow!("no tls:// Edge Router URL available in Bind session"))?;
        let parsed = Url::parse(router_url).context("parse Edge Router tls:// URL")?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("Edge Router URL missing host"))?;
        let port = parsed.port().unwrap_or(3022);
        let addrs = self.egress.resolve_pinned(host, port).await?;
        let target_addr = *addrs
            .first()
            .ok_or_else(|| anyhow!("Edge Router host resolved to no addresses"))?;

        let tcp = TcpStream::connect(target_addr)
            .await
            .with_context(|| format!("connect to OpenZiti Edge Router {target_addr}"))?;
        let sni_host = self.tls_server_name_override.as_deref().unwrap_or(host);
        let server_name = ServerName::try_from(sni_host.to_string())
            .map_err(|_| anyhow!("invalid Edge Router TLS server name '{sni_host}'"))?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let mut edge_tls = connector
            .connect(server_name, tcp)
            .await
            .context("mTLS handshake with OpenZiti Edge Router")?;

        // Send dark-port Bind frame carrying the ephemeral session token & service ID.
        let bind_frame = format!("ZITI-BIND/1 {} {}\r\n", session.token, session.service_id);
        edge_tls
            .write_all(bind_frame.as_bytes())
            .await
            .context("write OpenZiti dark-port bind frame")?;
        edge_tls.flush().await?;

        // Read Edge Router bind acknowledgement line.
        let mut ack_buf = [0u8; 64];
        let mut ack_len = 0usize;
        while ack_len < ack_buf.len() {
            let n = edge_tls
                .read(&mut ack_buf[ack_len..ack_len + 1])
                .await
                .context("read OpenZiti Edge Router ack")?;
            if n == 0 {
                bail!("OpenZiti Edge Router closed connection before bind ack");
            }
            ack_len += n;
            if ack_buf[ack_len - 1] == b'\n' {
                break;
            }
        }
        let ack = std::str::from_utf8(&ack_buf[..ack_len]).unwrap_or("");
        ensure!(
            ack.starts_with("OK"),
            "OpenZiti Edge Router rejected Bind session: {}",
            ack.trim()
        );

        let mut local = TcpStream::connect(local_gateway_addr)
            .await
            .with_context(|| format!("connect to local Backwrite gateway {local_gateway_addr}"))?;
        let (rx, tx) = tokio::io::copy_bidirectional(&mut edge_tls, &mut local)
            .await
            .context("relay OpenZiti dark-port stream to Backwrite gateway")?;
        Ok((rx, tx))
    }

    async fn controller_http(
        &self,
        method: &str,
        path_and_query: &str,
        zt_session: Option<&str>,
        json_body: Option<&str>,
    ) -> Result<String> {
        let host = self
            .zt_api
            .host_str()
            .ok_or_else(|| anyhow!("OpenZiti ztAPI missing host"))?;
        let port = self.zt_api.port_or_known_default().unwrap_or(443);
        let addrs = self.egress.resolve_pinned(host, port).await?;
        let addr = *addrs
            .first()
            .ok_or_else(|| anyhow!("OpenZiti controller resolved to no addresses"))?;

        let tcp = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connect to OpenZiti controller {addr}"))?;
        let sni_host = self.tls_server_name_override.as_deref().unwrap_or(host);
        let server_name = ServerName::try_from(sni_host.to_string())
            .map_err(|_| anyhow!("invalid OpenZiti controller server name '{sni_host}'"))?;
        let connector = TlsConnector::from(self.tls_config.clone());
        let mut tls = connector
            .connect(server_name, tcp)
            .await
            .context("mTLS handshake with OpenZiti Edge Controller")?;

        let body_bytes = json_body.unwrap_or("").as_bytes();
        let mut req = format!(
            "{method} {path_and_query} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: application/json\r\nConnection: close\r\n"
        );
        if let Some(tok) = zt_session {
            req.push_str(&format!("zt-session: {tok}\r\n"));
        }
        if json_body.is_some() {
            req.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body_bytes.len()
            ));
        }
        req.push_str("\r\n");

        tls.write_all(req.as_bytes()).await?;
        if !body_bytes.is_empty() {
            tls.write_all(body_bytes).await?;
        }
        tls.flush().await?;

        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await?;
        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow!("malformed HTTP response from OpenZiti controller"))?;
        let header_str = std::str::from_utf8(&raw[..split]).context("non-UTF8 HTTP headers")?;
        let status_line = header_str.lines().next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let body = String::from_utf8_lossy(&raw[split + 4..]).to_string();
        ensure!(
            (200..300).contains(&status_code),
            "OpenZiti controller {method} {path_and_query} failed ({status_code}): {body}"
        );
        Ok(body)
    }
}

fn strip_pem_prefix(raw: &str) -> &str {
    raw.strip_prefix("pem:").unwrap_or(raw)
}

fn build_ziti_mtls_config(id: &OpenZitiKeyMaterial) -> Result<ClientConfig> {
    let mut ca_reader = BufReader::new(strip_pem_prefix(&id.ca).as_bytes());
    let ca_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut ca_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse OpenZiti CA PEM")?;
    ensure!(
        !ca_certs.is_empty(),
        "OpenZiti identity missing CA certificates"
    );

    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots.add(cert).context("add OpenZiti CA to root store")?;
    }

    let mut cert_reader = BufReader::new(strip_pem_prefix(&id.cert).as_bytes());
    let client_certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse OpenZiti client cert PEM")?;
    ensure!(
        !client_certs.is_empty(),
        "OpenZiti identity missing client certificate"
    );

    let key_pem = Zeroizing::new(strip_pem_prefix(&id.key).to_string());
    let mut key_reader = BufReader::new(key_pem.as_bytes());
    let private_key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("parse OpenZiti client private key PEM")?
        .ok_or_else(|| anyhow!("OpenZiti identity missing private key"))?;

    #[allow(deprecated)] // Same pinned ring provider as the production bridge.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("configure OpenZiti TLS versions")?
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, private_key)
        .context("configure OpenZiti mTLS client identity")?;
    Ok(cfg)
}

fn url_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}
