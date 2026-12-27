// SPDX-License-Identifier: Apache-2.0

//! Shared `Backwrite -> Upstream` transport dialer supporting local plaintext TCP,
//! verified TLS 1.3 (with opt-in TLS 1.2, custom enterprise CA bundles, private VPC SNI
//! override, and upstream mTLS client certificates), plus mTLS peer X.509 SAN/SPIFFE/CN
//! extraction, `ClientAuth` EKU verification, revocation checks, TLS handshake concurrency
//! & timeout guards, and PCI/ISO TLS posture auditing.

use crate::auth::{load_tls_client_config_full, RevokedCertStore};
use crate::config::GatewayNetConfig;
use crate::error::{GatewayError, GatewayResult};
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::TlsAcceptor;

/// Verified mTLS peer identity extracted from a client X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MtlsPeerIdentity {
    /// Stable agent identity derived from SAN URI (SPIFFE ID) -> SAN DNS -> Subject CN
    /// (falling back to `mtls:<sha256_full>` only when no SAN/CN is present).
    pub agent_id: String,
    /// Verified SAN URI / DNS / CN string when present in the certificate.
    pub cert_san: Option<String>,
    /// Full 64-char lowercase hex SHA-256 certificate fingerprint (for audit logs & revocation).
    pub cert_sha256_full: String,
    /// Whether the certificate explicitly carries `ExtendedKeyUsage::ClientAuth` (`1.3.6.1.5.5.7.3.2`).
    pub has_client_auth_eku: bool,
}

/// Auditable TLS posture captured at session start (PCI DSS / ISO 27001 evidence).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsPosture {
    pub tls_version: String,
    pub cipher_suite: String,
    pub sni: Option<String>,
    pub cert_san: Option<String>,
    pub cert_sha256_full: Option<String>,
    pub upstream_tls_verified: bool,
}

/// Concurrency-capped, timeout-bounded wrapper around `tokio_rustls::TlsAcceptor`
/// to prevent slowloris / half-open TLS handshake exhaustion.
#[derive(Clone)]
pub struct TlsAcceptGuard {
    timeout: Duration,
    semaphore: Arc<Semaphore>,
}

impl TlsAcceptGuard {
    /// Creates a new [`TlsAcceptGuard`] from [`GatewayNetConfig`].
    pub fn from_config(cfg: &GatewayNetConfig) -> Self {
        Self {
            timeout: Duration::from_millis(cfg.tls_handshake_timeout_ms.max(500)),
            semaphore: Arc::new(Semaphore::new(cfg.max_concurrent_tls_handshakes.max(1))),
        }
    }

    /// Accepts a TLS connection with bounded concurrency and a strict handshake timeout.
    ///
    /// # Errors
    /// Returns [`GatewayError::Tls`] on handshake timeout, saturation, or TLS failure.
    pub async fn accept<IO>(
        &self,
        acceptor: &TlsAcceptor,
        io: IO,
    ) -> GatewayResult<ServerTlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let _permit = self
            .semaphore
            .clone()
            .try_acquire_owned()
            .map_err(|_| {
                GatewayError::Tls("TLS handshake concurrency limit exceeded (backpressure)".into())
            })?;
        tokio::time::timeout(self.timeout, acceptor.accept(io))
            .await
            .map_err(|_| {
                GatewayError::Tls(format!(
                    "TLS handshake timed out after {}ms",
                    self.timeout.as_millis()
                ))
            })?
            .map_err(|e| GatewayError::Tls(format!("TLS handshake failed: {e}")))
    }
}

/// Unified upstream transport stream (plain TCP or verified TLS).
pub enum UpstreamStream {
    /// Local or VPC plaintext TCP stream.
    Plain(TcpStream),
    /// Verified TLS client stream (`Backwrite -> Upstream`).
    Tls(Box<ClientTlsStream<TcpStream>>),
}

impl UpstreamStream {
    /// Returns `true` when the upstream connection is encrypted and certificate-verified via TLS.
    pub const fn is_tls_verified(&self) -> bool {
        matches!(self, Self::Tls(_))
    }
}

impl AsyncRead for UpstreamStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpstreamStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Connects to an upstream database socket, upgrading to verified TLS (1.3 default, opt-in 1.2,
/// custom CA bundle, private VPC SNI override, optional upstream mTLS client cert) when
/// `cfg.upstream_tls_enabled = true`.
///
/// # Errors
/// Returns [`GatewayError::Io`] or [`GatewayError::Tls`] on dial or handshake failure.
pub async fn connect_upstream(
    addr: SocketAddr,
    cfg: &GatewayNetConfig,
) -> GatewayResult<UpstreamStream> {
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|e| GatewayError::io(format!("connect upstream {addr}"), e))?;
    if !cfg.upstream_tls_enabled {
        return Ok(UpstreamStream::Plain(tcp));
    }
    let tls_cfg = load_tls_client_config_full(
        cfg.upstream_tls_ca_path.as_deref().map(Path::new),
        cfg.upstream_client_cert_path.as_deref().map(Path::new),
        cfg.upstream_client_key_path.as_deref().map(Path::new),
        cfg.upstream_allow_tls_1_2,
    )?;
    let sni_name = cfg
        .upstream_tls_server_name
        .clone()
        .unwrap_or_else(|| addr.ip().to_string());
    let server_name = ServerName::try_from(sni_name.clone())
        .map_err(|_| GatewayError::Tls(format!("invalid upstream TLS server name '{sni_name}'")))?;
    let connector = tokio_rustls::TlsConnector::from(tls_cfg);
    let handshake_timeout = Duration::from_millis(cfg.tls_handshake_timeout_ms.max(500));
    let tls_stream = tokio::time::timeout(handshake_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| {
            GatewayError::Tls(format!(
                "upstream TLS handshake to {addr} timed out after {}ms",
                handshake_timeout.as_millis()
            ))
        })?
        .map_err(|e| GatewayError::Tls(format!("upstream TLS handshake to {addr} failed: {e}")))?;
    Ok(UpstreamStream::Tls(Box::new(tls_stream)))
}

/// Extracts verified mTLS peer identity using `x509-parser` (zero-unsafe strict X.509 DER parser):
/// - Rejects malformed DER, trailing bytes, duplicate extensions, or unknown critical extensions
/// - Extracts SAN URI (SPIFFE ID) -> SAN DNS -> SAN Email -> Subject CN (fallback `mtls:<full_sha256>`)
/// - Stores full 64-hex SHA-256 fingerprint and checks `ExtendedKeyUsage::ClientAuth`.
pub fn extract_mtls_peer_details(certs: Option<&[CertificateDer<'_>]>) -> Option<MtlsPeerIdentity> {
    use sha2::{Digest, Sha256};
    use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

    let leaf = certs?.first()?;
    let der = leaf.as_ref();
    let (rem, cert) = X509Certificate::from_der(der).ok()?;
    if !rem.is_empty() {
        return None; // Reject trailing garbage / parser-confusion payloads
    }
    // Reject duplicate extension OIDs
    if cert.extensions_map().is_err() {
        return None;
    }
    // Reject unknown critical extensions (RFC 5280 §4.2)
    for ext in cert.extensions() {
        if ext.critical
            && matches!(
                ext.parsed_extension(),
                ParsedExtension::UnsupportedExtension { .. } | ParsedExtension::Unparsed
            )
        {
            return None;
        }
    }

    let mut uri_hit: Option<String> = None;
    let mut dns_hit: Option<String> = None;
    let mut email_hit: Option<String> = None;
    if let Ok(Some(san_ext)) = cert.subject_alternative_name() {
        for name in &san_ext.value.general_names {
            match name {
                GeneralName::URI(u) if uri_hit.is_none() && !u.trim().is_empty() => {
                    uri_hit = Some(u.trim().to_string());
                }
                GeneralName::DNSName(d) if dns_hit.is_none() && !d.trim().is_empty() => {
                    dns_hit = Some(d.trim().to_string());
                }
                GeneralName::RFC822Name(e) if email_hit.is_none() && !e.trim().is_empty() => {
                    email_hit = Some(e.trim().to_string());
                }
                _ => {}
            }
        }
    }
    let cn_hit = cert
        .subject()
        .iter_common_name()
        .filter_map(|attr| attr.as_str().ok())
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(str::to_string);

    let has_client_auth_eku = cert
        .extended_key_usage()
        .ok()
        .flatten()
        .map(|eku| eku.value.client_auth)
        .unwrap_or(false);

    let cert_sha256_full = hex::encode(Sha256::digest(der));
    let cert_san = uri_hit.or(dns_hit).or(email_hit).or(cn_hit);
    let agent_id = cert_san
        .clone()
        .unwrap_or_else(|| format!("mtls:{cert_sha256_full}"));
    Some(MtlsPeerIdentity {
        agent_id,
        cert_san,
        cert_sha256_full,
        has_client_auth_eku,
    })
}

/// Backwards-compatible helper returning the verified `agent_id` string for mTLS peers.
pub fn extract_mtls_peer_identity(certs: Option<&[CertificateDer<'_>]>) -> Option<String> {
    extract_mtls_peer_details(certs).map(|d| d.agent_id)
}

/// Verifies an mTLS peer against `revoked` fingerprints and enforces `ClientAuth` EKU when
/// `require_client_auth_eku` is `true`.
///
/// # Errors
/// Returns [`GatewayError::Unauthorized`] if the cert is revoked or lacks `ClientAuth` EKU.
pub fn verify_mtls_peer_policy(
    peer: &MtlsPeerIdentity,
    revoked: &RevokedCertStore,
    require_client_auth_eku: bool,
) -> GatewayResult<()> {
    if revoked.is_revoked(&peer.cert_sha256_full) {
        return Err(GatewayError::Tls(format!(
            "mTLS client certificate {} has been revoked",
            peer.cert_sha256_full
        )));
    }
    if require_client_auth_eku && !peer.has_client_auth_eku {
        return Err(GatewayError::Tls(
            "mTLS client certificate missing required ExtendedKeyUsage::ClientAuth (1.3.6.1.5.5.7.3.2)"
                .to_string(),
        ));
    }
    Ok(())
}

/// Captures auditable TLS posture (`tls_version`, `cipher_suite`, `sni`, `cert_san`,
/// `cert_sha256_full`, `upstream_tls_verified`) from a live `rustls::ServerConnection`.
pub fn extract_tls_posture(
    conn: &rustls::ServerConnection,
    peer: Option<&MtlsPeerIdentity>,
    upstream_tls_verified: bool,
) -> TlsPosture {
    TlsPosture {
        tls_version: conn
            .protocol_version()
            .map(|v| format!("{v:?}"))
            .unwrap_or_else(|| "unknown".to_string()),
        cipher_suite: conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()))
            .unwrap_or_else(|| "unknown".to_string()),
        sni: conn.server_name().map(str::to_string),
        cert_san: peer.and_then(|p| p.cert_san.clone()),
        cert_sha256_full: peer.map(|p| p.cert_sha256_full.clone()),
        upstream_tls_verified,
    }
}
