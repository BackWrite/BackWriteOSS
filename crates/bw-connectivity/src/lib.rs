// SPDX-License-Identifier: Apache-2.0
//! Loopback-only bridge, virtual URI generator, SNI multiplexer, connection pooler,
//! SSRF egress firewall, secret vault resolvers, OIDC/JWKS verifier, and zero-trust
//! tunnel connectors (`Tailscale WhoIs`, `Cloudflare Access`, `zrok`, `PrivateLink`).

pub mod egress;
pub mod oidc;
pub mod openziti;
pub mod router;
pub mod tunnels;
pub mod uri_gen;
pub mod vault;
pub mod wireguard;

use anyhow::{bail, ensure, Context, Result};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    future::Future,
    io::BufReader,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{client::TlsStream, TlsConnector};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub aliases: BTreeMap<String, Target>,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    /// TLS-native gateways, e.g. Valkey or ClickHouse TLS listeners.
    #[default]
    Direct,
    /// Send PostgreSQL SSLRequest, require 'S', then verify TLS (never downgrade).
    Postgres,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// Certificate identity, independently configurable for an explicitly pinned gateway IP.
    pub server_name: String,
    #[serde(default)]
    pub tls_mode: TlsMode,
    /// Custom trust roots replace system/public roots, they do not disable verification.
    pub ca_file: Option<PathBuf>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// Opt-in for intentional same-host gateways. Metadata/link-local remain denied.
    #[serde(default)]
    pub allow_loopback: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct BridgeOptions {
    pub local_port: u16,
    pub max_connections: usize,
    pub handshake_timeout: Duration,
    /// Hard lifetime, not an idle timeout. Prevents indefinitely held bridge sockets.
    pub max_session: Duration,
}

impl Default for BridgeOptions {
    fn default() -> Self {
        Self {
            local_port: 0,
            max_connections: 32,
            handshake_timeout: Duration::from_secs(10),
            max_session: Duration::from_secs(3600),
        }
    }
}

pub struct Bridge {
    listener: TcpListener,
    target: Target,
    connector: TlsConnector,
    options: BridgeOptions,
}

impl Bridge {
    /// Load trust material before opening a loopback listener. Never accepts a public bind address.
    pub async fn bind(target: Target, options: BridgeOptions) -> Result<Self> {
        ensure!(
            !target.host.trim().is_empty() && target.host == target.host.trim(),
            "gateway host is required without surrounding whitespace"
        );
        ensure!(target.port != 0, "gateway port must be nonzero");
        ServerName::try_from(target.server_name.clone()).context("invalid TLS server name")?;
        ensure!(
            (1..=1024).contains(&options.max_connections),
            "max connections must be 1..1024"
        );
        ensure!(
            !options.handshake_timeout.is_zero()
                && options.handshake_timeout <= Duration::from_secs(60),
            "handshake timeout must be 1ns..60s"
        );
        ensure!(
            !options.max_session.is_zero() && options.max_session <= Duration::from_secs(86400),
            "session lifetime must be 1ns..24h"
        );
        let connector = tls_connector(&target)?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, options.local_port))
            .await
            .context("bind local bridge")?;
        Ok(Self {
            listener,
            target,
            connector,
            options,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Stop accepting and drop all bridge-owned sockets on shutdown. Authentication stays remote.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<()> {
        let permits = Arc::new(Semaphore::new(self.options.max_connections));
        let mut sessions = JoinSet::new();
        tokio::pin!(shutdown);
        let outcome = loop {
            tokio::select! {
                biased;
                _ = &mut shutdown => break Ok(()),
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {},
                accepted = self.listener.accept() => {
                    let (mut local, _) = match accepted {
                        Ok(value) => value,
                        Err(error) => break Err(error.into()),
                    };
                    // Reject before resolving/dialing when at capacity; no unbounded waiting tasks.
                    let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                    let target = self.target.clone();
                    let connector = self.connector.clone();
                    let options = self.options;
                    sessions.spawn(async move {
                        let _permit = permit;
                        let result: Result<()> = async {
                            let mut remote = timeout(options.handshake_timeout, connect_tls(&target, connector)).await.context("gateway handshake timed out")??;
                            timeout(options.max_session, tokio::io::copy_bidirectional(&mut local, &mut remote)).await.context("bridge session lifetime reached")??;
                            Ok(())
                        }.await;
                        if result.is_err() {
                            // No peer identity, target address, payload, or certificate/key material in logs.
                            tracing::warn!("gateway bridge session failed or expired");
                        }
                    });
                }
            }
        };
        drop(self.listener);
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        outcome
    }
}

// Match the workspace's pinned ring provider. Its deprecation concerns lack of hybrid PQ,
// not certificate verification; a provider migration is outside this transport slice.
#[allow(deprecated)]
fn tls_connector(target: &Target) -> Result<TlsConnector> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = &target.ca_file {
        let mut pem = BufReader::new(std::fs::File::open(path).context("open gateway CA file")?);
        let certs = rustls_pemfile::certs(&mut pem).collect::<std::io::Result<Vec<_>>>()?;
        ensure!(
            !certs.is_empty(),
            "gateway CA file contains no certificates"
        );
        for cert in certs {
            roots.add(cert).context("invalid gateway CA")?;
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_root_certificates(roots);
    let config = match (&target.client_cert, &target.client_key) {
        (None, None) => builder.with_no_client_auth(),
        (Some(cert), Some(key)) => {
            let mut pem =
                BufReader::new(std::fs::File::open(cert).context("open client certificate")?);
            let certs = rustls_pemfile::certs(&mut pem).collect::<std::io::Result<Vec<_>>>()?;
            ensure!(!certs.is_empty(), "client certificate chain is empty");
            let mut pem = BufReader::new(std::fs::File::open(key).context("open client key")?);
            let key = rustls_pemfile::private_key(&mut pem)?.context("client key is empty")?;
            builder
                .with_client_auth_cert(certs, key)
                .context("invalid client certificate/key")?
        }
        _ => bail!("client_cert and client_key must be configured together"),
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

/// Reject local services and cloud metadata, including IPv4-mapped/compatible IPv6 aliases.
/// RFC1918/ULA gateway nodes are allowed: these are explicitly configured VPC destinations.
pub fn check_gateway_ip(ip: IpAddr, allow_loopback: bool) -> Result<()> {
    let ip = match ip {
        IpAddr::V6(v6) if !v6.is_loopback() => v6.to_ipv4().map(IpAddr::V4).unwrap_or(ip),
        _ => ip,
    };
    let blocked = match ip {
        IpAddr::V4(v4) => {
            v4.octets()[0] == 0
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (!allow_loopback && v4.is_loopback())
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
                || v4 == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                || (!allow_loopback && v6.is_loopback())
                || v6.segments() == [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254]
        }
    };
    ensure!(
        !blocked,
        "gateway resolves to a prohibited local or metadata address"
    );
    Ok(())
}

async fn connect_tls(target: &Target, connector: TlsConnector) -> Result<TlsStream<TcpStream>> {
    let addresses: Vec<_> = tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .context("resolve gateway")?
        .collect();
    ensure!(!addresses.is_empty(), "gateway resolved to no addresses");
    // Validate every answer and dial only this pinned resolution: no DNS check/use race.
    for address in &addresses {
        check_gateway_ip(address.ip(), target.allow_loopback)?;
    }
    let mut stream = None;
    for address in addresses {
        if let Ok(socket) = TcpStream::connect(address).await {
            stream = Some(socket);
            break;
        }
    }
    let mut stream = stream.context("gateway connection failed")?;
    if matches!(target.tls_mode, TlsMode::Postgres) {
        stream.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]).await?;
        ensure!(
            stream.read_u8().await? == b'S',
            "gateway refused PostgreSQL TLS; plaintext fallback denied"
        );
    }
    let name =
        ServerName::try_from(target.server_name.clone()).context("invalid TLS server name")?;
    connector
        .connect(name, stream)
        .await
        .context("gateway TLS verification failed")
}
