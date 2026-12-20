// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust `rustls` TLS connector for `tokio-postgres`, enabling verified
//! TLS 1.2/1.3 connections to Supabase, Neon, AWS RDS, Cloud SQL, and TLS-enabled
//! on-prem PostgreSQL servers using Mozilla root CAs (`webpki-roots`).

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::{ChannelBinding, MakeTlsConnect, TlsConnect, TlsStream};
use tokio_rustls::{client::TlsStream as RustlsStream, TlsConnector};

/// `MakeTlsConnect` factory backed by `rustls` + `webpki-roots`.
#[derive(Clone)]
pub struct MakeRustlsConnect {
    config: Arc<ClientConfig>,
}

impl MakeRustlsConnect {
    /// Builds a verified TLS client configuration trusting standard Mozilla web PKI roots.
    pub fn with_webpki_roots() -> Self {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = ClientConfig::builder()
            .with_root_certificates(root_store)
            .with_no_client_auth();
        Self {
            config: Arc::new(config),
        }
    }
}

/// Active TLS handshake connector for one domain.
pub struct RustlsConnect {
    connector: TlsConnector,
    server_name: ServerName<'static>,
}

/// Wrapper implementing `tokio_postgres::tls::TlsStream` over `tokio_rustls`.
pub struct PgRustlsStream<S>(RustlsStream<S>);

impl<S> MakeTlsConnect<S> for MakeRustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgRustlsStream<S>;
    type TlsConnect = RustlsConnect;
    type Error = io::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        let server_name = ServerName::try_from(domain.to_string())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name"))?;
        Ok(RustlsConnect {
            connector: TlsConnector::from(Arc::clone(&self.config)),
            server_name,
        })
    }
}

impl<S> TlsConnect<S> for RustlsConnect
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    type Stream = PgRustlsStream<S>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        Box::pin(async move {
            let tls = self.connector.connect(self.server_name, stream).await?;
            Ok(PgRustlsStream(tls))
        })
    }
}

impl<S> AsyncRead for PgRustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for PgRustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl<S> TlsStream for PgRustlsStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn channel_binding(&self) -> ChannelBinding {
        ChannelBinding::none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_postgres::Socket;

    #[test]
    fn builds_verified_rustls_connector_for_cloud_postgres_hosts() {
        let mut maker = MakeRustlsConnect::with_webpki_roots();
        assert!(
            <MakeRustlsConnect as MakeTlsConnect<Socket>>::make_tls_connect(
                &mut maker,
                "db.example.supabase.co"
            )
            .is_ok()
        );
        assert!(
            <MakeRustlsConnect as MakeTlsConnect<Socket>>::make_tls_connect(
                &mut maker,
                "ep-cool.us-east-2.aws.neon.tech"
            )
            .is_ok()
        );
        assert!(
            <MakeRustlsConnect as MakeTlsConnect<Socket>>::make_tls_connect(&mut maker, "")
                .is_err()
        );
    }
}
