// SPDX-License-Identifier: Apache-2.0

//! MariaDB (`11.4`, `11.8`, `13.1`) wire-protocol proxy reusing MySQL framing
//! with MariaDB SQL dialect rules, `DENY` grant awareness, `ResultSet` PII masking,
//! and `ERR_Packet` scrubbing.

use crate::ast_guard::SqlDialect;
use crate::auth::SessionContext;
use crate::error::{GatewayError, GatewayResult};
use crate::wire::{GatewayPipeline, ProxyRoute, WireProxy};
use async_trait::async_trait;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Standalone MariaDB wire-protocol proxy implementing [`WireProxy`].
pub struct MariadbWireProxy {
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    session: SessionContext,
}

impl MariadbWireProxy {
    /// Creates a new MariaDB wire proxy for `route`.
    pub fn new(pipeline: GatewayPipeline, route: ProxyRoute, session: SessionContext) -> Self {
        Self {
            pipeline,
            route,
            session,
        }
    }
}

#[async_trait]
impl WireProxy for MariadbWireProxy {
    fn protocol_name(&self) -> &'static str {
        "mariadb"
    }

    async fn serve_until_shutdown(
        &self,
        bind_addr: SocketAddr,
        shutdown_rx: watch::Receiver<bool>,
    ) -> GatewayResult<()> {
        let listener = TcpListener::bind(bind_addr)
            .await
            .map_err(|e| GatewayError::io(format!("bind mariadb proxy {bind_addr}"), e))?;
        serve_mariadb_listener(
            listener,
            self.pipeline.clone(),
            self.route.clone(),
            self.session.clone(),
            shutdown_rx,
        )
        .await
    }
}

/// Accepts and proxies MariaDB connections on `listener` until `shutdown_rx` fires.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal listener failure.
pub async fn serve_mariadb_listener(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
    shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    serve_mariadb_listener_tls(listener, pipeline, route, default_session, None, shutdown_rx).await
}

/// Accepts and proxies MariaDB connections with optional TLS 1.3 / mTLS termination.
///
/// # Errors
/// Returns [`GatewayError::Io`] on fatal listener failure.
pub async fn serve_mariadb_listener_tls(
    listener: TcpListener,
    pipeline: GatewayPipeline,
    route: ProxyRoute,
    default_session: SessionContext,
    tls_config: Option<std::sync::Arc<rustls::ServerConfig>>,
    shutdown_rx: watch::Receiver<bool>,
) -> GatewayResult<()> {
    crate::wire::mysql::serve_mysql_listener_tls(
        listener,
        pipeline,
        route,
        default_session,
        SqlDialect::Mariadb,
        tls_config,
        shutdown_rx,
    )
    .await
}
