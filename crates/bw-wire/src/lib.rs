// SPDX-License-Identifier: Apache-2.0

//! Database wire proxy.
//!
//! One process accepts connections for PostgreSQL, MySQL/MariaDB, Valkey and
//! MongoDB. For each connection it:
//!
//! 1. classifies statements with [`bw_ast`] and blocks or routes writes,
//! 2. relays the backend response,
//! 3. masks matching fields with [`bw_mask`].
//!
//! The proxy does not terminate TLS. Put it behind a TLS terminator when the
//! backend requires encryption.

pub mod bson;
pub mod mongo;
pub mod mysql;
pub mod pg;
pub mod redis;

use bw_mask::{MaskConfig, Masker};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};

/// Backend protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// PostgreSQL frontend/backend protocol 3.
    Postgres,
    /// MySQL/MariaDB client/server protocol 10.
    Mysql,
    /// RESP2/RESP3 used by Valkey and Redis.
    Redis,
    /// MongoDB OP_MSG.
    Mongo,
}

impl Protocol {
    /// Detects the protocol from the first client bytes.
    #[must_use]
    pub fn sniff(prefix: &[u8]) -> Option<Self> {
        if prefix.is_empty() {
            return None;
        }
        if prefix[0] == b'*' || prefix[0] == b'$' {
            return Some(Protocol::Redis);
        }
        if prefix.len() >= 16 {
            let len = u32::from_le_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]) as usize;
            let opcode = i32::from_le_bytes([prefix[12], prefix[13], prefix[14], prefix[15]]);
            if (16..48 * 1024 * 1024).contains(&len) && matches!(opcode, 2004 | 2013) {
                return Some(Protocol::Mongo);
            }
        }
        if prefix.len() >= 8 {
            let len = u32::from_be_bytes([prefix[0], prefix[1], prefix[2], prefix[3]]);
            let code = u32::from_be_bytes([prefix[4], prefix[5], prefix[6], prefix[7]]);
            if (8..10_000).contains(&len) && (code == 80877103 || code == 196608) {
                return Some(Protocol::Postgres);
            }
        }
        if prefix.len() >= 4 && prefix[3] == 10 {
            return Some(Protocol::Mysql);
        }
        None
    }
}

/// Proxy configuration.
#[derive(Debug, Clone)]
pub struct WireConfig {
    /// Address the proxy listens on.
    pub listen: SocketAddr,
    /// Primary backend.
    pub backend: SocketAddr,
    /// Optional disposable branch backend for DDL and unguarded writes.
    pub branch_backend: Option<SocketAddr>,
    /// Force one protocol instead of sniffing each connection.
    pub protocol: Option<Protocol>,
    /// Masking rules. When `masked_branches_only` is set, only responses from a
    /// branch backend are masked and the primary stays plaintext.
    pub mask: MaskConfig,
    /// Credentials used to open the branch connection for MySQL. The proxy
    /// cannot replay the client's scrambled login, so the branch user must be
    /// able to log in on its own.
    pub branch_auth: Option<MysqlBranchAuth>,
}

/// MySQL branch credentials.
#[derive(Debug, Clone)]
pub struct MysqlBranchAuth {
    /// User name.
    pub user: String,
    /// Password.
    pub password: String,
    /// Optional database.
    pub database: Option<String>,
}

impl WireConfig {
    /// Builds the compiled masker.
    #[must_use]
    pub fn masker(&self) -> Masker {
        Masker::new(&self.mask)
    }
}

/// Bind and serve until the listener closes.
///
/// # Errors
/// Returns an I/O error when binding or accepting fails.
pub async fn serve(config: WireConfig) -> std::io::Result<()> {
    if config.mask.masked_branches_only && config.branch_backend.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "masked_branches_only needs a branch backend",
        ));
    }
    let listener = TcpListener::bind(config.listen).await?;
    let shared = Arc::new(config);
    tracing::info!(listen = %shared.listen, backend = %shared.backend, "wire proxy listening");
    loop {
        let (stream, peer) = listener.accept().await?;
        let config = Arc::clone(&shared);
        tokio::spawn(async move {
            if let Err(error) = handle(stream, config).await {
                tracing::warn!(%peer, %error, "wire connection closed with error");
            }
        });
    }
}

async fn handle(client: TcpStream, config: Arc<WireConfig>) -> anyhow::Result<()> {
    let protocol = if let Some(protocol) = config.protocol {
        protocol
    } else {
        let mut prefix = [0u8; 16];
        let read = client.peek(&mut prefix).await?;
        Protocol::sniff(&prefix[..read]).ok_or_else(|| anyhow::anyhow!("unknown wire protocol"))?
    };
    match protocol {
        Protocol::Postgres => pg::handle(client, config).await,
        Protocol::Mysql => mysql::handle(client, config).await,
        Protocol::Redis => redis::handle(client, config).await,
        Protocol::Mongo => mongo::handle(client, config).await,
    }
}

pub(crate) async fn connect(addr: SocketAddr) -> anyhow::Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(stream)
}
