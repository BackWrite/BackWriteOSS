// SPDX-License-Identifier: Apache-2.0
//! Proxy router, TLS SNI multiplexing, fail-closed read-replica routing,
//! and semaphore-bounded upstream connection pooling.

use crate::egress::EgressGuard;
use crate::uri_gen::VirtualEngine;
use anyhow::{bail, ensure, Context, Result};
use rustls::ServerConfig;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::AsyncWriteExt,
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tokio_rustls::{server::TlsStream, LazyConfigAcceptor};

/// Upstream database endpoint (primary or read replica).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamEndpoint {
    pub host: String,
    pub port: u16,
    /// Optional SNI override when dialing private VPC IPs.
    #[serde(default)]
    pub tls_server_name: Option<String>,
    /// Optional custom CA bundle path (RDS / Cloud SQL / internal PKI).
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Live health flag updated by background probes.
    #[serde(default = "default_true")]
    pub healthy: bool,
    /// Observed replication lag in milliseconds (0 for primary).
    #[serde(default)]
    pub replication_lag_ms: u64,
}

fn default_true() -> bool {
    true
}

/// Virtual-to-upstream route entry in [`AliasRegistry`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AliasRoute {
    /// Virtual alias name (e.g., `"payments-prod-ro"`, `"staging-main"`).
    pub alias: String,
    /// Target SNI hostname served on the shared TLS listener (e.g., `"pg-prod.bw.internal"`).
    pub sni_hostname: String,
    pub engine: VirtualEngine,
    /// Reference into [`crate::vault::SecretResolver`] (e.g. `"openbao://database/creds/payments-ro"`).
    pub credential_ref: String,
    /// Primary read-write upstream.
    pub primary: UpstreamEndpoint,
    /// Optional read replicas for automatic `SELECT` offloading.
    #[serde(default)]
    pub replicas: Vec<UpstreamEndpoint>,
    /// When `true`, read queries MUST hit a healthy low-lag replica—never fall back to primary.
    #[serde(default)]
    pub replica_only: bool,
    /// Maximum tolerated replication lag in milliseconds before marking a replica ineligible.
    #[serde(default = "default_max_lag_ms")]
    pub max_replica_lag_ms: u64,
}

fn default_max_lag_ms() -> u64 {
    2_000
}

/// Thread-safe virtual-to-upstream alias registry with SNI lookup.
#[derive(Debug, Default)]
pub struct AliasRegistry {
    by_alias: RwLock<HashMap<String, AliasRoute>>,
    by_sni: RwLock<HashMap<String, String>>,
    rr_counter: AtomicUsize,
}

impl AliasRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert(&self, route: AliasRoute) -> Result<()> {
        ensure!(!route.alias.trim().is_empty(), "alias must not be empty");
        ensure!(
            !route.sni_hostname.trim().is_empty(),
            "sni_hostname must not be empty"
        );
        let alias_key = route.alias.trim().to_ascii_lowercase();
        let sni_key = route.sni_hostname.trim().to_ascii_lowercase();
        if let Ok(mut by_alias) = self.by_alias.write() {
            by_alias.insert(alias_key.clone(), route);
        }
        if let Ok(mut by_sni) = self.by_sni.write() {
            by_sni.insert(sni_key, alias_key);
        }
        Ok(())
    }

    pub fn get_by_alias(&self, alias: &str) -> Option<AliasRoute> {
        let key = alias.trim().to_ascii_lowercase();
        self.by_alias.read().ok()?.get(&key).cloned()
    }

    pub fn get_by_sni(&self, sni: &str) -> Option<AliasRoute> {
        let sni_key = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        let alias = self.by_sni.read().ok()?.get(&sni_key).cloned()?;
        self.get_by_alias(&alias)
    }

    /// Updates a replica's health & lag telemetry in-place.
    pub fn update_replica_status(
        &self,
        alias: &str,
        replica_host: &str,
        replica_port: u16,
        healthy: bool,
        lag_ms: u64,
    ) -> Result<()> {
        let key = alias.trim().to_ascii_lowercase();
        let mut guard = self
            .by_alias
            .write()
            .map_err(|_| anyhow::anyhow!("alias registry lock poisoned"))?;
        let route = guard
            .get_mut(&key)
            .with_context(|| format!("unknown alias '{alias}'"))?;
        for rep in &mut route.replicas {
            if rep.host.eq_ignore_ascii_case(replica_host) && rep.port == replica_port {
                rep.healthy = healthy;
                rep.replication_lag_ms = lag_ms;
                return Ok(());
            }
        }
        bail!("replica {replica_host}:{replica_port} not registered under alias '{alias}'");
    }

    /// Selects the upstream endpoint for a query (`is_read_only == true` for pure `SELECT`/`EXPLAIN`/`SHOW`).
    ///
    /// **Fail-closed guarantee:** When `route.replica_only == true`, write queries are rejected
    /// and read queries NEVER silently fall back to `primary` if all replicas are unhealthy or lagged.
    pub fn select_endpoint(
        &self,
        alias: &str,
        is_read_only: bool,
    ) -> Result<(UpstreamEndpoint, &'static str)> {
        let route = self
            .get_by_alias(alias)
            .with_context(|| format!("unknown virtual alias '{alias}'"))?;

        if route.replica_only && !is_read_only {
            bail!(
                "alias '{alias}' is configured replica-only: write statements are denied (no primary fallback)"
            );
        }

        if is_read_only && (!route.replicas.is_empty() || route.replica_only) {
            let eligible: Vec<&UpstreamEndpoint> = route
                .replicas
                .iter()
                .filter(|r| r.healthy && r.replication_lag_ms <= route.max_replica_lag_ms)
                .collect();
            if !eligible.is_empty() {
                let idx = self.rr_counter.fetch_add(1, Ordering::Relaxed) % eligible.len();
                return Ok((eligible[idx].clone(), "replica"));
            }
            if route.replica_only {
                bail!(
                    "alias '{alias}' is replica-only and 0/{} replicas are healthy within {}ms lag (fail-closed: refusing primary fallback)",
                    route.replicas.len(),
                    route.max_replica_lag_ms
                );
            }
        }

        ensure!(
            route.primary.healthy,
            "primary upstream for alias '{alias}' is unhealthy"
        );
        Ok((route.primary, "primary"))
    }
}

/// Fast conservative SQL read-only classifier for read-replica routing.
/// Any statement with CTE writes, `FOR UPDATE`/`FOR SHARE`, `INTO`, or DML/DDL
/// returns `false` so it never misroutes to a read replica.
pub fn is_read_only_sql(sql: &str) -> bool {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return false;
    }
    let upper = trimmed.to_ascii_uppercase();
    // Multi-statement or write-locking hints must go to primary (or be rejected by replica-only).
    if upper.contains("FOR UPDATE")
        || upper.contains("FOR SHARE")
        || upper.contains("FOR NO KEY UPDATE")
        || upper.contains("SELECT INTO")
        || upper.contains("INSERT ")
        || upper.contains("UPDATE ")
        || upper.contains("DELETE ")
        || upper.contains("MERGE ")
        || upper.contains("CREATE ")
        || upper.contains("ALTER ")
        || upper.contains("DROP ")
        || upper.contains("TRUNCATE ")
        || upper.contains("GRANT ")
        || upper.contains("REVOKE ")
        || upper.contains("CALL ")
    {
        return false;
    }
    upper.starts_with("SELECT ")
        || upper.starts_with("SELECT\n")
        || upper.starts_with("SELECT\t")
        || upper.starts_with("WITH ")
        || upper.starts_with("SHOW ")
        || upper.starts_with("DESCRIBE ")
        || upper.starts_with("EXPLAIN ")
}

/// Single-port TLS SNI multiplexer routing incoming connections to distinct
/// virtual aliases based on the TLS ClientHello Server Name Indication (SNI).
pub struct SniMultiplexer {
    registry: Arc<AliasRegistry>,
    tls_configs: RwLock<HashMap<String, Arc<ServerConfig>>>,
    default_tls: Option<Arc<ServerConfig>>,
}

impl SniMultiplexer {
    pub fn new(registry: Arc<AliasRegistry>, default_tls: Option<Arc<ServerConfig>>) -> Self {
        Self {
            registry,
            tls_configs: RwLock::new(HashMap::new()),
            default_tls,
        }
    }

    /// Registers a per-SNI `ServerConfig` (e.g., per-alias certificate / mTLS policy).
    pub fn register_sni_tls(&self, sni_hostname: &str, config: Arc<ServerConfig>) {
        if let Ok(mut guard) = self.tls_configs.write() {
            guard.insert(sni_hostname.trim().to_ascii_lowercase(), config);
        }
    }

    /// Peeks the TLS ClientHello SNI, resolves the matching [`AliasRoute`],
    /// completes the TLS handshake, and returns `(TlsStream, AliasRoute, sni)`.
    pub async fn accept_sni(
        &self,
        stream: TcpStream,
    ) -> Result<(TlsStream<TcpStream>, AliasRoute, String)> {
        let acceptor = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
        let start = acceptor
            .await
            .context("TLS ClientHello failed during SNI multiplexing")?;
        let sni = start
            .client_hello()
            .server_name()
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("TLS ClientHello missing required SNI hostname"))?;

        let route = self
            .registry
            .get_by_sni(&sni)
            .with_context(|| format!("unknown SNI route '{sni}'"))?;

        let tls_cfg = self
            .tls_configs
            .read()
            .ok()
            .and_then(|m| m.get(&sni).cloned())
            .or_else(|| self.default_tls.clone())
            .with_context(|| format!("no TLS ServerConfig registered for SNI '{sni}'"))?;

        let tls_stream = start
            .into_stream(tls_cfg)
            .await
            .with_context(|| format!("TLS handshake failed for SNI '{sni}'"))?;

        Ok((tls_stream, route, sni))
    }
}

/// Configuration for [`UpstreamPool`].
#[derive(Debug, Clone, Copy)]
pub struct PoolConfig {
    pub max_connections: usize,
    pub max_idle_per_target: usize,
    pub idle_ttl: Duration,
    pub connect_timeout: Duration,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_connections: 64,
            max_idle_per_target: 16,
            idle_ttl: Duration::from_secs(60),
            connect_timeout: Duration::from_secs(5),
        }
    }
}

struct IdleConn {
    stream: TcpStream,
    returned_at: Instant,
}

/// Semaphore-bounded upstream TCP connection pooler absorbing AI agent bursts.
///
/// Connections checked out via [`UpstreamPool::acquire`] are only returned to the
/// idle pool when explicitly marked clean via [`PooledUpstream::release_clean`].
/// Dropping a `PooledUpstream` without calling `release_clean` (e.g., on kill-switch
/// or mid-transaction error) automatically closes the socket so a dirty transaction
/// is never recycled to another agent.
pub struct UpstreamPool {
    config: PoolConfig,
    egress: EgressGuard,
    permits: Arc<Semaphore>,
    idle: Arc<Mutex<HashMap<String, VecDeque<IdleConn>>>>,
}

impl UpstreamPool {
    pub fn new(config: PoolConfig, egress: EgressGuard) -> Self {
        let max = config.max_connections.max(1);
        Self {
            config,
            egress,
            permits: Arc::new(Semaphore::new(max)),
            idle: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Acquires a clean pooled TCP connection or dials a new SSRF-validated socket.
    pub async fn acquire(&self, host: &str, port: u16) -> Result<PooledUpstream> {
        let permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow::anyhow!("upstream pool closed"))?;
        let key = format!("{}:{port}", host.trim().to_ascii_lowercase());

        // Try reusing a fresh, non-expired, live idle socket first.
        // Non-blocking `try_read` detects peer-closed EOF sockets (`Ok(0)`) or broken pipes
        // before handing them to a client—avoiding stale EOF errors after idle DB timeouts.
        while let Some(candidate) = self.pop_idle(&key) {
            if candidate.returned_at.elapsed() > self.config.idle_ttl {
                continue;
            }
            let mut probe = [0u8; 1];
            let alive = matches!(
                candidate.stream.try_read(&mut probe),
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock
            );
            if alive {
                return Ok(PooledUpstream {
                    key,
                    stream: Some(candidate.stream),
                    idle: self.idle.clone(),
                    max_idle: self.config.max_idle_per_target,
                    _permit: permit,
                    reused: true,
                });
            }
        }

        // SSRF-checked pinned DNS dial.
        let addrs: Vec<SocketAddr> = self.egress.resolve_pinned(host, port).await?;
        let mut last_err = None;
        for addr in addrs {
            match tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(addr)).await
            {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(PooledUpstream {
                        key,
                        stream: Some(stream),
                        idle: self.idle.clone(),
                        max_idle: self.config.max_idle_per_target,
                        _permit: permit,
                        reused: false,
                    });
                }
                Ok(Err(err)) => last_err = Some(err.into()),
                Err(_) => {
                    last_err = Some(anyhow::anyhow!(
                        "connect to {addr} timed out after {:?}",
                        self.config.connect_timeout
                    ))
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("failed to connect to {host}:{port}")))
    }

    pub fn idle_count(&self, host: &str, port: u16) -> usize {
        let key = format!("{}:{port}", host.trim().to_ascii_lowercase());
        self.idle
            .lock()
            .ok()
            .and_then(|m| m.get(&key).map(VecDeque::len))
            .unwrap_or(0)
    }

    fn pop_idle(&self, key: &str) -> Option<IdleConn> {
        let mut guard = self.idle.lock().ok()?;
        guard.get_mut(key)?.pop_front()
    }
}

/// Checked-out pooled upstream socket. Defaults to **discard-on-drop** unless
/// [`PooledUpstream::release_clean`] is explicitly called.
pub struct PooledUpstream {
    key: String,
    stream: Option<TcpStream>,
    idle: Arc<Mutex<HashMap<String, VecDeque<IdleConn>>>>,
    max_idle: usize,
    _permit: OwnedSemaphorePermit,
    reused: bool,
}

impl PooledUpstream {
    pub fn was_reused(&self) -> bool {
        self.reused
    }

    pub fn stream_mut(&mut self) -> Result<&mut TcpStream> {
        self.stream
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("pooled stream already consumed"))
    }

    /// Returns the engine-specific session-reset statement (`DISCARD ALL` / `RESET CONNECTION`)
    /// that session-mode poolers should execute before calling [`PooledUpstream::release_clean`].
    pub const fn session_reset_sql(engine: VirtualEngine) -> Option<&'static str> {
        match engine {
            VirtualEngine::Postgres => Some("DISCARD ALL"),
            VirtualEngine::Mysql | VirtualEngine::Mariadb => Some("RESET CONNECTION"),
            _ => None,
        }
    }

    /// Returns a clean, idle, out-of-transaction socket to the pool.
    pub fn release_clean(mut self) {
        if let Some(stream) = self.stream.take() {
            if let Ok(mut guard) = self.idle.lock() {
                let q = guard.entry(self.key.clone()).or_default();
                if q.len() < self.max_idle {
                    q.push_back(IdleConn {
                        stream,
                        returned_at: Instant::now(),
                    });
                }
            }
        }
    }

    /// Explicitly shuts down and discards a dirty/killed socket.
    pub async fn discard(mut self) {
        if let Some(mut stream) = self.stream.take() {
            let _ = stream.shutdown().await;
        }
    }
}
