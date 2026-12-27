// SPDX-License-Identifier: Apache-2.0
//! Upstream SSRF & egress firewall (`EgressGuard`) plus per-IP/per-tunnel
//! handshake rate limiting (`HandshakeRateLimiter`).
//!
//! Blocks dials and redirects to loopback (unless explicitly opted in),
//! link-local (`169.254.0.0/16`, `fe80::/10`), cloud metadata endpoints
//! (`169.254.169.254`, `100.100.100.200`, `168.63.129.16`, `fd00:ec2::254`),
//! and IPv4-mapped IPv6 bypasses across HTTP/gRPC proxies and DuckDB `httpfs`.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use url::Url;

/// IPv4 or IPv6 CIDR block for allowlist/denylist rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CidrBlock {
    pub network: IpAddr,
    pub prefix_len: u8,
}

impl CidrBlock {
    pub fn parse(raw: &str) -> Result<Self> {
        let (addr_str, prefix_str) = raw
            .trim()
            .split_once('/')
            .with_context(|| format!("invalid CIDR '{raw}', expected <ip>/<prefix>"))?;
        let network: IpAddr = addr_str
            .parse()
            .with_context(|| format!("invalid CIDR IP '{addr_str}'"))?;
        let prefix_len: u8 = prefix_str
            .parse()
            .with_context(|| format!("invalid CIDR prefix '{prefix_str}'"))?;
        let max = match network {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        ensure!(
            prefix_len <= max,
            "CIDR prefix /{prefix_len} exceeds max /{max}"
        );
        Ok(Self {
            network,
            prefix_len,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(target)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX.checked_shl(32 - u32::from(self.prefix_len)).unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(target) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(target)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix_len))
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(target) & mask)
            }
            _ => false,
        }
    }
}

/// Policy configuration for [`EgressGuard`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// If non-empty, only hostnames matching one of these exact or `*.suffix` patterns are permitted.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    /// If non-empty, resolved IPs must fall inside at least one allowed CIDR.
    #[serde(default)]
    pub allowed_cidrs: Vec<String>,
    /// Explicitly allow loopback (`127.0.0.0/8`, `::1`) for local development.
    #[serde(default)]
    pub allow_loopback: bool,
    /// Explicitly allow RFC1918/ULA private VPC addresses (default `true` for VPC upstreams;
    /// set `false` for public-only DuckDB `httpfs` fetches).
    #[serde(default = "default_true")]
    pub allow_private_vpc: bool,
}

fn default_true() -> bool {
    true
}

/// Deterministic SSRF & egress firewall.
#[derive(Debug, Clone)]
pub struct EgressGuard {
    allowed_hosts: Vec<String>,
    allowed_cidrs: Vec<CidrBlock>,
    allow_loopback: bool,
    allow_private_vpc: bool,
}

impl EgressGuard {
    pub fn new(policy: EgressPolicy) -> Result<Self> {
        let mut allowed_cidrs = Vec::with_capacity(policy.allowed_cidrs.len());
        for raw in &policy.allowed_cidrs {
            allowed_cidrs.push(CidrBlock::parse(raw)?);
        }
        let allowed_hosts = policy
            .allowed_hosts
            .into_iter()
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        Ok(Self {
            allowed_hosts,
            allowed_cidrs,
            allow_loopback: policy.allow_loopback,
            allow_private_vpc: policy.allow_private_vpc,
        })
    }

    /// Validates an IP address against metadata, link-local, loopback, private VPC, and CIDR allowlist rules.
    pub fn check_ip(&self, ip: IpAddr) -> Result<()> {
        // Normalize IPv4-mapped / IPv4-compatible IPv6 addresses (`::ffff:169.254.169.254`).
        let canonical = match ip {
            IpAddr::V6(v6) if !v6.is_loopback() => v6.to_ipv4().map(IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };

        // Hard-deny metadata, unspecified, link-local, multicast, and broadcast unconditionally.
        let hard_denied = match canonical {
            IpAddr::V4(v4) => {
                v4.octets()[0] == 0
                    || v4.is_link_local() // covers 169.254.169.254 (AWS/GCP/Azure IMDS)
                    || v4.is_multicast()
                    || v4.is_broadcast()
                    || v4 == Ipv4Addr::new(100, 100, 100, 200) // Alibaba Cloud metadata
                    || v4 == Ipv4Addr::new(168, 63, 129, 16) // Azure WireServer
            }
            IpAddr::V6(v6) => {
                v6.is_unspecified()
                    || v6.is_unicast_link_local()
                    || v6.is_multicast()
                    || v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] // AWS IPv6 IMDS
            }
        };
        if hard_denied {
            bail!("egress blocked: {canonical} is a prohibited metadata/link-local/special address");
        }

        let is_loopback = match canonical {
            IpAddr::V4(v4) => v4.is_loopback(),
            IpAddr::V6(v6) => v6.is_loopback(),
        };
        if is_loopback && !self.allow_loopback {
            bail!("egress blocked: loopback address {canonical} is prohibited");
        }

        if !self.allow_private_vpc {
            let is_private = match canonical {
                IpAddr::V4(v4) => {
                    v4.is_private()
                        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
                }
                IpAddr::V6(v6) => is_ipv6_ula(v6),
            };
            if is_private {
                bail!("egress blocked: private RFC1918/ULA address {canonical} is prohibited by policy");
            }
        }

        if !self.allowed_cidrs.is_empty() && !self.allowed_cidrs.iter().any(|c| c.contains(canonical))
        {
            bail!("egress blocked: {canonical} is outside configured allowed_cidrs");
        }
        Ok(())
    }

    /// Validates a hostname against the optional `allowed_hosts` allowlist and metadata hostname aliases.
    pub fn check_host(&self, host: &str) -> Result<()> {
        let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
        ensure!(!lower.is_empty(), "egress host must not be empty");
        // Block well-known cloud metadata hostnames before DNS resolution.
        if matches!(
            lower.as_str(),
            "metadata.google.internal"
                | "metadata.goog"
                | "metadata"
                | "instance-data"
                | "instance-data.ec2.internal"
        ) {
            bail!("egress blocked: cloud metadata hostname '{lower}' is prohibited");
        }

        if let Ok(ip) = lower.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            self.check_ip(ip)?;
        }

        if !self.allowed_hosts.is_empty() {
            let matched = self.allowed_hosts.iter().any(|pattern| {
                if let Some(suffix) = pattern.strip_prefix("*.") {
                    lower == suffix || lower.ends_with(&format!(".{suffix}"))
                } else {
                    lower == *pattern
                }
            });
            ensure!(
                matched,
                "egress blocked: host '{lower}' is not in allowed_hosts"
            );
        }
        Ok(())
    }

    /// Validates an HTTP/HTTPS URL (e.g. for OpenBao, JWKS, or DuckDB `httpfs`)
    /// and resolves + pins every DNS answer before returning safe socket addresses.
    pub async fn validate_and_resolve_url(&self, raw_url: &str) -> Result<(Url, Vec<SocketAddr>)> {
        let parsed = Url::parse(raw_url).with_context(|| format!("invalid URL '{raw_url}'"))?;
        ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "egress blocked: unsupported URL scheme '{}'",
            parsed.scheme()
        );
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("egress URL missing host"))?;
        self.check_host(host)?;
        let port = parsed
            .port_or_known_default()
            .ok_or_else(|| anyhow::anyhow!("egress URL missing port"))?;
        let addrs = self.resolve_pinned(host, port).await?;
        Ok((parsed, addrs))
    }

    /// Resolves `(host, port)` and validates EVERY returned IP so DNS rebinding /
    /// dual-A-record SSRF cannot slip past the guard.
    pub async fn resolve_pinned(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        self.check_host(host)?;
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .with_context(|| format!("DNS lookup failed for {host}:{port}"))?
            .collect();
        ensure!(!addrs.is_empty(), "host '{host}' resolved to no addresses");
        for addr in &addrs {
            self.check_ip(addr.ip())?;
        }
        Ok(addrs)
    }

    /// Validates `raw_url`, resolves & checks all IPs, and returns a `reqwest::Client`
    /// pinned directly to those validated `SocketAddr`s (`resolve_to_addrs`), with
    /// system proxies and redirects disabled—eliminating DNS-rebinding TOCTOU races.
    pub async fn pinned_http_client(
        &self,
        raw_url: &str,
        timeout: Duration,
    ) -> Result<(Url, reqwest::Client)> {
        let (parsed, addrs) = self.validate_and_resolve_url(raw_url).await?;
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("egress URL missing host"))?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .resolve_to_addrs(host, &addrs)
            .build()
            .context("build SSRF-pinned HTTP client")?;
        Ok((parsed, client))
    }
}

fn is_ipv6_ula(v6: Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

/// Per-IP / per-tunnel token-bucket handshake rate limiter protecting TLS & wire
/// listeners against handshake floods and slowloris exhaustion.
#[derive(Debug)]
pub struct HandshakeRateLimiter {
    max_per_window: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, (u32, Instant)>>,
}

impl HandshakeRateLimiter {
    pub fn new(max_per_window: u32, window: Duration) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window: window.max(Duration::from_millis(100)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `Ok(())` if `key` (client IP or tunnel ID) is within its handshake budget,
    /// or `Err(...)` if throttled.
    pub fn check_and_record(&self, key: &str) -> Result<()> {
        let now = Instant::now();
        let mut guard = self
            .buckets
            .lock()
            .map_err(|_| anyhow::anyhow!("rate limiter lock poisoned"))?;
        // Opportunistic sweep to keep memory bounded under distributed scans.
        if guard.len() > 4096 {
            guard.retain(|_, (_, started)| now.duration_since(*started) < self.window);
        }
        let entry = guard.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            *entry = (1, now);
            return Ok(());
        }
        if entry.0 >= self.max_per_window {
            bail!(
                "handshake rate limit exceeded for '{key}' ({} per {}s)",
                self.max_per_window,
                self.window.as_secs()
            );
        }
        entry.0 += 1;
        Ok(())
    }
}
