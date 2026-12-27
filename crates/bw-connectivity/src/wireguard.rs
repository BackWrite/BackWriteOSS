// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust userspace WireGuard tunnel powered by Cloudflare's `boringtun`
//! (enabled via `--features wireguard-boringtun`).
//!
//! Configuration parsing and key validation are always compiled so `bw-cli` and
//! `bw-daemon` can validate WireGuard / NetBird / Headscale tunnel descriptors
//! regardless of feature flags. When `wireguard-boringtun` is enabled, full
//! Noise_IKpsk2 handshakes, packet encapsulation/decapsulation, keepalive timers,
//! and async UDP userspace tunneling are available without kernel `wg` privileges.

use anyhow::{ensure, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use zeroize::Zeroizing;

/// Base64-encoded 32-byte Curve25519 key material with automatic zeroization on drop.
pub fn decode_wg_key(b64: &str) -> Result<Zeroizing<[u8; 32]>> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .context("decode WireGuard base64 key")?;
    ensure!(
        raw.len() == 32,
        "WireGuard key must be exactly 32 bytes (got {})",
        raw.len()
    );
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&raw);
    Ok(key)
}

/// Userspace WireGuard tunnel descriptor for sovereign VPC/mesh connectivity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireGuardTunnelConfig {
    /// Local UDP bind address (e.g. `0.0.0.0:51820` or `127.0.0.1:0`).
    pub listen_addr: SocketAddr,
    /// Remote WireGuard peer endpoint (`host:port`).
    pub peer_endpoint: SocketAddr,
    /// Local static Curve25519 private key (base64, 32 bytes).
    pub private_key_b64: String,
    /// Remote peer static Curve25519 public key (base64, 32 bytes).
    pub peer_public_key_b64: String,
    /// Optional 32-byte preshared key (base64) for post-quantum defense-in-depth.
    pub preshared_key_b64: Option<String>,
    /// Persistent keepalive interval in seconds (default 25s for NAT traversal).
    #[serde(default = "default_keepalive")]
    pub persistent_keepalive_sec: Option<u16>,
    /// Local tunnel interface CIDR (e.g. `10.200.0.2/24`).
    pub tunnel_cidr: String,
}

fn default_keepalive() -> Option<u16> {
    Some(25)
}

impl WireGuardTunnelConfig {
    /// Validates all Curve25519 keys, optional PSK, and CIDR before opening any socket.
    pub fn validate(&self) -> Result<()> {
        let _ = decode_wg_key(&self.private_key_b64).context("invalid private_key_b64")?;
        let _ = decode_wg_key(&self.peer_public_key_b64).context("invalid peer_public_key_b64")?;
        if let Some(psk) = &self.preshared_key_b64 {
            let _ = decode_wg_key(psk).context("invalid preshared_key_b64")?;
        }
        ensure!(
            self.tunnel_cidr.contains('/'),
            "tunnel_cidr must include prefix length (e.g. 10.200.0.2/24)"
        );
        Ok(())
    }
}

/// Returns `true` when this binary was compiled with `--features wireguard-boringtun`.
pub const fn boringtun_enabled() -> bool {
    cfg!(feature = "wireguard-boringtun")
}

#[cfg(feature = "wireguard-boringtun")]
pub mod native {
    //! Live `boringtun::noise::Tunn` userspace WireGuard session & async UDP pump.

    use super::{decode_wg_key, WireGuardTunnelConfig};
    use anyhow::{bail, Context, Result};
    use boringtun::noise::{Tunn, TunnResult};
    use boringtun::x25519::{PublicKey, StaticSecret};
    use std::net::SocketAddr;
    use tokio::net::UdpSocket;

    /// Outcome of decapsulating an inbound WireGuard UDP datagram.
    #[derive(Debug, Default, PartialEq, Eq)]
    pub struct DecapOutcome {
        /// Handshake response or keepalive packet to transmit back to the UDP peer.
        pub to_network: Option<Vec<u8>>,
        /// Decrypted inner IPv4/IPv6 packet ready for the local tunnel/gateway.
        pub to_tunnel: Option<Vec<u8>>,
    }

    /// Pure-Rust `boringtun` userspace WireGuard session wrapping `boringtun::noise::Tunn`.
    pub struct BoringTunSession {
        tunn: Box<Tunn>,
        peer_endpoint: SocketAddr,
    }

    impl BoringTunSession {
        /// Instantiates a new `boringtun::noise::Tunn` from validated base64 keys.
        pub fn new(cfg: &WireGuardTunnelConfig, index: u32) -> Result<Self> {
            cfg.validate()?;
            let priv_bytes = decode_wg_key(&cfg.private_key_b64)?;
            let peer_bytes = decode_wg_key(&cfg.peer_public_key_b64)?;
            let psk = match &cfg.preshared_key_b64 {
                Some(b64) => Some(*decode_wg_key(b64)?),
                None => None,
            };
            let static_private = StaticSecret::from(*priv_bytes);
            let peer_static_public = PublicKey::from(*peer_bytes);
            let tunn = Box::new(Tunn::new(
                static_private,
                peer_static_public,
                psk,
                cfg.persistent_keepalive_sec,
                index,
                None,
            ));
            Ok(Self {
                tunn,
                peer_endpoint: cfg.peer_endpoint,
            })
        }

        pub fn peer_endpoint(&self) -> SocketAddr {
            self.peer_endpoint
        }

        /// Builds a Noise_IKpsk2 handshake initiation packet ready to send over UDP.
        pub fn format_handshake_initiation(&mut self) -> Result<Vec<u8>> {
            let mut dst = vec![0u8; 2048];
            match self.tunn.format_handshake_initiation(&mut dst, false) {
                TunnResult::WriteToNetwork(packet) => Ok(packet.to_vec()),
                TunnResult::Err(e) => bail!("boringtun handshake initiation failed: {e:?}"),
                other => bail!("unexpected boringtun handshake initiation result: {other:?}"),
            }
        }

        /// Encapsulates a plaintext IP packet into an encrypted WireGuard UDP datagram.
        pub fn encapsulate_ip_packet(&mut self, ip_packet: &[u8]) -> Result<Vec<u8>> {
            let mut dst = vec![0u8; ip_packet.len() + 148];
            match self.tunn.encapsulate(ip_packet, &mut dst) {
                TunnResult::WriteToNetwork(packet) => Ok(packet.to_vec()),
                TunnResult::Done => Ok(Vec::new()),
                TunnResult::Err(e) => bail!("boringtun encapsulate failed: {e:?}"),
                other => bail!("unexpected boringtun encapsulate result: {other:?}"),
            }
        }

        /// Decapsulates an incoming WireGuard UDP datagram.
        pub fn decapsulate_udp(&mut self, udp_packet: &[u8]) -> Result<DecapOutcome> {
            let mut dst = vec![0u8; udp_packet.len().max(2048) + 148];
            match self.tunn.decapsulate(None, udp_packet, &mut dst) {
                TunnResult::Done => Ok(DecapOutcome::default()),
                TunnResult::WriteToNetwork(resp) => Ok(DecapOutcome {
                    to_network: Some(resp.to_vec()),
                    to_tunnel: None,
                }),
                TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                    Ok(DecapOutcome {
                        to_network: None,
                        to_tunnel: Some(ip.to_vec()),
                    })
                }
                TunnResult::Err(e) => bail!("boringtun decapsulate failed: {e:?}"),
            }
        }

        /// Drives periodic WireGuard timers (keepalives / rekeys) and returns any UDP packet to emit.
        pub fn tick_timers(&mut self) -> Result<Option<Vec<u8>>> {
            let mut dst = vec![0u8; 2048];
            match self.tunn.update_timers(&mut dst) {
                TunnResult::WriteToNetwork(pkt) => Ok(Some(pkt.to_vec())),
                TunnResult::Done => Ok(None),
                TunnResult::Err(e) => bail!("boringtun timer error: {e:?}"),
                _ => Ok(None),
            }
        }
    }

    /// Async UDP userspace WireGuard socket wrapper.
    pub struct WireGuardUdpTunnel {
        socket: UdpSocket,
        session: BoringTunSession,
    }

    impl WireGuardUdpTunnel {
        pub async fn bind(cfg: &WireGuardTunnelConfig, index: u32) -> Result<Self> {
            let session = BoringTunSession::new(cfg, index)?;
            let socket = UdpSocket::bind(cfg.listen_addr)
                .await
                .with_context(|| format!("bind WireGuard UDP socket on {}", cfg.listen_addr))?;
            Ok(Self { socket, session })
        }

        pub fn local_addr(&self) -> Result<SocketAddr> {
            self.socket.local_addr().context("WireGuard UDP local_addr")
        }

        pub async fn initiate_handshake(&mut self) -> Result<()> {
            let pkt = self.session.format_handshake_initiation()?;
            self.socket
                .send_to(&pkt, self.session.peer_endpoint())
                .await
                .context("send WireGuard handshake initiation")?;
            Ok(())
        }

        pub async fn send_ip_packet(&mut self, ip_packet: &[u8]) -> Result<()> {
            let pkt = self.session.encapsulate_ip_packet(ip_packet)?;
            if !pkt.is_empty() {
                self.socket
                    .send_to(&pkt, self.session.peer_endpoint())
                    .await
                    .context("send WireGuard encrypted UDP datagram")?;
            }
            Ok(())
        }

        pub async fn recv_and_process(&mut self) -> Result<Option<Vec<u8>>> {
            let mut buf = vec![0u8; 65535];
            let (n, src) = self.socket.recv_from(&mut buf).await?;
            let outcome = self.session.decapsulate_udp(&buf[..n])?;
            if let Some(resp) = outcome.to_network {
                self.socket.send_to(&resp, src).await?;
            }
            Ok(outcome.to_tunnel)
        }
    }
}
