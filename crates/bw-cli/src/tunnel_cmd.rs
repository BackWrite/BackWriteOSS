// SPDX-License-Identifier: Apache-2.0
//! Zero-trust tunnel supervisors (`bw tunnel tailscale|zrok|cloudflare`).

use anyhow::{bail, Context, Result};
use bw_connectivity::tunnels::{
    render_cloudflared_ingress_yaml, TailscaleWhoIsClient, ZrokShareSpec,
};
use clap::{Args, Subcommand};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::process::Command;

#[derive(Debug, Subcommand)]
pub enum TunnelCommands {
    /// Tailscale tsnet sidecar supervisor & LocalAPI WhoIs lookup (`bw tunnel tailscale`).
    Tailscale {
        #[command(subcommand)]
        action: TailscaleTunnelCommands,
    },
    /// zrok / OpenZiti dark-port private share supervisor (`bw tunnel zrok`).
    Zrok(ZrokUpArgs),
    /// Cloudflare outbound-only tunnel supervisor (`bw tunnel cloudflare`).
    Cloudflare(CloudflareUpArgs),
}

#[derive(Debug, Subcommand)]
pub enum TailscaleTunnelCommands {
    /// Launch and supervise the embedded `tsnet` Go sidecar (`bw tunnel tailscale up`).
    Up {
        /// MagicDNS hostname advertised on the Tailnet.
        #[arg(long, default_value = "backwrite-proxy")]
        hostname: String,
        /// Tailnet port exposed to authorized Tailnet peers.
        #[arg(long, default_value_t = 5432)]
        listen_port: u16,
        /// Backwrite loopback gateway address to relay traffic into.
        #[arg(long, default_value = "127.0.0.1:5432")]
        target: String,
        /// Loopback port for the sidecar's LocalAPI WhoIs proxy.
        #[arg(long, default_value_t = 41112)]
        whois_port: u16,
        /// Path to prebuilt `bw-tsnet-sidecar` binary (searches PATH / $BACKWRITE_HOME/bin if omitted).
        #[arg(long)]
        sidecar_bin: Option<PathBuf>,
        /// Persistent tsnet state directory (defaults to $BACKWRITE_HOME/tsnet/<hostname>).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Query Tailscale LocalAPI `WhoIs` over Unix socket or loopback HTTP (`bw tunnel tailscale whois`).
    Whois {
        /// Peer socket address (e.g. `100.64.0.12:51234`).
        peer_addr: SocketAddr,
        /// Unix domain socket path (defaults to `/var/run/tailscale/tailscaled.sock` when `--localapi` is unset).
        #[arg(long)]
        sock: Option<PathBuf>,
        /// Loopback HTTP LocalAPI endpoint (e.g. `http://127.0.0.1:41112`).
        #[arg(long)]
        localapi: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct ZrokUpArgs {
    /// Unique share label.
    #[arg(long, default_value = "backwrite-gateway")]
    pub name: String,
    /// Backend mode (`tcpTunnel` for wire DBs, `proxy` for HTTP/MCP).
    #[arg(long, default_value = "tcpTunnel")]
    pub backend_mode: String,
    /// Loopback Backwrite target (e.g. `127.0.0.1:5432` or `http://127.0.0.1:7432`).
    #[arg(long, default_value = "127.0.0.1:5432")]
    pub target: String,
    /// Optional OAuth provider (`github`, `google`) for public `/mcp` shares.
    #[arg(long)]
    pub oauth_provider: Option<String>,
}

#[derive(Debug, Args)]
pub struct CloudflareUpArgs {
    /// Cloudflare Tunnel UUID.
    #[arg(long)]
    pub tunnel_id: String,
    /// Public/Access hostname routed through the tunnel.
    #[arg(long)]
    pub hostname: String,
    /// Loopback Backwrite service URL (`tcp://127.0.0.1:5432` or `http://127.0.0.1:7432`).
    #[arg(long, default_value = "tcp://127.0.0.1:5432")]
    pub target: String,
    /// Print generated `cloudflared` ingress YAML without launching `cloudflared`.
    #[arg(long)]
    pub dry_run: bool,
}

pub async fn run(home: &Path, action: TunnelCommands, json: bool) -> Result<()> {
    match action {
        TunnelCommands::Tailscale { action } => match action {
            TailscaleTunnelCommands::Whois {
                peer_addr,
                sock,
                localapi,
            } => {
                let client = if let Some(url) = localapi {
                    TailscaleWhoIsClient::new(url)?
                } else {
                    let path =
                        sock.unwrap_or_else(|| PathBuf::from("/var/run/tailscale/tailscaled.sock"));
                    TailscaleWhoIsClient::from_unix_socket(path)?
                };
                let identity = client.whois(peer_addr).await?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&identity)?);
                } else {
                    println!(
                        "Tailscale WhoIs ({peer_addr}): agent_id={}, role={}, magic_dns={:?}, tags={:?}",
                        identity.agent_id, identity.role, identity.magic_dns, identity.tags
                    );
                }
            }
            TailscaleTunnelCommands::Up {
                hostname,
                listen_port,
                target,
                whois_port,
                sidecar_bin,
                state_dir,
            } => {
                let bin = sidecar_bin.unwrap_or_else(|| {
                    let local = home.join("bin").join("bw-tsnet-sidecar");
                    if local.exists() {
                        local
                    } else {
                        PathBuf::from("bw-tsnet-sidecar")
                    }
                });
                let state = state_dir.unwrap_or_else(|| home.join("tsnet").join(&hostname));
                std::fs::create_dir_all(&state).context("create tsnet state dir")?;
                let mut cmd = Command::new(&bin);
                cmd.args([
                    "--hostname",
                    &hostname,
                    "--listen-port",
                    &listen_port.to_string(),
                    "--target",
                    &target,
                    "--whois-port",
                    &whois_port.to_string(),
                    "--state-dir",
                    &state.display().to_string(),
                ])
                .kill_on_drop(true);
                println!(
                    "Starting Backwrite tsnet sidecar ({}) -> Tailnet :{listen_port} -> {target} (WhoIs on http://127.0.0.1:{whois_port}). Ctrl-C to stop.",
                    bin.display()
                );
                let mut child = cmd.spawn().with_context(|| {
                    format!(
                        "failed to spawn '{}' — build it with `cd deploy/tsnet-sidecar && go build -o bw-tsnet-sidecar .`",
                        bin.display()
                    )
                })?;
                tokio::select! {
                    status = child.wait() => {
                        let code = status.context("wait tsnet sidecar")?;
                        if !code.success() {
                            bail!("bw-tsnet-sidecar exited with status {code}");
                        }
                    }
                    _ = tokio::signal::ctrl_c() => {
                        let _ = child.kill().await;
                    }
                }
            }
        },
        TunnelCommands::Zrok(args) => {
            let spec = ZrokShareSpec {
                unique_name: args.name,
                backend_mode: args.backend_mode,
                target_loopback: args.target,
                oauth_provider: args.oauth_provider,
            };
            let cli_args = spec.share_args();
            println!(
                "Launching `zrok {}` (Ctrl-C to stop)...",
                cli_args.join(" ")
            );
            let mut child = Command::new("zrok")
                .args(&cli_args)
                .kill_on_drop(true)
                .spawn()
                .context("failed to spawn `zrok` (ensure zrok CLI is installed and enabled)")?;
            tokio::select! {
                status = child.wait() => {
                    let code = status.context("wait zrok")?;
                    if !code.success() {
                        bail!("zrok exited with status {code}");
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    let _ = child.kill().await;
                }
            }
        }
        TunnelCommands::Cloudflare(args) => {
            let yaml =
                render_cloudflared_ingress_yaml(&args.tunnel_id, &args.hostname, &args.target);
            if args.dry_run {
                println!("{yaml}");
                return Ok(());
            }
            let cfg_path = home.join(format!("cloudflared-{}.yml", args.tunnel_id));
            std::fs::write(&cfg_path, &yaml).context("write cloudflared ingress config")?;
            let mut child = Command::new("cloudflared")
                .args([
                    "tunnel",
                    "--config",
                    &cfg_path.display().to_string(),
                    "run",
                    &args.tunnel_id,
                ])
                .kill_on_drop(true)
                .spawn()
                .context("failed to spawn `cloudflared`")?;
            tokio::select! {
                status = child.wait() => {
                    let code = status.context("wait cloudflared")?;
                    if !code.success() {
                        bail!("cloudflared exited with status {code}");
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    let _ = child.kill().await;
                }
            }
        }
    }
    Ok(())
}
