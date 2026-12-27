// SPDX-License-Identifier: Apache-2.0
//! Zero-trust tunnel supervisors (`bw tunnel tailscale|zrok|cloudflare`).

use anyhow::{bail, Context, Result};
use bw_connectivity::egress::{EgressGuard, EgressPolicy};
use bw_connectivity::openziti::OpenZitiClient;
use bw_connectivity::tunnels::{
    parse_zrok_share_token, render_cloudflared_ingress_yaml, TailscaleWhoIsClient, ZrokShareSpec,
};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

#[derive(Debug, Serialize, Deserialize)]
struct SupervisedTunnelState {
    provider: String,
    name: String,
    pid: u32,
    target: String,
    share_token: Option<String>,
    started_at: String,
}

#[derive(Debug, Subcommand)]
pub enum TunnelCommands {
    /// Tailscale tsnet sidecar supervisor & LocalAPI WhoIs lookup (`bw tunnel tailscale`).
    Tailscale {
        #[command(subcommand)]
        action: TailscaleTunnelCommands,
    },
    /// zrok process supervisor & native OpenZiti dark-port listener (`bw tunnel zrok`).
    Zrok {
        #[command(subcommand)]
        action: ZrokTunnelCommands,
    },
    /// Cloudflare outbound-only tunnel supervisor (`bw tunnel cloudflare`).
    Cloudflare {
        #[command(subcommand)]
        action: CloudflareTunnelCommands,
    },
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

#[derive(Debug, Subcommand)]
pub enum ZrokTunnelCommands {
    /// Spawn and supervise `zrok share private` (or OAuth public share) and auto-parse the share token.
    Up {
        /// Unique tunnel label used for PID/token tracking.
        #[arg(long, default_value = "backwrite-gateway")]
        name: String,
        /// Backend mode (`tcpTunnel` for wire DBs, `proxy` for HTTP/MCP).
        #[arg(long, default_value = "tcpTunnel")]
        backend_mode: String,
        /// Loopback Backwrite target (e.g. `127.0.0.1:5432` or `http://127.0.0.1:7432`).
        #[arg(long, default_value = "127.0.0.1:5432")]
        target: String,
        /// Optional OAuth provider (`github`, `google`) for public `/mcp` shares.
        #[arg(long)]
        oauth_provider: Option<String>,
        /// Override `zrok` binary path.
        #[arg(long, default_value = "zrok")]
        zrok_bin: String,
    },
    /// Stop a supervised `zrok` share or access tunnel by name (`bw tunnel zrok down`).
    Down {
        /// Tunnel label passed to `bw tunnel zrok up --name`.
        #[arg(long, default_value = "backwrite-gateway")]
        name: String,
    },
    /// Spawn and supervise `zrok access private` binding a local loopback dark-port.
    Access {
        /// zrok share token emitted by `bw tunnel zrok up`.
        share_token: String,
        /// Local loopback bind address.
        #[arg(long, default_value = "127.0.0.1:5432")]
        bind: String,
        /// Unique local tunnel label.
        #[arg(long, default_value = "backwrite-access")]
        name: String,
        /// Override `zrok` binary path.
        #[arg(long, default_value = "zrok")]
        zrok_bin: String,
    },
    /// Native pure-Rust OpenZiti dark-port listener (no external `zrok` binary required).
    Openziti {
        /// Path to enrolled OpenZiti identity JSON (`ztAPI`, `id.cert`, `id.key`, `id.ca`).
        #[arg(long)]
        identity: PathBuf,
        /// Authorized OpenZiti service name to `Bind`.
        #[arg(long)]
        service: String,
        /// Loopback Backwrite gateway address (`127.0.0.1:<port>`).
        #[arg(long, default_value = "127.0.0.1:5432")]
        target: SocketAddr,
    },
}

#[derive(Debug, Subcommand)]
pub enum CloudflareTunnelCommands {
    /// Render ingress config and supervise `cloudflared tunnel run` (`bw tunnel cloudflare up`).
    Up {
        /// Cloudflare Tunnel UUID.
        #[arg(long)]
        tunnel_id: String,
        /// Public/Access hostname routed through the tunnel.
        #[arg(long)]
        hostname: String,
        /// Loopback Backwrite service URL (`tcp://127.0.0.1:5432` or `http://127.0.0.1:7432`).
        #[arg(long, default_value = "tcp://127.0.0.1:5432")]
        target: String,
        /// Print generated `cloudflared` ingress YAML without launching `cloudflared`.
        #[arg(long)]
        dry_run: bool,
        /// Override `cloudflared` binary path.
        #[arg(long, default_value = "cloudflared")]
        cloudflared_bin: String,
    },
    /// Stop a supervised `cloudflared` tunnel by Tunnel UUID (`bw tunnel cloudflare down`).
    Down {
        /// Cloudflare Tunnel UUID passed to `bw tunnel cloudflare up --tunnel-id`.
        #[arg(long)]
        tunnel_id: String,
    },
}

pub async fn run(home: &Path, action: TunnelCommands, json: bool) -> Result<()> {
    match action {
        TunnelCommands::Tailscale { action } => run_tailscale(home, action, json).await,
        TunnelCommands::Zrok { action } => run_zrok(home, action, json).await,
        TunnelCommands::Cloudflare { action } => run_cloudflare(home, action, json).await,
    }
}

async fn run_tailscale(home: &Path, action: TailscaleTunnelCommands, json: bool) -> Result<()> {
    match action {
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
    }
    Ok(())
}

async fn run_zrok(home: &Path, action: ZrokTunnelCommands, json: bool) -> Result<()> {
    match action {
        ZrokTunnelCommands::Up {
            name,
            backend_mode,
            target,
            oauth_provider,
            zrok_bin,
        } => {
            let spec = ZrokShareSpec {
                unique_name: name.clone(),
                backend_mode,
                target_loopback: target.clone(),
                oauth_provider,
            };
            let cli_args = spec.share_args();
            let mut child = Command::new(&zrok_bin)
                .args(&cli_args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .with_context(|| {
                    format!("failed to spawn `{zrok_bin}` (ensure zrok is installed and enabled)")
                })?;
            let pid = child.id().unwrap_or(0);
            let state_path = tunnel_state_path(home, "zrok", &name);
            let mut state = SupervisedTunnelState {
                provider: "zrok".to_string(),
                name: name.clone(),
                pid,
                target: target.clone(),
                share_token: None,
                started_at: chrono::Utc::now().to_rfc3339(),
            };
            write_tunnel_state(&state_path, &state)?;

            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(32);
            if let Some(stdout) = child.stdout.take() {
                let tx_out = tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if let Some(tok) = parse_zrok_share_token(&line) {
                            let _ = tx_out.send(tok).await;
                        }
                        eprintln!("[zrok] {line}");
                    }
                });
            }
            if let Some(stderr) = child.stderr.take() {
                let tx_err = tx.clone();
                tokio::spawn(async move {
                    let mut lines = BufReader::new(stderr).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        if let Some(tok) = parse_zrok_share_token(&line) {
                            let _ = tx_err.send(tok).await;
                        }
                        eprintln!("[zrok] {line}");
                    }
                });
            }
            drop(tx);

            if !json {
                println!(
                    "Supervising `{zrok_bin} {}` (pid={pid}). Waiting for share token (Ctrl-C to stop)...",
                    cli_args.join(" ")
                );
            }

            loop {
                tokio::select! {
                    maybe_tok = rx.recv(), if state.share_token.is_none() => {
                        if let Some(tok) = maybe_tok {
                            state.share_token = Some(tok.clone());
                            let _ = write_tunnel_state(&state_path, &state);
                            if json {
                                println!("{}", serde_json::to_string_pretty(&state)?);
                            } else {
                                println!("zrok share active -> token={tok} (connect via `bw tunnel zrok access {tok}`)");
                            }
                        }
                    }
                    status = child.wait() => {
                        let _ = std::fs::remove_file(&state_path);
                        let code = status.context("wait zrok")?;
                        if !code.success() {
                            bail!("zrok exited with status {code}");
                        }
                        break;
                    }
                    _ = tokio::signal::ctrl_c() => {
                        let _ = child.kill().await;
                        let _ = std::fs::remove_file(&state_path);
                        break;
                    }
                }
            }
        }
        ZrokTunnelCommands::Access {
            share_token,
            bind,
            name,
            zrok_bin,
        } => {
            let spec = ZrokShareSpec {
                unique_name: name.clone(),
                backend_mode: "tcpTunnel".to_string(),
                target_loopback: bind.clone(),
                oauth_provider: None,
            };
            let cli_args = spec.access_args(&share_token, &bind);
            let mut child = Command::new(&zrok_bin)
                .args(&cli_args)
                .kill_on_drop(true)
                .spawn()
                .with_context(|| format!("failed to spawn `{zrok_bin} access private`"))?;
            let pid = child.id().unwrap_or(0);
            let state_path = tunnel_state_path(home, "zrok", &name);
            let state = SupervisedTunnelState {
                provider: "zrok-access".to_string(),
                name: name.clone(),
                pid,
                target: bind.clone(),
                share_token: Some(share_token.clone()),
                started_at: chrono::Utc::now().to_rfc3339(),
            };
            write_tunnel_state(&state_path, &state)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!("zrok access private listening on {bind} (pid={pid}). Ctrl-C to stop.");
            }
            tokio::select! {
                status = child.wait() => {
                    let _ = std::fs::remove_file(&state_path);
                    let code = status.context("wait zrok access")?;
                    if !code.success() {
                        bail!("zrok access exited with status {code}");
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    let _ = child.kill().await;
                    let _ = std::fs::remove_file(&state_path);
                }
            }
        }
        ZrokTunnelCommands::Down { name } => {
            stop_supervised_tunnel(home, "zrok", &name, json)?;
        }
        ZrokTunnelCommands::Openziti {
            identity,
            service,
            target,
        } => {
            let client =
                OpenZitiClient::from_file(&identity, EgressGuard::new(EgressPolicy::default())?)?;
            let zt_session = client.authenticate().await?;
            let bind_session = client.create_bind_session(&zt_session, &service).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "provider": "openziti-native",
                        "service": bind_session.service_name,
                        "session_id": bind_session.session_id,
                        "edge_routers": bind_session.edge_routers.len(),
                        "target": target.to_string(),
                    }))?
                );
            } else {
                println!(
                    "OpenZiti native dark-port session {} bound for '{}' ({} edge routers) -> relaying to {target}. Ctrl-C to stop.",
                    bind_session.session_id,
                    bind_session.service_name,
                    bind_session.edge_routers.len()
                );
            }
            tokio::select! {
                res = client.bind_and_relay_once(&bind_session, target) => {
                    let (rx, tx) = res?;
                    if !json {
                        println!("OpenZiti dark-port stream closed (rx={rx}B, tx={tx}B).");
                    }
                }
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    }
    Ok(())
}

async fn run_cloudflare(home: &Path, action: CloudflareTunnelCommands, json: bool) -> Result<()> {
    match action {
        CloudflareTunnelCommands::Up {
            tunnel_id,
            hostname,
            target,
            dry_run,
            cloudflared_bin,
        } => {
            let yaml = render_cloudflared_ingress_yaml(&tunnel_id, &hostname, &target);
            if dry_run {
                println!("{yaml}");
                return Ok(());
            }
            let tunnels_dir = home.join("tunnels");
            std::fs::create_dir_all(&tunnels_dir).context("create tunnels dir")?;
            let cfg_path = tunnels_dir.join(format!("cloudflared-{tunnel_id}.yml"));
            std::fs::write(&cfg_path, &yaml).context("write cloudflared ingress config")?;

            let mut cmd = Command::new(&cloudflared_bin);
            if let Some(tok) = std::env::var("TUNNEL_TOKEN")
                .ok()
                .filter(|s| !s.trim().is_empty())
            {
                cmd.args(["tunnel", "--no-autoupdate", "run", "--token", &tok]);
            } else {
                cmd.args([
                    "tunnel",
                    "--no-autoupdate",
                    "--config",
                    &cfg_path.display().to_string(),
                    "run",
                    &tunnel_id,
                ]);
            }
            let mut child = cmd
                .kill_on_drop(true)
                .spawn()
                .with_context(|| format!("failed to spawn `{cloudflared_bin}`"))?;
            let pid = child.id().unwrap_or(0);
            let state_path = tunnel_state_path(home, "cloudflared", &tunnel_id);
            let state = SupervisedTunnelState {
                provider: "cloudflare".to_string(),
                name: tunnel_id.clone(),
                pid,
                target: target.clone(),
                share_token: None,
                started_at: chrono::Utc::now().to_rfc3339(),
            };
            write_tunnel_state(&state_path, &state)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!(
                    "Supervising `cloudflared` tunnel {tunnel_id} ({hostname} -> {target}, pid={pid}). Ctrl-C to stop."
                );
            }
            tokio::select! {
                status = child.wait() => {
                    let _ = std::fs::remove_file(&state_path);
                    let code = status.context("wait cloudflared")?;
                    if !code.success() {
                        bail!("cloudflared exited with status {code}");
                    }
                }
                _ = tokio::signal::ctrl_c() => {
                    let _ = child.kill().await;
                    let _ = std::fs::remove_file(&state_path);
                }
            }
        }
        CloudflareTunnelCommands::Down { tunnel_id } => {
            stop_supervised_tunnel(home, "cloudflared", &tunnel_id, json)?;
        }
    }
    Ok(())
}

fn tunnel_state_path(home: &Path, provider: &str, name: &str) -> PathBuf {
    let safe_name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    home.join("tunnels")
        .join(format!("{provider}-{safe_name}.json"))
}

fn write_tunnel_state(path: &Path, state: &SupervisedTunnelState) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).context("create tunnel state dir")?;
    }
    let body = serde_json::to_string_pretty(state)?;
    std::fs::write(path, body).with_context(|| format!("write '{}'", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn stop_supervised_tunnel(home: &Path, provider: &str, name: &str, json: bool) -> Result<()> {
    let state_path = tunnel_state_path(home, provider, name);
    if !state_path.exists() {
        bail!(
            "no active supervised {provider} tunnel named '{name}' found at '{}'",
            state_path.display()
        );
    }
    let raw = std::fs::read_to_string(&state_path).context("read tunnel state")?;
    let state: SupervisedTunnelState =
        serde_json::from_str(&raw).context("parse tunnel state JSON")?;
    terminate_pid(state.pid)?;
    let _ = std::fs::remove_file(&state_path);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "stopped": true,
                "provider": state.provider,
                "name": state.name,
                "pid": state.pid,
            }))?
        );
    } else {
        println!(
            "Stopped supervised {} tunnel '{}' (pid={}).",
            state.provider, state.name, state.pid
        );
    }
    Ok(())
}

fn terminate_pid(pid: u32) -> Result<()> {
    if pid == 0 {
        bail!("invalid supervised tunnel PID 0");
    }
    #[cfg(unix)]
    {
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .context("send SIGTERM to tunnel process")?;
        if !status.success() {
            bail!("failed to terminate tunnel pid {pid} (process may already have exited)");
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        let status = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .status()
            .context("terminate tunnel process via taskkill")?;
        if !status.success() {
            bail!("failed to terminate tunnel pid {pid}");
        }
        Ok(())
    }
}
