// SPDX-License-Identifier: Apache-2.0

//! `backwrite wire serve` — routed through the unified `bw-gateway` security pipeline
//! (`GatewayServer`) so all wire sessions enforce TLS/mTLS, RBAC, Universal Command Control,
//! compiled ACLs, PII masking, rate limits, and audit logging.
//!
//! Fails closed on non-loopback bindings (`0.0.0.0` or external IPs) without TLS + auth.

use anyhow::{bail, Result};
use bw_engine::catalog::EngineKind;
use bw_gateway::{
    load_tls_server_config_with_mtls, open_gateway_pipeline, GatewayRole, GatewayServer,
    SessionContext, StartProxyOptions, TargetEnvironment,
};
use clap::{Args, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Subcommands under `backwrite wire`.
#[derive(Subcommand, Debug)]
pub enum WireCommands {
    /// Start the database wire proxy (routed through `bw-gateway`).
    Serve(WireArgs),
}

/// Proxy settings.
#[derive(Args, Debug)]
pub struct WireArgs {
    /// Address to listen on, for example `127.0.0.1:6432`.
    #[arg(long)]
    pub listen: SocketAddr,
    /// Primary database address.
    #[arg(long)]
    pub backend: SocketAddr,
    /// Target database engine (`postgres`, `mysql`, `mariadb`, `redis`, `valkey`, `mongo`, `clickhouse`).
    #[arg(long)]
    pub protocol: Option<String>,
    /// Optional branch label recorded in audit logs (default `"main"`).
    #[arg(long, default_value = "main")]
    pub branch: String,
    /// Optional agent identity for local sessions (default `"wire-cli"`).
    #[arg(long, default_value = "wire-cli")]
    pub agent: String,
    /// Optional Backwrite home directory (defaults to `~/.backwrite`).
    #[arg(long)]
    pub bw_home: Option<PathBuf>,
    /// Optional PEM TLS certificate path (required for non-loopback bindings).
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// Optional PEM TLS private key path (required for non-loopback bindings).
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    /// Optional PEM mTLS client CA bundle path.
    #[arg(long)]
    pub mtls_ca: Option<PathBuf>,
    /// Explicit escape hatch for local loopback development without TLS (restricted strictly to `127.0.0.1` / `::1`).
    #[arg(long, default_value_t = false)]
    pub unsafe_local_dev_only: bool,
}

/// Validates bind-address security posture (fail-closed on non-loopback plaintext bindings).
///
/// # Errors
/// Returns an error if binding a non-loopback address without TLS, or if `--unsafe-local-dev-only`
/// is combined with a non-loopback address.
pub fn validate_wire_bind_security(args: &WireArgs) -> Result<()> {
    let is_loopback = args.listen.ip().is_loopback();
    let has_tls = args.tls_cert.is_some() && args.tls_key.is_some();
    if args.tls_cert.is_some() != args.tls_key.is_some() {
        bail!("--tls-cert and --tls-key must both be provided together");
    }
    if !is_loopback && !has_tls {
        bail!(
            "refusing to bind non-loopback address '{}' without TLS (--tls-cert + --tls-key); \
             bind to 127.0.0.1 or configure TLS/mTLS (prefer `backwrite gateway start`)",
            args.listen
        );
    }
    if args.unsafe_local_dev_only && !is_loopback {
        bail!(
            "--unsafe-local-dev-only is restricted strictly to loopback addresses (127.0.0.1 / ::1), not '{}'",
            args.listen
        );
    }
    Ok(())
}

/// Runs the unified `bw-gateway` wire proxy until Ctrl-C.
///
/// # Errors
/// Returns an error for insecure non-loopback binding, unknown protocol, or listener failure.
pub async fn handle_wire(action: WireCommands) -> Result<()> {
    match action {
        WireCommands::Serve(args) => {
            validate_wire_bind_security(&args)?;
            let proto_label = args.protocol.as_deref().unwrap_or("postgres");
            eprintln!(
                "deprecated: `backwrite wire serve --listen {} --backend {} --protocol {}` now routes through unified `bw-gateway`; migrate to `backwrite gateway start --branch {}`",
                args.listen, args.backend, proto_label, args.branch
            );
            let engine = match args.protocol.as_deref() {
                None => EngineKind::Postgres,
                Some(raw) => EngineKind::parse_wire_alias(raw)
                    .ok_or_else(|| anyhow::anyhow!("unknown protocol '{raw}'"))?,
            };
            let bw_home = args.bw_home.unwrap_or_else(|| {
                std::env::var_os("HOME")
                    .or_else(|| std::env::var_os("USERPROFILE"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".backwrite")
            });
            let mut pipeline = open_gateway_pipeline(&bw_home)?;
            let tls_config = match (args.tls_cert.as_deref(), args.tls_key.as_deref()) {
                (Some(cert), Some(key)) => {
                    pipeline.config.gateway.require_tls = true;
                    pipeline.config.gateway.mtls_enabled = args.mtls_ca.is_some();
                    Some(load_tls_server_config_with_mtls(
                        cert,
                        key,
                        args.mtls_ca.as_deref(),
                    )?)
                }
                _ => None,
            };
            let server = GatewayServer::new(pipeline);
            let route = server
                .start_proxy(StartProxyOptions {
                    instance: "wire".to_string(),
                    branch_id: args.branch.clone(),
                    engine,
                    environment: TargetEnvironment::CowBranch,
                    bind_addr: args.listen,
                    upstream_addr: args.backend,
                    default_session: SessionContext {
                        agent_id: args.agent,
                        role: GatewayRole::BranchDev,
                        tenant_id: None,
                        branch_scope: Some(args.branch),
                        token_id: None,
                        expires_at: None,
                    },
                    tls_config,
                })
                .await?;
            eprintln!(
                "backwrite gateway wire proxy listening on {} -> {} ({:?})",
                route.listen_addr, route.upstream_addr, route.engine
            );
            tokio::signal::ctrl_c().await?;
            server.stop_all_and_wait().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_args(listen: &str) -> WireArgs {
        WireArgs {
            listen: listen.parse().unwrap(),
            backend: "127.0.0.1:5432".parse().unwrap(),
            protocol: Some("postgres".into()),
            branch: "main".into(),
            agent: "wire-cli".into(),
            bw_home: None,
            tls_cert: None,
            tls_key: None,
            mtls_ca: None,
            unsafe_local_dev_only: false,
        }
    }

    #[test]
    fn wire_serve_blocks_non_loopback_plaintext_by_default() {
        let mut args = sample_args("0.0.0.0:6432");
        assert!(
            validate_wire_bind_security(&args).is_err(),
            "0.0.0.0 plaintext binding must be rejected"
        );
        // Even with --unsafe-local-dev-only, 0.0.0.0 must STILL be rejected!
        args.unsafe_local_dev_only = true;
        assert!(
            validate_wire_bind_security(&args).is_err(),
            "--unsafe-local-dev-only must not permit 0.0.0.0"
        );
        // Loopback 127.0.0.1 is allowed
        let local = sample_args("127.0.0.1:6432");
        assert!(validate_wire_bind_security(&local).is_ok());
    }

    #[test]
    fn wire_serve_pipeline_blocks_unauthenticated_drop_table() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pipeline = open_gateway_pipeline(dir.path()).expect("open pipeline");
        let session = SessionContext {
            agent_id: "wire-cli".into(),
            role: GatewayRole::BranchDev,
            tenant_id: None,
            branch_scope: Some("main".into()),
            token_id: None,
            expires_at: None,
        };
        let res = pipeline.prepare_sql(
            &session,
            "main",
            EngineKind::Postgres,
            TargetEnvironment::CowBranch,
            "DROP TABLE users",
            &std::collections::HashMap::new(),
        );
        assert!(
            res.is_err(),
            "unified wire serve pipeline must reject DROP TABLE for non-admin"
        );
    }
}
