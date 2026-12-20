// SPDX-License-Identifier: Apache-2.0

//! `backwrite wire serve`.

use anyhow::{Context, Result};
use bw_mask::MaskConfig;
use bw_wire::{Protocol, WireConfig};
use clap::{Args, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Subcommands under `backwrite wire`.
#[derive(Subcommand, Debug)]
pub enum WireCommands {
    /// Start the database wire proxy.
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
    /// Disposable branch address for DDL and unguarded writes.
    #[arg(long)]
    pub branch_backend: Option<SocketAddr>,
    /// Force a protocol (`postgres`, `mysql`, `redis`, `mongo`).
    #[arg(long)]
    pub protocol: Option<String>,
    /// Mask rules in YAML or JSON (`path`, `strategy`, `hash_key`).
    #[arg(long)]
    pub mask_file: Option<PathBuf>,
    /// Branch backend login user. MySQL cannot replay the client's login.
    #[arg(long)]
    pub branch_user: Option<String>,
    /// Environment variable that holds the branch password.
    /// Defaults to `BW_BRANCH_PASSWORD` when no file is given.
    #[arg(long)]
    pub branch_password_env: Option<String>,
    /// File that holds the branch password (first line).
    #[arg(long)]
    pub branch_password_file: Option<PathBuf>,
    /// Branch backend database.
    #[arg(long)]
    pub branch_database: Option<String>,
    /// Mask only responses from the branch backend; the primary stays plaintext.
    #[arg(long)]
    pub masked_branches_only: bool,
}

/// Runs the wire proxy until the process stops.
///
/// # Errors
/// Returns an error for an unknown protocol, a bad mask file or a bind failure.
pub async fn handle_wire(action: WireCommands) -> Result<()> {
    match action {
        WireCommands::Serve(args) => {
            let mut mask: MaskConfig = match &args.mask_file {
                Some(path) => {
                    let text = std::fs::read_to_string(path)
                        .with_context(|| format!("read {}", path.display()))?;
                    serde_yaml::from_str(&text)
                        .with_context(|| format!("parse {}", path.display()))?
                }
                None => MaskConfig {
                    masked_branches_only: args.masked_branches_only,
                    hash_key: None,
                    rules: Vec::new(),
                },
            };
            if args.masked_branches_only && mask.rules.is_empty() {
                anyhow::bail!("masked_branches_only needs at least one mask rule");
            }
            if args.masked_branches_only {
                mask.masked_branches_only = true;
            }
            let protocol = match args.protocol.as_deref() {
                None => None,
                Some("postgres" | "pg") => Some(Protocol::Postgres),
                Some("mysql" | "mariadb") => Some(Protocol::Mysql),
                Some("redis" | "valkey") => Some(Protocol::Redis),
                Some("mongo" | "mongodb") => Some(Protocol::Mongo),
                Some(other) => anyhow::bail!("unknown protocol {other}"),
            };
            let branch_password = match (&args.branch_password_env, &args.branch_password_file) {
                (Some(_), Some(_)) => {
                    anyhow::bail!("use either --branch-password-env or --branch-password-file")
                }
                (Some(name), None) => std::env::var(name)
                    .with_context(|| format!("read branch password from {name}"))?,
                (None, Some(path)) => std::fs::read_to_string(path)
                    .with_context(|| format!("read {}", path.display()))?
                    .trim_end_matches(['\r', '\n'])
                    .to_string(),
                (None, None) => std::env::var("BW_BRANCH_PASSWORD").unwrap_or_default(),
            };
            let branch_auth = args.branch_user.map(|user| bw_wire::MysqlBranchAuth {
                user,
                password: branch_password,
                database: args.branch_database,
            });
            let config = WireConfig {
                listen: args.listen,
                backend: args.backend,
                branch_backend: args.branch_backend,
                protocol,
                mask,
                branch_auth,
            };
            bw_wire::serve(config).await?;
        }
    }
    Ok(())
}
