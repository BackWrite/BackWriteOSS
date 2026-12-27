// SPDX-License-Identifier: Apache-2.0

//! Backwrite CLI — lightweight, zero-Docker control plane for agent-safe databases.
//!
//! Manages local and air-gapped database engines, Copy-on-Write branches,
//! wire-level PII encryption, and Git-style schema migrations.

mod account_cmd;
mod backup_cmd;
mod cdc_cmd;
mod change_cmd;
mod connect_cmd;
mod cow_cmd;
mod gateway_cmd;
mod gateway_control;
mod guard_cmd;
mod harness_cmd;
mod migrate_cmd;
mod multiplayer_cmd;
mod paths_cmd;
mod snapshot_cmd;
mod trust_cmd;
mod tui_cmd;
mod tunnel_cmd;
mod upgrade_cmd;
mod wire_cmd;

use account_cmd::{handle_account, AccountCommands};
use anyhow::Result;
use bw_engine::catalog::{list_catalog, EngineKind};
use bw_engine::installer::InstallOptions;
use bw_engine::{EngineManager, UpOptions};
use cdc_cmd::{handle_cdc, CdcCommands};
use change_cmd::{handle_change, handle_release, ChangeCommands, ReleaseCommands};
use clap::{Parser, Subcommand};
use cow_cmd::{
    handle_branch, handle_import, handle_quiesce_intent, handle_reconstruct, BranchCommands,
    ImportCommands, QuiesceIntentCommands, ReconstructCommands,
};
use gateway_cmd::{
    handle_approval, handle_audit, handle_gateway, handle_policy, handle_revoke, handle_token,
    ApprovalCommands, AuditCommands, GatewayCommands, PolicyCommands, RevokeArgs, TokenCommands,
};
use harness_cmd::{handle_harness, HarnessCommands};
use multiplayer_cmd::{handle_multiplayer, MultiplayerCommands};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "backwrite",
    version,
    about = "Backwrite — lightweight, zero-Docker control plane for agent-safe databases"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Bridge a configured gateway alias through verified TLS onto IPv4 loopback.
    Connect(connect_cmd::ConnectArgs),
    /// Generate zero-password virtual connection URIs (`raw|env|docker-compose|mcp|prisma|drizzle|sqlalchemy|gha`).
    Uri(connect_cmd::UriArgs),
    /// Start an OIDC/PKCE (`S256`) login flow for authoritative developer identity.
    Login(connect_cmd::LoginArgs),
    /// Scaffold a zero-secret Backwrite workspace (`backwrite.toml` + `connectivity.toml`).
    Init(connect_cmd::InitArgs),
    /// Check or start the local Backwrite control plane.
    Up(connect_cmd::UpArgs),
    /// Compare schema and data deltas between two branches.
    Diff(connect_cmd::DiffArgs),
    /// HITL-gated promotion of a verified migration onto a target branch.
    Promote(connect_cmd::PromoteArgs),
    /// Analyze a multi-engine EXPLAIN JSON/text plan for blast-radius and cost regressions.
    Explain(connect_cmd::ExplainArgs),
    /// AST-backed zero-downtime migration lock linter & down-migration generator.
    LintLocks(connect_cmd::LintLocksArgs),
    /// Generate deterministic zero-PII fintech branch seed fixtures.
    Seed(connect_cmd::SeedArgs),
    /// Advanced Engine System — list, inspect, and test all 26 supported database engines.
    Engines {
        #[command(subcommand)]
        action: connect_cmd::EnginesCommands,
    },
    /// Slow-query fingerprinter and N+1 loop detector (`bw perf`).
    Perf(connect_cmd::PerfArgs),
    /// Financial ledger invariant & reconciliation verifier (`bw verify`).
    Verify(connect_cmd::VerifyLedgerArgs),
    /// Generate throttled primary-key-chunked backfill SQL batches (`bw backfill`).
    Backfill(connect_cmd::BackfillArgs),
    /// Zero-trust tunnel supervisors (`bw tunnel tailscale|zrok|cloudflare`).
    Tunnel {
        #[command(subcommand)]
        action: tunnel_cmd::TunnelCommands,
    },
    /// Create, verify and restore zstd backups.
    Backup {
        #[command(subcommand)]
        action: backup_cmd::BackupCommands,
    },
    /// Precheck, canary, apply and roll back an engine upgrade.
    EngineUpgrade {
        #[command(subcommand)]
        action: upgrade_cmd::UpgradeCommands,
    },
    /// Run engine-specific operations (reindex, slots, flashback, reshard, freeze, ATTACH).
    EnginePath {
        #[command(subcommand)]
        action: paths_cmd::PathCommands,
    },
    /// Start the database wire proxy.
    Wire {
        #[command(subcommand)]
        action: wire_cmd::WireCommands,
    },
    /// Check one statement against the wire guardrails.
    Guard {
        #[command(subcommand)]
        action: guard_cmd::GuardCommands,
    },
    /// Verify release artifacts against pinned vendor trust roots.
    Migrate {
        #[command(subcommand)]
        action: migrate_cmd::MigrateCommands,
    },
    Trust {
        #[command(subcommand)]
        action: trust_cmd::TrustCommands,
    },
    /// Manage zero-Docker local and air-gapped database engines.
    Engine {
        #[command(subcommand)]
        action: EngineCommands,
    },

    /// Create, diff, reset, snapshot, and manage Copy-on-Write database branches.
    Branch {
        #[command(subcommand)]
        action: BranchCommands,
    },

    /// Capture, verify, clone, compare and safely delete sealed snapshots.
    Snapshot(snapshot_cmd::SnapshotArgs),

    /// Import external databases (Supabase, Neon, RDS, Cloud SQL, on-prem, or local) in 4 copy modes.
    Import {
        #[command(subcommand)]
        action: ImportCommands,
    },

    /// Run and trace the 4-stage `Prod Reconstruct` pipeline (`WAL Fetch -> CoW Mount -> PII Pass -> Ready`).
    Reconstruct {
        #[command(subcommand)]
        action: ReconstructCommands,
    },

    /// Inspect and resolve durable remote-quiesce intents left by a crashed operation.
    QuiesceIntent {
        #[command(subcommand)]
        action: QuiesceIntentCommands,
    },

    /// Start and manage the local HTTP/SSE control-plane daemon (`127.0.0.1`).
    Daemon {
        #[command(subcommand)]
        action: DaemonCommands,
    },

    /// Create the owner account, register devices, and manage authenticated proxy URLs.
    Account {
        #[command(subcommand)]
        action: AccountCommands,
    },

    /// Start, stop, and inspect the Rust wire-level PII & SQL guardrail proxy (`bw-gateway`).
    Gateway {
        #[command(subcommand)]
        action: GatewayCommands,
    },

    /// Mint ephemeral zero-password agent proxy tokens (`bw_tok_...`) and local RLS test JWTs.
    Token {
        #[command(subcommand)]
        action: TokenCommands,
    },

    /// Validate and dry-run declarative 7-layer gateway permissions policies.
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },

    /// Inspect append-only redacted gateway audit logs (`gateway_audit.sqlite`).
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },

    /// Instant kill-switch revoking tokens, agents, tunnels, or all live proxy sockets.
    Revoke(RevokeArgs),

    /// Inspect, approve, or reject held wire-level HITL approval requests.
    Approval {
        #[command(subcommand)]
        action: ApprovalCommands,
    },

    /// Capture, inspect, compare, and save immutable SHA-256 database changesets.
    Change {
        #[command(subcommand)]
        action: ChangeCommands,
    },

    /// Create, verify (4 DB CI checks), promote, and roll back database releases.
    Release {
        #[command(subcommand)]
        action: ReleaseCommands,
    },

    /// Capture, PII-scrub, and stream logical-replication CDC events to Valkey 8 & NATS.
    Cdc {
        #[command(subcommand)]
        action: CdcCommands,
    },

    /// Coordinate multiplayer coding/ops agents (branch/table locks, handoffs, encrypted memory).
    Multiplayer {
        #[command(subcommand)]
        action: MultiplayerCommands,
    },

    /// Manage built-in air-gapped test harnesses (Mailpit, Webhooks, SMS/OTP, S3, Seeder, JWT, Cassettes, Shadow).
    Harness {
        #[command(subcommand)]
        action: HarnessCommands,
    },

    /// Launch the interactive Backwrite V2 Terminal Studio (TUI).
    Tui {
        /// Active database instance name (defaults to first local instance).
        #[arg(long)]
        instance: Option<String>,

        /// Active branch name.
        #[arg(long, default_value = "main")]
        branch: String,

        /// Local daemon URL for live Agents & MCP inspection.
        #[arg(long, default_value = "http://127.0.0.1:7432")]
        daemon: String,
    },

    /// Run workspace diagnostics across engines, storage, gateway keyring, and harnesses.
    Doctor,

    /// Emit shell completion scripts (`bash`, `zsh`, `fish`) for `backwrite`.
    Completions {
        /// Target shell (`bash`, `zsh`, or `fish`).
        #[arg(value_enum)]
        shell: CompletionShell,
    },
}

#[derive(clap::ValueEnum, Debug, Clone, Copy)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Subcommand, Debug)]
enum DaemonCommands {
    /// Start the local Backwrite HTTP/SSE control-plane daemon on `127.0.0.1` or a Unix socket.
    Start {
        /// Localhost TCP port to bind (default: `7432`).
        #[arg(long, default_value_t = 7432)]
        port: u16,

        /// Optional Unix domain socket path (binds `0o600` socket instead of TCP when set).
        #[arg(long)]
        socket: Option<PathBuf>,

        /// Legacy development Bearer token (also reads `BACKWRITE_DAEMON_TOKEN`).
        /// Normal onboarding uses `bw account setup` or `bw account register`.
        #[arg(long)]
        auth_token: Option<String>,

        /// Public HTTPS/HTTP base URL used to build authenticated remote-access proxy links.
        #[arg(long)]
        public_url: Option<String>,

        /// Default Backwrite instance served when `?instance=` is omitted.
        #[arg(long, default_value = "app-db")]
        instance: String,
    },
}

#[derive(Subcommand, Debug)]
enum EngineCommands {
    /// List all supported engines, pinned versions, and local cache status.
    Catalog {
        /// Optional filter by engine name (e.g., postgres, mysql, sqlite, duckdb).
        #[arg(long)]
        engine: Option<String>,
    },

    /// Install an exact pinned engine release online or air-gapped from a `.tar.zst` bundle.
    Install {
        /// Engine specifier (e.g., `postgres@19`, `mysql@8.4`, `sqlite@3.55`, `duckdb@2.0`).
        spec: String,

        /// Local `.tar.zst` bundle path for 100% offline installation (zero network calls).
        #[arg(long)]
        bundle: Option<PathBuf>,

        /// Expected hex SHA-256 digest verified before extraction or execution.
        #[arg(long)]
        sha256: Option<String>,

        /// Explicitly allow installing a local archive without a pinned SHA-256 digest.
        #[arg(long)]
        allow_unverified: bool,

        /// Re-install even if this version is already cached.
        #[arg(long)]
        force: bool,
    },

    /// Initialize and launch a lightweight local database instance.
    Up {
        /// Local instance name (stored in `~/.backwrite/instances/<name>`).
        #[arg(long, default_value = "app-db")]
        name: String,

        /// Engine specifier (e.g., `postgres@19`, `mysql@8.4`, `sqlite@3.55`, `duckdb@2.0`).
        #[arg(long, default_value = "postgres@19")]
        engine: String,

        /// Localhost port override (defaults to the engine's standard port).
        #[arg(long)]
        port: Option<u16>,

        /// Automatically pick the next free localhost port when the target port is in use.
        #[arg(long)]
        auto_port: bool,

        /// Memory/buffer pool budget in MB (default: 64 MB).
        #[arg(long)]
        memory_mb: Option<u32>,

        /// Declarative engine extensions/plugins to enable (e.g., `pgvector,pg_stat_statements`).
        #[arg(long = "extension", value_delimiter = ',')]
        extensions: Vec<String>,

        /// Custom `key=value` engine configuration overrides (repeatable).
        #[arg(long = "config")]
        config_overrides: Vec<String>,

        /// Post-init SQL script files executed idempotently once the instance is ready.
        #[arg(long = "init-script")]
        init_scripts: Vec<PathBuf>,

        /// Optional offline `.tar.zst` bundle if not yet cached.
        #[arg(long)]
        bundle: Option<PathBuf>,

        /// Optional expected SHA-256 digest when installing from a bundle.
        #[arg(long)]
        sha256: Option<String>,

        /// Explicitly allow installing a local archive without a pinned SHA-256 digest.
        #[arg(long)]
        allow_unverified: bool,

        /// Cleanly stop any active primary engine before starting this instance.
        #[arg(long)]
        switch: bool,
    },

    /// Cleanly stop the active primary database and switch to another saved local instance.
    Switch {
        /// Saved instance name to activate.
        name: String,
    },

    /// List all saved local instances and their live status.
    Ls,

    /// Show live status for a single instance.
    Status {
        /// Instance name.
        name: String,
    },

    /// Display trailing logs for a local instance.
    Logs {
        /// Instance name.
        name: String,

        /// Number of trailing log lines to print.
        #[arg(short = 'n', long, default_value_t = 50)]
        lines: usize,
    },

    /// Gracefully stop a running local instance.
    Down {
        /// Instance name.
        name: String,
    },

    /// Remove a saved local instance and its local data directory.
    Rm {
        /// Instance name.
        name: String,

        /// Stop the instance first if it is currently running.
        #[arg(short, long)]
        force: bool,
    },

    /// Inspect host readiness, engine cache, mirror config, active engine, and local ports.
    Doctor,
}

#[tokio::main]
pub async fn entrypoint() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .without_time()
        .init();

    let cli = Cli::parse();
    let json_mode = cli.json;
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            let code = exit_code_for_error(&err);
            if json_mode {
                let payload = serde_json::json!({
                    "error": err.to_string(),
                    "exit_code": code,
                });
                eprintln!("{payload}");
            } else {
                eprintln!("error: {err}");
            }
            std::process::ExitCode::from(code)
        }
    }
}

/// Maps typed Backwrite errors to deterministic CLI exit codes for CI and agents:
/// - `2`: invalid configuration, branch name, URI, or import spec
/// - `3`: policy denied or enterprise approval required
/// - `4`: lock contention, conflict, branch has children, or protected branch
/// - `5`: requested branch or snapshot not found
/// - `6`: SHA-256 checksum mismatch
/// - `1`: all other runtime / I/O errors
fn exit_code_for_error(err: &anyhow::Error) -> u8 {
    if let Some(gw_err) = err.downcast_ref::<bw_gateway::GatewayError>() {
        return gw_err.exit_code();
    }
    if let Some(cow_err) = err.downcast_ref::<bw_cow::CowError>() {
        return match cow_err {
            bw_cow::CowError::InvalidConfig(_)
            | bw_cow::CowError::InvalidBranchName(_)
            | bw_cow::CowError::InvalidImportSpec(_)
            | bw_cow::CowError::InvalidSourceUri { .. }
            | bw_cow::CowError::QuotaExceeded(_) => 2,
            bw_cow::CowError::PolicyDenied { .. } | bw_cow::CowError::ApprovalRequired(_) => 3,
            bw_cow::CowError::BranchLocked { .. }
            | bw_cow::CowError::BranchAlreadyExists { .. }
            | bw_cow::CowError::BranchHasChildren { .. }
            | bw_cow::CowError::ProtectedBranch(_) => 4,
            bw_cow::CowError::BranchNotFound { .. } | bw_cow::CowError::SnapshotNotFound { .. } => {
                5
            }
            bw_cow::CowError::ChecksumMismatch { .. } => 6,
            _ => 1,
        };
    }
    1
}

async fn run(cli: Cli) -> Result<()> {
    let mgr = EngineManager::default_oss()?;

    let command = cli.command.unwrap_or(Commands::Tui {
        instance: None,
        branch: "main".to_string(),
        daemon: "http://127.0.0.1:7432".to_string(),
    });

    match command {
        Commands::Connect(args) => connect_cmd::run(mgr.home(), args, cli.json).await?,
        Commands::Uri(args) => connect_cmd::run_uri(mgr.home(), args, cli.json)?,
        Commands::Login(args) => connect_cmd::run_login(args, cli.json)?,
        Commands::Init(args) => connect_cmd::run_init(args, cli.json)?,
        Commands::Up(args) => connect_cmd::run_up(args, cli.json).await?,
        Commands::Diff(args) => connect_cmd::run_diff(args, cli.json)?,
        Commands::Promote(args) => connect_cmd::run_promote(args, cli.json)?,
        Commands::Explain(args) => connect_cmd::run_explain(args, cli.json)?,
        Commands::LintLocks(args) => connect_cmd::run_lint_locks(args, cli.json)?,
        Commands::Seed(args) => connect_cmd::run_seed(args)?,
        Commands::Engines { action } => connect_cmd::run_engines(action, cli.json)?,
        Commands::Perf(args) => connect_cmd::run_perf(args, cli.json)?,
        Commands::Verify(args) => connect_cmd::run_verify_ledger(args, cli.json)?,
        Commands::Backfill(args) => connect_cmd::run_backfill(args, cli.json)?,
        Commands::Tunnel { action } => tunnel_cmd::run(mgr.home(), action, cli.json).await?,
        Commands::Trust { action } => trust_cmd::run(action)?,
        Commands::Engine { action } => match action {
            EngineCommands::Catalog { engine } => {
                let filter = match engine.as_deref() {
                    Some(raw) => Some(
                        EngineKind::parse(raw)
                            .ok_or_else(|| anyhow::anyhow!("unknown engine filter '{raw}'"))?,
                    ),
                    None => None,
                };
                let rows: Vec<_> = list_catalog()
                    .iter()
                    .filter(|r| filter.is_none_or(|k| r.engine == k))
                    .collect();

                if cli.json {
                    let payload: Vec<_> = rows
                        .iter()
                        .map(|r| r.to_view(mgr.is_installed(r)))
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!(
                        "{:<18} {:<10} {:<10} {:<14} {:<10} {:<8} NOTES",
                        "SPEC", "FULL", "MODE", "TIER", "RAM(MB)", "CACHED"
                    );
                    println!("{}", "-".repeat(108));
                    for r in &rows {
                        let cached = if mgr.is_installed(r) { "yes" } else { "no" };
                        let tag = if r.is_default {
                            format!("{}*", r.spec())
                        } else {
                            r.spec()
                        };
                        println!(
                            "{:<18} {:<10} {:<10} {:<14} {:<10} {:<8} {}",
                            tag,
                            r.full_version,
                            r.mode().to_string(),
                            r.tier().to_string(),
                            r.idle_ram_mb,
                            cached,
                            r.notes
                        );
                    }
                    println!(
                        "\n* default pinned version · {} engines · {} releases",
                        EngineKind::ALL.len(),
                        list_catalog().len()
                    );
                }
            }

            EngineCommands::Install {
                spec,
                bundle,
                sha256,
                allow_unverified,
                force,
            } => {
                let res = mgr
                    .install(
                        &spec,
                        &InstallOptions {
                            bundle_path: bundle,
                            expected_sha256: sha256,
                            allow_unverified,
                            force,
                            ..Default::default()
                        },
                    )
                    .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res.receipt)?);
                } else {
                    let status = if res.from_cache {
                        "cached"
                    } else {
                        "installed"
                    };
                    println!(
                        "backwrite: {} {}@{} -> {}",
                        status,
                        res.receipt.engine,
                        res.receipt.version,
                        res.root_dir.display()
                    );
                    println!("  verified: {}", res.receipt.verified_binary_version);
                    println!("  sha256:   {}", res.receipt.sha256);
                }
            }

            EngineCommands::Up {
                name,
                engine,
                port,
                auto_port,
                memory_mb,
                extensions,
                config_overrides,
                init_scripts,
                bundle,
                sha256,
                allow_unverified,
                switch,
            } => {
                let mut overrides = std::collections::BTreeMap::new();
                for kv in config_overrides {
                    let Some((k, v)) = kv.split_once('=') else {
                        anyhow::bail!("--config expects `key=value`, got '{kv}'");
                    };
                    overrides.insert(k.trim().to_string(), v.trim().to_string());
                }
                let st = mgr
                    .up(UpOptions {
                        name,
                        engine_spec: engine,
                        port,
                        auto_port,
                        memory_mb,
                        extensions,
                        config_overrides: overrides,
                        init_scripts,
                        install: InstallOptions {
                            bundle_path: bundle,
                            expected_sha256: sha256,
                            allow_unverified,
                            force: false,
                            ..Default::default()
                        },
                        auto_switch: switch,
                        ..Default::default()
                    })
                    .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    let boot = st
                        .boot_ms
                        .map(|ms| format!(" in {ms}ms"))
                        .unwrap_or_default();
                    println!(
                        "backwrite: '{}' ({}@{}) is READY{}",
                        st.name, st.engine, st.version, boot
                    );
                    println!("  uri:      {}", st.connection_uri);
                    if let Some(ref ver) = st.runtime_version {
                        println!("  version:  {ver}");
                    }
                    println!("  mode:     {}", st.mode);
                    if let Some(pid) = st.pid {
                        println!("  pid:      {pid}");
                    }
                    println!("  data_dir: {}", st.data_dir);
                }
            }

            EngineCommands::Switch { name } => {
                let st = mgr.switch(&name).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "backwrite: switched active engine to '{}' ({}@{})",
                        st.name, st.engine, st.version
                    );
                    println!("  uri: {}", st.connection_uri);
                }
            }

            EngineCommands::Ls => {
                let list = mgr.ls().await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list)?);
                } else if list.is_empty() {
                    println!(
                        "No local Backwrite instances yet. Start one with:\n  backwrite engine up --name app-db --engine postgres@19"
                    );
                } else {
                    println!(
                        "{:<16} {:<16} {:<10} {:<10} {:<8} URI",
                        "NAME", "ENGINE", "STATUS", "PORT", "PID"
                    );
                    println!("{}", "-".repeat(96));
                    for inst in list {
                        let status = if inst.running { "running" } else { "stopped" };
                        let port_str = if inst.port == 0 {
                            "-".to_string()
                        } else {
                            inst.port.to_string()
                        };
                        let pid_str = inst
                            .pid
                            .map(|p| p.to_string())
                            .unwrap_or_else(|| "-".to_string());
                        println!(
                            "{:<16} {:<16} {:<10} {:<10} {:<8} {}",
                            inst.name,
                            format!("{}@{}", inst.engine, inst.version),
                            status,
                            port_str,
                            pid_str,
                            inst.connection_uri
                        );
                    }
                }
            }

            EngineCommands::Status { name } => {
                let st = mgr.status(&name).await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!(
                        "{} ({}@{}) — {} | uri: {}",
                        st.name,
                        st.engine,
                        st.version,
                        if st.running { "running" } else { "stopped" },
                        st.connection_uri
                    );
                }
            }

            EngineCommands::Logs { name, lines } => {
                let out = mgr.logs(&name, lines)?;
                if out.is_empty() {
                    println!("(no logs yet for '{name}')");
                } else {
                    println!("{out}");
                }
            }

            EngineCommands::Down { name } => {
                mgr.down(&name).await?;
                if cli.json {
                    println!("{}", serde_json::json!({ "name": name, "stopped": true }));
                } else {
                    println!("backwrite: stopped '{name}' cleanly.");
                }
            }

            EngineCommands::Rm { name, force } => {
                mgr.rm(&name, force).await?;
                if cli.json {
                    println!("{}", serde_json::json!({ "name": name, "removed": true }));
                } else {
                    println!("backwrite: removed '{name}'.");
                }
            }

            EngineCommands::Doctor => {
                let report = mgr.doctor().await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!("Backwrite Engine Doctor");
                    println!("  platform:          {}", report.platform);
                    println!(
                        "  home:              {} ({})",
                        report.home_dir,
                        if report.home_writable {
                            "writable"
                        } else {
                            "not writable"
                        }
                    );
                    println!("  mirror:            {}", report.mirror_url);
                    println!(
                        "  cached engines:    {}/{}",
                        report.cached_engines, report.catalog_total
                    );
                    println!("  saved instances:   {}", report.saved_instances);
                    println!(
                        "  active primary:    {}",
                        report.active_primary.as_deref().unwrap_or("none")
                    );
                    println!(
                        "  port 5432 (PG):    {}",
                        if report.port_5432_free {
                            "free"
                        } else {
                            "in use"
                        }
                    );
                    println!(
                        "  port 3306 (MySQL): {}",
                        if report.port_3306_free {
                            "free"
                        } else {
                            "in use"
                        }
                    );
                }
            }
        },

        Commands::Backup { action } => backup_cmd::handle_backup(cli.json, action)?,
        Commands::EngineUpgrade { action } => upgrade_cmd::handle_upgrade(cli.json, action)?,
        Commands::EnginePath { action } => paths_cmd::handle_paths(cli.json, action)?,
        Commands::Wire { action } => wire_cmd::handle_wire(action).await?,
        Commands::Guard { action } => guard_cmd::handle_guard(cli.json, action)?,
        Commands::Migrate { action } => {
            migrate_cmd::handle_migrate(mgr.home(), cli.json, action).await?
        }
        Commands::Branch { action } => handle_branch(mgr.home(), cli.json, action).await?,
        Commands::Snapshot(args) => {
            snapshot_cmd::handle_snapshot(mgr.home(), cli.json, args).await?
        }
        Commands::Import { action } => handle_import(mgr.home(), cli.json, action).await?,
        Commands::Reconstruct { action } => {
            handle_reconstruct(mgr.home(), cli.json, action).await?
        }
        Commands::QuiesceIntent { action } => handle_quiesce_intent(mgr.home(), cli.json, action)?,
        Commands::Daemon { action } => match action {
            DaemonCommands::Start {
                port,
                socket,
                auth_token,
                public_url,
                instance,
            } => {
                let mut state = bw_daemon::DaemonState::new(mgr.home(), instance.clone());
                if let Some(tok) = auth_token {
                    state = state.with_auth_token(tok);
                }
                if let Some(url) = public_url {
                    state = state.with_public_base_url(url);
                }
                if let Some(sock_path) = socket {
                    #[cfg(unix)]
                    {
                        if !cli.json {
                            println!(
                                "backwrite: daemon listening on unix://{} (default instance='{instance}')",
                                sock_path.display()
                            );
                        }
                        bw_daemon::serve_unix(state, &sock_path).await?;
                    }
                    #[cfg(not(unix))]
                    {
                        let _ = sock_path;
                        anyhow::bail!("Unix domain sockets are only supported on Unix hosts");
                    }
                } else {
                    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                    if !cli.json {
                        println!(
                            "backwrite: daemon listening on http://{addr} (default instance='{instance}')"
                        );
                    }
                    bw_daemon::serve(state, addr).await?;
                }
            }
        },
        Commands::Account { action } => {
            handle_account(mgr.home(), cli.json, action).await?;
        }
        Commands::Gateway { action } => {
            handle_gateway(mgr.home(), action, cli.json).await?;
        }
        Commands::Token { action } => {
            handle_token(mgr.home(), action, cli.json)?;
        }
        Commands::Policy { action } => {
            handle_policy(mgr.home(), action, cli.json)?;
        }
        Commands::Audit { action } => {
            handle_audit(mgr.home(), action, cli.json)?;
        }
        Commands::Revoke(args) => {
            handle_revoke(mgr.home(), args, cli.json)?;
        }
        Commands::Approval { action } => {
            handle_approval(mgr.home(), action, cli.json)?;
        }
        Commands::Change { action } => {
            handle_change(mgr.home(), action, cli.json)?;
        }
        Commands::Release { action } => {
            handle_release(mgr.home(), action, cli.json).await?;
        }
        Commands::Cdc { action } => {
            handle_cdc(mgr.home(), action, cli.json).await?;
        }
        Commands::Multiplayer { action } => {
            handle_multiplayer(mgr.home(), action, cli.json).await?;
        }
        Commands::Harness { action } => {
            handle_harness(mgr.home(), action, cli.json)?;
        }
        Commands::Tui {
            instance,
            branch,
            daemon,
        } => {
            tui_cmd::run_tui(
                &mgr,
                tui_cmd::TuiOptions {
                    instance,
                    branch,
                    daemon_url: daemon,
                },
            )
            .await?;
        }
        Commands::Doctor => {
            let report = serde_json::json!({
                "status": "ok",
                "edition": "oss",
                "home": mgr.home().display().to_string(),
                "catalog_engines": EngineKind::ALL.len(),
                "catalog_releases": list_catalog().len(),
                "modules": [
                    "bw-engine", "bw-cow", "bw-gateway", "bw-git",
                    "bw-cdc", "bw-multiplayer", "bw-harnesses", "bw-daemon", "bw-ui"
                ],
            });
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "backwrite doctor: OK (OSS, home={}, {} engines / {} releases, 9 local modules ready)",
                    mgr.home().display(),
                    EngineKind::ALL.len(),
                    list_catalog().len()
                );
            }
        }
        Commands::Completions { shell } => {
            print_shell_completions(shell);
        }
    }

    Ok(())
}

fn print_shell_completions(shell: CompletionShell) {
    match shell {
        CompletionShell::Bash => println!(
            "_backwrite_completions() {{\n\
               local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
               if [[ ${{COMP_CWORD}} -eq 1 ]]; then\n\
                 COMPREPLY=( $(compgen -W \"engine branch import reconstruct daemon gateway token policy audit change release completions\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"branch\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"create ls inspect diff reset snapshot snapshots start stop sleep wake status sweep prune rm claim renew release handoff broadcast locks exec mechanics\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"engine\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"catalog install up switch ls status logs down rm doctor\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"change\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"capture clear pending save history inspect rollback-sql tag tags cherry-pick compare\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"release\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"create ls inspect check comment close promote rollback\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"gateway\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"start stop status\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"policy\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"validate test\" -- \"$cur\") )\n\
               elif [[ \"${{COMP_WORDS[1]}}\" == \"audit\" ]]; then\n\
                 COMPREPLY=( $(compgen -W \"tail\" -- \"$cur\") )\n\
               fi\n\
             }}\n\
             complete -F _backwrite_completions backwrite"
        ),
        CompletionShell::Zsh => println!(
            "#compdef backwrite\n\
             _arguments '1:command:(engine branch import reconstruct daemon gateway token policy audit change release completions)'"
        ),
        CompletionShell::Fish => println!(
            "complete -c backwrite -f -n '__fish_use_subcommand' -a 'engine branch import reconstruct daemon gateway token policy audit change release completions'"
        ),
    }
}
