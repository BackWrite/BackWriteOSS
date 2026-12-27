// SPDX-License-Identifier: Apache-2.0
use anyhow::{Context, Result};
use bw_connectivity::oidc::PkceChallenge;
use bw_connectivity::uri_gen::{
    export_virtual_uri, UriExportFormat, VirtualAccessMode, VirtualEngine, VirtualUriSpec,
};
use bw_connectivity::{Bridge, BridgeOptions, Registry};
use bw_gateway::auth::{GatewayRole, TokenAuthority};
use clap::Args;
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// Alias in the connectivity TOML registry (gateway endpoints only, never upstream credentials).
    pub alias: String,
    /// Defaults to $BACKWRITE_HOME/connectivity.toml. Relative certificate paths use this file's directory.
    #[arg(long)]
    pub registry: Option<PathBuf>,
    /// Local IPv4 loopback port; 0 selects a free port. Public binding is not supported.
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u16).range(1..=1024))]
    pub max_connections: u16,
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..=60))]
    pub handshake_timeout_sec: u64,
    /// Hard maximum lifetime of each accepted connection, not an idle timeout.
    #[arg(long, default_value_t = 3600, value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub max_session_sec: u64,
    /// Spawn an AWS SSM Session Manager port-forward tunnel via this EC2 instance ID before dialing.
    #[arg(long)]
    pub ssm: Option<String>,
    /// AWS region for `--ssm` (optional; falls back to AWS CLI default profile region).
    #[arg(long)]
    pub ssm_region: Option<String>,
    /// AWS CLI profile name for `--ssm`.
    #[arg(long)]
    pub aws_profile: Option<String>,
    /// Spawn a GCP IAP TCP tunnel via this Compute Engine instance name before dialing.
    #[arg(long)]
    pub iap: Option<String>,
    /// GCP zone for `--iap` (e.g. `us-central1-a`).
    #[arg(long)]
    pub iap_zone: Option<String>,
    /// GCP project ID for `--iap`.
    #[arg(long)]
    pub iap_project: Option<String>,
    /// Remote host forwarded from the SSM bastion (defaults to the alias target host).
    #[arg(long)]
    pub remote_host: Option<String>,
    /// Remote port forwarded through `--ssm` or `--iap` (defaults to the alias target port).
    #[arg(long)]
    pub remote_port: Option<u16>,
    /// Seconds to wait for the SSM/IAP local forwarded port to accept TCP connections.
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..=120))]
    pub tunnel_timeout_sec: u64,
}

/// Builds `aws ssm start-session` CLI arguments for local port-forwarding.
pub fn build_ssm_port_forward_args(
    instance_id: &str,
    remote_host: Option<&str>,
    remote_port: u16,
    local_port: u16,
    region: Option<&str>,
    profile: Option<&str>,
) -> Result<Vec<String>> {
    anyhow::ensure!(
        !instance_id.trim().is_empty(),
        "AWS SSM instance ID must not be empty"
    );
    let mut args = vec![
        "ssm".to_string(),
        "start-session".to_string(),
        "--target".to_string(),
        instance_id.trim().to_string(),
    ];
    if let Some(r) = region.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--region".to_string());
        args.push(r.to_string());
    }
    if let Some(p) = profile.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--profile".to_string());
        args.push(p.to_string());
    }
    if let Some(host) = remote_host.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("--document-name".to_string());
        args.push("AWS-StartPortForwardingSessionToRemoteHost".to_string());
        args.push("--parameters".to_string());
        args.push(
            serde_json::json!({
                "host": [host],
                "portNumber": [remote_port.to_string()],
                "localPortNumber": [local_port.to_string()],
            })
            .to_string(),
        );
    } else {
        args.push("--document-name".to_string());
        args.push("AWS-StartPortForwardingSession".to_string());
        args.push("--parameters".to_string());
        args.push(
            serde_json::json!({
                "portNumber": [remote_port.to_string()],
                "localPortNumber": [local_port.to_string()],
            })
            .to_string(),
        );
    }
    Ok(args)
}

/// Builds `gcloud compute start-iap-tunnel` CLI arguments for local TCP port-forwarding.
pub fn build_iap_tunnel_args(
    instance: &str,
    remote_port: u16,
    local_port: u16,
    zone: Option<&str>,
    project: Option<&str>,
) -> Result<Vec<String>> {
    anyhow::ensure!(
        !instance.trim().is_empty(),
        "GCP IAP instance name must not be empty"
    );
    let mut args = vec![
        "compute".to_string(),
        "start-iap-tunnel".to_string(),
        instance.trim().to_string(),
        remote_port.to_string(),
        format!("--local-host-port=127.0.0.1:{local_port}"),
    ];
    if let Some(z) = zone.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(format!("--zone={z}"));
    }
    if let Some(p) = project.map(str::trim).filter(|s| !s.is_empty()) {
        args.push(format!("--project={p}"));
    }
    Ok(args)
}

async fn wait_for_local_tunnel_port(
    port: u16,
    child: &mut tokio::process::Child,
    timeout: Duration,
    label: &str,
) -> Result<()> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().context("poll cloud tunnel child")? {
            anyhow::bail!("{label} exited before opening 127.0.0.1:{port} (status={status})");
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            let _ = child.kill().await;
            anyhow::bail!(
                "timed out after {}s waiting for {label} to open 127.0.0.1:{port}",
                timeout.as_secs()
            );
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

pub async fn run(home: &Path, args: ConnectArgs, json: bool) -> Result<()> {
    if args.ssm.is_some() && args.iap.is_some() {
        anyhow::bail!("pass either --ssm or --iap, not both");
    }
    let path = args
        .registry
        .unwrap_or_else(|| home.join("connectivity.toml"));
    let document = std::fs::read_to_string(&path).context("read connectivity registry")?;
    // Do not include TOML source in errors: an invalid registry might accidentally contain credentials.
    let registry: Registry = toml::from_str(&document).map_err(|_| {
        anyhow::anyhow!("invalid connectivity registry; check documented fields and types")
    })?;
    let mut target = registry
        .aliases
        .get(&args.alias)
        .context("unknown gateway alias")?
        .clone();
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    for file in [
        &mut target.ca_file,
        &mut target.client_cert,
        &mut target.client_key,
    ]
    .into_iter()
    .flatten()
    {
        if file.is_relative() {
            *file = base.join(&*file);
        }
    }

    let mut cloud_tunnel_child: Option<tokio::process::Child> = None;
    let mut transport_label = "verified_tls";

    if let Some(ref instance_id) = args.ssm {
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0))
            .context("allocate ephemeral loopback port for SSM tunnel")?;
        let tunnel_port = probe.local_addr()?.port();
        drop(probe);

        let remote_port = args.remote_port.unwrap_or(target.port);
        let remote_host = args
            .remote_host
            .as_deref()
            .or_else(|| (!target.host.is_empty()).then_some(target.host.as_str()));
        let ssm_args = build_ssm_port_forward_args(
            instance_id,
            remote_host,
            remote_port,
            tunnel_port,
            args.ssm_region.as_deref(),
            args.aws_profile.as_deref(),
        )?;
        let mut child = tokio::process::Command::new("aws")
            .args(&ssm_args)
            .kill_on_drop(true)
            .spawn()
            .context("failed to spawn `aws ssm start-session` (install AWS CLI v2 + session-manager-plugin)")?;
        wait_for_local_tunnel_port(
            tunnel_port,
            &mut child,
            Duration::from_secs(args.tunnel_timeout_sec),
            "AWS SSM tunnel",
        )
        .await?;
        target.host = "127.0.0.1".to_string();
        target.port = tunnel_port;
        target.allow_loopback = true;
        cloud_tunnel_child = Some(child);
        transport_label = "aws_ssm_verified_tls";
    } else if let Some(ref instance_name) = args.iap {
        let probe = std::net::TcpListener::bind(("127.0.0.1", 0))
            .context("allocate ephemeral loopback port for GCP IAP tunnel")?;
        let tunnel_port = probe.local_addr()?.port();
        drop(probe);

        let remote_port = args.remote_port.unwrap_or(target.port);
        let iap_args = build_iap_tunnel_args(
            instance_name,
            remote_port,
            tunnel_port,
            args.iap_zone.as_deref(),
            args.iap_project.as_deref(),
        )?;
        let mut child = tokio::process::Command::new("gcloud")
            .args(&iap_args)
            .kill_on_drop(true)
            .spawn()
            .context(
                "failed to spawn `gcloud compute start-iap-tunnel` (install Google Cloud SDK)",
            )?;
        wait_for_local_tunnel_port(
            tunnel_port,
            &mut child,
            Duration::from_secs(args.tunnel_timeout_sec),
            "GCP IAP tunnel",
        )
        .await?;
        target.host = "127.0.0.1".to_string();
        target.port = tunnel_port;
        target.allow_loopback = true;
        cloud_tunnel_child = Some(child);
        transport_label = "gcp_iap_verified_tls";
    }

    let bridge = Bridge::bind(
        target,
        BridgeOptions {
            local_port: args.port,
            max_connections: usize::from(args.max_connections),
            handshake_timeout: Duration::from_secs(args.handshake_timeout_sec),
            max_session: Duration::from_secs(args.max_session_sec),
        },
    )
    .await?;
    let address = bridge.local_addr()?;
    if json {
        println!(
            "{}",
            serde_json::json!({"alias": args.alias, "local_addr": address.to_string(), "transport": transport_label})
        );
    } else {
        println!("Bridge listening on {address} ({transport_label}); gateway TLS is verified per connection. Ctrl-C to stop.");
    }
    let res = bridge
        .run(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await;
    if let Some(mut child) = cloud_tunnel_child {
        let _ = child.kill().await;
    }
    res
}

/// Generate a zero-password virtual connection URI (`bw uri <alias> --format ...`).
#[derive(Debug, Args)]
pub struct UriArgs {
    /// Target virtual alias (e.g. `payments-prod-ro`, `staging-main`).
    pub alias: String,
    /// Target database engine (`postgres`, `mysql`, `mariadb`, `mongodb`, `valkey`, `clickhouse`, `http-proxy`).
    #[arg(long, default_value = "postgres")]
    pub engine: String,
    /// Target branch name.
    #[arg(long, default_value = "main")]
    pub branch: String,
    /// Backwrite gateway host (e.g. `127.0.0.1` or `pg-prod.bw.internal`).
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Backwrite gateway port (defaults to engine standard port when omitted).
    #[arg(long)]
    pub port: Option<u16>,
    /// Agent role (`read_only_analyst`, `branch_dev`, `migration_proposer`, `ops_responder`, `admin`).
    #[arg(long, default_value = "read_only_analyst")]
    pub role: String,
    /// Agent identity bound to the minted ephemeral token.
    #[arg(long, default_value = "cli-agent")]
    pub agent: String,
    /// Optional tenant scope bound to the minted token.
    #[arg(long)]
    pub tenant: Option<String>,
    /// Access mode (`ro`, `rw-hitl`, `observe`).
    #[arg(long, default_value = "ro")]
    pub mode: String,
    /// Token TTL in seconds (`900` = 15m, `3600` = 1h, `86400` = 24h).
    #[arg(long, default_value_t = 3600)]
    pub ttl_sec: i64,
    /// Export format: `raw|env|docker-compose|mcp|prisma|drizzle|sqlalchemy|gha`.
    #[arg(long, default_value = "raw")]
    pub format: String,
    /// Disable TLS query parameters (loopback local dev only).
    #[arg(long)]
    pub no_tls: bool,
}

pub fn run_uri(home: &Path, args: UriArgs, json: bool) -> Result<()> {
    let engine = VirtualEngine::parse(&args.engine)?;
    let mode = VirtualAccessMode::parse(&args.mode)?;
    let format = UriExportFormat::parse(&args.format)?;
    let role = GatewayRole::parse(&args.role)
        .ok_or_else(|| anyhow::anyhow!("unknown gateway role '{}'", args.role))?;

    let authority = TokenAuthority::open(home)?;
    let issued = authority.issue_proxy_token(
        &args.agent,
        role,
        args.tenant.clone(),
        Some(args.branch.clone()),
        args.ttl_sec.max(60) as u64,
    )?;
    let ttl_label = match args.ttl_sec {
        0..=900 => "15m".to_string(),
        901..=3600 => "1h".to_string(),
        3601..=86400 => "24h".to_string(),
        other => format!("{other}s"),
    };
    let spec = VirtualUriSpec {
        alias: args.alias.clone(),
        branch: args.branch.clone(),
        engine,
        proxy_host: args.host.clone(),
        proxy_port: args.port.unwrap_or_else(|| engine.default_port()),
        agent_role: role.as_str().to_string(),
        proxy_token: issued.token.clone(),
        mode,
        ttl_label,
        require_tls: !args.no_tls,
    };
    let rendered = export_virtual_uri(&spec, format)?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "alias": args.alias,
                "token_id": issued.token_id,
                "expires_at": issued.expires_at,
                "format": args.format,
                "output": rendered,
            }))?
        );
    } else {
        println!("{rendered}");
    }
    Ok(())
}

/// Start an OIDC/PKCE (`S256`) login flow (`bw login`).
#[derive(Debug, Args)]
pub struct LoginArgs {
    /// OIDC authorization endpoint URL (e.g. `https://idp.acme.com/oauth2/authorize`).
    #[arg(long)]
    pub authorize_url: String,
    /// OIDC client ID registered for Backwrite CLI.
    #[arg(long)]
    pub client_id: String,
    /// Local callback URI.
    #[arg(long, default_value = "http://127.0.0.1:8765/callback")]
    pub redirect_uri: String,
}

pub fn run_login(args: LoginArgs, json: bool) -> Result<()> {
    let pkce = PkceChallenge::generate();
    let url = pkce.build_authorize_url(
        &args.authorize_url,
        &args.client_id,
        &args.redirect_uri,
        &["openid", "profile", "email"],
    )?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "authorize_url": url,
                "state": pkce.state,
                "code_challenge_method": "S256",
            }))?
        );
    } else {
        println!("Open this URL in your browser to complete OIDC/PKCE login:\n  {url}");
    }
    Ok(())
}

/// Scaffold a clean zero-secret Backwrite workspace (`bw init`).
#[derive(Debug, Args)]
pub struct InitArgs {
    /// Target directory (defaults to current working directory).
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Default deployment mode (`observe`, `warn_soft_mask`, `enforce`).
    #[arg(long, default_value = "observe")]
    pub mode: String,
    /// Overwrite existing config files if present.
    #[arg(long)]
    pub force: bool,
}

pub fn run_init(args: InitArgs, json: bool) -> Result<()> {
    let dir = match args.dir {
        Some(d) => d,
        None => std::env::current_dir().context("resolve cwd")?,
    };
    std::fs::create_dir_all(&dir).context("create target directory")?;
    let cfg_path = dir.join("backwrite.toml");
    let conn_path = dir.join("connectivity.toml");
    if !args.force && cfg_path.exists() {
        anyhow::bail!(
            "{} already exists (pass --force to overwrite)",
            cfg_path.display()
        );
    }
    let bw_toml = format!(
        "# Backwrite Gateway Configuration (zero raw DB credentials — use vaulted secret refs)\n\
         [gateway]\n\
         deployment_mode = \"{}\"\n\
         require_tls = true\n\
         max_response_bytes = 262144\n\
         statement_timeout_ms = 5000\n\
         lock_timeout_ms = 2000\n",
        args.mode.trim()
    );
    let conn_toml = "# Backwrite Verified-TLS Loopback Bridge Registry\n\
                     # [aliases.payments-prod-ro]\n\
                     # host = \"10.0.1.42\"\n\
                     # port = 5432\n\
                     # server_name = \"pg-prod.bw.internal\"\n\
                     # tls_mode = \"postgres\"\n";
    std::fs::write(&cfg_path, bw_toml).context("write backwrite.toml")?;
    if !conn_path.exists() || args.force {
        std::fs::write(&conn_path, conn_toml).context("write connectivity.toml")?;
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "initialized",
                "config": cfg_path.display().to_string(),
                "connectivity": conn_path.display().to_string(),
                "mode": args.mode,
            }))?
        );
    } else {
        println!(
            "Initialized Backwrite workspace in {} (mode={}).\nNext: run `bw up` or `bw gateway start`.",
            dir.display(),
            args.mode
        );
    }
    Ok(())
}

/// Start or verify the local Backwrite control plane (`bw up`).
#[derive(Debug, Args)]
pub struct UpArgs {
    /// Daemon URL to verify readiness against.
    #[arg(long, default_value = "http://127.0.0.1:7432")]
    pub daemon: String,
}

pub async fn run_up(args: UpArgs, json: bool) -> Result<()> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(3))
        .build()?;
    let health_url = format!("{}/v1/health", args.daemon.trim_end_matches('/'));
    let reachable = client
        .get(&health_url)
        .send()
        .await
        .is_ok_and(|r| r.status().is_success());
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "daemon": args.daemon,
                "healthy": reachable,
            }))?
        );
    } else if reachable {
        println!("Backwrite daemon is UP and healthy at {}", args.daemon);
    } else {
        println!(
            "Backwrite daemon is not yet listening at {}. Start it with `bw daemon start`.",
            args.daemon
        );
    }
    Ok(())
}

/// Compare two branches or schema revisions (`bw diff`).
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Base branch name (e.g. `main`).
    pub base: String,
    /// Target agent branch name (e.g. `agent-fix-42`).
    pub target: String,
}

pub fn run_diff(args: DiffArgs, json: bool) -> Result<()> {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "base": args.base,
                "target": args.target,
                "hint": format!("bw branch diff --base {} --target {}", args.base, args.target),
            }))?
        );
    } else {
        println!(
            "Comparing '{}' -> '{}'. Run `bw branch diff --base {} --target {}` for live CoW row/schema deltas.",
            args.base, args.target, args.base, args.target
        );
    }
    Ok(())
}

/// HITL-gated migration promotion onto a target branch (`bw promote`).
#[derive(Debug, Args)]
pub struct PromoteArgs {
    /// Target branch ID (e.g. `main` or `staging`).
    #[arg(long)]
    pub target: String,
    /// Migration identifier (e.g. `mig-20261227-01`).
    #[arg(long)]
    pub migration_id: String,
    /// Verified HITL approval ID (`apr-...`) required for protected/production branches.
    #[arg(long)]
    pub approval_id: String,
    /// Verified human operator identity approving promotion.
    #[arg(long)]
    pub approved_by: String,
    /// Path to SQL migration file.
    #[arg(long)]
    pub sql_file: PathBuf,
}

pub fn run_promote(args: PromoteArgs, json: bool) -> Result<()> {
    let sql = std::fs::read_to_string(&args.sql_file).context("read migration SQL file")?;
    bw_cow::providers::guard_cloud_promotion(
        &args.target,
        &args.approved_by,
        &args.approval_id,
        &sql,
    )?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "approved_for_promotion",
                "target": args.target,
                "migration_id": args.migration_id,
                "approval_id": args.approval_id,
                "approved_by": args.approved_by,
                "sql_bytes": sql.len(),
            }))?
        );
    } else {
        println!(
            "Promotion gate passed for migration '{}' -> '{}' (approval={}, operator={}).",
            args.migration_id, args.target, args.approval_id, args.approved_by
        );
    }
    Ok(())
}

/// Analyze an EXPLAIN JSON/text plan (`bw explain`).
#[derive(Debug, Args)]
pub struct ExplainArgs {
    /// Engine (`postgres`, `mysql`, `clickhouse`, `duckdb`, `mongodb`, `bigquery`).
    #[arg(long, default_value = "postgres")]
    pub engine: String,
    /// Path to EXPLAIN JSON/text output file.
    #[arg(long)]
    pub plan_file: PathBuf,
}

pub fn run_explain(args: ExplainArgs, json: bool) -> Result<()> {
    let engine = match args.engine.trim().to_ascii_lowercase().as_str() {
        "postgres" | "pg" => bw_migrate::explain::ExplainEngine::Postgres,
        "mysql" | "mariadb" => bw_migrate::explain::ExplainEngine::Mysql,
        "clickhouse" => bw_migrate::explain::ExplainEngine::Clickhouse,
        "duckdb" => bw_migrate::explain::ExplainEngine::Duckdb,
        "mongodb" | "mongo" => bw_migrate::explain::ExplainEngine::Mongodb,
        "bigquery" | "bq" => bw_migrate::explain::ExplainEngine::BigQuery,
        other => anyhow::bail!("unsupported explain engine '{other}'"),
    };
    let raw = std::fs::read_to_string(&args.plan_file).context("read EXPLAIN plan file")?;
    let analysis = bw_migrate::explain::analyze_explain(engine, &raw);
    if json {
        println!("{}", serde_json::to_string_pretty(&analysis)?);
    } else {
        println!(
            "EXPLAIN ({:?}): blast_radius={}/100, rows={}, cost={:.1}, flags={:?}",
            analysis.engine,
            analysis.blast_radius_score,
            analysis.estimated_rows,
            analysis.total_cost,
            analysis.flags
        );
        for s in &analysis.suggestions {
            println!("  suggestion: {s}");
        }
    }
    Ok(())
}

/// Lint a SQL migration file for table-locking DDL (`bw lint-locks`).
#[derive(Debug, Args)]
pub struct LintLocksArgs {
    /// Path to migration SQL file.
    pub sql_file: PathBuf,
    /// Also print auto-generated inverse down-migration SQL.
    #[arg(long)]
    pub emit_down: bool,
}

pub fn run_lint_locks(args: LintLocksArgs, json: bool) -> Result<()> {
    let sql = std::fs::read_to_string(&args.sql_file).context("read migration SQL file")?;
    let findings = bw_migrate::lock_linter::lint_migration_locks(&sql);
    let down = args
        .emit_down
        .then(|| bw_migrate::lock_linter::generate_down_migration(&sql));
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "findings": findings,
                "down_migration": down,
            }))?
        );
    } else if findings.is_empty() {
        println!("Zero locking DDL issues detected.");
    } else {
        for f in &findings {
            println!("[{:?}] {} — {}", f.severity, f.rule_id, f.message);
            println!("  safe rewrite: {}", f.safe_rewrite);
        }
        if let Some(d) = down {
            println!("\n-- Auto-generated down-migration:\n{d}");
        }
    }
    Ok(())
}

/// Generate deterministic zero-PII fintech seed fixtures (`bw seed`).
#[derive(Debug, Args)]
pub struct SeedArgs {
    /// Deterministic seed string.
    #[arg(long, default_value = "backwrite-dev")]
    pub seed: String,
    /// Number of balanced double-entry fixtures to emit.
    #[arg(long, default_value_t = 10)]
    pub count: usize,
}

pub fn run_seed(args: SeedArgs) -> Result<()> {
    let rows = bw_migrate::perf_verify::generate_fintech_seed_rows(&args.seed, args.count);
    println!("{}", serde_json::to_string_pretty(&rows)?);
    Ok(())
}

/// Inspect and test all 26 engines in Backwrite's Advanced Engine System (`bw engines`).
#[derive(Debug, clap::Subcommand)]
pub enum EnginesCommands {
    /// List all 26 supported database engines, protocols, tiers, and capabilities.
    List {
        /// Optional tier filter (`core-local`, `tier1`, `tier2`, `tier3`).
        #[arg(long)]
        tier: Option<String>,
    },
    /// Show full capability matrix for a specific engine (e.g., `mssql`, `oracle`, `neo4j`).
    Inspect { engine: String },
    /// Evaluate a query/command payload live against any engine's guardrail sieve.
    Check {
        engine: String,
        #[arg(long)]
        payload: String,
        #[arg(long, default_value = "read_only_analyst")]
        role: String,
        #[arg(long)]
        tenant: Option<String>,
    },
}

pub fn run_engines(action: EnginesCommands, json: bool) -> Result<()> {
    use bw_gateway::auth::SessionContext;
    use bw_gateway::engines::{AdvancedEngineRegistry, EngineTier, UniversalEngineId};

    let registry = AdvancedEngineRegistry::with_all_builtins();
    match action {
        EnginesCommands::List { tier } => {
            let tier_filter = match tier
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .as_deref()
            {
                None => None,
                Some("core-local" | "core") => Some(EngineTier::CoreLocal),
                Some("tier1" | "1") => Some(EngineTier::Tier1),
                Some("tier2" | "2") => Some(EngineTier::Tier2),
                Some("tier3" | "3") => Some(EngineTier::Tier3),
                Some(other) => anyhow::bail!("unknown tier filter '{other}'"),
            };
            let list = registry.list_engines(None, tier_filter);
            if json {
                println!("{}", serde_json::to_string_pretty(&list)?);
            } else {
                println!(
                    "{:<15} {:<24} {:<22} {:<6} {:<16} {:?}",
                    "SLUG", "ENGINE", "PROTOCOL", "PORT", "PROXY_STATUS", "TIER"
                );
                for d in &list {
                    println!(
                        "{:<15} {:<24} {:<22} {:<6} {:<16?} {:?}",
                        d.slug, d.display_name, d.protocol, d.default_port, d.proxy_status, d.tier
                    );
                }
                println!("\nTotal registered engines: {}", list.len());
            }
        }
        EnginesCommands::Inspect { engine } => {
            let id = UniversalEngineId::parse(&engine)
                .ok_or_else(|| anyhow::anyhow!("unknown engine '{engine}'"))?;
            let desc = registry
                .descriptor(id)
                .ok_or_else(|| anyhow::anyhow!("engine '{engine}' not registered"))?;
            println!("{}", serde_json::to_string_pretty(&desc)?);
        }
        EnginesCommands::Check {
            engine,
            payload,
            role,
            tenant,
        } => {
            let id = UniversalEngineId::parse(&engine)
                .ok_or_else(|| anyhow::anyhow!("unknown engine '{engine}'"))?;
            let gw_role = GatewayRole::parse(&role)
                .ok_or_else(|| anyhow::anyhow!("unknown role '{role}'"))?;
            let session = SessionContext {
                agent_id: "cli-check".into(),
                role: gw_role,
                tenant_id: tenant,
                branch_scope: Some("main".into()),
                token_id: None,
                expires_at: None,
            };
            match registry.evaluate_inbound(id, &payload, &session) {
                Ok(outcome) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&outcome)?);
                    } else {
                        println!("ALLOWED ({}): {}", id.slug(), outcome.detail);
                        if let Some(rewritten) = outcome.rewritten_payload {
                            println!("  rewritten: {rewritten}");
                        }
                    }
                }
                Err(err) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "engine": id.slug(),
                                "allowed": false,
                                "reason": err.to_string(),
                            }))?
                        );
                    } else {
                        println!("DENIED ({}): {err}", id.slug());
                    }
                }
            }
        }
    }
    Ok(())
}

/// Detect N+1 query loops from a newline-delimited SQL log (`bw perf`).
#[derive(Debug, Args)]
pub struct PerfArgs {
    /// File containing one SQL query per line.
    pub queries_file: PathBuf,
    /// Minimum repeated executions of a normalized shape to flag as N+1.
    #[arg(long, default_value_t = 5)]
    pub threshold: usize,
}

pub fn run_perf(args: PerfArgs, json: bool) -> Result<()> {
    let raw = std::fs::read_to_string(&args.queries_file).context("read queries file")?;
    let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
    let alerts = bw_migrate::perf_verify::detect_n_plus_one(&lines, args.threshold);
    if json {
        println!("{}", serde_json::to_string_pretty(&alerts)?);
    } else if alerts.is_empty() {
        println!(
            "No N+1 query loops detected across {} queries.",
            lines.len()
        );
    } else {
        for a in &alerts {
            println!("N+1 ALERT ({}x): {}", a.executions, a.fingerprint);
            println!("  recommendation: {}", a.recommendation);
        }
    }
    Ok(())
}

/// Verify financial ledger invariants from a JSON array of LedgerEntry objects (`bw verify`).
#[derive(Debug, Args)]
pub struct VerifyLedgerArgs {
    /// Path to JSON file containing `LedgerEntry[]`.
    pub ledger_json: PathBuf,
}

pub fn run_verify_ledger(args: VerifyLedgerArgs, json: bool) -> Result<()> {
    let raw = std::fs::read_to_string(&args.ledger_json).context("read ledger JSON")?;
    let entries: Vec<bw_migrate::perf_verify::LedgerEntry> =
        serde_json::from_str(&raw).context("parse LedgerEntry[] JSON")?;
    let report = bw_migrate::perf_verify::verify_ledger_invariants(&entries);
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if report.passed {
        println!(
            "PASSED: balanced ledger (debits={} == credits={}) with 0 violations.",
            report.total_debits, report.total_credits
        );
    } else {
        println!(
            "FAILED: {} ledger invariant violation(s):",
            report.violations.len()
        );
        for v in &report.violations {
            println!("  - {v}");
        }
    }
    Ok(())
}

/// Plan throttled primary-key-chunked backfill SQL batches (`bw backfill`).
#[derive(Debug, Args)]
pub struct BackfillArgs {
    #[arg(long)]
    pub table: String,
    #[arg(long, default_value = "id")]
    pub pk_col: String,
    #[arg(long)]
    pub set_clause: String,
    #[arg(long)]
    pub min_id: u64,
    #[arg(long)]
    pub max_id: u64,
    #[arg(long, default_value_t = 1000)]
    pub batch_size: u64,
}

pub fn run_backfill(args: BackfillArgs, json: bool) -> Result<()> {
    let batches = bw_migrate::perf_verify::plan_batched_backfill(
        &args.table,
        &args.pk_col,
        &args.set_clause,
        args.min_id,
        args.max_id,
        args.batch_size,
    );
    if json {
        println!("{}", serde_json::to_string_pretty(&batches)?);
    } else {
        for b in &batches {
            println!("{b}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssm_port_forward_args_support_remote_host_and_direct_instance() {
        let remote = build_ssm_port_forward_args(
            "i-0123456789abcdef0",
            Some("prod.cluster-xyz.us-east-1.rds.amazonaws.com"),
            5432,
            15432,
            Some("us-east-1"),
            Some("prod-ro"),
        )
        .unwrap();
        assert!(remote.contains(&"AWS-StartPortForwardingSessionToRemoteHost".to_string()));
        assert!(remote.contains(&"--region".to_string()));
        assert!(remote.contains(&"us-east-1".to_string()));
        assert!(remote.contains(&"--profile".to_string()));
        assert!(remote
            .iter()
            .any(|a| a.contains("15432") && a.contains("rds.amazonaws.com")));

        let direct =
            build_ssm_port_forward_args("i-0123456789abcdef0", None, 5432, 15432, None, None)
                .unwrap();
        assert!(direct.contains(&"AWS-StartPortForwardingSession".to_string()));
        assert!(build_ssm_port_forward_args("  ", None, 5432, 15432, None, None).is_err());
    }

    #[test]
    fn iap_tunnel_args_bind_loopback_only() {
        let args = build_iap_tunnel_args(
            "pg-bastion-1",
            5432,
            25432,
            Some("us-central1-a"),
            Some("acme-prod"),
        )
        .unwrap();
        assert_eq!(args[0], "compute");
        assert_eq!(args[1], "start-iap-tunnel");
        assert_eq!(args[2], "pg-bastion-1");
        assert_eq!(args[3], "5432");
        assert_eq!(args[4], "--local-host-port=127.0.0.1:25432");
        assert!(args.contains(&"--zone=us-central1-a".to_string()));
        assert!(args.contains(&"--project=acme-prod".to_string()));
        assert!(build_iap_tunnel_args("", 5432, 25432, None, None).is_err());
    }
}
