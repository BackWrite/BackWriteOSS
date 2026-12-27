// SPDX-License-Identifier: Apache-2.0

//! CLI subcommands for `backwrite gateway`, `backwrite token`, `backwrite policy`,
//! and `backwrite audit`.

use anyhow::Result;
use bw_cow::CowManager;
use bw_engine::catalog::EngineKind;
use bw_gateway::{
    open_gateway_pipeline, parse_and_guard_sql, rewrite_sql, AuditFilter, EnforcementOutcome,
    GatewayRole, GatewayServer, PolicyDocument, PolicyEvaluator, PolicyRequest, SessionContext,
    SqlDialect, StartProxyOptions, TargetEnvironment,
};
use chrono::Timelike;
use clap::Subcommand;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

/// Subcommands under `backwrite gateway ...`.
#[derive(Subcommand, Debug)]
pub enum GatewayCommands {
    /// Start a local wire-protocol security proxy for a branch and block until Ctrl-C.
    Start {
        /// Backwrite instance name (default: `"app-db"`).
        #[arg(long, default_value = "app-db")]
        instance: String,

        /// Branch name to proxy (default: `"main"`).
        #[arg(long, default_value = "main")]
        branch: String,

        /// Local proxy port to listen on (default: `6400`).
        #[arg(long, default_value_t = 6400)]
        port: u16,

        /// Optional explicit upstream database port (auto-resolved from branch lineage if omitted).
        #[arg(long)]
        upstream_port: Option<u16>,

        /// Optional explicit engine override (auto-resolved from branch lineage if omitted).
        #[arg(long)]
        engine: Option<String>,

        /// Target environment (`cow_branch`, `reconstruct_masked`, or `prod`).
        #[arg(long, default_value = "cow_branch")]
        env: String,

        /// Default agent identity for connections on this listener.
        #[arg(long, default_value = "claude-code")]
        agent: String,

        /// Default gateway role (`read_only_analyst`, `branch_dev`, `admin`).
        #[arg(long, default_value = "branch_dev")]
        role: String,
    },

    /// Stop a tracked branch gateway proxy (sends clean shutdown signal).
    Stop {
        /// Branch name whose proxy should stop.
        branch: String,
    },

    /// Show gateway configuration, keyring version, and recent audit/metrics summary.
    Status,
}

/// Subcommands under `backwrite token ...`.
#[derive(Subcommand, Debug)]
pub enum TokenCommands {
    /// Mint a scoped zero-password agent proxy token (`bw_tok_...`) or local RLS test JWT.
    Create {
        /// Agent or user identifier (e.g., `"claude-code"`).
        #[arg(long)]
        agent: String,

        /// Effective gateway role (`read_only_analyst`, `branch_dev`, `admin`).
        #[arg(long, default_value = "branch_dev")]
        role: String,

        /// Optional tenant scope injected into `SET LOCAL app.tenant_id`.
        #[arg(long)]
        tenant: Option<String>,

        /// Optional branch scope restriction.
        #[arg(long)]
        branch: Option<String>,

        /// Token TTL in seconds (default: `3600`).
        #[arg(long, default_value_t = 3600)]
        ttl_sec: u64,

        /// Mint a signed local HS256 test JWT for offline PostgreSQL RLS testing.
        #[arg(long)]
        jwt: bool,
    },
}

/// Subcommands under `backwrite policy ...`.
#[derive(Subcommand, Debug)]
#[allow(clippy::large_enum_variant)]
pub enum PolicyCommands {
    /// Validate a declarative JSON or YAML 7-layer gateway policy file.
    Validate {
        /// Path to the JSON/YAML policy file.
        file: PathBuf,
    },

    /// Dry-run a SQL statement against the 7-layer permissions matrix & AST guardrails.
    Test {
        /// Agent identifier.
        #[arg(long, default_value = "claude-code")]
        agent: String,

        /// SQL query to evaluate (omit when running a `--fixtures` CI suite).
        #[arg(long, default_value = "")]
        sql: String,

        /// Effective gateway role (`read_only_analyst`, `branch_dev`, `admin`).
        #[arg(long, default_value = "branch_dev")]
        role: String,

        /// Target environment (`cow_branch`, `reconstruct_masked`, `prod`).
        #[arg(long, default_value = "cow_branch")]
        env: String,

        /// Target SQL dialect engine (`postgres`, `mysql`, `mariadb`, `sqlite`, `duckdb`, `clickhouse`).
        #[arg(long, default_value = "postgres")]
        engine: String,

        /// Optional custom policy JSON/YAML file to test against.
        #[arg(long)]
        policy_file: Option<PathBuf>,

        /// Optional Cedar ABAC policy file path OR starter template name (`read-only-analyst`, `oncall-time-boxed`, `strict-tenant-isolated`).
        #[arg(long)]
        cedar: Option<String>,

        /// Optional agent tags passed into Cedar principal attributes (repeatable, e.g., `--tag oncall`).
        #[arg(long)]
        tag: Vec<String>,

        /// Optional UTC hour override (`0..=23`) for time-boxed Cedar ABAC testing.
        #[arg(long)]
        hour_utc: Option<i64>,

        /// Optional tenant ID claim for Cedar ABAC and RLS testing.
        #[arg(long)]
        tenant: Option<String>,

        /// Optional Policy-as-Code CI JSON fixture file testing SQL queries, RESP payloads, and error scrubbing.
        #[arg(long)]
        fixtures: Option<PathBuf>,
    },
}

/// Subcommands under `backwrite audit ...`.
#[derive(Subcommand, Debug)]
pub enum AuditCommands {
    /// Tail recent redacted gateway audit records from `gateway_audit.sqlite`.
    Tail {
        /// Filter by agent ID.
        #[arg(long)]
        agent: Option<String>,

        /// Filter by branch name/ID.
        #[arg(long)]
        branch: Option<String>,

        /// Filter by enforcement outcome (`ALLOW`, `ALLOW_MASKED`, `DRY_RUN`, `REQUIRE_APPROVAL`, `DENY`).
        #[arg(long)]
        outcome: Option<String>,

        /// Maximum records to display (default: `20`).
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Cryptographically verify the SHA-256 + Ed25519 hash chain in `gateway_audit.sqlite`.
    Verify,
    /// Generate an Observe/Shadow risk report summarizing denied queries, DLP hits, and chain status.
    RiskReport {
        /// Also output a ready-to-apply Cedar policy file generated from observed audit traffic.
        #[arg(long, default_value_t = false)]
        generate_policy: bool,
    },
    /// Export a signed compliance evidence bundle (`pci-dss`, `iso27001`, `soc2`, `gdpr`).
    Export {
        /// Compliance standard (`pci-dss`, `iso27001`, `soc2`, `gdpr`).
        #[arg(long, default_value = "pci-dss")]
        standard: String,
        /// Maximum audit records to embed (default: `200`, max: `500`).
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
}

/// Arguments for `backwrite revoke` (instant active-session kill-switch & token revocation).
#[derive(clap::Args, Debug)]
pub struct RevokeArgs {
    /// Revoke a specific ephemeral proxy token ID (`tok-...`).
    #[arg(long)]
    pub token: Option<String>,
    /// Revoke and drop all active sessions for an agent ID.
    #[arg(long)]
    pub agent: Option<String>,
    /// Revoke and drop all active sessions arriving over a tunnel ID.
    #[arg(long)]
    pub tunnel: Option<String>,
    /// Engage global emergency kill-switch and drop ALL active sessions.
    #[arg(long, default_value_t = false)]
    pub all: bool,
}

/// Subcommands under `backwrite approval ...` (wire-level HITL approval queue).
#[derive(Subcommand, Debug)]
pub enum ApprovalCommands {
    /// List pending (or recent) HITL approval requests from `gateway_hitl.sqlite`.
    List {
        /// Show all approvals including resolved/timed-out (default: pending only).
        #[arg(long, default_value_t = false)]
        all: bool,
        /// Maximum records to display (default: `50`).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Approve a pending HITL request by `apr-...` ID.
    Approve {
        /// Approval ID (`apr-...`).
        id: String,
        /// Approver identity label (default: `"operator"`).
        #[arg(long, default_value = "operator")]
        by: String,
        /// Optional approval note / ticket reference.
        #[arg(long)]
        note: Option<String>,
    },
    /// Reject a pending HITL request by `apr-...` ID.
    Reject {
        /// Approval ID (`apr-...`).
        id: String,
        /// Reviewer identity label (default: `"operator"`).
        #[arg(long, default_value = "operator")]
        by: String,
        /// Optional rejection reason.
        #[arg(long)]
        note: Option<String>,
    },
}

/// Handles `backwrite gateway ...`.
pub async fn handle_gateway(bw_home: &Path, action: GatewayCommands, json: bool) -> Result<()> {
    let pipeline = open_gateway_pipeline(bw_home)?;
    match action {
        GatewayCommands::Start {
            instance,
            branch,
            port,
            upstream_port,
            engine,
            env,
            agent,
            role,
        } => {
            let (resolved_engine, resolved_up_port) =
                if let (Some(eng_str), Some(up_p)) = (engine.as_deref(), upstream_port) {
                    let kind = EngineKind::parse(eng_str)
                        .ok_or_else(|| anyhow::anyhow!("unknown engine '{eng_str}'"))?;
                    (kind, up_p)
                } else {
                    let cow = CowManager::open(bw_home)?;
                    let info = cow.inspect_branch(&instance, &branch)?;
                    (
                        info.branch.engine,
                        upstream_port.unwrap_or(info.branch.port),
                    )
                };

            let ip: IpAddr = pipeline.config.gateway.listen_addr.parse()?;
            let bind_addr = SocketAddr::new(ip, port);
            let upstream_addr = SocketAddr::new(IpAddr::from([127, 0, 0, 1]), resolved_up_port);
            let target_env = TargetEnvironment::parse(&env)
                .ok_or_else(|| anyhow::anyhow!("unknown environment '{env}'"))?;
            let gw_role = GatewayRole::parse(&role)
                .ok_or_else(|| anyhow::anyhow!("unknown role '{role}'"))?;

            #[cfg(unix)]
            let control = crate::gateway_control::Control::bind(bw_home, &branch)?;
            let server = GatewayServer::new(pipeline);
            let route = server
                .start_proxy(StartProxyOptions {
                    instance,
                    branch_id: branch.clone(),
                    engine: resolved_engine,
                    environment: target_env,
                    bind_addr,
                    upstream_addr,
                    default_session: SessionContext {
                        agent_id: agent,
                        role: gw_role,
                        tenant_id: None,
                        branch_scope: Some(branch.clone()),
                        token_id: None,
                        expires_at: None,
                    },
                    tls_config: None,
                })
                .await?;

            if json {
                println!("{}", serde_json::to_string_pretty(&route)?);
            } else {
                println!(
                    "Gateway proxy listening on {} -> {} ({} branch '{}', {}). Press Ctrl-C to stop.",
                    route.listen_addr,
                    route.upstream_addr,
                    route.engine,
                    route.branch_id,
                    route.environment.as_str()
                );
            }
            #[cfg(unix)]
            {
                let request = tokio::select! {
                    result = tokio::signal::ctrl_c() => { result?; None },
                    result = control.wait() => Some(result?),
                };
                server.stop_all_and_wait().await?;
                if let Some(mut connection) = request {
                    use tokio::io::AsyncWriteExt;
                    connection.write_all(b"{\"stopped\":true}").await?;
                    connection.shutdown().await?;
                }
            }
            #[cfg(not(unix))]
            {
                tokio::signal::ctrl_c().await?;
                server.stop_all_and_wait().await?;
            }
        }
        GatewayCommands::Stop { branch } => {
            crate::gateway_control::stop(bw_home, &branch).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "branch": branch,
                        "stopped": true,
                        "note": "listener stopped and active connections drained"
                    }))?
                );
            } else {
                println!("Stopped and drained gateway proxy on branch '{branch}'.");
            }
        }
        GatewayCommands::Status => {
            let recent = pipeline.audit.tail(&AuditFilter {
                limit: 5,
                ..AuditFilter::default()
            })?;
            let payload = serde_json::json!({
                "listen_addr": pipeline.config.gateway.listen_addr,
                "pg_proxy_port_range": pipeline.config.gateway.pg_proxy_port_range,
                "mysql_proxy_port_range": pipeline.config.gateway.mysql_proxy_port_range,
                "active_key_version": pipeline.crypto.active_version(),
                "tls_enabled": pipeline.config.gateway.tls_enabled,
                "audit_retention_days": pipeline.config.audit.retention_days,
                "recent_audit_count": recent.len(),
                "metrics": pipeline.audit.metrics().snapshot_json(),
            });
            if json {
                println!("{}", serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "Backwrite Gateway: listen={} key=enc_v{} pg_ports={} mysql_ports={} retention={}d",
                    pipeline.config.gateway.listen_addr,
                    pipeline.crypto.active_version(),
                    pipeline.config.gateway.pg_proxy_port_range,
                    pipeline.config.gateway.mysql_proxy_port_range,
                    pipeline.config.audit.retention_days,
                );
            }
        }
    }
    Ok(())
}

/// Handles `backwrite token ...`.
pub fn handle_token(bw_home: &Path, action: TokenCommands, json: bool) -> Result<()> {
    let pipeline = open_gateway_pipeline(bw_home)?;
    match action {
        TokenCommands::Create {
            agent,
            role,
            tenant,
            branch,
            ttl_sec,
            jwt,
        } => {
            let gw_role = GatewayRole::parse(&role)
                .ok_or_else(|| anyhow::anyhow!("unknown role '{role}'"))?;
            if jwt {
                let token =
                    pipeline
                        .auth
                        .mint_test_jwt(&agent, gw_role, tenant.clone(), ttl_sec)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "kind": "local_jwt",
                            "agent_id": agent,
                            "role": gw_role.as_str(),
                            "tenant_id": tenant,
                            "jwt": token,
                        }))?
                    );
                } else {
                    println!("{token}");
                }
            } else {
                let issued = pipeline
                    .auth
                    .issue_proxy_token(agent, gw_role, tenant, branch, ttl_sec)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&issued)?);
                } else {
                    println!(
                        "{} (id={}, expires={})",
                        issued.token, issued.token_id, issued.expires_at
                    );
                }
            }
        }
    }
    Ok(())
}

/// Handles `backwrite policy ...`.
pub fn handle_policy(bw_home: &Path, action: PolicyCommands, json: bool) -> Result<()> {
    let pipeline = open_gateway_pipeline(bw_home)?;
    match action {
        PolicyCommands::Validate { file } => {
            let doc = PolicyDocument::load_from_path(&file)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "valid": true,
                        "file": file.display().to_string(),
                        "roles": doc.roles.len(),
                        "agents": doc.agents.len(),
                    }))?
                );
            } else {
                println!(
                    "Policy '{}' is valid ({} role rule(s), {} agent override(s)).",
                    file.display(),
                    doc.roles.len(),
                    doc.agents.len()
                );
            }
        }
        PolicyCommands::Test {
            agent,
            sql,
            role,
            env,
            engine,
            policy_file,
            cedar,
            tag,
            hour_utc,
            tenant,
            fixtures,
        } => {
            if let Some(ref pfile) = policy_file {
                pipeline.policy.reload_from_path(pfile)?;
            }
            if let Some(ref fix_path) = fixtures {
                run_policy_ci_fixtures(&pipeline, fix_path, json)?;
                return Ok(());
            }
            if sql.trim().is_empty() {
                anyhow::bail!("--sql is required unless --fixtures <path.json> is provided");
            }
            let gw_role = GatewayRole::parse(&role)
                .ok_or_else(|| anyhow::anyhow!("unknown role '{role}'"))?;
            let target_env = TargetEnvironment::parse(&env)
                .ok_or_else(|| anyhow::anyhow!("unknown environment '{env}'"))?;
            let eng = EngineKind::parse(&engine)
                .ok_or_else(|| anyhow::anyhow!("unknown engine '{engine}'"))?;

            let parsed = parse_and_guard_sql(
                &sql,
                SqlDialect::from_engine(eng),
                pipeline.config.guardrails.block_dangerous_functions,
            )?;
            let rules = pipeline.policy.resolve_ruleset(&agent, gw_role);
            let decision = pipeline.policy.evaluate(&PolicyRequest {
                agent_id: agent.clone(),
                role: gw_role,
                environment: target_env,
                db_action: parsed.db_action,
                table_action: parsed.table_action,
                tables: parsed.tables.clone(),
                columns: parsed.columns.clone(),
                data_plane: parsed.data_plane,
                is_write: parsed.is_write,
            });
            let session = SessionContext {
                agent_id: agent.clone(),
                role: gw_role,
                tenant_id: tenant.clone(),
                branch_scope: None,
                token_id: None,
                expires_at: None,
            };
            let cedar_decision = if let Some(ref cedar_spec) = cedar {
                let cedar_src = if let Some(tpl) = bw_gateway::cedar_starter_template(cedar_spec) {
                    tpl.to_string()
                } else {
                    std::fs::read_to_string(cedar_spec)?
                };
                let cedar_engine = bw_gateway::CedarAbacEngine::from_cedar_str(&cedar_src)?;
                let reg = bw_gateway::CommandRegistry::new();
                let scan = bw_gateway::scan_sql_deep(&sql, &engine, &session, 1000, &reg);
                let ctrl = bw_gateway::evaluate_scan(&scan, gw_role);
                let op = if parsed.is_write {
                    bw_gateway::UniversalOp::WriteUpdateScoped
                } else {
                    bw_gateway::UniversalOp::ReadRange
                };
                let table = parsed.tables.first().cloned().unwrap_or_default();
                let hour = hour_utc.unwrap_or_else(|| i64::from(chrono::Utc::now().hour()));
                Some(cedar_engine.evaluate_after_control(
                    &ctrl,
                    &bw_gateway::CedarEvalRequest {
                        agent_id: agent,
                        role: gw_role.as_str().to_string(),
                        tenant_id: tenant.clone().unwrap_or_default(),
                        mtls_san: String::new(),
                        tailscale_user: String::new(),
                        tags: tag,
                        op,
                        resource_uri: format!("sql://{engine}/{table}"),
                        schema: "public".to_string(),
                        table,
                        classification: String::new(),
                        resource_tenant_id: tenant.unwrap_or_default(),
                        hour_utc: hour,
                        source_ip: "127.0.0.1".to_string(),
                        mode: "enforce".to_string(),
                        estimated_rows: 100,
                        hitl_approved: false,
                    },
                )?)
            } else {
                None
            };
            let rewritten = if matches!(
                decision.outcome,
                EnforcementOutcome::Allow
                    | EnforcementOutcome::AllowMasked
                    | EnforcementOutcome::DryRun
            ) {
                rewrite_sql(
                    &parsed,
                    &rules,
                    &session,
                    &pipeline.crypto,
                    &HashMap::new(),
                    decision.outcome == EnforcementOutcome::DryRun,
                )
                .ok()
            } else {
                None
            };

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "decision": decision,
                        "cedar": cedar_decision,
                        "parsed": parsed,
                        "rewritten": rewritten,
                    }))?
                );
            } else {
                println!(
                    "Outcome: {:?} (layer: {}) — {}",
                    decision.outcome, decision.decided_by_layer, decision.reason
                );
                if let Some(ref cd) = cedar_decision {
                    println!("Cedar ABAC: allowed={} — {}", cd.allowed, cd.reason);
                }
                if let Some(rw) = rewritten {
                    println!("Rewritten SQL: {}", rw.sql);
                }
            }
        }
    }
    Ok(())
}

/// Handles `backwrite audit ...`.
pub fn handle_audit(bw_home: &Path, action: AuditCommands, json: bool) -> Result<()> {
    let pipeline = open_gateway_pipeline(bw_home)?;
    match action {
        AuditCommands::Tail {
            agent,
            branch,
            outcome,
            limit,
        } => {
            let outcome_filter =
                outcome
                    .as_deref()
                    .and_then(|s| match s.to_ascii_uppercase().as_str() {
                        "ALLOW" => Some(EnforcementOutcome::Allow),
                        "ALLOW_MASKED" => Some(EnforcementOutcome::AllowMasked),
                        "DRY_RUN" => Some(EnforcementOutcome::DryRun),
                        "REQUIRE_APPROVAL" => Some(EnforcementOutcome::RequireApproval),
                        "DENY" => Some(EnforcementOutcome::Deny),
                        _ => None,
                    });
            let records = pipeline.audit.tail(&AuditFilter {
                agent_id: agent,
                branch_id: branch,
                outcome: outcome_filter,
                limit,
            })?;
            if json {
                println!("{}", serde_json::to_string_pretty(&records)?);
            } else if records.is_empty() {
                println!("No gateway audit records found.");
            } else {
                println!(
                    "{:<16} {:<14} {:<14} {:<10} {:<14} SQL",
                    "TRACE", "AGENT", "BRANCH", "ENGINE", "OUTCOME"
                );
                println!("{}", "-".repeat(96));
                for r in &records {
                    println!(
                        "{:<16} {:<14} {:<14} {:<10} {:<14} {}",
                        r.trace_id,
                        r.agent_id,
                        r.branch_id,
                        r.engine,
                        format!("{:?}", r.outcome),
                        r.redacted_sql
                    );
                }
            }
        }
        AuditCommands::Verify => {
            let report = pipeline.audit.verify_chain()?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else if report.valid {
                println!(
                    "AUDIT CHAIN VERIFIED: {} entries checked ({} Ed25519-signed), head={}",
                    report.entries_checked,
                    report.signed_entries_verified,
                    report.head_hash.as_deref().unwrap_or("empty")
                );
                println!("Public key (Ed25519): {}", report.public_key_hex);
            } else {
                eprintln!(
                    "AUDIT CHAIN TAMPERING DETECTED at row {:?}: {}",
                    report.first_broken_id,
                    report.reason.as_deref().unwrap_or("unknown integrity error")
                );
            }
            if !report.valid {
                anyhow::bail!(
                    "gateway audit chain verification failed: {}",
                    report.reason.as_deref().unwrap_or("integrity error")
                );
            }
        }
        AuditCommands::RiskReport { generate_policy } => {
            if generate_policy {
                let cedar = pipeline.audit.generate_recommended_cedar_policy()?;
                println!("{cedar}");
            } else {
                let report = pipeline.audit.generate_risk_report()?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            }
        }
        AuditCommands::Export { standard, limit } => {
            let std_kind = bw_gateway::ComplianceStandard::parse(&standard).ok_or_else(|| {
                anyhow::anyhow!(
                    "unknown compliance standard '{standard}' (expected pci-dss|iso27001|soc2|gdpr)"
                )
            })?;
            let bundle = bw_gateway::export_compliance_bundle(&pipeline.audit, std_kind, limit)?;
            println!("{}", serde_json::to_string_pretty(&bundle)?);
        }
    }
    Ok(())
}

/// Runs a Policy-as-Code CI fixture suite (JSON array of `{kind, input, expect_allow, expect_redacted_contains}`)
/// against `pipeline`, failing with non-zero exit if any assertion fails.
fn run_policy_ci_fixtures(
    pipeline: &bw_gateway::GatewayPipeline,
    path: &Path,
    json_out: bool,
) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct FixtureCase {
        name: String,
        kind: String, // "sql" | "resp" | "error_scrub" | "dlp"
        input: String,
        #[serde(default = "default_branch_dev")]
        role: String,
        #[serde(default)]
        expect_allow: Option<bool>,
        #[serde(default)]
        expect_contains: Option<String>,
        #[serde(default)]
        expect_not_contains: Option<String>,
    }
    fn default_branch_dev() -> String {
        "branch_dev".to_string()
    }

    let raw = std::fs::read_to_string(path)?;
    let cases: Vec<FixtureCase> = serde_json::from_str(&raw)?;
    let mut failures = Vec::new();
    let reg = bw_gateway::CommandRegistry::new();

    for c in &cases {
        let gw_role = GatewayRole::parse(&c.role).unwrap_or(GatewayRole::BranchDev);
        let sess = SessionContext {
            agent_id: "ci-fixture".into(),
            role: gw_role,
            tenant_id: None,
            branch_scope: Some("main".into()),
            token_id: None,
            expires_at: None,
        };
        match c.kind.as_str() {
            "sql" => {
                let allowed = pipeline
                    .prepare_sql(
                        &sess,
                        "main",
                        EngineKind::Postgres,
                        TargetEnvironment::CowBranch,
                        &c.input,
                        &HashMap::new(),
                    )
                    .is_ok();
                if let Some(exp) = c.expect_allow {
                    if allowed != exp {
                        failures.push(format!("{}: expected allow={exp}, got {allowed}", c.name));
                    }
                }
            }
            "resp" => {
                let args: Vec<String> = c.input.split_whitespace().map(str::to_string).collect();
                let rep = bw_gateway::scan_resp_deep(&args, "ci", &sess, &reg);
                let allowed = matches!(
                    bw_gateway::evaluate_scan(&rep, gw_role),
                    bw_gateway::ControlDecision::Allow
                );
                if let Some(exp) = c.expect_allow {
                    if allowed != exp {
                        failures.push(format!("{}: expected allow={exp}, got {allowed}", c.name));
                    }
                }
            }
            "error_scrub" => {
                let scrubbed = bw_gateway::scrub_error_message(&c.input);
                if let Some(ref must) = c.expect_contains {
                    if !scrubbed.contains(must) {
                        failures.push(format!("{}: scrubbed output missing '{must}'", c.name));
                    }
                }
                if let Some(ref forbid) = c.expect_not_contains {
                    if scrubbed.contains(forbid) {
                        failures.push(format!("{}: scrubbed output still contains '{forbid}'", c.name));
                    }
                }
            }
            "dlp" => {
                let dlp = bw_gateway::redact_content_dlp(&c.input);
                if let Some(ref must) = c.expect_contains {
                    if !dlp.redacted.contains(must) {
                        failures.push(format!("{}: DLP output missing '{must}'", c.name));
                    }
                }
                if let Some(ref forbid) = c.expect_not_contains {
                    if dlp.redacted.contains(forbid) {
                        failures.push(format!("{}: DLP output still contains '{forbid}'", c.name));
                    }
                }
            }
            other => failures.push(format!("{}: unknown fixture kind '{other}'", c.name)),
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "total": cases.len(),
                "passed": cases.len().saturating_sub(failures.len()),
                "failures": failures,
            }))?
        );
    } else {
        println!(
            "Policy CI fixtures: {}/{} passed",
            cases.len().saturating_sub(failures.len()),
            cases.len()
        );
    }
    if !failures.is_empty() {
        anyhow::bail!("policy CI fixtures failed: {}", failures.join("; "));
    }
    Ok(())
}

/// Handles `backwrite revoke --token | --agent | --tunnel | --all`.
pub fn handle_revoke(bw_home: &Path, args: RevokeArgs, json: bool) -> Result<()> {
    let pipeline = open_gateway_pipeline(bw_home)?;
    let mut actions: Vec<String> = Vec::new();
    let mut killed_conns = 0usize;

    if let Some(ref tok_id) = args.token {
        pipeline.auth.revoke_token(tok_id)?;
        killed_conns += pipeline.conn_tracker.revoke_token(tok_id);
        actions.push(format!("revoked token {tok_id}"));
    }
    if let Some(ref agent_id) = args.agent {
        let _ = pipeline.policy.remove_agent_policy(agent_id);
        killed_conns += pipeline.conn_tracker.revoke_agent(agent_id);
        actions.push(format!("revoked agent {agent_id}"));
    }
    if let Some(ref tunnel_id) = args.tunnel {
        killed_conns += pipeline.conn_tracker.revoke_tunnel(tunnel_id);
        actions.push(format!("revoked tunnel {tunnel_id}"));
    }
    if args.all {
        killed_conns += pipeline.conn_tracker.set_emergency_paused(true);
        actions.push("engaged global emergency pause & dropped all sessions".to_string());
    }
    if actions.is_empty() {
        anyhow::bail!("specify at least one of --token, --agent, --tunnel, or --all");
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "actions": actions,
                "active_connections_killed": killed_conns,
            }))?
        );
    } else {
        println!(
            "Kill-switch executed: {} (active connections dropped: {killed_conns})",
            actions.join(", ")
        );
    }
    Ok(())
}

/// Handles `backwrite approval list|approve|reject`.
pub fn handle_approval(bw_home: &Path, action: ApprovalCommands, json: bool) -> Result<()> {
    let pipeline = open_gateway_pipeline(bw_home)?;
    match action {
        ApprovalCommands::List { all, limit } => {
            let items = pipeline.hitl.list(!all, limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No HITL approval requests found.");
            } else {
                for item in &items {
                    println!(
                        "{} [{:?}] agent={} branch={} engine={} — {}",
                        item.approval_id,
                        item.status,
                        item.agent_id,
                        item.branch_id,
                        item.engine,
                        item.statement_sql
                    );
                }
            }
        }
        ApprovalCommands::Approve { id, by, note } => {
            let res = pipeline.hitl.approve(&id, &by, note.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Approved {} by {}", res.approval_id, by);
            }
        }
        ApprovalCommands::Reject { id, by, note } => {
            let res = pipeline.hitl.reject(&id, &by, note.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!("Rejected {} by {}", res.approval_id, by);
            }
        }
    }
    Ok(())
}
