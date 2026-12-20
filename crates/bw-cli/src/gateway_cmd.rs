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

        /// SQL query to evaluate.
        #[arg(long)]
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
        } => {
            if let Some(ref pfile) = policy_file {
                pipeline.policy.reload_from_path(pfile)?;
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
                agent_id: agent,
                role: gw_role,
                tenant_id: None,
                branch_scope: None,
                token_id: None,
                expires_at: None,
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
                        "parsed": parsed,
                        "rewritten": rewritten,
                    }))?
                );
            } else {
                println!(
                    "Outcome: {:?} (layer: {}) — {}",
                    decision.outcome, decision.decided_by_layer, decision.reason
                );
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
    }
    Ok(())
}
