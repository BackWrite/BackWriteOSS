// SPDX-License-Identifier: Apache-2.0

//! Advanced Interactive Terminal User Interface (TUI) for Backwrite V2 OSS.
//!
//! Styled with 24-bit TrueColor ANSI typography and slash-command navigation for
//! local zero-Docker engines, Copy-on-Write branches, sealed snapshots, `<0.5 ms`
//! AST guardrails, and the 58-tool `@backwrite/mcp` agent control plane.

use anyhow::Result;
use bw_ast::Policy;
use bw_cow::CowManager;
use bw_engine::catalog::list_catalog;
use bw_engine::EngineManager;
use std::io::{self, BufRead, Write};
use std::path::Path;

const TEAL: &str = "\x1b[38;2;0;196;159m";
const BOLD_TEAL: &str = "\x1b[1;38;2;0;196;159m";
const BLUE: &str = "\x1b[38;2;59;130;246m";
const BOLD_BLUE: &str = "\x1b[1;38;2;59;130;246m";
const AMBER: &str = "\x1b[38;2;245;158;11m";
const BOLD_AMBER: &str = "\x1b[1;38;2;245;158;11m";
const CRIMSON: &str = "\x1b[38;2;244;63;94m";
const BOLD_CRIMSON: &str = "\x1b[1;38;2;244;63;94m";
const SLATE: &str = "\x1b[38;2;148;163;184m";
const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";
const CLEAR_SCREEN: &str = "\x1b[2J\x1b[H";

/// Options for launching the interactive Backwrite V2 terminal studio.
#[derive(Debug, Clone)]
pub struct TuiOptions {
    /// Active database instance name (defaults to first local instance or `"app-db"`).
    pub instance: Option<String>,
    /// Active branch name (defaults to `"main"`).
    pub branch: String,
    /// Local Backwrite daemon URL for live Agents & MCP inspection.
    pub daemon_url: String,
}

/// Runs the interactive Backwrite V2 Terminal Studio loop.
///
/// # Errors
/// Returns an error if stdin/stdout I/O fails or local state cannot be opened.
pub async fn run_tui(engine_mgr: &EngineManager, opts: TuiOptions) -> Result<()> {
    let home = engine_mgr.home();
    let instances = engine_mgr.ls().await.unwrap_or_default();
    let mut active_instance = opts
        .instance
        .or_else(|| instances.first().map(|i| i.name.clone()))
        .unwrap_or_else(|| "app-db".to_string());
    let mut active_branch = opts.branch;
    let daemon_url = opts.daemon_url;

    let stdin = io::stdin();
    let mut reader = stdin.lock();

    loop {
        print!("{CLEAR_SCREEN}");
        let engine_label = current_engine_label(engine_mgr, &active_instance).await;
        let daemon_online = check_daemon_health(&daemon_url).await;
        render_header(
            &active_instance,
            &active_branch,
            &engine_label,
            &daemon_url,
            daemon_online,
            home,
        );
        render_palette();

        let rule = "─".repeat(78);
        println!("\n{DIM}{rule}{RESET}");
        print!("{BOLD_TEAL}bw{RESET} {DIM}({active_instance}/{active_branch}){RESET} {BOLD_BLUE}>{RESET} ");
        io::stdout().flush()?;

        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if matches!(trimmed, "q" | "quit" | "exit" | "/quit" | "/exit") {
            println!("\n{DIM}Exited Backwrite V2 Terminal Studio.{RESET}\n");
            break;
        }

        if let Some(target) = trimmed
            .strip_prefix("/use ")
            .or_else(|| trimmed.strip_prefix("use "))
        {
            let next = target.trim();
            if !next.is_empty() {
                active_instance = next.to_string();
                active_branch = "main".to_string();
                println!("\n{BOLD_TEAL}Switched active database to `{active_instance}` (branch `main`).{RESET}");
                pause_prompt(&mut reader)?;
                continue;
            }
        }

        if let Some(target) = trimmed
            .strip_prefix("/checkout ")
            .or_else(|| trimmed.strip_prefix("checkout "))
        {
            let next = target.trim();
            if !next.is_empty() {
                active_branch = next.to_string();
                println!("\n{BOLD_TEAL}Switched active branch to `{active_branch}`.{RESET}");
                pause_prompt(&mut reader)?;
                continue;
            }
        }

        match trimmed {
            "1" | "/overview" | "overview" | "/status" | "status" => {
                render_overview(
                    home,
                    engine_mgr,
                    &active_instance,
                    &active_branch,
                    &daemon_url,
                )
                .await;
                pause_prompt(&mut reader)?;
            }
            "2" | "/databases" | "databases" | "/engines" | "engines" => {
                render_databases_and_catalog(engine_mgr, &active_instance).await;
                pause_prompt(&mut reader)?;
            }
            "3" | "/branches" | "branches" | "branch" => {
                render_branches(home, &active_instance, &active_branch);
                pause_prompt(&mut reader)?;
            }
            "4" | "/snapshots" | "snapshots" | "snapshot" => {
                render_snapshots(home, &active_instance);
                pause_prompt(&mut reader)?;
            }
            "5" | "/guard" | "guard" | "/wire" | "wire" => {
                run_guard_repl(&mut reader)?;
            }
            "6" | "/agents" | "agents" => {
                render_agents(&daemon_url).await;
                pause_prompt(&mut reader)?;
            }
            "7" | "/mcp" | "mcp" | "/mcp config" => {
                render_mcp_setup(&daemon_url, &active_instance, &active_branch);
                pause_prompt(&mut reader)?;
            }
            "8" | "/audit" | "audit" => {
                render_audit(home, &active_instance);
                pause_prompt(&mut reader)?;
            }
            "9" | "/doctor" | "doctor" | "0" | "/ping" | "ping" => {
                render_doctor(home, engine_mgr, &daemon_url).await;
                pause_prompt(&mut reader)?;
            }
            "?" | "/help" | "help" => {
                render_help();
                pause_prompt(&mut reader)?;
            }
            other if looks_like_sql(other) => {
                evaluate_sql_statement(other);
                pause_prompt(&mut reader)?;
            }
            other => {
                println!(
                    "\n{CRIMSON}Unknown command:{RESET} `{other}`. Type 1-9, `/help`, a SQL statement, or `q` to quit."
                );
                pause_prompt(&mut reader)?;
            }
        }
    }

    Ok(())
}

async fn current_engine_label(engine_mgr: &EngineManager, instance: &str) -> String {
    engine_mgr
        .ls()
        .await
        .unwrap_or_default()
        .into_iter()
        .find(|i| i.name == instance)
        .map(|i| format!("{}@{}", i.engine, i.version))
        .unwrap_or_else(|| "local-oss".to_string())
}

async fn check_daemon_health(daemon_url: &str) -> bool {
    let url = format!("{}/healthz", daemon_url.trim_end_matches('/'));
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(450))
        .build()
    else {
        return false;
    };
    client
        .get(url)
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

fn render_header(
    instance: &str,
    branch: &str,
    engine_label: &str,
    daemon_url: &str,
    daemon_online: bool,
    home: &Path,
) {
    let b0 = "\x1b[38;2;0;245;196m";
    let b1 = "\x1b[38;2;0;224;184m";
    let b2 = "\x1b[38;2;6;188;210m";
    let b3 = "\x1b[38;2;34;160;236m";
    let b4 = "\x1b[38;2;59;130;246m";
    let b5 = "\x1b[38;2;79;112;244m";
    let b6 = "\x1b[38;2;124;96;246m";

    let status_badge = if daemon_online {
        format!("{BOLD_TEAL}● Daemon online{RESET} {DIM}({daemon_url}){RESET}")
    } else {
        format!("{BOLD_AMBER}○ Daemon offline{RESET} {DIM}(run `bw daemon start`){RESET}")
    };

    println!();
    println!("  {b0}████████████{RESET}      ");
    println!(
        "  {b1}████{RESET}      {b1}████{RESET}    {BOLD_BLUE}Backwrite OSS v{}{RESET} {DIM}· Interactive Terminal Studio{RESET}",
        env!("CARGO_PKG_VERSION")
    );
    println!("  {b2}████{RESET}      {b2}████{RESET}    {SLATE}Database: {BOLD}{instance}{RESET} {DIM}({engine_label}){RESET}");
    println!("  {b3}████████████{RESET}      {TEAL}● Branch: {branch}{RESET}  {status_badge}");
    println!(
        "  {b4}████{RESET}      {b4}████{RESET}    {DIM}Home: {}{RESET}",
        home.display()
    );
    println!("  {b5}████{RESET}      {b5}████{RESET}    {DIM}8 Engines · CoW Branches · <0.5ms AST Fence · 58 MCP Tools{RESET}");
    println!("  {b6}████████████{RESET}      ");
    println!();
    println!("  {AMBER}│{RESET} {BOLD}Zero-Docker agent-safe database control plane.{RESET}");
    println!("  {AMBER}│{RESET} {SLATE}Run /overview, /databases, /branches, /snapshots, /guard, /agents, /mcp, or enter SQL directly.{RESET}");
    println!("  {AMBER}│{RESET} {DIM}? for shortcuts · /use <db> · /checkout <branch> · q to quit{RESET}");
}

fn render_palette() {
    println!(
        "\n{DIM}[1] /overview  [2] /databases  [3] /branches  [4] /snapshots  [5] /guard  [6] /agents  [7] /mcp  [8] /audit  [9] /doctor  [?] /help  [q] quit{RESET}"
    );
}

async fn render_overview(
    home: &Path,
    engine_mgr: &EngineManager,
    instance: &str,
    branch: &str,
    daemon_url: &str,
) {
    println!("\n{BOLD_TEAL}Workspace Overview{RESET}");
    let instances = engine_mgr.ls().await.unwrap_or_default();
    let running = instances.iter().filter(|i| i.running).count();
    let branch_count = CowManager::open(home)
        .and_then(|cow| cow.list_branches(instance))
        .map(|b| b.len())
        .unwrap_or(0);
    let snap_count = CowManager::open(home)
        .and_then(|cow| cow.list_snapshots(instance))
        .map(|s| s.len())
        .unwrap_or(0);
    let daemon_online = check_daemon_health(daemon_url).await;

    println!("  {SLATE}Active database:{RESET}  {BOLD}{instance}{RESET} (branch `{branch}`)");
    println!(
        "  {SLATE}Local instances:{RESET}  {} total ({} running)",
        instances.len(),
        running
    );
    println!("  {SLATE}CoW branches:{RESET}     {branch_count} on `{instance}`");
    println!("  {SLATE}Snapshots:{RESET}        {snap_count} sealed on `{instance}`");
    println!(
        "  {SLATE}Daemon status:{RESET}    {}",
        if daemon_online {
            format!("{BOLD_TEAL}healthy{RESET} ({daemon_url})")
        } else {
            format!("{BOLD_AMBER}stopped{RESET} (start with `bw daemon start`)")
        }
    );
    println!(
        "  {SLATE}Engine catalog:{RESET}   8 families · {} pinned releases",
        list_catalog().len()
    );
}

async fn render_databases_and_catalog(engine_mgr: &EngineManager, active_instance: &str) {
    println!("\n{BOLD_TEAL}Local Databases{RESET}");
    let instances = engine_mgr.ls().await.unwrap_or_default();
    if instances.is_empty() {
        println!("  {DIM}No local databases yet. Create one with `bw engine up --name app-db --engine sqlite@3.55`.{RESET}");
    } else {
        println!(
            "  {DIM}{:<18} {:<18} {:<10} {:<8}{RESET}",
            "NAME", "ENGINE", "STATE", "PORT"
        );
        for inst in &instances {
            let marker = if inst.name == active_instance {
                "●"
            } else {
                " "
            };
            let state = if inst.running {
                format!("{TEAL}RUNNING{RESET}")
            } else {
                format!("{SLATE}STOPPED{RESET}")
            };
            println!(
                "  {marker} {:<16} {:<18} {:<19} {}",
                inst.name,
                format!("{}@{}", inst.engine, inst.version),
                state,
                inst.port
            );
        }
    }

    println!("\n{BOLD_BLUE}Supported Engine Catalog (8 Families){RESET}");
    let catalog = list_catalog();
    let mut seen = Vec::new();
    for rel in catalog {
        let eng = rel.engine.as_str();
        if !seen.contains(&eng) {
            seen.push(eng);
            let versions: Vec<&str> = catalog
                .iter()
                .filter(|r| r.engine == rel.engine)
                .map(|r| r.version)
                .collect();
            println!(
                "  {TEAL}•{RESET} {:<12} {DIM}versions:{RESET} {}",
                eng,
                versions.join(", ")
            );
        }
    }
}

fn render_branches(home: &Path, instance: &str, active_branch: &str) {
    println!("\n{BOLD_TEAL}Copy-on-Write Branches ({instance}){RESET}");
    match CowManager::open(home).and_then(|cow| cow.list_branches(instance)) {
        Ok(branches) if !branches.is_empty() => {
            println!(
                "  {DIM}{:<20} {:<14} {:<12} {:<8}{RESET}",
                "BRANCH", "PARENT", "STATE", "PORT"
            );
            for b in branches {
                let marker = if b.name == active_branch { "●" } else { " " };
                let parent = b.parent_branch.as_deref().unwrap_or("-");
                println!(
                    "  {marker} {:<18} {:<14} {:<12} {}",
                    b.name,
                    parent,
                    format!("{:?}", b.state),
                    b.port
                );
            }
            println!("\n  {DIM}Tip: `/checkout <branch>` switches context; `bw branch create --instance {instance} <name>` forks in 5-15s.{RESET}");
        }
        Ok(_) => {
            println!("  {DIM}No CoW branches registered for `{instance}` yet.{RESET}");
        }
        Err(e) => {
            println!("  {CRIMSON}Could not read branches:{RESET} {e}");
        }
    }
}

fn render_snapshots(home: &Path, instance: &str) {
    println!("\n{BOLD_TEAL}Sealed Snapshots ({instance}){RESET}");
    match CowManager::open(home).and_then(|cow| cow.list_snapshots(instance)) {
        Ok(snaps) if !snaps.is_empty() => {
            println!(
                "  {DIM}{:<22} {:<14} {:<10} {:<12}{RESET}",
                "SNAPSHOT ID", "SOURCE", "PINNED", "CREATED"
            );
            for s in snaps {
                let pinned = if s.pinned { "yes" } else { "no" };
                println!(
                    "  {:<22} {:<14} {:<10} {}",
                    s.snapshot_id,
                    s.source_branch,
                    pinned,
                    s.created_at.format("%Y-%m-%d %H:%M:%S")
                );
            }
        }
        Ok(_) => {
            println!("  {DIM}No snapshots yet. Run `bw snapshot create --instance {instance} --branch main`.{RESET}");
        }
        Err(e) => {
            println!("  {CRIMSON}Could not read snapshots:{RESET} {e}");
        }
    }
}

fn run_guard_repl(reader: &mut io::StdinLock<'_>) -> Result<()> {
    println!("\n{BOLD_BLUE}Live Wire & AST Guardrail Inspector (<0.5 ms){RESET}");
    println!(
        "  {DIM}Enter any SQL statement to evaluate AST guardrails. Type `back` to return.{RESET}"
    );
    loop {
        print!("\n{BOLD_AMBER}guard>{RESET} ");
        io::stdout().flush()?;
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let sql = line.trim();
        if sql.is_empty() || matches!(sql, "back" | "q" | "exit" | "/back") {
            break;
        }
        evaluate_sql_statement(sql);
    }
    Ok(())
}

fn evaluate_sql_statement(sql: &str) {
    let start = std::time::Instant::now();
    match Policy::check(sql) {
        Ok(verdict) => {
            let us = start.elapsed().as_micros();
            if verdict.allowed {
                println!(
                    "\n  {BOLD_TEAL}ALLOW{RESET} {DIM}({us} µs · rule: {}){RESET}\n  {SLATE}{sql}{RESET}",
                    verdict.rule
                );
            } else {
                println!(
                    "\n  {BOLD_CRIMSON}BLOCKED{RESET} {DIM}({us} µs · rule: {} · route_to_branch: {}){RESET}\n  {SLATE}{sql}{RESET}",
                    verdict.rule, verdict.route_to_branch
                );
            }
        }
        Err(e) => {
            println!("\n  {BOLD_CRIMSON}PARSE ERROR:{RESET} {e}");
        }
    }
}

async fn render_agents(daemon_url: &str) {
    println!("\n{BOLD_TEAL}Agents & MCP Control Plane{RESET}");
    let url = format!("{}/v1/agents/control", daemon_url.trim_end_matches('/'));
    let Ok(client) = reqwest::Client::builder()
        .timeout(std::time::Duration::from_millis(800))
        .build()
    else {
        println!("  {DIM}HTTP client unavailable.{RESET}");
        return;
    };
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            if let Ok(body) = resp.text().await {
                if let Ok(json) = serde_json::from_str::<serde_json::Value>(&body) {
                    let agents = json
                        .get("agents")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let chains = json
                        .get("chains")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    let tasks = json
                        .get("tasks")
                        .and_then(|v| v.as_array())
                        .map(|a| a.len())
                        .unwrap_or(0);
                    println!("  {SLATE}Registered agents:{RESET} {agents}");
                    println!("  {SLATE}Task chains:{RESET}       {chains}");
                    println!("  {SLATE}Tracked tasks:{RESET}     {tasks}");
                    println!("  {DIM}Open Backwrite Studio → Agents & MCP to manage roles, checklists, and tool permissions.{RESET}");
                }
            }
        }
        Ok(resp) if resp.status().as_u16() == 401 => {
            println!("  {BOLD_AMBER}Daemon requires authentication.{RESET} Sign in via `bw account login` or Backwrite Studio.");
        }
        _ => {
            println!("  {BOLD_AMBER}Daemon is not running at {daemon_url}.{RESET}");
            println!("  {DIM}Start it with `bw daemon start` and use `/mcp` to wire Claude Code, Cursor, or Codex.{RESET}");
        }
    }
}

fn render_mcp_setup(daemon_url: &str, instance: &str, branch: &str) {
    println!("\n{BOLD_TEAL}MCP Server Configuration (58 Tools · @backwrite/mcp){RESET}");
    println!("  {DIM}Paste into Claude Code, Cursor, Codex, or Antigravity MCP settings:{RESET}\n");
    println!("{}", mcp_config_snippet(daemon_url, instance, branch));
}

/// Renders the copy-pasteable MCP configuration JSON for local agent clients.
pub fn mcp_config_snippet(daemon_url: &str, instance: &str, branch: &str) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "mcpServers": {
            "backwrite": {
                "command": "node",
                "args": ["packages/mcp/src/index.mjs"],
                "env": {
                    "BACKWRITE_DAEMON_URL": daemon_url,
                    "BACKWRITE_INSTANCE": instance,
                    "BACKWRITE_BRANCH": branch
                }
            }
        }
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

fn render_audit(home: &Path, instance: &str) {
    println!("\n{BOLD_TEAL}Recent Audit & Provenance ({instance}){RESET}");
    match CowManager::open(home).and_then(|cow| cow.list_audit_logs(instance, 15)) {
        Ok(events) if !events.is_empty() => {
            for ev in events {
                println!(
                    "  {DIM}{}{RESET}  {BLUE}{:<14}{RESET}  {:<18}  {}",
                    ev.timestamp.format("%Y-%m-%d %H:%M:%S"),
                    ev.actor,
                    ev.action,
                    ev.outcome
                );
            }
        }
        Ok(_) => {
            println!("  {DIM}No audit events recorded for `{instance}` yet.{RESET}");
        }
        Err(e) => {
            println!("  {CRIMSON}Could not read audit log:{RESET} {e}");
        }
    }
}

async fn render_doctor(home: &Path, engine_mgr: &EngineManager, daemon_url: &str) {
    println!("\n{BOLD_TEAL}Backwrite Doctor{RESET}");
    let daemon_ok = check_daemon_health(daemon_url).await;
    let instances = engine_mgr.ls().await.unwrap_or_default();
    println!("  [{TEAL}OK{RESET}] Home directory: {}", home.display());
    println!(
        "  [{TEAL}OK{RESET}] Engine catalog: 8 families, {} pinned releases",
        list_catalog().len()
    );
    println!(
        "  [{TEAL}OK{RESET}] Local instances: {} configured",
        instances.len()
    );
    if daemon_ok {
        println!("  [{TEAL}OK{RESET}] Daemon reachable at {daemon_url}");
    } else {
        println!("  [{AMBER}WARN{RESET}] Daemon not reachable at {daemon_url} (start via `bw daemon start`)");
    }
}

fn render_help() {
    println!("\n{BOLD_BLUE}Backwrite V2 Terminal Studio — Command Reference{RESET}");
    println!("  {BOLD}1{RESET} / {TEAL}/overview{RESET}          Workspace health, instances, branches, snapshots");
    println!(
        "  {BOLD}2{RESET} / {TEAL}/databases{RESET}         Local databases & 8-engine catalog"
    );
    println!("  {BOLD}3{RESET} / {TEAL}/branches{RESET}          Copy-on-Write branches for active database");
    println!("  {BOLD}4{RESET} / {TEAL}/snapshots{RESET}         Sealed point-in-time snapshots");
    println!("  {BOLD}5{RESET} / {TEAL}/guard{RESET}             Interactive <0.5ms AST SQL guardrail tester");
    println!("  {BOLD}6{RESET} / {TEAL}/agents{RESET}            Agents, task chains, and checklists summary");
    println!(
        "  {BOLD}7{RESET} / {TEAL}/mcp{RESET}               Copy-pasteable 58-tool MCP JSON config"
    );
    println!("  {BOLD}8{RESET} / {TEAL}/audit{RESET}             Tamper-evident provenance ledger");
    println!(
        "  {BOLD}9{RESET} / {TEAL}/doctor{RESET}            Local runtime & daemon diagnostics"
    );
    println!("  {TEAL}/use <db>{RESET}              Switch active database instance");
    println!("  {TEAL}/checkout <branch>{RESET}     Switch active branch");
    println!("  {TEAL}<SQL statement>{RESET}        Run live AST guardrail check directly at `>`");
    println!("  {BOLD}q{RESET} / {TEAL}/quit{RESET}              Exit Terminal Studio");
}

fn looks_like_sql(input: &str) -> bool {
    let upper = input.trim_start().to_ascii_uppercase();
    [
        "SELECT ",
        "WITH ",
        "INSERT ",
        "UPDATE ",
        "DELETE ",
        "CREATE ",
        "ALTER ",
        "DROP ",
        "TRUNCATE ",
        "EXPLAIN ",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
}

fn pause_prompt(reader: &mut io::StdinLock<'_>) -> Result<()> {
    print!("\n{DIM}Press Enter to continue...{RESET}");
    io::stdout().flush()?;
    let mut buf = String::new();
    let _ = reader.read_line(&mut buf)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_detection_recognizes_common_statements() {
        assert!(looks_like_sql("SELECT * FROM users"));
        assert!(looks_like_sql("  drop table accounts;"));
        assert!(!looks_like_sql("/branches"));
        assert!(!looks_like_sql("help"));
    }

    #[test]
    fn mcp_config_snippet_is_valid_json() {
        let raw = mcp_config_snippet("http://127.0.0.1:7432", "app-db", "main");
        let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid json");
        assert_eq!(
            parsed["mcpServers"]["backwrite"]["env"]["BACKWRITE_INSTANCE"],
            "app-db"
        );
    }
}
