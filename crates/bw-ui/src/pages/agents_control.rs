// SPDX-License-Identifier: Apache-2.0

//! Agents & MCP Control Plane UI.
//!
//! Provides a 5-tab control plane for creating scoped agents, minting
//! per-provider MCP tokens with live handshake verification, orchestrating
//! multi-agent task chains (with a toggle to the ComfyUI node canvas),
//! enforcing required checklists before `mark_task_done`, and managing the
//! Agent × Resource access matrix with an emergency kill switch.

use crate::api;
use crate::branch_model::engine_label;
use crate::engine_logos::engine_logo_data_uri;
use crate::provider_logos::{
    provider_logo_data_uri, provider_mcp_snippet, provider_meta, PROVIDERS,
};
use crate::state::{auth_failed, StudioState};
use crate::ui::{
    auth_banner, badge, empty_state, icon_markup, page_title, short_time, stat_card, status_pill,
    text_at, StyledSelect,
};
use dioxus::prelude::*;
use serde_json::{json, Value};

const ALL_ENGINES: [&str; 8] = [
    "postgres",
    "mysql",
    "mariadb",
    "sqlite",
    "duckdb",
    "valkey",
    "mongodb",
    "clickhouse",
];

const COMMAND_LIST: [&str; 12] = [
    "SELECT",
    "EXPLAIN",
    "INSERT",
    "UPDATE",
    "DELETE",
    "CREATE TABLE",
    "ALTER TABLE",
    "CREATE INDEX",
    "DROP TABLE",
    "TRUNCATE",
    "FLUSHALL",
    "deleteMany",
];

const KEY_MCP_TOOLS: [(&str, &str); 14] = [
    ("schema_list_tables", "Schema"),
    ("schema_describe_table", "Schema"),
    ("query_execute", "Query"),
    ("query_explain", "Query"),
    ("query_blind_index_lookup", "Query"),
    ("branch_create", "Branch"),
    ("branch_delete", "Branch"),
    ("snapshot_create", "Snapshot"),
    ("snapshot_restore", "Snapshot"),
    ("migration_create", "Migration"),
    ("migration_dry_run", "Migration"),
    ("migration_apply", "Migration"),
    ("migration_rollback", "Migration"),
    ("policy_evaluate", "Policy"),
];

fn split_csv(text: &str) -> Vec<String> {
    text.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn count_allowed_tools(agent: &Value) -> usize {
    agent
        .get("tool_rules")
        .and_then(Value::as_object)
        .map(|map| {
            map.values()
                .filter(|v| v.as_str().unwrap_or("deny") != "deny")
                .count()
        })
        .unwrap_or(0)
}

fn tool_rule_for(agent: &Value, tool: &str) -> String {
    agent
        .get("tool_rules")
        .and_then(Value::as_object)
        .and_then(|map| map.get(tool))
        .and_then(Value::as_str)
        .unwrap_or("deny")
        .to_string()
}

fn rule_tone(rule: &str) -> &'static str {
    match rule {
        "allow" => "green",
        "require_approval" => "amber",
        _ => "red",
    }
}

fn rule_label(rule: &str) -> &'static str {
    match rule {
        "allow" => "ALLOW",
        "require_approval" => "APPROVAL",
        _ => "DENY",
    }
}

fn str_list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn role_label(role: &str) -> &'static str {
    match role {
        "reader" => "Reader / Analyst",
        "builder" => "Builder / Migrator",
        "reviewer" => "Reviewer / Verifier",
        "custom" => "Custom",
        _ => "Agent",
    }
}

fn branch_policy_label(agent: &Value) -> String {
    match text_at(agent, "branch_policy").as_str() {
        "pinned" => "Pinned branches only".to_string(),
        "create_own" => {
            let prefix = text_at(agent, "branch_prefix");
            format!("Own CoW branches ({prefix})")
        }
        "primary_approved" => "Primary approved (owner-gated)".to_string(),
        other => other.to_string(),
    }
}

pub fn page(studio: Signal<StudioState>) -> Element {
    let mut active_tab = use_signal(|| "agents".to_string());
    let mut chain_view_mode = use_signal(|| "steps".to_string());
    let mut overview = use_signal(|| Value::Null);
    let mut reload_tick = use_signal(|| 0u64);
    let mut feedback = use_signal(String::new);
    let mut error_msg = use_signal(String::new);
    let mut busy = use_signal(|| false);

    // Create Agent 4-step drawer state
    let mut drawer_open = use_signal(|| false);
    let mut drawer_step = use_signal(|| 1u8);
    let mut ag_name = use_signal(String::new);
    let mut ag_desc = use_signal(String::new);
    let mut ag_role = use_signal(|| "builder".to_string());
    let mut ag_branch_policy = use_signal(|| "create_own".to_string());
    let mut ag_branch_prefix = use_signal(String::new);
    let ag_max_branches = use_signal(|| "3".to_string());
    let ag_branch_ttl = use_signal(|| "120".to_string());
    let mut ag_engines = use_signal(|| vec!["postgres".to_string(), "sqlite".to_string()]);
    let mut ag_databases = use_signal(Vec::<String>::new);
    let mut ag_max_rows = use_signal(|| "500".to_string());
    let mut ag_max_runtime = use_signal(|| "10000".to_string());
    let mut ag_pii_mask = use_signal(|| true);
    let ag_block_destructive = use_signal(|| true);
    let mut ag_req_isolated = use_signal(|| true);
    let mut ag_req_snapshot = use_signal(|| true);
    let mut ag_req_ast = use_signal(|| true);
    let mut ag_req_human = use_signal(|| false);
    // Deep Agent Governance (schemas, tables, PII columns, commands, custom per-tool rules)
    let mut ag_allowed_schemas = use_signal(|| "public".to_string());
    let mut ag_allowed_tables = use_signal(String::new);
    let mut ag_blocked_tables = use_signal(|| "audit_logs, secrets".to_string());
    let mut ag_protected_cols = use_signal(|| "email, phone, ssn, password_hash".to_string());
    let mut ag_allowed_cmds = use_signal(|| {
        vec![
            "SELECT".to_string(),
            "EXPLAIN".to_string(),
            "INSERT".to_string(),
            "UPDATE".to_string(),
            "CREATE TABLE".to_string(),
            "ALTER TABLE".to_string(),
        ]
    });
    let mut ag_custom_tools = use_signal(|| {
        let mut m = std::collections::BTreeMap::new();
        for (t, _) in KEY_MCP_TOOLS {
            let default_rule = if matches!(
                t,
                "branch_delete" | "snapshot_restore" | "migration_apply" | "migration_rollback"
            ) {
                "require_approval"
            } else {
                "allow"
            };
            m.insert(t.to_string(), default_rule.to_string());
        }
        m
    });
    let mut ag_checklist = use_signal(|| {
        vec![
            (
                "chk-1".to_string(),
                "Work runs on an isolated CoW branch (not primary)".to_string(),
                true,
                "auto_verified".to_string(),
            ),
            (
                "chk-2".to_string(),
                "Pre-change snapshot captured before writes/DDL".to_string(),
                true,
                "auto_verified".to_string(),
            ),
            (
                "chk-3".to_string(),
                "Verify migration rolls back cleanly & no plaintext PII exposed".to_string(),
                true,
                "self_check".to_string(),
            ),
        ]
    });
    let mut new_todo_label = use_signal(String::new);
    let new_todo_mode = use_signal(|| "self_check".to_string());
    let new_todo_req = use_signal(|| true);
    let mut ag_providers =
        use_signal(|| vec!["claude-code".to_string(), "antigravity".to_string()]);
    let mut ag_token_mode = use_signal(|| "per_provider".to_string());
    let mut ag_expiry_days = use_signal(|| "30".to_string());
    let mut minted_tokens = use_signal(Vec::<Value>::new);
    let mut minted_agent_name = use_signal(String::new);
    let mut active_snippet_provider = use_signal(|| "claude-code".to_string());
    let mut handshake_loaded_tools = use_signal(Vec::<String>::new);
    let mut handshake_status_text = use_signal(String::new);

    // Assign additional provider(s) modal state
    let mut assign_prov_agent_id = use_signal(String::new);
    let mut assign_prov_agent_name = use_signal(String::new);
    let mut assign_prov_selected = use_signal(|| vec!["antigravity".to_string()]);

    // Create Task modal state
    let mut task_modal_open = use_signal(|| false);

    // Advanced Tools & Governance Linker tab state (edit any created agent live)
    let mut link_agent_id = use_signal(String::new);
    let mut link_tools = use_signal(std::collections::BTreeMap::<String, String>::new);
    let mut link_schemas = use_signal(|| "public".to_string());
    let mut link_tables = use_signal(String::new);
    let mut link_blocked_tables = use_signal(|| "audit_logs, secrets".to_string());
    let mut link_pii_cols = use_signal(|| "email, phone, ssn, password_hash".to_string());
    let mut link_cmds = use_signal(|| vec!["SELECT".to_string(), "EXPLAIN".to_string()]);

    // Create Task Chain modal state
    let mut chain_modal_open = use_signal(|| false);
    let mut ch_name = use_signal(String::new);
    let mut ch_db = use_signal(String::new);
    let mut ch_branch = use_signal(|| "main".to_string());
    let mut ch_step1_title = use_signal(|| "Schema Scout — Inspect target tables".to_string());
    let mut ch_step1_agent = use_signal(String::new);
    let ch_step1_provider = use_signal(|| "antigravity".to_string());
    let mut ch_step2_title =
        use_signal(|| "Migration Builder — Fork CoW branch & apply".to_string());
    let mut ch_step2_agent = use_signal(String::new);
    let ch_step2_provider = use_signal(|| "claude-code".to_string());
    let mut ch_step3_title =
        use_signal(|| "Safety Auditor — Verify AST & PII coverage".to_string());
    let mut ch_step3_agent = use_signal(String::new);
    let ch_step3_provider = use_signal(|| "claude-code".to_string());

    // Standalone Task quick-create state
    let mut task_title = use_signal(String::new);
    let mut task_agent = use_signal(String::new);
    let mut task_db = use_signal(String::new);
    let mut task_branch = use_signal(|| "agent/task-01".to_string());
    let mut todo_evidence = use_signal(String::new);

    // Load overview from daemon
    use_effect(move || {
        let _tick = reload_tick();
        let token = studio.read().token.clone();
        spawn(async move {
            let resp = api::get_json("/v1/agents/overview", &token).await;
            if resp.ok {
                overview.set(resp.data);
                error_msg.set(String::new());
            } else if !auth_failed(studio, &resp) {
                error_msg.set(api::error_message(&resp));
            }
        });
    });

    let state = studio.read().clone();
    let data = overview();
    let emergency_paused = data
        .get("emergency_paused")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let stats = data.get("stats").cloned().unwrap_or(Value::Null);
    let agents: Vec<Value> = data
        .get("agents")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let tokens: Vec<Value> = data
        .get("tokens")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let chains: Vec<Value> = data
        .get("chains")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let tasks: Vec<Value> = data
        .get("tasks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let active_agents_count = stats
        .get("active_agents")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let running_chains_count = stats
        .get("running_chains")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pending_checklists_count = stats
        .get("pending_checklists")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let blocked_tasks_count = stats
        .get("blocked_tasks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let connected_tokens_count = stats
        .get("connected_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let db_names: Vec<String> = state
        .instances
        .iter()
        .map(|i| text_at(i, "name"))
        .filter(|n| !n.is_empty() && n != "—")
        .collect();
    let default_db = db_names
        .first()
        .cloned()
        .unwrap_or_else(|| "app-db".to_string());

    let agent_select_options: Vec<(String, String)> = agents
        .iter()
        .map(|a| {
            (
                text_at(a, "id"),
                format!(
                    "{} · {}",
                    text_at(a, "name"),
                    role_label(&text_at(a, "role_preset"))
                ),
            )
        })
        .collect();
    let db_select_options: Vec<(String, String)> = state
        .instances
        .iter()
        .map(|i| {
            let name = text_at(i, "name");
            let eng = text_at(i, "engine");
            (name.clone(), format!("{name} · {}", engine_label(&eng)))
        })
        .collect();
    let branches_for_db = |db_name: &str| -> Vec<(String, String)> {
        let mut opts = vec![("main".to_string(), "main".to_string())];
        for grp in state.instance_branches.iter() {
            if text_at(grp, "instance") == db_name {
                if let Some(arr) = grp.get("branches").and_then(Value::as_array) {
                    for br in arr {
                        let bname = text_at(br, "name");
                        if !bname.is_empty() && bname != "—" && bname != "main" {
                            opts.push((bname.clone(), bname));
                        }
                    }
                }
            }
        }
        opts
    };
    let ch_db_cur = ch_db();
    let chain_branch_options = branches_for_db(if ch_db_cur.is_empty() {
        &default_db
    } else {
        &ch_db_cur
    });
    let task_db_cur = task_db();
    let task_branch_options = branches_for_db(if task_db_cur.is_empty() {
        &default_db
    } else {
        &task_db_cur
    });

    let open_create_drawer = move |_| {
        ag_name.set(String::new());
        ag_desc.set(String::new());
        ag_role.set("builder".to_string());
        ag_branch_policy.set("create_own".to_string());
        ag_branch_prefix.set(String::new());
        ag_databases.set(db_names.clone());
        minted_tokens.set(Vec::new());
        minted_agent_name.set(String::new());
        drawer_step.set(1);
        drawer_open.set(true);
    };

    let submit_create_agent = move |_| {
        let name = ag_name().trim().to_string();
        if name.is_empty() {
            error_msg.set("Enter an agent name first (e.g. billing-migrator).".to_string());
            return;
        }
        let token = studio.read().token.clone();
        let owner = studio.read().account_username.clone();
        let checklist_payload: Vec<Value> = ag_checklist()
            .into_iter()
            .map(|(id, label, required, mode)| {
                json!({
                    "id": id,
                    "label": label,
                    "required": required,
                    "verification_mode": mode,
                })
            })
            .collect();
        let blocked_cmds: Vec<String> = COMMAND_LIST
            .iter()
            .filter(|c| !ag_allowed_cmds().iter().any(|a| a == **c))
            .map(|c| (*c).to_string())
            .collect();
        let tool_rules_payload = if ag_role() == "custom" {
            json!(ag_custom_tools())
        } else {
            json!({})
        };
        let payload = json!({
            "name": name,
            "description": ag_desc().trim(),
            "owner": owner,
            "role_preset": ag_role(),
            "allowed_engines": ag_engines(),
            "allowed_databases": ag_databases(),
            "branch_policy": ag_branch_policy(),
            "branch_prefix": ag_branch_prefix().trim(),
            "max_branches": ag_max_branches().parse::<u32>().unwrap_or(3),
            "branch_ttl_min": ag_branch_ttl().parse::<u32>().unwrap_or(120),
            "tool_rules": tool_rules_payload,
            "max_rows": ag_max_rows().parse::<u32>().unwrap_or(500),
            "max_runtime_ms": ag_max_runtime().parse::<u32>().unwrap_or(10000),
            "require_pii_mask": ag_pii_mask(),
            "block_destructive": ag_block_destructive(),
            "required_controls": {
                "require_isolated_branch": ag_req_isolated(),
                "require_snapshot": ag_req_snapshot(),
                "require_ast_clean": ag_req_ast(),
                "require_pii_mask": ag_pii_mask(),
                "require_human_approval": ag_req_human(),
            },
            "default_checklist": checklist_payload,
            "governance": {
                "allowed_schemas": split_csv(&ag_allowed_schemas()),
                "allowed_tables": split_csv(&ag_allowed_tables()),
                "blocked_tables": split_csv(&ag_blocked_tables()),
                "protected_columns": split_csv(&ag_protected_cols()),
                "allowed_commands": ag_allowed_cmds(),
                "blocked_commands": blocked_cmds,
            },
            "providers": ag_providers(),
            "token_mode": ag_token_mode(),
            "expiry_days": ag_expiry_days().parse::<i64>().unwrap_or(30),
        });
        busy.set(true);
        error_msg.set(String::new());
        spawn(async move {
            let resp = api::post_json("/v1/agents", &token, &payload).await;
            busy.set(false);
            if resp.ok {
                let minted = resp
                    .data
                    .get("minted_tokens")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let first_prov = minted
                    .first()
                    .and_then(|t| t.get("provider"))
                    .and_then(Value::as_str)
                    .unwrap_or("claude-code")
                    .to_string();
                minted_tokens.set(minted);
                minted_agent_name.set(name.clone());
                active_snippet_provider.set(first_prov);
                drawer_step.set(4);
                feedback.set(format!(
                    "Created agent '{name}' and minted scoped MCP token(s)."
                ));
                reload_tick.set(reload_tick() + 1);
            } else {
                error_msg.set(api::error_message(&resp));
            }
        });
    };

    let toggle_emergency_pause = move |_| {
        let token = studio.read().token.clone();
        let next = !emergency_paused;
        busy.set(true);
        spawn(async move {
            let resp = api::post_json(
                "/v1/agents/emergency-pause",
                &token,
                &json!({ "paused": next }),
            )
            .await;
            busy.set(false);
            if resp.ok {
                feedback.set(if next {
                    "Emergency Kill Switch engaged — all agent MCP traffic paused.".to_string()
                } else {
                    "Emergency Kill Switch cleared — active agents resumed.".to_string()
                });
                reload_tick.set(reload_tick() + 1);
            } else {
                error_msg.set(api::error_message(&resp));
            }
        });
    };

    let copy_global_mcp = move |_| {
        let snippet = provider_mcp_snippet("antigravity", "workspace", "<paste-agent-token>", 7432);
        api::copy_to_clipboard(&snippet);
        feedback.set("Copied Backwrite MCP server config snippet to clipboard.".to_string());
    };

    let default_db_for_chain = default_db.clone();
    let submit_create_chain = move |_| {
        let name = ch_name().trim().to_string();
        if name.is_empty() {
            error_msg.set("Enter a task chain name.".to_string());
            return;
        }
        let mut steps = Vec::new();
        for (title, agent_id, provider, branch_mode) in [
            (
                ch_step1_title(),
                ch_step1_agent(),
                ch_step1_provider(),
                "inherit",
            ),
            (
                ch_step2_title(),
                ch_step2_agent(),
                ch_step2_provider(),
                "fork_child",
            ),
            (
                ch_step3_title(),
                ch_step3_agent(),
                ch_step3_provider(),
                "inherit",
            ),
        ] {
            if !agent_id.trim().is_empty() && !title.trim().is_empty() {
                steps.push(json!({
                    "title": title.trim(),
                    "agent_id": agent_id.trim(),
                    "provider": provider,
                    "branch_mode": branch_mode,
                    "on_failure": "stop",
                    "human_gate": false,
                }));
            }
        }
        if steps.is_empty() {
            error_msg.set("Assign at least one agent to a step in the chain.".to_string());
            return;
        }
        let db_val = if ch_db().trim().is_empty() {
            default_db_for_chain.clone()
        } else {
            ch_db().trim().to_string()
        };
        let token = studio.read().token.clone();
        let payload = json!({
            "name": name,
            "database": db_val,
            "base_branch": ch_branch().trim(),
            "steps": steps,
        });
        busy.set(true);
        spawn(async move {
            let resp = api::post_json("/v1/agents/chains", &token, &payload).await;
            busy.set(false);
            if resp.ok {
                chain_modal_open.set(false);
                ch_name.set(String::new());
                feedback.set("Multi-agent task chain created and Step 1 started.".to_string());
                active_tab.set("chains".to_string());
                reload_tick.set(reload_tick() + 1);
            } else {
                error_msg.set(api::error_message(&resp));
            }
        });
    };

    let default_db_for_task = default_db.clone();
    let mut submit_create_task = move |_| {
        let title = task_title().trim().to_string();
        let aid = task_agent().trim().to_string();
        if title.is_empty() || aid.is_empty() {
            error_msg.set("Select an agent and enter a task title.".to_string());
            return;
        }
        let db_val = if task_db().trim().is_empty() {
            default_db_for_task.clone()
        } else {
            task_db().trim().to_string()
        };
        let token = studio.read().token.clone();
        let payload = json!({
            "agent_id": aid,
            "title": title,
            "database": db_val,
            "branch": task_branch().trim(),
        });
        busy.set(true);
        spawn(async move {
            let resp = api::post_json("/v1/agents/tasks", &token, &payload).await;
            busy.set(false);
            if resp.ok {
                task_title.set(String::new());
                feedback.set("Task created with required verification checklist.".to_string());
                reload_tick.set(reload_tick() + 1);
            } else {
                error_msg.set(api::error_message(&resp));
            }
        });
    };

    let default_db_for_chain_btn = default_db.clone();
    let default_db_for_task_btn = default_db.clone();
    rsx! {
        div { class: "page agents-cp-page",
            div { class: "page-head",
                {page_title(
                    "Agents & MCP",
                    "Scoped agent identities, per-provider MCP tokens, multi-agent task chains, and enforceable checklists"
                )}
                div { class: "page-actions",
                    button {
                        r#type: "button",
                        class: if emergency_paused { "btn btn-danger" } else { "btn btn-secondary" },
                        disabled: busy(),
                        onclick: toggle_emergency_pause,
                        {icon_markup("shield-tick")}
                        span { if emergency_paused { "Resume All Agents" } else { "Pause All Agents" } }
                    }
                    button {
                        r#type: "button",
                        class: "btn btn-secondary",
                        onclick: copy_global_mcp,
                        {icon_markup("copy")}
                        span { "Copy MCP Config" }
                    }
                    button {
                        r#type: "button",
                        class: "btn btn-secondary",
                        onclick: move |_| {
                            ch_db.set(default_db_for_chain_btn.clone());
                            chain_modal_open.set(true);
                        },
                        {icon_markup("git-branch")}
                        span { "New Task Chain" }
                    }
                    button {
                        r#type: "button",
                        class: "btn btn-primary",
                        onclick: open_create_drawer,
                        {icon_markup("plus")}
                        span { "Create Agent" }
                    }
                }
            }

            {auth_banner(&state)}

            if emergency_paused {
                div { class: "alert alert-error",
                    strong { "Emergency Kill Switch Active: " }
                    "All agent MCP handshakes, queries, and task completions are paused until you resume."
                }
            }
            if !feedback().is_empty() {
                div { class: "db-create-note",
                    {icon_markup("info")}
                    span { "{feedback}" }
                }
            }
            if !error_msg().is_empty() {
                div { class: "alert alert-error", "{error_msg}" }
            }

            // 4-card status strip
            div { class: "grid-4",
                {stat_card("ACTIVE AGENTS", &active_agents_count.to_string(), &format!("{} total · {} connected provider(s)", agents.len(), connected_tokens_count), "teal")}
                {stat_card("RUNNING CHAINS", &running_chains_count.to_string(), &format!("{} multi-agent pipeline(s)", chains.len()), "navy")}
                {stat_card("PENDING CHECKLISTS", &pending_checklists_count.to_string(), "Required todo items awaiting verification", "amber")}
                {stat_card("BLOCKED TASKS", &blocked_tasks_count.to_string(), "Blocked by unmet checklist or branch gate", "green")}
            }

            // 6 Primary Tabs
            div { class: "agents-tabs-bar",
                for (key, label) in [
                    ("agents", "Agents"),
                    ("chains", "Task Chains"),
                    ("tasks", "Tasks & Checklists"),
                    ("linker", "Tools & Governance"),
                    ("matrix", "Permissions & Access"),
                    ("mcp", "MCP Connections"),
                ] {
                    button {
                        r#type: "button",
                        class: if active_tab() == key { "agents-tab agents-tab-active" } else { "agents-tab" },
                        onclick: move |_| active_tab.set(key.to_string()),
                        "{label}"
                    }
                }
            }

            // TAB 1: AGENTS
            if active_tab() == "agents" {
                if agents.is_empty() {
                    div { class: "card card-pad",
                        {empty_state(
                            "No agents configured yet",
                            "Click '+ Create Agent' to define a role preset (Reader, Builder, Reviewer), scope database/branch access, select Claude Code or Antigravity, and mint a scoped MCP token."
                        )}
                    }
                } else {
                    div { class: "agents-grid",
                        for agent in agents.iter() {
                            {
                                let aid = text_at(agent, "id");
                                let aname = text_at(agent, "name");
                                let arole = text_at(agent, "role_preset");
                                let astatus = text_at(agent, "status");
                                let aowner = text_at(agent, "owner");
                                let adesc = text_at(agent, "description");
                                let aengines = str_list(agent, "allowed_engines");
                                let adbs = str_list(agent, "allowed_databases");
                                let dbs_label = if adbs.is_empty() {
                                    "All local DBs".to_string()
                                } else {
                                    adbs.join(", ")
                                };
                                let exposed_cnt = count_allowed_tools(agent);
                                let policy_text = branch_policy_label(agent);
                                let agent_tokens: Vec<Value> = tokens
                                    .iter()
                                    .filter(|t| text_at(t, "agent_id") == aid)
                                    .cloned()
                                    .collect();
                                let aid_pause = aid.clone();
                                let next_status = if astatus == "active" { "paused" } else { "active" };
                                let aid_assign = aid.clone();
                                let aname_assign = aname.clone();
                                let aid_revoke = aid.clone();
                                let aid_delete = aid.clone();
                                let status_tone = match astatus.as_str() {
                                    "active" => "green",
                                    "paused" => "amber",
                                    _ => "red",
                                };
                                rsx! {
                                    div { class: "card agent-card",
                                        div { class: "agent-card-head",
                                            div {
                                                div { class: "agent-card-title-row",
                                                    for tok_badge in agent_tokens.iter().take(3) {
                                                        img {
                                                            class: "provider-logo-sm",
                                                            src: "{provider_logo_data_uri(&text_at(tok_badge, \"provider\"))}",
                                                            alt: "",
                                                        }
                                                    }
                                                    span { class: "agent-card-name", "{aname}" }
                                                    {badge(role_label(&arole), "teal")}
                                                    {status_pill(&astatus.to_uppercase(), status_tone)}
                                                }
                                                div { class: "muted", style: "font-size:11px;margin-top:3px;",
                                                    if adesc.is_empty() || adesc == "—" {
                                                        "Owner: {aowner} · {exposed_cnt} of 35 MCP tools allowed"
                                                    } else {
                                                        "{adesc} · Owner: {aowner}"
                                                    }
                                                }
                                            }
                                            div { class: "agent-card-actions",
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-secondary btn-sm",
                                                    onclick: move |_| {
                                                        assign_prov_agent_id.set(aid_assign.clone());
                                                        assign_prov_agent_name.set(aname_assign.clone());
                                                        assign_prov_selected.set(vec!["antigravity".to_string()]);
                                                    },
                                                    "+ Provider"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-secondary btn-sm",
                                                    onclick: move |_| {
                                                        let tok = studio.read().token.clone();
                                                        let id = aid_pause.clone();
                                                        let st = next_status.to_string();
                                                        spawn(async move {
                                                            let resp = api::patch_json(&format!("/v1/agents/{id}"), &tok, &json!({"status": st})).await;
                                                            if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                            else { error_msg.set(api::error_message(&resp)); }
                                                        });
                                                    },
                                                    if astatus == "active" { "Pause" } else { "Activate" }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-secondary btn-sm",
                                                    onclick: move |_| {
                                                        let tok = studio.read().token.clone();
                                                        let id = aid_revoke.clone();
                                                        spawn(async move {
                                                            let resp = api::patch_json(&format!("/v1/agents/{id}"), &tok, &json!({"status": "revoked"})).await;
                                                            if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                            else { error_msg.set(api::error_message(&resp)); }
                                                        });
                                                    },
                                                    "Revoke"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-ghost btn-sm danger-text",
                                                    onclick: move |_| {
                                                        let tok = studio.read().token.clone();
                                                        let id = aid_delete.clone();
                                                        spawn(async move {
                                                            let resp = api::delete_json(&format!("/v1/agents/{id}"), &tok).await;
                                                            if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                            else { error_msg.set(api::error_message(&resp)); }
                                                        });
                                                    },
                                                    "Delete"
                                                }
                                            }
                                        }
                                        div { class: "agent-scope-strip",
                                            div { class: "agent-scope-item",
                                                span { class: "agent-scope-label", "BRANCH POLICY" }
                                                span { class: "mono", "{policy_text}" }
                                            }
                                            div { class: "agent-scope-item",
                                                span { class: "agent-scope-label", "TOOLS EXPOSED" }
                                                span { class: "mono", "{exposed_cnt} / 35 @backwrite/mcp" }
                                            }
                                            div { class: "agent-scope-item",
                                                span { class: "agent-scope-label", "DATABASES" }
                                                span { class: "mono", "{dbs_label}" }
                                            }
                                        }
                                        if !aengines.is_empty() {
                                            div { class: "agent-engines-row",
                                                for eng in aengines.iter() {
                                                    if let Some(uri) = engine_logo_data_uri(eng) {
                                                        span { class: "agent-engine-chip",
                                                            img { class: "bw-select-engine-logo", src: "{uri}", alt: "" }
                                                            span { "{engine_label(eng)}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "agent-providers-section",
                                            div { class: "agent-scope-label", "CONNECTED PROVIDERS & SCOPED TOKENS" }
                                            div { class: "agent-provider-list",
                                                for tok_rec in agent_tokens.iter() {
                                                    {
                                                        let tid = text_at(tok_rec, "id");
                                                        let prov = text_at(tok_rec, "provider");
                                                        let pmeta = provider_meta(&prov);
                                                        let plogo = provider_logo_data_uri(&prov);
                                                        let tstatus = text_at(tok_rec, "status");
                                                        let tprefix = text_at(tok_rec, "token_prefix");
                                                        let latency = tok_rec.get("last_latency_ms").and_then(Value::as_u64).unwrap_or(0);
                                                        let tid_test = tid.clone();
                                                        let tid_rev = tid.clone();
                                                        rsx! {
                                                            div { class: "agent-provider-chip",
                                                                img { class: "provider-logo-sm", src: "{plogo}", alt: "" }
                                                                div { class: "agent-provider-meta",
                                                                    span { class: "strong", "{pmeta.label}" }
                                                                    span { class: "mono muted", style: "font-size:10px;", "{tprefix}" }
                                                                }
                                                                if tstatus == "connected" {
                                                                    {status_pill(&format!("Connected ✓ · {latency}ms"), "green")}
                                                                } else if tstatus == "waiting" {
                                                                    {status_pill("Waiting for test…", "amber")}
                                                                } else {
                                                                    {status_pill("Revoked", "red")}
                                                                }
                                                                if tstatus != "revoked" {
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "btn btn-secondary btn-sm",
                                                                        onclick: move |_| {
                                                                            let tk = studio.read().token.clone();
                                                                            let id = tid_test.clone();
                                                                            spawn(async move {
                                                                                let resp = api::post_json(&format!("/v1/agents/tokens/{id}/test"), &tk, &json!({})).await;
                                                                                if resp.ok {
                                                                                    feedback.set("MCP handshake verified — provider flipped to Connected ✓.".to_string());
                                                                                    reload_tick.set(reload_tick() + 1);
                                                                                } else {
                                                                                    error_msg.set(api::error_message(&resp));
                                                                                }
                                                                            });
                                                                        },
                                                                        "Test Handshake"
                                                                    }
                                                                    button {
                                                                        r#type: "button",
                                                                        class: "btn btn-ghost btn-sm danger-text",
                                                                        onclick: move |_| {
                                                                            let tk = studio.read().token.clone();
                                                                            let id = tid_rev.clone();
                                                                            spawn(async move {
                                                                                let resp = api::post_json(&format!("/v1/agents/tokens/{id}/revoke"), &tk, &json!({})).await;
                                                                                if resp.ok {
                                                                                    feedback.set("Provider token revoked without affecting other providers.".to_string());
                                                                                    reload_tick.set(reload_tick() + 1);
                                                                                } else {
                                                                                    error_msg.set(api::error_message(&resp));
                                                                                }
                                                                            });
                                                                        },
                                                                        "Revoke"
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // TAB 2: TASK CHAINS (Step List + ComfyUI Node Canvas Toggle)
            if active_tab() == "chains" {
                div { class: "card card-pad",
                    div { class: "toolbar-row",
                        div {
                            div { class: "card-title", "Multi-Agent Task Chains" }
                            div { class: "card-sub", "Link multiple agents across Claude Code & Antigravity on one database or CoW branch. Handoff unlocks only when the previous step's checklist is 100% verified." }
                        }
                        div { class: "page-actions",
                            button {
                                r#type: "button",
                                class: if chain_view_mode() == "steps" { "btn btn-primary btn-sm" } else { "btn btn-secondary btn-sm" },
                                onclick: move |_| chain_view_mode.set("steps".to_string()),
                                "Step List"
                            }
                            button {
                                r#type: "button",
                                class: if chain_view_mode() == "graph" { "btn btn-primary btn-sm" } else { "btn btn-secondary btn-sm" },
                                onclick: move |_| chain_view_mode.set("graph".to_string()),
                                "ComfyUI Node Canvas"
                            }
                        }
                    }
                }
                if chain_view_mode() == "graph" {
                    {super::agents::comfy_canvas_page(studio)}
                } else if chains.is_empty() {
                    div { class: "card card-pad",
                        {empty_state(
                            "No task chains yet",
                            "Click '+ New Task Chain' to wire a multi-agent workflow (e.g. Schema Scout → Migration Builder → Safety Auditor) with checklist-gated handoffs."
                        )}
                    }
                } else {
                    div { class: "stack",
                        for chain in chains.iter() {
                            {
                                let cid = text_at(chain, "id");
                                let cname = text_at(chain, "name");
                                let cdb = text_at(chain, "database");
                                let cbranch = text_at(chain, "base_branch");
                                let cstatus = text_at(chain, "status");
                                let steps = chain.get("steps").and_then(Value::as_array).cloned().unwrap_or_default();
                                let cid_adv = cid.clone();
                                let cid_del = cid.clone();
                                rsx! {
                                    div { class: "card card-pad stack",
                                        div { class: "toolbar-row",
                                            div {
                                                div { class: "agent-card-title-row",
                                                    span { class: "card-title", "{cname}" }
                                                    {status_pill(&cstatus.to_uppercase(), if cstatus == "completed" { "green" } else if cstatus == "paused" { "amber" } else { "teal" })}
                                                }
                                                div { class: "muted mono", style: "font-size:11px;margin-top:2px;",
                                                    "db: {cdb} · base branch: {cbranch} · {steps.len()} step(s)"
                                                }
                                            }
                                            div { class: "page-actions",
                                                if cstatus != "completed" {
                                                    button {
                                                        r#type: "button",
                                                        class: "btn btn-primary btn-sm",
                                                        onclick: move |_| {
                                                            let tk = studio.read().token.clone();
                                                            let id = cid_adv.clone();
                                                            spawn(async move {
                                                                let resp = api::post_json(&format!("/v1/agents/chains/{id}/advance"), &tk, &json!({})).await;
                                                                if resp.ok {
                                                                    feedback.set("Checklist verified — handed off to next step in chain.".to_string());
                                                                    error_msg.set(String::new());
                                                                    reload_tick.set(reload_tick() + 1);
                                                                } else {
                                                                    error_msg.set(api::error_message(&resp));
                                                                    reload_tick.set(reload_tick() + 1);
                                                                }
                                                            });
                                                        },
                                                        "Verify & Handoff Next Step"
                                                    }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-ghost btn-sm danger-text",
                                                    onclick: move |_| {
                                                        let tk = studio.read().token.clone();
                                                        let id = cid_del.clone();
                                                        spawn(async move {
                                                            let resp = api::delete_json(&format!("/v1/agents/chains/{id}"), &tk).await;
                                                            if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                        });
                                                    },
                                                    "Delete"
                                                }
                                            }
                                        }
                                        div { class: "chain-steps-list",
                                            for step in steps.iter() {
                                                {
                                                    let sidx = step.get("step_index").and_then(Value::as_u64).unwrap_or(1);
                                                    let stitle = text_at(step, "title");
                                                    let sprov = text_at(step, "provider");
                                                    let plogo = provider_logo_data_uri(&sprov);
                                                    let pmeta = provider_meta(&sprov);
                                                    let sbranch = text_at(step, "active_branch");
                                                    let smode = text_at(step, "branch_mode");
                                                    let sstatus = text_at(step, "status");
                                                    let stone = match sstatus.as_str() {
                                                        "done" => "green",
                                                        "in_progress" => "teal",
                                                        "blocked" => "red",
                                                        _ => "slate",
                                                    };
                                                    rsx! {
                                                        div { class: "chain-step-row",
                                                            span { class: "chain-step-num mono", "Step {sidx}" }
                                                            img { class: "provider-logo-sm", src: "{plogo}", alt: "" }
                                                            div { class: "chain-step-main",
                                                                div { class: "strong", "{stitle}" }
                                                                div { class: "muted mono", style: "font-size:10.5px;",
                                                                    "{pmeta.label} · branch: {sbranch} ({smode})"
                                                                }
                                                            }
                                                            {status_pill(&sstatus.to_uppercase(), stone)}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // TAB 3: TASKS & CHECKLISTS
            if active_tab() == "tasks" {
                div { class: "card card-pad",
                    div { class: "toolbar-row",
                        div {
                            div { class: "card-title", "Tasks & Enforceable Checklists" }
                            div { class: "card-sub", "Every task enforces required safety controls and todo verification before mark_task_done can succeed." }
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary btn-sm",
                            onclick: move |_| {
                                task_db.set(default_db_for_task_btn.clone());
                                task_branch.set("main".to_string());
                                task_modal_open.set(true);
                            },
                            "+ New Task & Checklist"
                        }
                    }
                }
                if tasks.is_empty() {
                    div { class: "card card-pad",
                        {empty_state(
                            "No tasks queued",
                            "Assign a task above or create a Task Chain. Every task inherits required checklist items that block mark_task_done until verified."
                        )}
                    }
                } else {
                    div { class: "stack",
                        for task in tasks.iter() {
                            {
                                let tid = text_at(task, "id");
                                let ttitle = text_at(task, "title");
                                let tdb = text_at(task, "database");
                                let tbranch = text_at(task, "branch");
                                let tstatus = text_at(task, "status");
                                let tblocked = text_at(task, "blocked_reason");
                                let checklist = task.get("checklist").and_then(Value::as_array).cloned().unwrap_or_default();
                                let tid_done = tid.clone();
                                let tone = match tstatus.as_str() {
                                    "done" => "green",
                                    "blocked" => "red",
                                    "in_progress" => "teal",
                                    _ => "slate",
                                };
                                rsx! {
                                    div { class: "card card-pad stack",
                                        div { class: "toolbar-row",
                                            div {
                                                div { class: "agent-card-title-row",
                                                    span { class: "card-title", "{ttitle}" }
                                                    {status_pill(&tstatus.to_uppercase(), tone)}
                                                }
                                                div { class: "muted mono", style: "font-size:11px;margin-top:2px;",
                                                    "db: {tdb} · branch: {tbranch} · task: {tid}"
                                                }
                                            }
                                            if tstatus != "done" {
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-primary btn-sm",
                                                    onclick: move |_| {
                                                        let tk = studio.read().token.clone();
                                                        let id = tid_done.clone();
                                                        spawn(async move {
                                                            let resp = api::post_json(&format!("/v1/agents/tasks/{id}/done"), &tk, &json!({})).await;
                                                            if resp.ok {
                                                                feedback.set("All required checklist items passed — task marked DONE ✓.".to_string());
                                                                error_msg.set(String::new());
                                                                reload_tick.set(reload_tick() + 1);
                                                            } else {
                                                                error_msg.set(api::error_message(&resp));
                                                                reload_tick.set(reload_tick() + 1);
                                                            }
                                                        });
                                                    },
                                                    "Mark Task Done (Hard Gate)"
                                                }
                                            }
                                        }
                                        if !tblocked.is_empty() && tblocked != "—" {
                                            div { class: "alert alert-error",
                                                strong { "Completion Blocked: " }
                                                "{tblocked}"
                                            }
                                        }
                                        div { class: "checklist-list",
                                            for item in checklist.iter() {
                                                {
                                                    let item_id = text_at(item, "id");
                                                    let ilabel = text_at(item, "label");
                                                    let ireq = item.get("required").and_then(Value::as_bool).unwrap_or(true);
                                                    let imode = text_at(item, "verification_mode");
                                                    let ichecked = item.get("checked").and_then(Value::as_bool).unwrap_or(false);
                                                    let ievidence = text_at(item, "evidence");
                                                    let ichecked_by = text_at(item, "checked_by");
                                                    let tid_chk = tid.clone();
                                                    let iid_chk = item_id.clone();
                                                    let next_checked = !ichecked;
                                                    rsx! {
                                                        div { class: if ichecked { "checklist-row checklist-row-done" } else { "checklist-row" },
                                                            input {
                                                                r#type: "checkbox",
                                                                checked: ichecked,
                                                                onchange: move |_| {
                                                                    let tk = studio.read().token.clone();
                                                                    let t_id = tid_chk.clone();
                                                                    let i_id = iid_chk.clone();
                                                                    let ev = todo_evidence().trim().to_string();
                                                                    spawn(async move {
                                                                        let resp = api::post_json(
                                                                            &format!("/v1/agents/tasks/{t_id}/checklist/{i_id}"),
                                                                            &tk,
                                                                            &json!({ "checked": next_checked, "evidence": ev }),
                                                                        ).await;
                                                                        if resp.ok {
                                                                            reload_tick.set(reload_tick() + 1);
                                                                        } else {
                                                                            error_msg.set(api::error_message(&resp));
                                                                        }
                                                                    });
                                                                },
                                                            }
                                                            div { class: "checklist-main",
                                                                div { class: "checklist-title-row",
                                                                    span { class: if ichecked { "strong checklist-strike" } else { "strong" }, "{ilabel}" }
                                                                    if ireq { {badge("REQUIRED", "red")} } else { {badge("OPTIONAL", "slate")} }
                                                                    {badge(&imode, "teal")}
                                                                }
                                                                if !ievidence.is_empty() && ievidence != "—" {
                                                                    div { class: "muted mono", style: "font-size:10px;", "evidence: {ievidence} · by {ichecked_by}" }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "field",
                                            input {
                                                class: "input",
                                                placeholder: "Optional evidence note / snapshot ID / audit ID before checking a todo...",
                                                value: "{todo_evidence}",
                                                oninput: move |e| todo_evidence.set(e.value()),
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // TAB 4: ADVANCED TOOLS & GOVERNANCE LINKER
            if active_tab() == "linker" {
                {
                    let tool_catalog: Vec<Value> = data
                        .get("tool_catalog")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let live_tables: Vec<String> = state
                        .schema
                        .iter()
                        .map(|t| text_at(t, "name"))
                        .filter(|n| !n.is_empty() && n != "—")
                        .collect();
                    let agents_for_load = agents.clone();
                    rsx! {
                        div { class: "card card-pad stack",
                            div { class: "toolbar-row",
                                div {
                                    div { class: "card-title", "Link Created Agent to MCP Tools, Commands, Schemas & Tables" }
                                    div { class: "card-sub", "Select any created agent to customize its 35 @backwrite/mcp tool permissions, allowed SQL/engine commands, schema/table boundaries, and protected PII columns." }
                                }
                                if !link_agent_id().is_empty() {
                                    button {
                                        r#type: "button",
                                        class: "btn btn-primary btn-sm",
                                        disabled: busy(),
                                        onclick: move |_| {
                                            let tk = studio.read().token.clone();
                                            let aid = link_agent_id();
                                            let blocked_cmds: Vec<String> = COMMAND_LIST
                                                .iter()
                                                .filter(|c| !link_cmds().iter().any(|a| a == **c))
                                                .map(|c| (*c).to_string())
                                                .collect();
                                            let payload = json!({
                                                "tool_rules": link_tools(),
                                                "governance": {
                                                    "allowed_schemas": split_csv(&link_schemas()),
                                                    "allowed_tables": split_csv(&link_tables()),
                                                    "blocked_tables": split_csv(&link_blocked_tables()),
                                                    "protected_columns": split_csv(&link_pii_cols()),
                                                    "allowed_commands": link_cmds(),
                                                    "blocked_commands": blocked_cmds,
                                                }
                                            });
                                            busy.set(true);
                                            spawn(async move {
                                                let resp = api::patch_json(&format!("/v1/agents/{aid}"), &tk, &payload).await;
                                                busy.set(false);
                                                if resp.ok {
                                                    feedback.set("Saved agent MCP tool permissions, command allow-list, and schema/table governance.".to_string());
                                                    reload_tick.set(reload_tick() + 1);
                                                } else {
                                                    error_msg.set(api::error_message(&resp));
                                                }
                                            });
                                        },
                                        "Save Agent Governance"
                                    }
                                }
                            }
                            if agents.is_empty() {
                                {empty_state("No agents created yet", "Create an agent in the Agents tab first, then link its MCP tools, commands, and tables here.")}
                            } else {
                                StyledSelect {
                                    label: "Select Agent to Configure".to_string(),
                                    value: link_agent_id(),
                                    options: agent_select_options.clone(),
                                    on_change: move |v: String| {
                                        link_agent_id.set(v.clone());
                                        if let Some(ag) = agents_for_load.iter().find(|a| text_at(a, "id") == v) {
                                            let mut tmap = std::collections::BTreeMap::new();
                                            if let Some(obj) = ag.get("tool_rules").and_then(Value::as_object) {
                                                for (k, val) in obj {
                                                    tmap.insert(k.clone(), val.as_str().unwrap_or("deny").to_string());
                                                }
                                            }
                                            link_tools.set(tmap);
                                            if let Some(gov) = ag.get("governance") {
                                                let s = str_list(gov, "allowed_schemas");
                                                link_schemas.set(if s.is_empty() { "public".to_string() } else { s.join(", ") });
                                                link_tables.set(str_list(gov, "allowed_tables").join(", "));
                                                link_blocked_tables.set(str_list(gov, "blocked_tables").join(", "));
                                                link_pii_cols.set(str_list(gov, "protected_columns").join(", "));
                                                let c = str_list(gov, "allowed_commands");
                                                link_cmds.set(if c.is_empty() { vec!["SELECT".to_string(), "EXPLAIN".to_string()] } else { c });
                                            }
                                        }
                                    },
                                    searchable: true,
                                    leading_icon: "server".to_string(),
                                    compact: false,
                                }
                                if !link_agent_id().is_empty() {
                                    div { class: "field",
                                        label { "Allowed SQL & Engine Commands (Click to Allow / Block)" }
                                        div { class: "engine-check-grid",
                                            for cmd in COMMAND_LIST {
                                                {
                                                    let allowed = link_cmds().iter().any(|c| c == cmd);
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: if allowed { "engine-check-pill engine-check-active mono" } else { "engine-check-pill mono" },
                                                            onclick: move |_| {
                                                                let mut list = link_cmds();
                                                                if let Some(pos) = list.iter().position(|c| c == cmd) {
                                                                    list.remove(pos);
                                                                } else {
                                                                    list.push(cmd.to_string());
                                                                }
                                                                link_cmds.set(list);
                                                            },
                                                            "{cmd}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    div { class: "two-grid",
                                        div { class: "field",
                                            label { "Allowed Schemas (CSV)" }
                                            input { class: "input mono", value: "{link_schemas}", oninput: move |e| link_schemas.set(e.value()) }
                                        }
                                        div { class: "field",
                                            label { "Allowed Tables (CSV · leave blank for all non-blocked)" }
                                            input { class: "input mono", value: "{link_tables}", oninput: move |e| link_tables.set(e.value()) }
                                        }
                                    }
                                    if !live_tables.is_empty() {
                                        div { class: "field",
                                            label { "Quick-Toggle Live Tables from Active Schema (Click to add to Allowed Tables)" }
                                            div { class: "engine-check-grid",
                                                for tbl in live_tables.iter().take(20) {
                                                    {
                                                        let tname = tbl.clone();
                                                        let active = split_csv(&link_tables()).iter().any(|x| x == &tname);
                                                        rsx! {
                                                            button {
                                                                r#type: "button",
                                                                class: if active { "engine-check-pill engine-check-active mono" } else { "engine-check-pill mono" },
                                                                onclick: move |_| {
                                                                    let mut list = split_csv(&link_tables());
                                                                    if let Some(pos) = list.iter().position(|x| x == &tname) {
                                                                        list.remove(pos);
                                                                    } else {
                                                                        list.push(tname.clone());
                                                                    }
                                                                    link_tables.set(list.join(", "));
                                                                },
                                                                "{tbl}"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    div { class: "two-grid",
                                        div { class: "field",
                                            label { "Blocked Tables (CSV)" }
                                            input { class: "input mono", value: "{link_blocked_tables}", oninput: move |e| link_blocked_tables.set(e.value()) }
                                        }
                                        div { class: "field",
                                            label { "Protected PII Columns (CSV)" }
                                            input { class: "input mono", value: "{link_pii_cols}", oninput: move |e| link_pii_cols.set(e.value()) }
                                        }
                                    }
                                    div { class: "field",
                                        label { "All 35 @backwrite/mcp Tools (Click any tool to cycle ALLOW → APPROVAL → DENY)" }
                                        div { class: "engine-check-grid",
                                            for item in tool_catalog.iter() {
                                                {
                                                    let tname = text_at(item, "tool");
                                                    let cur = link_tools().get(&tname).cloned().unwrap_or_else(|| "deny".to_string());
                                                    let next = match cur.as_str() {
                                                        "allow" => "require_approval",
                                                        "require_approval" => "deny",
                                                        _ => "allow",
                                                    };
                                                    let tone = rule_tone(&cur);
                                                    let tclick = tname.clone();
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "engine-check-pill mono",
                                                            onclick: move |_| {
                                                                let mut map = link_tools();
                                                                map.insert(tclick.clone(), next.to_string());
                                                                link_tools.set(map);
                                                            },
                                                            span { "{tname}" }
                                                            {badge(rule_label(&cur), tone)}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // TAB 5: PERMISSIONS & ACCESS MATRIX
            if active_tab() == "matrix" {
                div { class: "card card-pad stack",
                    div { class: "toolbar-row",
                        div {
                            div { class: "card-title", "Agent × Resource Access Matrix" }
                            div { class: "card-sub", "Scannable permissions across databases, engines, branch policies, and high-risk @backwrite/mcp tools." }
                        }
                        button {
                            r#type: "button",
                            class: if emergency_paused { "btn btn-primary btn-sm" } else { "btn btn-danger btn-sm" },
                            onclick: toggle_emergency_pause,
                            if emergency_paused { "Resume All Agents" } else { "Emergency Kill Switch: Pause All" }
                        }
                    }
                    if agents.is_empty() {
                        {empty_state("No agents in matrix", "Create an agent to inspect its database, branch, and high-risk tool permissions.")}
                    } else {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                thead {
                                    tr {
                                        th { "Agent" }
                                        th { "Role" }
                                        th { "Branch Policy" }
                                        th { "branch_create" }
                                        th { "migration_apply" }
                                        th { "snapshot_restore" }
                                        th { "branch_delete" }
                                        th { "Action" }
                                    }
                                }
                                tbody {
                                    for agent in agents.iter() {
                                        {
                                            let aid = text_at(agent, "id");
                                            let aname = text_at(agent, "name");
                                            let arole = text_at(agent, "role_preset");
                                            let bpol = branch_policy_label(agent);
                                            let r_bc = tool_rule_for(agent, "branch_create");
                                            let r_ma = tool_rule_for(agent, "migration_apply");
                                            let r_sr = tool_rule_for(agent, "snapshot_restore");
                                            let r_bd = tool_rule_for(agent, "branch_delete");
                                            let aid_rev = aid.clone();
                                            rsx! {
                                                tr {
                                                    td { class: "strong", "{aname}" }
                                                    td { {badge(role_label(&arole), "teal")} }
                                                    td { class: "mono", style: "font-size:11px;", "{bpol}" }
                                                    td { {badge(rule_label(&r_bc), rule_tone(&r_bc))} }
                                                    td { {badge(rule_label(&r_ma), rule_tone(&r_ma))} }
                                                    td { {badge(rule_label(&r_sr), rule_tone(&r_sr))} }
                                                    td { {badge(rule_label(&r_bd), rule_tone(&r_bd))} }
                                                    td {
                                                        button {
                                                            r#type: "button",
                                                            class: "btn btn-ghost btn-sm danger-text",
                                                            onclick: move |_| {
                                                                let tk = studio.read().token.clone();
                                                                let id = aid_rev.clone();
                                                                spawn(async move {
                                                                    let resp = api::patch_json(&format!("/v1/agents/{id}"), &tk, &json!({"status": "revoked"})).await;
                                                                    if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                                });
                                                            },
                                                            "Revoke"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // TAB 5: MCP CONNECTIONS
            if active_tab() == "mcp" {
                div { class: "card card-pad stack",
                    div { class: "card-title", "Connected MCP Providers & Scoped Tokens" }
                    div { class: "card-sub", "Every token is hashed at rest (SHA-256) and tied strictly to one agent identity, role, and provider." }
                    if tokens.is_empty() {
                        {empty_state("No provider tokens minted yet", "Create an agent and select Claude Code, Antigravity, Cursor, or another MCP provider to mint a scoped token.")}
                    } else {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                thead {
                                    tr {
                                        th { "Provider" }
                                        th { "Token Fingerprint" }
                                        th { "Mode" }
                                        th { "Status" }
                                        th { "Last Ping" }
                                        th { "Actions" }
                                    }
                                }
                                tbody {
                                    for tok_rec in tokens.iter() {
                                        {
                                            let tid = text_at(tok_rec, "id");
                                            let prov = text_at(tok_rec, "provider");
                                            let pmeta = provider_meta(&prov);
                                            let plogo = provider_logo_data_uri(&prov);
                                            let tprefix = text_at(tok_rec, "token_prefix");
                                            let tmode = text_at(tok_rec, "token_mode");
                                            let tstatus = text_at(tok_rec, "status");
                                            let last_ping = short_time(&text_at(tok_rec, "last_ping_at"));
                                            let latency = tok_rec.get("last_latency_ms").and_then(Value::as_u64).unwrap_or(0);
                                            let tid_test = tid.clone();
                                            let tid_rev = tid.clone();
                                            rsx! {
                                                tr {
                                                    td {
                                                        div { class: "provider-cell",
                                                            img { class: "provider-logo-sm", src: "{plogo}", alt: "" }
                                                            span { class: "strong", "{pmeta.label}" }
                                                        }
                                                    }
                                                    td { class: "mono", "{tprefix}" }
                                                    td { class: "mono", "{tmode}" }
                                                    td {
                                                        if tstatus == "connected" {
                                                            {status_pill(&format!("Connected ✓ ({latency}ms)"), "green")}
                                                        } else if tstatus == "waiting" {
                                                            {status_pill("Waiting…", "amber")}
                                                        } else {
                                                            {status_pill("Revoked", "red")}
                                                        }
                                                    }
                                                    td { class: "mono muted", "{last_ping}" }
                                                    td {
                                                        div { class: "page-actions",
                                                            if tstatus != "revoked" {
                                                                button {
                                                                    r#type: "button",
                                                                    class: "btn btn-secondary btn-sm",
                                                                    onclick: move |_| {
                                                                        let tk = studio.read().token.clone();
                                                                        let id = tid_test.clone();
                                                                        spawn(async move {
                                                                            let resp = api::post_json(&format!("/v1/agents/tokens/{id}/test"), &tk, &json!({})).await;
                                                                            if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                                            else { error_msg.set(api::error_message(&resp)); }
                                                                        });
                                                                    },
                                                                    "Handshake"
                                                                }
                                                                button {
                                                                    r#type: "button",
                                                                    class: "btn btn-ghost btn-sm danger-text",
                                                                    onclick: move |_| {
                                                                        let tk = studio.read().token.clone();
                                                                        let id = tid_rev.clone();
                                                                        spawn(async move {
                                                                            let resp = api::post_json(&format!("/v1/agents/tokens/{id}/revoke"), &tk, &json!({})).await;
                                                                            if resp.ok { reload_tick.set(reload_tick() + 1); }
                                                                        });
                                                                    },
                                                                    "Revoke"
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "card card-pad stack",
                    div { class: "card-title", "Built-In Control-Plane MCP Tools" }
                    div { class: "card-sub", "Exposed automatically alongside your permitted database tools when an agent connects with a scoped token." }
                    div { class: "mcp-tools-ref-grid",
                        for (tname, tdesc) in [
                            ("agent_whoami", "Returns the connected agent's identity, provider, role, allowed DBs/branches, and exposed tools."),
                            ("agent_list_tasks", "Fetches assigned tasks, chain step position, and active branch status."),
                            ("agent_get_checklist", "Returns required & optional todo items and their verification modes."),
                            ("agent_check_todo", "Marks a checklist item complete with evidence (snapshot ID, diff, or audit event)."),
                            ("agent_mark_task_done", "Hard gate: succeeds only when all required todos & safety checks pass; otherwise returns exact missing items."),
                        ] {
                            div { class: "mcp-tool-ref-card",
                                div { class: "mono strong", "{tname}" }
                                div { class: "muted", style: "font-size:11px;margin-top:4px;", "{tdesc}" }
                            }
                        }
                    }
                }
            }

            // 4-STEP CREATE AGENT FLOATING 8PX MODAL
            if drawer_open() {
                div { class: "modal-backdrop", onclick: move |_| drawer_open.set(false),
                    div { class: "bw-floating-modal", onclick: move |e| e.stop_propagation(),
                        div { class: "agent-drawer-head",
                            div {
                                div { class: "card-title", "Create Scoped Agent · Step {drawer_step} of 4" }
                                div { class: "card-sub", "Define identity, role, branch & tool gates, required checklist, and mint provider MCP tokens." }
                            }
                            button { r#type: "button", class: "icon-btn", onclick: move |_| drawer_open.set(false), {icon_markup("cross")} }
                        }
                        div { class: "agent-drawer-body stack",
                            // STEP 1: Identity, Role & Scope
                            if drawer_step() == 1 {
                                div { class: "field",
                                    label { "Agent Name" }
                                    input {
                                        class: "input",
                                        placeholder: "billing-migrator",
                                        value: "{ag_name}",
                                        oninput: move |e| ag_name.set(e.value()),
                                    }
                                }
                                div { class: "field",
                                    label { "Description (optional)" }
                                    input {
                                        class: "input",
                                        placeholder: "Applies schema migrations on isolated CoW branches",
                                        value: "{ag_desc}",
                                        oninput: move |e| ag_desc.set(e.value()),
                                    }
                                }
                                div { class: "field",
                                    label { "Role Preset" }
                                    div { class: "role-preset-grid",
                                        for (rk, rtitle, rdesc) in [
                                            ("reader", "Reader / Analyst", "Introspect + SELECT only, masked PII, read-only"),
                                            ("builder", "Builder / Migrator", "Own CoW branch, migrations & dry-run, primary locked"),
                                            ("reviewer", "Reviewer / Verifier", "EXPLAIN, AST/policy audits, checklist verification"),
                                            ("custom", "Custom", "Full granular tool & policy control"),
                                        ] {
                                            button {
                                                r#type: "button",
                                                class: if ag_role() == rk { "role-preset-card role-preset-active" } else { "role-preset-card" },
                                                onclick: move |_| {
                                                    ag_role.set(rk.to_string());
                                                    if rk == "reader" || rk == "reviewer" {
                                                        ag_branch_policy.set("pinned".to_string());
                                                    } else {
                                                        ag_branch_policy.set("create_own".to_string());
                                                    }
                                                },
                                                div { class: "strong", "{rtitle}" }
                                                div { class: "muted", style: "font-size:10.5px;margin-top:2px;", "{rdesc}" }
                                            }
                                        }
                                    }
                                }
                                div { class: "field",
                                    label { "Allowed Engines" }
                                    div { class: "engine-check-grid",
                                        for eng in ALL_ENGINES {
                                            {
                                                let selected = ag_engines().iter().any(|e| e == eng);
                                                let logo = engine_logo_data_uri(eng).unwrap_or_default();
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: if selected { "engine-check-pill engine-check-active" } else { "engine-check-pill" },
                                                        onclick: move |_| {
                                                            let mut list = ag_engines();
                                                            if let Some(pos) = list.iter().position(|e| e == eng) {
                                                                list.remove(pos);
                                                            } else {
                                                                list.push(eng.to_string());
                                                            }
                                                            ag_engines.set(list);
                                                        },
                                                        img { class: "bw-select-engine-logo", src: "{logo}", alt: "" }
                                                        span { "{engine_label(eng)}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "field",
                                    label { "Branch Policy" }
                                    div { class: "stack", style: "gap:6px;",
                                        for (bp, blabel) in [
                                            ("create_own", "Can create own isolated CoW branches (agent/<name>/*)"),
                                            ("pinned", "Pinned to assigned branch(es) only"),
                                            ("primary_approved", "Primary access (requires explicit owner/admin approval)"),
                                        ] {
                                            label { class: "radio-row",
                                                input {
                                                    r#type: "radio",
                                                    name: "branch_policy",
                                                    checked: ag_branch_policy() == bp,
                                                    onchange: move |_| ag_branch_policy.set(bp.to_string()),
                                                }
                                                span { "{blabel}" }
                                            }
                                        }
                                    }
                                }
                            }

                            // STEP 2: Gates & Required Checklist
                            if drawer_step() == 2 {
                                div { class: "field",
                                    label { "Hard Safety Controls (Enforced on Every Task)" }
                                    div { class: "stack", style: "gap:6px;",
                                        label { class: "radio-row",
                                            input { r#type: "checkbox", checked: ag_req_isolated(), onchange: move |e| ag_req_isolated.set(e.checked()) }
                                            span { "Require isolated CoW branch (block direct edits on primary)" }
                                        }
                                        label { class: "radio-row",
                                            input { r#type: "checkbox", checked: ag_req_snapshot(), onchange: move |e| ag_req_snapshot.set(e.checked()) }
                                            span { "Require pre-change snapshot before any write/DDL" }
                                        }
                                        label { class: "radio-row",
                                            input { r#type: "checkbox", checked: ag_req_ast(), onchange: move |e| ag_req_ast.set(e.checked()) }
                                            span { "Require zero blocked bw-ast guardrail violations" }
                                        }
                                        label { class: "radio-row",
                                            input { r#type: "checkbox", checked: ag_pii_mask(), onchange: move |e| ag_pii_mask.set(e.checked()) }
                                            span { "Enforce bw-mask PII protection on touched tables" }
                                        }
                                        label { class: "radio-row",
                                            input { r#type: "checkbox", checked: ag_req_human(), onchange: move |e| ag_req_human.set(e.checked()) }
                                            span { "Require human owner/admin sign-off before promotion" }
                                        }
                                    }
                                }
                                div { class: "two-grid",
                                    div { class: "field",
                                        label { "Max Rows per Query" }
                                        input { class: "input", value: "{ag_max_rows}", oninput: move |e| ag_max_rows.set(e.value()) }
                                    }
                                    div { class: "field",
                                        label { "Max Runtime (ms)" }
                                        input { class: "input", value: "{ag_max_runtime}", oninput: move |e| ag_max_runtime.set(e.value()) }
                                    }
                                }
                                div { class: "field",
                                    label { "Allowed Commands (Click to Allow / Block)" }
                                    div { class: "engine-check-grid",
                                        for cmd in COMMAND_LIST {
                                            {
                                                let allowed = ag_allowed_cmds().iter().any(|c| c == cmd);
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: if allowed { "engine-check-pill engine-check-active mono" } else { "engine-check-pill mono" },
                                                        onclick: move |_| {
                                                            let mut list = ag_allowed_cmds();
                                                            if let Some(pos) = list.iter().position(|c| c == cmd) {
                                                                list.remove(pos);
                                                            } else {
                                                                list.push(cmd.to_string());
                                                            }
                                                            ag_allowed_cmds.set(list);
                                                        },
                                                        "{cmd}"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "two-grid",
                                    div { class: "field",
                                        label { "Allowed Schemas (CSV)" }
                                        input { class: "input mono", value: "{ag_allowed_schemas}", placeholder: "public, app", oninput: move |e| ag_allowed_schemas.set(e.value()) }
                                    }
                                    div { class: "field",
                                        label { "Allowed Tables (Optional CSV)" }
                                        input { class: "input mono", value: "{ag_allowed_tables}", placeholder: "Leave empty for all non-blocked", oninput: move |e| ag_allowed_tables.set(e.value()) }
                                    }
                                }
                                div { class: "two-grid",
                                    div { class: "field",
                                        label { "Blocked Tables (CSV)" }
                                        input { class: "input mono", value: "{ag_blocked_tables}", placeholder: "audit_logs, secrets", oninput: move |e| ag_blocked_tables.set(e.value()) }
                                    }
                                    div { class: "field",
                                        label { "Protected PII Columns (CSV)" }
                                        input { class: "input mono", value: "{ag_protected_cols}", placeholder: "email, phone, ssn", oninput: move |e| ag_protected_cols.set(e.value()) }
                                    }
                                }
                                if ag_role() == "custom" {
                                    div { class: "field",
                                        label { "Custom @backwrite/mcp Tool Rules (Click to cycle ALLOW → APPROVAL → DENY)" }
                                        div { class: "engine-check-grid",
                                            for (tool_name, _) in KEY_MCP_TOOLS {
                                                {
                                                    let cur = ag_custom_tools().get(tool_name).cloned().unwrap_or_else(|| "deny".to_string());
                                                    let next = match cur.as_str() {
                                                        "allow" => "require_approval",
                                                        "require_approval" => "deny",
                                                        _ => "allow",
                                                    };
                                                    let tone = rule_tone(&cur);
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "engine-check-pill mono",
                                                            onclick: move |_| {
                                                                let mut map = ag_custom_tools();
                                                                map.insert(tool_name.to_string(), next.to_string());
                                                                ag_custom_tools.set(map);
                                                            },
                                                            span { "{tool_name}" }
                                                            {badge(rule_label(&cur), tone)}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "field",
                                    label { "Required Todo Checklist (Blocks mark_task_done until checked)" }
                                    div { class: "stack", style: "gap:6px;",
                                        for (idx, (_, label_txt, req_flag, mode_txt)) in ag_checklist().iter().enumerate() {
                                            div { class: "checklist-builder-row",
                                                span { class: "strong", style: "flex:1;", "{label_txt}" }
                                                if *req_flag { {badge("REQUIRED", "red")} } else { {badge("OPTIONAL", "slate")} }
                                                {badge(mode_txt, "teal")}
                                                button {
                                                    r#type: "button",
                                                    class: "btn btn-ghost btn-sm danger-text",
                                                    onclick: move |_| {
                                                        let mut list = ag_checklist();
                                                        if idx < list.len() { list.remove(idx); }
                                                        ag_checklist.set(list);
                                                    },
                                                    "×"
                                                }
                                            }
                                        }
                                    }
                                    div { class: "checklist-add-row",
                                        input {
                                            class: "input",
                                            placeholder: "Add checklist item (e.g. Confirm no plaintext email returned)",
                                            value: "{new_todo_label}",
                                            oninput: move |e| new_todo_label.set(e.value()),
                                        }
                                        button {
                                            r#type: "button",
                                            class: "btn btn-secondary btn-sm",
                                            onclick: move |_| {
                                                let lbl = new_todo_label().trim().to_string();
                                                if !lbl.is_empty() {
                                                    let mut list = ag_checklist();
                                                    let next_id = format!("chk-{}", list.len() + 1);
                                                    list.push((next_id, lbl, new_todo_req(), new_todo_mode()));
                                                    ag_checklist.set(list);
                                                    new_todo_label.set(String::new());
                                                }
                                            },
                                            "+ Add"
                                        }
                                    }
                                }
                            }

                            // STEP 3: Select Provider(s)
                            if drawer_step() == 3 {
                                div { class: "field",
                                    label { "Select Provider(s) — Single or Multi-Provider" }
                                    div { class: "provider-select-grid",
                                        for prov in PROVIDERS {
                                            {
                                                let selected = ag_providers().iter().any(|p| p == prov.id);
                                                let logo = provider_logo_data_uri(prov.id);
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: if selected { "provider-pick-card provider-pick-active" } else { "provider-pick-card" },
                                                        onclick: move |_| {
                                                            let mut list = ag_providers();
                                                            if let Some(pos) = list.iter().position(|p| p == prov.id) {
                                                                if list.len() > 1 { list.remove(pos); }
                                                            } else {
                                                                list.push(prov.id.to_string());
                                                            }
                                                            ag_providers.set(list);
                                                        },
                                                        img { class: "provider-logo-md", src: "{logo}", alt: "" }
                                                        div { style: "text-align:left;",
                                                            div { class: "strong", "{prov.label}" }
                                                            div { class: "muted", style: "font-size:10px;", "{prov.subtitle}" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "field",
                                    label { "Token Mode" }
                                    div { class: "stack", style: "gap:6px;",
                                        label { class: "radio-row",
                                            input {
                                                r#type: "radio",
                                                name: "token_mode",
                                                checked: ag_token_mode() == "per_provider",
                                                onchange: move |_| ag_token_mode.set("per_provider".to_string()),
                                            }
                                            span { "Per-provider token (recommended — revoke Antigravity without killing Claude Code)" }
                                        }
                                        label { class: "radio-row",
                                            input {
                                                r#type: "radio",
                                                name: "token_mode",
                                                checked: ag_token_mode() == "shared",
                                                onchange: move |_| ag_token_mode.set("shared".to_string()),
                                            }
                                            span { "Shared agent token across selected providers" }
                                        }
                                    }
                                }
                                div { class: "field",
                                    label { "Token Expiry (Days)" }
                                    input { class: "input", value: "{ag_expiry_days}", oninput: move |e| ag_expiry_days.set(e.value()) }
                                }
                            }

                            // STEP 4: Minted Token(s) & Live Handshake Test
                            if drawer_step() == 4 {
                                div { class: "db-create-note",
                                    {icon_markup("shield-tick")}
                                    span { "Scoped MCP token(s) minted! Copy now — raw tokens are hashed (SHA-256) at rest and never shown again." }
                                }
                                div { class: "agents-tabs-bar",
                                    for mt in minted_tokens().iter() {
                                        {
                                            let prov = text_at(mt, "provider");
                                            let pmeta = provider_meta(&prov);
                                            let plogo = provider_logo_data_uri(&prov);
                                            let p_click = prov.clone();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: if active_snippet_provider() == prov { "agents-tab agents-tab-active" } else { "agents-tab" },
                                                    onclick: move |_| active_snippet_provider.set(p_click.clone()),
                                                    img { class: "provider-logo-xs", src: "{plogo}", alt: "" }
                                                    span { "{pmeta.label}" }
                                                }
                                            }
                                        }
                                    }
                                }
                                for mt in minted_tokens().iter() {
                                    if text_at(mt, "provider") == active_snippet_provider() {
                                        {
                                            let tid = text_at(mt, "token_id");
                                            let prov = text_at(mt, "provider");
                                            let raw = text_at(mt, "raw_token");
                                            let snippet = provider_mcp_snippet(&prov, &minted_agent_name(), &raw, 7432);
                                            let raw_copy = raw.clone();
                                            let snip_copy = snippet.clone();
                                            let tid_test = tid.clone();
                                            let prompt_text = format!(
                                                "Use agent_whoami to confirm your Backwrite role, inspect your assigned task with agent_list_tasks, create an isolated CoW branch, verify every required checklist item with agent_check_todo, then call agent_mark_task_done."
                                            );
                                            let prompt_copy = prompt_text.clone();
                                            rsx! {
                                                div { class: "stack",
                                                    div { class: "field",
                                                        label { "Local MCP Connection URL" }
                                                        code { class: "mono token-raw-box", "http://127.0.0.1:7432/v1/mcp/agents/handshake" }
                                                    }
                                                    div { class: "field",
                                                        label { "Scoped MCP Token" }
                                                        div { class: "token-copy-row",
                                                            code { class: "mono token-raw-box", "{raw}" }
                                                            button {
                                                                r#type: "button",
                                                                class: "btn btn-secondary btn-sm",
                                                                onclick: move |_| {
                                                                    api::copy_to_clipboard(&raw_copy);
                                                                    feedback.set("Copied raw scoped MCP token.".to_string());
                                                                },
                                                                "Copy Token"
                                                            }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Copy-Paste Provider Config" }
                                                        pre { class: "code-box", "{snippet}" }
                                                        div { class: "page-actions", style: "margin-top:6px;",
                                                            button {
                                                                r#type: "button",
                                                                class: "btn btn-secondary btn-sm",
                                                                onclick: move |_| {
                                                                    api::copy_to_clipboard(&snip_copy);
                                                                    feedback.set("Copied provider MCP config snippet.".to_string());
                                                                },
                                                                "Copy Config"
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "btn btn-primary btn-sm",
                                                                onclick: move |_| {
                                                                    let tk = studio.read().token.clone();
                                                                    let id = tid_test.clone();
                                                                    spawn(async move {
                                                                        let resp = api::post_json(&format!("/v1/agents/tokens/{id}/test"), &tk, &json!({})).await;
                                                                        if resp.ok {
                                                                            let tools: Vec<String> = resp
                                                                                .data
                                                                                .get("exposed_tools")
                                                                                .and_then(Value::as_array)
                                                                                .map(|arr| arr.iter().filter_map(Value::as_str).map(String::from).collect())
                                                                                .unwrap_or_default();
                                                                            let lat = resp.data.get("latency_ms").and_then(Value::as_u64).unwrap_or(1);
                                                                            handshake_status_text.set(format!("Connected ✓ · {} / 35 MCP tools loaded · {}ms", tools.len(), lat));
                                                                            handshake_loaded_tools.set(tools);
                                                                            feedback.set("Local MCP handshake passed — tools loaded and provider Connected ✓.".to_string());
                                                                            reload_tick.set(reload_tick() + 1);
                                                                        } else {
                                                                            error_msg.set(api::error_message(&resp));
                                                                        }
                                                                    });
                                                                },
                                                                "Start & Test Local MCP"
                                                            }
                                                        }
                                                    }
                                                    if !handshake_status_text().is_empty() {
                                                        div { class: "db-create-note",
                                                            {icon_markup("shield-tick")}
                                                            div { class: "stack", style: "gap:6px;",
                                                                div { class: "strong", "{handshake_status_text}" }
                                                                div { class: "agent-engines-row",
                                                                    for t in handshake_loaded_tools().iter().take(18) {
                                                                        span { class: "badge badge-teal mono", "{t}" }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Sample Prompt for This Provider" }
                                                        div { class: "sample-prompt-box",
                                                            span { "{prompt_text}" }
                                                            button {
                                                                r#type: "button",
                                                                class: "btn btn-secondary btn-sm",
                                                                onclick: move |_| {
                                                                    api::copy_to_clipboard(&prompt_copy);
                                                                    feedback.set("Copied sample prompt to clipboard.".to_string());
                                                                },
                                                                "Copy Prompt"
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "agent-drawer-foot",
                            if drawer_step() > 1 && drawer_step() < 4 {
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary",
                                    onclick: move |_| drawer_step.set(drawer_step() - 1),
                                    "Back"
                                }
                            } else {
                                span {}
                            }
                            div { class: "page-actions",
                                if drawer_step() < 3 {
                                    button {
                                        r#type: "button",
                                        class: "btn btn-primary",
                                        onclick: move |_| drawer_step.set(drawer_step() + 1),
                                        "Next"
                                    }
                                } else if drawer_step() == 3 {
                                    button {
                                        r#type: "button",
                                        class: "btn btn-primary",
                                        disabled: busy(),
                                        onclick: submit_create_agent,
                                        "Create Agent & Mint Token(s)"
                                    }
                                } else {
                                    button {
                                        r#type: "button",
                                        class: "btn btn-primary",
                                        onclick: move |_| drawer_open.set(false),
                                        "Done"
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // CREATE TASK CHAIN FLOATING 8PX MODAL (NO TYPING FOR DB OR BRANCH)
            if chain_modal_open() {
                div { class: "modal-backdrop", onclick: move |_| chain_modal_open.set(false),
                    div { class: "bw-floating-modal", style: "max-width:660px;", onclick: move |e| e.stop_propagation(),
                        div { class: "agent-drawer-head",
                            div { class: "card-title", "New Multi-Agent Task Chain" }
                            button { r#type: "button", class: "icon-btn", onclick: move |_| chain_modal_open.set(false), {icon_markup("cross")} }
                        }
                        div { class: "agent-drawer-body stack",
                            div { class: "field",
                                label { "Chain Name" }
                                input { class: "input", placeholder: "Billing v2 Safe Migration", value: "{ch_name}", oninput: move |e| ch_name.set(e.value()) }
                            }
                            div { class: "two-grid",
                                StyledSelect {
                                    label: "Target Database".to_string(),
                                    value: ch_db(),
                                    options: db_select_options.clone(),
                                    on_change: move |v: String| {
                                        ch_db.set(v);
                                        ch_branch.set("main".to_string());
                                    },
                                    searchable: true,
                                    leading_icon: "database".to_string(),
                                    compact: true,
                                }
                                StyledSelect {
                                    label: "Base Branch".to_string(),
                                    value: ch_branch(),
                                    options: chain_branch_options.clone(),
                                    on_change: move |v: String| ch_branch.set(v),
                                    searchable: true,
                                    leading_icon: "git-branch".to_string(),
                                    compact: true,
                                }
                            }
                            div { class: "field",
                                label { "Step 1 — Schema Scout (Inherit branch)" }
                                input { class: "input", value: "{ch_step1_title}", oninput: move |e| ch_step1_title.set(e.value()) }
                                StyledSelect {
                                    label: "Step 1 Agent".to_string(),
                                    value: ch_step1_agent(),
                                    options: agent_select_options.clone(),
                                    on_change: move |v: String| ch_step1_agent.set(v),
                                    searchable: true,
                                    leading_icon: "server".to_string(),
                                    compact: true,
                                }
                            }
                            div { class: "field",
                                label { "Step 2 — Migration Builder (Fork isolated CoW branch)" }
                                input { class: "input", value: "{ch_step2_title}", oninput: move |e| ch_step2_title.set(e.value()) }
                                StyledSelect {
                                    label: "Step 2 Agent".to_string(),
                                    value: ch_step2_agent(),
                                    options: agent_select_options.clone(),
                                    on_change: move |v: String| ch_step2_agent.set(v),
                                    searchable: true,
                                    leading_icon: "server".to_string(),
                                    compact: true,
                                }
                            }
                            div { class: "field",
                                label { "Step 3 — Safety Auditor (Optional)" }
                                input { class: "input", value: "{ch_step3_title}", oninput: move |e| ch_step3_title.set(e.value()) }
                                StyledSelect {
                                    label: "Step 3 Agent".to_string(),
                                    value: ch_step3_agent(),
                                    options: agent_select_options.clone(),
                                    on_change: move |v: String| ch_step3_agent.set(v),
                                    searchable: true,
                                    leading_icon: "server".to_string(),
                                    compact: true,
                                }
                            }
                            div { class: "page-actions", style: "justify-content:flex-end;",
                                button { r#type: "button", class: "btn btn-secondary", onclick: move |_| chain_modal_open.set(false), "Cancel" }
                                button { r#type: "button", class: "btn btn-primary", disabled: busy(), onclick: submit_create_chain, "Start Task Chain" }
                            }
                        }
                    }
                }
            }

            // CREATE TASK & CHECKLIST FLOATING 8PX MODAL
            if task_modal_open() {
                div { class: "modal-backdrop", onclick: move |_| task_modal_open.set(false),
                    div { class: "bw-floating-modal", style: "max-width:580px;", onclick: move |e| e.stop_propagation(),
                        div { class: "agent-drawer-head",
                            div { class: "card-title", "New Task & Required Checklist" }
                            button { r#type: "button", class: "icon-btn", onclick: move |_| task_modal_open.set(false), {icon_markup("cross")} }
                        }
                        div { class: "agent-drawer-body stack",
                            div { class: "field",
                                label { "Task Title" }
                                input {
                                    class: "input",
                                    value: "{task_title}",
                                    placeholder: "Add billing_tier column & verify rollback",
                                    oninput: move |e| task_title.set(e.value()),
                                }
                            }
                            StyledSelect {
                                label: "Assigned Agent".to_string(),
                                value: task_agent(),
                                options: agent_select_options.clone(),
                                on_change: move |v: String| task_agent.set(v),
                                searchable: true,
                                leading_icon: "server".to_string(),
                                compact: true,
                            }
                            div { class: "two-grid",
                                StyledSelect {
                                    label: "Database".to_string(),
                                    value: if task_db().is_empty() { default_db.clone() } else { task_db() },
                                    options: db_select_options.clone(),
                                    on_change: move |v: String| {
                                        task_db.set(v);
                                        task_branch.set("main".to_string());
                                    },
                                    searchable: true,
                                    leading_icon: "database".to_string(),
                                    compact: true,
                                }
                                StyledSelect {
                                    label: "Branch".to_string(),
                                    value: task_branch(),
                                    options: task_branch_options.clone(),
                                    on_change: move |v: String| task_branch.set(v),
                                    searchable: true,
                                    leading_icon: "git-branch".to_string(),
                                    compact: true,
                                }
                            }
                        }
                        div { class: "agent-drawer-foot",
                            button { r#type: "button", class: "btn btn-secondary", onclick: move |_| task_modal_open.set(false), "Cancel" }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: busy(),
                                onclick: move |evt| {
                                    submit_create_task(evt);
                                    task_modal_open.set(false);
                                },
                                "Create Task"
                            }
                        }
                    }
                }
            }

            // ASSIGN ADDITIONAL PROVIDER(S) FLOATING 8PX MODAL
            if !assign_prov_agent_id().is_empty() {
                div { class: "modal-backdrop", onclick: move |_| assign_prov_agent_id.set(String::new()),
                    div { class: "bw-floating-modal", style: "max-width:580px;", onclick: move |e| e.stop_propagation(),
                        div { class: "agent-drawer-head",
                            div {
                                div { class: "card-title", "Assign Provider(s) · {assign_prov_agent_name}" }
                                div { class: "card-sub", "Mint per-provider scoped MCP tokens for additional coding/ops providers." }
                            }
                            button { r#type: "button", class: "icon-btn", onclick: move |_| assign_prov_agent_id.set(String::new()), {icon_markup("cross")} }
                        }
                        div { class: "agent-drawer-body stack",
                            div { class: "provider-select-grid",
                                for prov in PROVIDERS {
                                    {
                                        let selected = assign_prov_selected().iter().any(|p| p == prov.id);
                                        let logo = provider_logo_data_uri(prov.id);
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: if selected { "provider-pick-card provider-pick-active" } else { "provider-pick-card" },
                                                onclick: move |_| {
                                                    let mut list = assign_prov_selected();
                                                    if let Some(pos) = list.iter().position(|p| p == prov.id) {
                                                        if list.len() > 1 { list.remove(pos); }
                                                    } else {
                                                        list.push(prov.id.to_string());
                                                    }
                                                    assign_prov_selected.set(list);
                                                },
                                                img { class: "provider-logo-md", src: "{logo}", alt: "" }
                                                div { style: "text-align:left;",
                                                    div { class: "strong", "{prov.label}" }
                                                    div { class: "muted", style: "font-size:10px;", "{prov.subtitle}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "agent-drawer-foot",
                            button { r#type: "button", class: "btn btn-secondary", onclick: move |_| assign_prov_agent_id.set(String::new()), "Cancel" }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: busy(),
                                onclick: move |_| {
                                    let tk = studio.read().token.clone();
                                    let id = assign_prov_agent_id();
                                    let aname = assign_prov_agent_name();
                                    let provs = assign_prov_selected();
                                    busy.set(true);
                                    spawn(async move {
                                        let resp = api::post_json(
                                            &format!("/v1/agents/{id}/tokens"),
                                            &tk,
                                            &json!({ "providers": provs, "token_mode": "per_provider", "expiry_days": 30 }),
                                        ).await;
                                        busy.set(false);
                                        if resp.ok {
                                            let minted = resp.data.get("minted_tokens").and_then(Value::as_array).cloned().unwrap_or_default();
                                            let first = minted.first().and_then(|t| t.get("provider")).and_then(Value::as_str).unwrap_or("antigravity").to_string();
                                            assign_prov_agent_id.set(String::new());
                                            minted_tokens.set(minted);
                                            minted_agent_name.set(aname);
                                            active_snippet_provider.set(first);
                                            drawer_step.set(4);
                                            drawer_open.set(true);
                                            reload_tick.set(reload_tick() + 1);
                                        } else {
                                            error_msg.set(api::error_message(&resp));
                                        }
                                    });
                                },
                                "Mint Provider Token(s)"
                            }
                        }
                    }
                }
            }
        }
    }
}
