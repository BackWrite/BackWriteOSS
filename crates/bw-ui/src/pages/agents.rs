// SPDX-License-Identifier: Apache-2.0

use super::comfy_model::*;
use super::comfy_runner::*;
use crate::api;
use crate::state::{require_sign_in_again, StudioState};
use crate::ui::{page_title, StyledSelect};
use dioxus::prelude::*;
use serde_json::Value;

pub fn branches_for_prompt(state: &StudioState, current: &str, extra: &[String]) -> Vec<String> {
    let mut branches: Vec<String> = Vec::new();
    for item in state.sql_branches().iter() {
        if let Some(name) = item.get("name").and_then(Value::as_str) {
            if !name.is_empty() && !branches.iter().any(|branch| branch == name) {
                branches.push(name.to_string());
            }
        }
    }
    for name in extra.iter() {
        if !name.is_empty() && !branches.iter().any(|branch| branch == name) {
            branches.push(name.clone());
        }
    }
    if !current.trim().is_empty() && !branches.iter().any(|item| item == current) {
        branches.push(current.to_string());
    }
    if branches.is_empty() {
        branches.push(if current.trim().is_empty() {
            "main".to_string()
        } else {
            current.to_string()
        });
    }
    branches
}

fn chip_list(items: &[String], prefix: &str) -> Vec<String> {
    items
        .iter()
        .map(|item| format!("{prefix} {item}"))
        .collect()
}

pub fn engine_adaptation(
    engine: &str,
    prompt: &PromptConfig,
    parsed: &Value,
    decision: &Value,
    result: &Value,
) -> Element {
    let kind = parsed
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let tables = json_string_list(parsed, "tables");
    let columns = json_string_list(parsed, "columns");
    let is_write = parsed
        .get("is_write")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let normalized = parsed
        .get("normalized_sql")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let outcome = decision
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let layer = decision
        .get("decided_by_layer")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let max_rows = decision
        .get("max_rows")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let require_where = decision
        .get("require_where")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let rewritten = result.get("outcome").and_then(Value::as_str).unwrap_or("");
    let mut notes: Vec<String> = Vec::new();
    let mut chips: Vec<String> = Vec::new();
    match engine {
        "postgres" | "mysql" | "mariadb" | "sqlite" | "duckdb" => {
            notes.push(format!(
                "{} AST: kind {kind} · db_action {} · table_action {}",
                engine_label(engine),
                parsed
                    .get("db_action")
                    .and_then(Value::as_str)
                    .unwrap_or("—"),
                parsed
                    .get("table_action")
                    .and_then(Value::as_str)
                    .unwrap_or("—")
            ));
            if is_write {
                notes.push("Lock / rewrite warning: this write can hold table or row locks until commit. Use a pre-mutation snapshot.".to_string());
            } else {
                notes.push("Read path: no table rewrite or lock warning.".to_string());
            }
            if require_where {
                notes.push(
                    "Policy requires a non-tautological WHERE clause on UPDATE and DELETE."
                        .to_string(),
                );
            }
            chips.extend(chip_list(&tables, "table"));
            chips.extend(chip_list(&columns, "column"));
        }
        "clickhouse" => {
            if is_write {
                notes.push(
                    "ClickHouse mutation is asynchronous. Track progress in system.mutations."
                        .to_string(),
                );
            } else {
                notes.push("ClickHouse read path: no asynchronous mutation queued.".to_string());
            }
            notes.push(
                "MergeTree warning: ORDER BY and partition keys cannot be mutated in place."
                    .to_string(),
            );
            chips.extend(chip_list(&tables, "MergeTree partition"));
        }
        "mongodb" => {
            notes.push(format!(
                "MongoDB filter shape: {}",
                if normalized.is_empty() {
                    "—"
                } else {
                    &normalized
                }
            ));
            notes.push(format!(
                "Document count cap: {}",
                if max_rows > 0 {
                    max_rows.to_string()
                } else {
                    "—".to_string()
                }
            ));
            notes.push(if is_write {
                "Collection validator diff: write path needs a validator check before commit."
                    .to_string()
            } else {
                "Collection validator diff: read path, no validator change.".to_string()
            });
            chips.extend(chip_list(&tables, "collection"));
        }
        "valkey" => {
            notes.push("Valkey key-pattern globs: see key chips. FLUSHDB, FLUSHALL and KEYS * are blocked by the AST guard.".to_string());
            notes.push(format!(
                "ACL scope check: role {} · env {} · outcome {outcome}",
                prompt.role, prompt.env
            ));
            notes.push(
                "TTL rules: branch TTL and idle-sleep rules are enforced by the daemon."
                    .to_string(),
            );
            chips.extend(chip_list(&tables, "key glob"));
        }
        _ => notes.push("Unknown engine adapter.".to_string()),
    }
    let cap_text = if max_rows > 0 {
        format!("{max_rows} row cap")
    } else {
        "row cap from policy".to_string()
    };
    let footer = format!(
        "outcome {outcome} · layer {layer} · {cap_text}{}",
        if rewritten.is_empty() {
            String::new()
        } else {
            format!(" · result {rewritten}")
        }
    );
    let engine_text = engine_label(engine);
    rsx! {
        div { class: "comfy-adapt",
            div { class: "comfy-section-label", "Engine adaptation · {engine_text}" }
            for note in notes.iter() {
                div { class: "comfy-adapt-note", "{note}" }
            }
            if !chips.is_empty() {
                div { class: "comfy-chip-row",
                    for chip in chips.iter() {
                        span { class: "comfy-chip", "{chip}" }
                    }
                }
            }
            div { class: "comfy-adapt-foot mono", "{footer}" }
        }
    }
}

pub fn comfy_canvas_page(studio: Signal<StudioState>) -> Element {
    let state = studio.read().clone();
    let initial_engine = state.selected_engine();
    let initial_branch = if state.selected_branch.trim().is_empty() {
        "main".to_string()
    } else {
        state.selected_branch.clone()
    };
    let mut ui = use_signal(|| load_ui(&initial_engine, &initial_branch));

    use_future(move || async move {
        let instance = {
            let state = studio.read();
            effective_instance(&state)
        };
        refresh_branches(ui, &instance).await;
        poll_once(ui, true).await;
        loop {
            if ui.read().session_expired {
                break;
            }
            api::sleep_ms(3500).await;
            if ui.read().session_expired {
                break;
            }
            let instance = {
                let state = studio.read();
                effective_instance(&state)
            };
            refresh_branches(ui, &instance).await;
            if ui.read().session_expired {
                break;
            }
            poll_once(ui, false).await;
        }
    });

    let snapshot = ui.read().clone();
    let state = studio.read().clone();
    let branch_options = branches_for_prompt(&state, &snapshot.prompt.branch, &snapshot.branches);
    let today = today_prefix();
    let today_records: Vec<&Value> = snapshot
        .audit
        .iter()
        .filter(|record| {
            record
                .get("timestamp")
                .and_then(Value::as_str)
                .map(|ts| ts.starts_with(&today))
                .unwrap_or(false)
        })
        .collect();
    let blocked_today = today_records
        .iter()
        .filter(|record| record.get("outcome").and_then(Value::as_str) == Some("DENY"))
        .count();
    let mut active_agents: Vec<String> = Vec::new();
    let mut latency_sum: u64 = 0;
    let mut latency_count: u64 = 0;
    for record in today_records.iter() {
        if let Some(agent) = record.get("agent_id").and_then(Value::as_str) {
            if !agent.is_empty() && !active_agents.iter().any(|item| item == agent) {
                active_agents.push(agent.to_string());
            }
        }
        if let Some(latency) = record.get("latency_us").and_then(Value::as_u64) {
            latency_sum += latency;
            latency_count += 1;
        }
    }
    let ast_latency = if latency_count > 0 {
        format!(
            "{:.2} ms",
            (latency_sum as f64 / latency_count as f64) / 1000.0
        )
    } else {
        "—".to_string()
    };
    let daemon_live = state.health_ok;
    let daemon_text = if daemon_live { "LIVE" } else { "OFFLINE" };
    let daemon_dot = if daemon_live {
        "comfy-dot-green"
    } else {
        "comfy-dot-red"
    };
    let mut workflow_options: Vec<(String, String)> = PRESETS
        .iter()
        .map(|name| (name.to_string(), name.to_string()))
        .collect();
    for (name, _) in snapshot.custom_workflows.iter() {
        workflow_options.push((format!("saved:{name}"), format!("Saved: {name}")));
    }
    let pause_label = if snapshot.paused { "Resume" } else { "Pause" };

    rsx! {
        div { class: "page comfy-page",
            div { class: "page-head",
                {page_title(
                    "Agents & ComfyUI Execution Graph",
                    "Live node pipeline for @backwrite/mcp calls: agent session, CoW branch, AST and policy gates, bw-mask and audit replay"
                )}
                div { class: "page-actions comfy-head-actions",
                    span { class: "comfy-inline-label", "Workflow" }
                    StyledSelect {
                        id: Some("comfy-workflow-select".to_string()),
                        label: "".to_string(),
                        value: snapshot.workflow.clone(),
                        options: workflow_options.clone(),
                        on_change: move |value: String| load_workflow(ui, value),
                        searchable: true,
                        leading_icon: "tree".to_string(),
                        compact: true,
                    }
                    button {
                        id: "comfy-save-workflow",
                        class: "btn btn-secondary btn-sm",
                        onclick: move |_| {
                            let mut current = ui.write();
                            current.modal = "save".to_string();
                            current.save_name = current.workflow.trim_start_matches("saved:").to_string();
                            current.modal_error.clear();
                        },
                        "Save"
                    }
                    button {
                        id: "comfy-reset-graph",
                        class: "btn btn-secondary btn-sm",
                        onclick: move |_| reset_workflow(ui),
                        "Reset Graph"
                    }
                    button {
                        id: "comfy-copy-mcp",
                        class: "btn btn-secondary btn-sm",
                        onclick: move |_| {
                            let prompt = ui.read().prompt.clone();
                            let config = mcp_config_json(&prompt);
                            let _ = api::copy_to_clipboard(&config);
                            ui.write().toast = format!("MCP JSON copied · pinned branch {}", prompt.branch);
                        },
                        "Copy MCP JSON"
                    }
                    button {
                        id: "comfy-queue-open",
                        class: "btn btn-primary btn-sm",
                        disabled: snapshot.running,
                        onclick: move |_| {
                            let mut current = ui.write();
                            current.modal = "prompt".to_string();
                            current.modal_error.clear();
                        },
                        "Queue Agent Prompt"
                    }
                    if snapshot.running {
                        button {
                            id: "comfy-pause",
                            class: "btn btn-secondary btn-sm",
                            onclick: move |_| toggle_pause(ui),
                            "{pause_label}"
                        }
                        button {
                            id: "comfy-stop",
                            class: "btn btn-danger btn-sm",
                            onclick: move |_| stop_run(ui),
                            "Stop"
                        }
                    }
                }
            }

            if snapshot.session_expired {
                div { id: "comfy-session-expired", class: "comfy-session-banner", role: "alert",
                    div { class: "comfy-session-copy",
                        div { class: "comfy-session-title", "Session expired or revoked" }
                        div { class: "comfy-session-text", "Live polling is paused because this browser session is no longer valid. Sign in again to resume live updates and protected actions." }
                    }
                    button {
                        id: "comfy-session-signin",
                        class: "btn btn-primary btn-sm",
                        onclick: move |_| {
                            api::clear_csrf();
                            require_sign_in_again(studio, "Session expired or revoked. Sign in again to resume live updates.");
                        },
                        "Sign in again"
                    }
                }
            }

            div { class: "comfy-pills",
                span { class: "comfy-pill", title: "Daemon health from GET /v1/health",
                    span { class: "comfy-pill-dot {daemon_dot}" }
                    span { class: "comfy-pill-label", "MCP daemon status" }
                    span { class: "comfy-pill-value", "{daemon_text}" }
                }
                span { class: "comfy-pill", title: "Distinct agent IDs in today's UTC gateway audit records",
                    span { class: "comfy-pill-dot comfy-dot-blue" }
                    span { class: "comfy-pill-label", "Active agents" }
                    span { class: "comfy-pill-value", "{active_agents.len()}" }
                }
                span { class: "comfy-pill", title: "Branch pinned in the workflow prompt config",
                    span { class: "comfy-pill-dot comfy-dot-green" }
                    span { class: "comfy-pill-label", "Pinned branch" }
                    span { class: "comfy-pill-value mono", "{snapshot.prompt.branch}" }
                }
                span { class: "comfy-pill", title: "DENY outcomes in today's UTC gateway audit records",
                    span { class: "comfy-pill-dot comfy-dot-red" }
                    span { class: "comfy-pill-label", "Blocked calls today" }
                    span { class: "comfy-pill-value", "{blocked_today}" }
                }
                span { class: "comfy-pill", title: "Average gateway latency from today's audit records (includes parse, policy and execution)",
                    span { class: "comfy-pill-dot comfy-dot-amber" }
                    span { class: "comfy-pill-label", "AST latency" }
                    span { class: "comfy-pill-value", "{ast_latency}" }
                }
            }

            div { class: "comfy-shell",
                onmousemove: move |event| panel_resize_move(ui, event.client_coordinates().x),
                onmouseup: move |_| panel_resize_end(ui),
                onmouseleave: move |_| panel_resize_end(ui),
                if snapshot.palette_open {
                    {super::comfy_view::palette(ui, &snapshot)}
                    div {
                        class: "comfy-panel-resizer",
                        title: "Drag to resize node palette",
                        onmousedown: move |event| {
                            event.stop_propagation();
                            event.prevent_default();
                            begin_panel_resize(ui, "palette", event.client_coordinates().x);
                        },
                    }
                } else {
                    button {
                        id: "comfy-palette-toggle",
                        class: "comfy-palette-rail",
                        title: "Open node palette",
                        onclick: move |_| ui.write().palette_open = true,
                        "Add Node"
                    }
                }
                {super::comfy_view::canvas(ui, &snapshot)}
                if snapshot.dock_open {
                    div {
                        class: "comfy-panel-resizer",
                        title: "Drag to resize inspector panel",
                        onmousedown: move |event| {
                            event.stop_propagation();
                            event.prevent_default();
                            begin_panel_resize(ui, "dock", event.client_coordinates().x);
                        },
                    }
                }
                {super::comfy_view::dock(ui, &snapshot, studio, &branch_options)}
            }

            if !snapshot.toast.is_empty() {
                div { class: "comfy-toast",
                    span { "{snapshot.toast}" }
                    button {
                        class: "sql-toast-close",
                        onclick: move |_| ui.write().toast.clear(),
                        "×"
                    }
                }
            }
            {super::comfy_view::modals(ui, &snapshot, studio, &branch_options)}
        }
    }
}
