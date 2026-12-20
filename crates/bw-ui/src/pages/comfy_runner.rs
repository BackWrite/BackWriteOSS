// SPDX-License-Identifier: Apache-2.0

//! Live execution, replay, audit polling and client session helpers for the ComfyUI page.

use super::comfy_model::*;
use crate::api;
use crate::state::{spawn_refresh, StudioState};
use dioxus::prelude::*;
use serde_json::{json, Value};

pub fn effective_instance(state: &StudioState) -> String {
    let known = state
        .instances
        .iter()
        .any(|item| item.get("name").and_then(Value::as_str) == Some(state.instance.as_str()));
    if known {
        return state.instance.clone();
    }
    state
        .instances
        .first()
        .and_then(|item| item.get("name").and_then(Value::as_str))
        .unwrap_or(&state.instance)
        .to_string()
}

async fn lookup_new_trace(agent: &str, branch: &str, sql: &str, before: &[String]) -> String {
    let response = api::get_json("/v1/gateway/audit?limit=50", "").await;
    if !response.ok {
        return String::new();
    }
    let Some(records) = response.data.as_array() else {
        return String::new();
    };
    let prefix: String = sql
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || ch.is_ascii_whitespace())
        .take(12)
        .collect::<String>()
        .trim()
        .to_ascii_uppercase();
    let mut fallback = String::new();
    for record in records.iter() {
        let trace = record.get("trace_id").and_then(Value::as_str).unwrap_or("");
        if trace.is_empty()
            || trace.ends_with("-admitted")
            || before.iter().any(|item| item == trace)
        {
            continue;
        }
        let rec_agent = record.get("agent_id").and_then(Value::as_str).unwrap_or("");
        let rec_branch = record
            .get("branch_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rec_agent != agent || rec_branch != branch {
            continue;
        }
        let redacted = record
            .get("redacted_sql")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_ascii_uppercase();
        if !prefix.is_empty() && redacted.starts_with(&prefix) {
            return trace.to_string();
        }
        if fallback.is_empty() {
            fallback = trace.to_string();
        }
    }
    fallback
}

pub async fn refresh_branches(mut ui: Signal<ComfyUi>, instance: &str) {
    if ui.read().session_expired {
        return;
    }
    let path = format!("/v1/branches?instance={}", api::encode_segment(instance));
    let response = api::get_json(&path, "").await;
    if response.status == 401 {
        mark_session_expired(&mut ui);
        return;
    }
    if !response.ok {
        return;
    }
    let mut names: Vec<String> = response
        .data
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let current = ui.read().prompt.branch.clone();
    if !current.is_empty() && !names.iter().any(|name| name == &current) {
        names.push(current);
    }
    if names.is_empty() {
        names.push("main".to_string());
    }
    ui.write().branches = names;
}

pub fn update_node(
    ui: &mut Signal<ComfyUi>,
    run_id: u64,
    node_id: &str,
    status: NodeStatus,
    duration_ms: f64,
    detail: &str,
    input_json: &str,
    output_json: &str,
) {
    let mut state = ui.write();
    if state.run_id != run_id {
        return;
    }
    if let Some(node) = state.graph.nodes.iter_mut().find(|node| node.id == node_id) {
        node.status = status;
        node.duration_ms = duration_ms;
        if !detail.is_empty() {
            node.detail = detail.to_string();
        }
        if !input_json.is_empty() {
            node.input_json = input_json.to_string();
        }
        if !output_json.is_empty() {
            node.output_json = output_json.to_string();
        }
    }
}

pub fn queue_run(mut ui: Signal<ComfyUi>, studio: Signal<StudioState>) {
    let snapshot = ui.read().clone();
    if snapshot.running {
        ui.write().toast = "A run is already active. Stop it first.".to_string();
        return;
    }
    let needs_sql =
        snapshot.prompt.tool == "query_execute" || snapshot.prompt.tool == "policy_check_action";
    if needs_sql && snapshot.prompt.sql.trim().is_empty() {
        ui.write().toast = "Enter a SQL statement or prompt before queueing.".to_string();
        return;
    }
    if snapshot.prompt.branch.trim().is_empty() {
        ui.write().toast = "Select a branch before queueing.".to_string();
        return;
    }
    let run_id = snapshot.run_id + 1;
    {
        let mut state = ui.write();
        state.run_id = run_id;
        state.running = true;
        state.paused = false;
        state.pending_approval = None;
        state.approval_action.clear();
        state.approve_sql.clear();
        state.flash_node.clear();
        state.inspected_step = None;
        state.last_parsed = Value::Null;
        state.last_decision = Value::Null;
        state.last_result = Value::Null;
        state.modal.clear();
        state.modal_error.clear();
        let engine = state.prompt.engine.clone();
        let branch = state.prompt.branch.clone();
        for node in state.graph.nodes.iter_mut() {
            node.status = NodeStatus::Idle;
            node.duration_ms = 0.0;
            node.detail.clear();
            node.input_json.clear();
            node.output_json.clear();
            node.engine = engine.clone();
            node.branch = branch.clone();
        }
        state.toast = "Run queued.".to_string();
    }
    let config = ui.read().prompt.clone();
    let instance = effective_instance(&studio.read());
    let order = run_order(&ui.read().graph);
    let snapshot_now = ui.read().clone();
    persist_ui(&snapshot_now);
    spawn(async move {
        execute_run(ui, instance, config, order, run_id).await;
    });
}

pub fn stop_run(mut ui: Signal<ComfyUi>) {
    let mut state = ui.write();
    state.run_id += 1;
    state.running = false;
    state.paused = false;
    state.pending_approval = None;
    state.approval_action.clear();
    state.approve_sql.clear();
    state.toast = "Run stopped.".to_string();
    if let Some(node) = state
        .graph
        .nodes
        .iter_mut()
        .find(|node| node.status == NodeStatus::Running)
    {
        node.status = NodeStatus::Skipped;
        node.detail = "Stopped by operator".to_string();
    }
}

pub fn toggle_pause(mut ui: Signal<ComfyUi>) {
    let mut state = ui.write();
    if !state.running {
        return;
    }
    state.paused = !state.paused;
    state.toast = if state.paused {
        "Run paused.".to_string()
    } else {
        "Run resumed.".to_string()
    };
}

async fn wait_for_approval(
    mut ui: Signal<ComfyUi>,
    run_id: u64,
    node_id: &str,
    sql: &mut String,
    config: &PromptConfig,
    reason: &str,
) -> i32 {
    {
        let mut state = ui.write();
        if state.run_id != run_id {
            return -1;
        }
        state.selected = node_id.to_string();
        state.inspected_step = None;
        state.dock_open = true;
        state.dock_tab = "queue".to_string();
        state.approve_sql = sql.clone();
        state.approval_action.clear();
        state.pending_approval = Some(PendingApproval {
            run_id,
            node_id: node_id.to_string(),
            sql: sql.clone(),
            agent: config.agent.clone(),
            role: config.role.clone(),
            env: config.env.clone(),
            branch: config.branch.clone(),
            reason: reason.to_string(),
        });
    }
    loop {
        api::sleep_ms(150).await;
        let snapshot = ui.read().clone();
        if snapshot.run_id != run_id || !snapshot.running {
            ui.write().pending_approval = None;
            return -1;
        }
        if snapshot.approval_action == "reject" {
            let mut state = ui.write();
            state.pending_approval = None;
            state.approval_action.clear();
            state.approve_sql.clear();
            return 0;
        }
        if snapshot.approval_action == "approve" {
            let edited = snapshot.approve_sql.trim().to_string();
            if !edited.is_empty() {
                *sql = edited;
            }
            let mut state = ui.write();
            state.pending_approval = None;
            state.approval_action.clear();
            state.approve_sql.clear();
            return 1;
        }
    }
}

async fn execute_run(
    mut ui: Signal<ComfyUi>,
    instance: String,
    config: PromptConfig,
    order: Vec<String>,
    run_id: u64,
) {
    let started = date_ms();
    let traces_before: Vec<String> = ui.read().seen_traces.clone();
    let mut steps: Vec<RunStep> = Vec::new();
    let mut decision = Value::Null;
    let mut parsed = Value::Null;
    let mut rewritten = Value::Null;
    let mut result = Value::Null;
    let mut result_error = String::new();
    let mut trace_id = String::new();
    let mut outcome = String::new();
    let mut policy_reason = String::new();
    let mut sql = config.sql.clone();
    let mut approval_done = false;
    let mut approval_rejected = false;
    let mut blocked = false;
    let mut running = true;

    for node_id in order {
        loop {
            let snapshot = ui.read().clone();
            if snapshot.run_id != run_id || !snapshot.running {
                running = false;
                break;
            }
            if snapshot.paused {
                api::sleep_ms(150).await;
                continue;
            }
            break;
        }
        if !running {
            break;
        }
        let node = match ui
            .read()
            .graph
            .nodes
            .iter()
            .find(|item| item.id == node_id)
            .cloned()
        {
            Some(node) => node,
            None => continue,
        };
        let spec = match spec_for(&node.key) {
            Some(spec) => spec,
            None => continue,
        };
        update_node(
            &mut ui,
            run_id,
            &node_id,
            NodeStatus::Running,
            0.0,
            "",
            "",
            "",
        );
        api::sleep_ms(80).await;
        if ui.read().run_id != run_id || !ui.read().running {
            running = false;
            break;
        }
        let node_key = node.key.clone();
        let node_started = date_ms();
        let mut status = NodeStatus::Done;
        let mut detail;
        let mut input_json = String::new();
        let mut output_json = String::new();
        let mut duration = 0.0;
        let upstream_gate_blocked = blocked && decision.is_null() && outcome.is_empty();

        if node_key == "mcp_trigger" {
            let snapshot = ui.read().clone();
            let invalid = snapshot.trigger_device_id.is_empty()
                || snapshot
                    .invalidated_devices
                    .contains(&snapshot.trigger_device_id)
                || !snapshot.devices.iter().any(|device| {
                    device.get("id").and_then(Value::as_str)
                        == Some(snapshot.trigger_device_id.as_str())
                        && device.get("status").and_then(Value::as_str) == Some("approved")
                });
            let device = snapshot.devices.iter().find(|device| {
                device.get("id").and_then(Value::as_str)
                    == Some(snapshot.trigger_device_id.as_str())
            });
            let device_name = device
                .and_then(|item| item.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("no approved device");
            if invalid {
                status = NodeStatus::Blocked;
                detail = if snapshot.trigger_device_id.is_empty() {
                    "No approved device. Register and approve a device, or use Prompt / Test Injector.".to_string()
                } else {
                    format!("Device '{device_name}' revoked. MCP client trigger is invalid.")
                };
                blocked = true;
                policy_reason = detail.clone();
            } else {
                detail = format!("{device_name} · {}", config.agent);
            }
            input_json = pretty(
                &json!({"agent_id": config.agent, "device_id": snapshot.trigger_device_id, "device": device_name}),
            );
            output_json = pretty(
                &json!({"caller": config.agent, "device_ed25519": device.and_then(|item| item.get("public_key_fingerprint")).cloned().unwrap_or(Value::Null), "tool_allow_list": "policy role defaults"}),
            );
        } else if node_key == "prompt_injector" {
            detail = format!("{} · synthetic call", config.tool);
            input_json = pretty(&json!({"prompt": sql, "tool": config.tool}));
            output_json = pretty(
                &json!({"tool": config.tool, "arguments": {"sql": sql, "branch": config.branch}}),
            );
        } else if node_key == "engine_pin" {
            detail = format!("{} · {instance}", config.engine);
            input_json = pretty(&json!({"engine": config.engine, "branch": config.branch}));
            output_json = pretty(&json!({"pinned_engine": config.engine, "instance": instance}));
        } else if node_key == "cow_branch_gate" {
            let primary = config.branch == "main" || config.branch == "primary";
            if primary && !config.allow_primary {
                status = NodeStatus::Blocked;
                detail = format!("Blocked: '{0}' is a primary branch. Pin a CoW branch or enable explicit primary override.", config.branch);
                blocked = true;
                policy_reason = detail.clone();
                outcome.clear();
            } else if primary {
                detail = format!("Explicit primary override · {}", config.branch);
            } else {
                detail = format!("Isolated CoW branch · {}", config.branch);
            }
            input_json = pretty(&json!({"agent_id": config.agent, "branch": config.branch}));
            output_json = pretty(
                &json!({"branch": config.branch, "primary": primary, "override": config.allow_primary, "engine": config.engine}),
            );
        } else if node_key == "snapshot_checkpoint" {
            if upstream_gate_blocked {
                status = NodeStatus::Skipped;
                detail = "Skipped: branch gate blocked".to_string();
            } else if config.dry_run || !sql_looks_write(&sql) {
                status = NodeStatus::Skipped;
                detail = "No pre-mutation snapshot needed (read-only or dry-run)".to_string();
            } else {
                let request = json!({"instance": instance, "tag": "pre-agent-checkpoint"});
                let response = api::post_json(
                    &format!(
                        "/v1/branches/{}/snapshot",
                        api::encode_segment(&config.branch)
                    ),
                    "",
                    &request,
                )
                .await;
                input_json = pretty(&request);
                if response.ok {
                    duration = (date_ms() - node_started).max(0.0);
                    let snap_id = response
                        .data
                        .get("snapshot_id")
                        .or_else(|| response.data.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("—");
                    detail = format!("Pre-mutation snapshot created · {snap_id}");
                    output_json = pretty(&response.data);
                } else {
                    status = NodeStatus::Blocked;
                    detail = api::error_message(&response);
                    blocked = true;
                    policy_reason = detail.clone();
                    output_json = pretty(&json!({"error": true, "message": detail}));
                }
            }
        } else if node_key == "ast_parser" {
            if upstream_gate_blocked {
                status = NodeStatus::Skipped;
                detail = "Skipped: upstream gate blocked".to_string();
            } else {
                let request = json!({"agent_id": config.agent, "role": config.role, "environment": config.env, "engine": config.engine, "sql": sql});
                let call_started = date_ms();
                let response = api::post_json("/v1/policies/check", "", &request).await;
                duration = (date_ms() - call_started).max(0.0);
                input_json = pretty(&request);
                if response.ok {
                    decision = response
                        .data
                        .get("decision")
                        .cloned()
                        .unwrap_or(Value::Null);
                    parsed = response.data.get("parsed").cloned().unwrap_or(Value::Null);
                    rewritten = response
                        .data
                        .get("rewritten")
                        .cloned()
                        .unwrap_or(Value::Null);
                    let kind = parsed
                        .get("kind")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    let tables = json_string_list(&parsed, "tables");
                    let is_write = parsed
                        .get("is_write")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    detail = format!(
                        "{kind} · {} · {} · tables: {}",
                        if is_write { "write" } else { "read" },
                        fmt_ms(duration),
                        if tables.is_empty() {
                            "—".to_string()
                        } else {
                            tables.join(", ")
                        }
                    );
                    output_json = pretty(&json!({"parsed": parsed, "rewritten": rewritten}));
                    let mut state = ui.write();
                    if state.run_id == run_id {
                        state.last_parsed = parsed.clone();
                        state.last_decision = decision.clone();
                    }
                } else {
                    status = NodeStatus::Blocked;
                    detail = api::error_message(&response);
                    output_json = pretty(
                        &json!({"error": true, "status": response.status, "message": detail}),
                    );
                }
            }
        } else if node_key == "policy_gate" {
            if upstream_gate_blocked {
                status = NodeStatus::Skipped;
                detail = policy_reason.clone();
                input_json = pretty(&json!({"blocked_by": policy_reason}));
            } else {
                if decision.is_null() {
                    let request = json!({"agent_id": config.agent, "role": config.role, "environment": config.env, "engine": config.engine, "sql": sql});
                    let response = api::post_json("/v1/policies/check", "", &request).await;
                    if response.ok {
                        decision = response
                            .data
                            .get("decision")
                            .cloned()
                            .unwrap_or(Value::Null);
                        parsed = response.data.get("parsed").cloned().unwrap_or(Value::Null);
                        rewritten = response
                            .data
                            .get("rewritten")
                            .cloned()
                            .unwrap_or(Value::Null);
                        let mut state = ui.write();
                        if state.run_id == run_id {
                            state.last_parsed = parsed.clone();
                            state.last_decision = decision.clone();
                        }
                    }
                }
                let outcome_str = decision
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let reason = decision
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let layer = decision
                    .get("decided_by_layer")
                    .and_then(Value::as_str)
                    .unwrap_or("—")
                    .to_string();
                if !outcome_str.is_empty() {
                    outcome = outcome_str.clone();
                }
                input_json = pretty(
                    &json!({"parsed": parsed, "role": config.role, "environment": config.env}),
                );
                output_json = pretty(&decision);
                if decision.is_null() {
                    status = NodeStatus::Blocked;
                    detail = "Policy decision unavailable".to_string();
                } else if outcome_str == "DENY" {
                    status = NodeStatus::Blocked;
                    detail = format!("DENY · {layer} · {reason}");
                    policy_reason = reason.clone();
                    blocked = true;
                } else if outcome_str == "REQUIRE_APPROVAL" {
                    detail = format!("REQUIRE_APPROVAL · {reason}");
                    update_node(
                        &mut ui,
                        run_id,
                        &node_id,
                        NodeStatus::Awaiting,
                        0.0,
                        &detail,
                        &input_json,
                        &output_json,
                    );
                    let verdict =
                        wait_for_approval(ui, run_id, &node_id, &mut sql, &config, &reason).await;
                    if verdict == 1 {
                        approval_done = true;
                        status = NodeStatus::Done;
                        detail = format!("Approved by operator · {layer}");
                    } else if verdict == 0 {
                        status = NodeStatus::Blocked;
                        detail = "Rejected by operator".to_string();
                        approval_rejected = true;
                        blocked = true;
                        policy_reason = detail.clone();
                    } else {
                        running = false;
                        status = NodeStatus::Skipped;
                        detail = "Stopped while awaiting approval".to_string();
                    }
                } else {
                    status = if outcome_str == "DRY_RUN" {
                        NodeStatus::DryRun
                    } else {
                        NodeStatus::Done
                    };
                    detail = format!("{outcome_str} · {layer} · {reason}");
                }
            }
        } else if node_key == "approval_gate" {
            if upstream_gate_blocked {
                status = NodeStatus::Skipped;
                detail = "Skipped: upstream gate blocked".to_string();
            } else {
                input_json = pretty(&json!({"outcome": outcome, "reason": policy_reason}));
                output_json = pretty(&json!({"approved": approval_done, "outcome": outcome}));
                if approval_rejected {
                    detail = "Rejected by operator".to_string();
                    status = NodeStatus::Blocked;
                    blocked = true;
                } else if approval_done {
                    detail = "Human approval recorded".to_string();
                } else if outcome == "REQUIRE_APPROVAL" {
                    detail = "Approval not recorded".to_string();
                    status = NodeStatus::Awaiting;
                } else {
                    detail = format!("Not required · {outcome}");
                }
            }
        } else if node_key.starts_with("tool:") {
            let tool_key = node_key.trim_start_matches("tool:").to_string();
            if upstream_gate_blocked {
                status = NodeStatus::Skipped;
                detail = "Skipped: upstream gate blocked".to_string();
            } else if tool_key != config.tool {
                status = NodeStatus::Skipped;
                detail = format!("Not the queued tool ({})", config.tool);
            } else if tool_key == "query_execute" {
                input_json = pretty(
                    &json!({"sql": sql, "branch": config.branch, "agent_id": config.agent, "role": config.role, "environment": config.env}),
                );
                if config.dry_run {
                    status = NodeStatus::DryRun;
                    detail = format!(
                        "Dry run · no branch mutation · {}",
                        if outcome.is_empty() {
                            "policy preview only".to_string()
                        } else {
                            outcome.clone()
                        }
                    );
                    output_json = pretty(
                        &json!({"dry_run": true, "decision": decision, "rewritten": rewritten}),
                    );
                } else if blocked && outcome.is_empty() {
                    status = NodeStatus::Blocked;
                    detail = policy_reason.clone();
                    output_json = pretty(&json!({"error": true, "message": policy_reason}));
                } else {
                    let request = json!({"instance": instance, "branch": config.branch, "sql": sql, "agent_id": config.agent, "role": config.role, "environment": config.env});
                    let call_started = date_ms();
                    let response = api::post_json("/v1/gateway/query", "", &request).await;
                    duration = (date_ms() - call_started).max(0.0);
                    input_json = pretty(&request);
                    if response.ok {
                        result = response.data.clone();
                        trace_id = result
                            .get("trace_id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if let Some(latency) = result.get("latency_us").and_then(Value::as_u64) {
                            duration = latency as f64 / 1000.0;
                        }
                        let row_count = result
                            .get("rows")
                            .and_then(Value::as_array)
                            .map(Vec::len)
                            .unwrap_or(0);
                        let col_count = result
                            .get("columns")
                            .and_then(Value::as_array)
                            .map(Vec::len)
                            .unwrap_or(0);
                        let outcome_str = result
                            .get("outcome")
                            .and_then(Value::as_str)
                            .unwrap_or("ALLOW")
                            .to_string();
                        if outcome.is_empty() || outcome == "REQUIRE_APPROVAL" {
                            outcome = outcome_str.clone();
                        }
                        let dry_flag = result
                            .get("dry_run")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        status = if dry_flag || config.dry_run {
                            NodeStatus::DryRun
                        } else if outcome_str == "DENY" {
                            NodeStatus::Blocked
                        } else {
                            NodeStatus::Done
                        };
                        detail = format!(
                            "{outcome_str} · {row_count} row(s) · {col_count} col(s) · {} µs{}",
                            result
                                .get("latency_us")
                                .and_then(Value::as_u64)
                                .unwrap_or(0),
                            if dry_flag { " · dry-run rollback" } else { "" }
                        );
                        if outcome_str == "DENY" {
                            blocked = true;
                        }
                        output_json = pretty(&result);
                    } else {
                        status = NodeStatus::Blocked;
                        let message = api::error_message(&response);
                        detail = format!("HTTP {} · {message}", response.status);
                        output_json = pretty(
                            &json!({"error": true, "status": response.status, "message": message}),
                        );
                        result =
                            json!({"error": true, "status": response.status, "message": message});
                        result_error = message.clone();
                        blocked = true;
                        outcome = "DENY".to_string();
                        policy_reason = message;
                        if trace_id.is_empty() {
                            trace_id = lookup_new_trace(
                                &config.agent,
                                &config.branch,
                                &sql,
                                &traces_before,
                            )
                            .await;
                        }
                    }
                    let mut state = ui.write();
                    if state.run_id == run_id {
                        state.last_result = result.clone();
                    }
                }
            } else {
                let (tool_status, tool_duration, tool_detail, tool_input, tool_output) =
                    run_aux_tool(&tool_key, &config, &instance, &sql).await;
                status = tool_status;
                duration = tool_duration;
                detail = tool_detail;
                input_json = tool_input;
                output_json = tool_output;
                if status == NodeStatus::Blocked {
                    blocked = true;
                    if outcome.is_empty() {
                        outcome = "DENY".to_string();
                    }
                    policy_reason = detail.clone();
                }
            }
        } else if node_key == "pii_mask" {
            let has_result =
                !result.is_null() && result.get("error").and_then(Value::as_bool) != Some(true);
            if upstream_gate_blocked {
                status = NodeStatus::Skipped;
                detail = "Not executed · policy blocked".to_string();
            } else if config.dry_run && !has_result {
                status = NodeStatus::DryRun;
                detail = "Dry run · no result rows to mask".to_string();
                output_json =
                    pretty(&json!({"dry_run": true, "decision": decision, "rewritten": rewritten}));
            } else if blocked && !has_result {
                status = NodeStatus::Skipped;
                detail = "Not executed · policy blocked".to_string();
            } else if has_result {
                let masked = json_string_list(&result, "columns_masked");
                let rows = result
                    .get("rows")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let sample: Vec<Value> = rows.iter().take(10).cloned().collect();
                input_json =
                    pretty(&json!({"columns": result.get("columns"), "row_count": rows.len()}));
                output_json = pretty(&json!({
                    "masked_columns": masked,
                    "rows_preview": sample,
                    "row_count": rows.len(),
                    "outcome": result.get("outcome"),
                }));
                detail = if masked.is_empty() {
                    format!("bw-mask · pass-through · {} row(s)", rows.len())
                } else {
                    format!(
                        "bw-mask · {} column(s) masked · AES-256-GCM / HMAC",
                        masked.len()
                    )
                };
            } else {
                status = NodeStatus::Skipped;
                detail = "No result rows to mask".to_string();
            }
        } else if node_key == "result_redactor" {
            let rows = result
                .get("rows")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if rows.is_empty() {
                status = NodeStatus::Skipped;
                detail = "No rows to redact".to_string();
            } else {
                let mut redacted = 0usize;
                let mut preview: Vec<Value> = Vec::new();
                for row in rows.iter().take(10) {
                    let cells = row.as_array().cloned().unwrap_or_default();
                    let mut next_row: Vec<Value> = Vec::new();
                    for cell in cells {
                        if let Some(text) = cell.as_str() {
                            let lower = text.to_ascii_lowercase();
                            let risky = lower.contains("token")
                                || lower.contains("secret")
                                || lower.contains("password")
                                || lower.contains("bearer ")
                                || text.len() > 256;
                            if risky {
                                redacted += 1;
                                next_row.push(json!("[REDACTED]"));
                            } else {
                                next_row.push(cell.clone());
                            }
                        } else {
                            next_row.push(cell.clone());
                        }
                    }
                    preview.push(Value::Array(next_row));
                }
                input_json = pretty(&json!({"rows": rows.len()}));
                output_json =
                    pretty(&json!({"redacted_values": redacted, "rows_preview": preview}));
                detail = format!(
                    "{redacted} sensitive/oversized value(s) redacted · {} row(s)",
                    rows.len()
                );
            }
        } else if node_key == "audit_sink" {
            if trace_id.is_empty() {
                status = NodeStatus::Skipped;
                detail = "Dry run or pre-execution block · no gateway audit trace".to_string();
                output_json = pretty(&json!({"dry_run": config.dry_run, "outcome": outcome}));
            } else {
                let response = api::get_json("/v1/gateway/audit?limit=500", "").await;
                if response.ok {
                    let records = response.data.as_array().cloned().unwrap_or_default();
                    let record = records
                        .iter()
                        .find(|item| {
                            item.get("trace_id").and_then(Value::as_str) == Some(trace_id.as_str())
                        })
                        .cloned();
                    {
                        let mut state = ui.write();
                        if state.run_id == run_id {
                            if !state.seen_traces.contains(&trace_id) {
                                state.seen_traces.push(trace_id.clone());
                            }
                            state.audit = records;
                        }
                    }
                    if let Some(record) = record {
                        detail = format!(
                            "Signed audit event {trace_id} · {}",
                            record.get("outcome").and_then(Value::as_str).unwrap_or("")
                        );
                        output_json = pretty(&record);
                        input_json = pretty(
                            &json!({"trace_id": trace_id, "agent_id": config.agent, "branch": config.branch}),
                        );
                    } else {
                        status = NodeStatus::Blocked;
                        detail = format!("Audit record {trace_id} not found");
                        output_json = pretty(&json!({"trace_id": trace_id}));
                    }
                } else {
                    status = NodeStatus::Blocked;
                    detail = api::error_message(&response);
                    output_json = pretty(&json!({"error": true, "message": detail}));
                }
            }
        } else if node_key == "diff_viewer" {
            let has_result =
                !result.is_null() && result.get("error").and_then(Value::as_bool) != Some(true);
            if has_result {
                let rows = result
                    .get("rows")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let columns = result
                    .get("columns")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let affected = result
                    .get("rows_affected")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let outcome_str = result
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("ALLOW");
                detail = format!(
                    "{} row(s) · {affected} affected · {outcome_str}",
                    rows.len()
                );
                input_json = pretty(
                    &json!({"columns": columns, "rows": rows.len(), "rows_affected": affected}),
                );
                output_json = pretty(
                    &json!({"columns": columns, "rows_preview": rows.iter().take(10).cloned().collect::<Vec<_>>(), "rows_affected": affected, "outcome": outcome_str, "rewritten": rewritten}),
                );
            } else if config.dry_run {
                status = NodeStatus::DryRun;
                detail = "Dry run · rewritten SQL preview".to_string();
                output_json = pretty(
                    &json!({"decision": decision, "rewritten": rewritten, "rewrites_applied": []}),
                );
            } else {
                status = NodeStatus::Skipped;
                detail = "No result to preview".to_string();
            }
        } else if node_key == "webhook_sink" {
            if blocked || outcome == "DENY" {
                detail = "Blocked-call alert recorded in run queue".to_string();
                input_json = pretty(
                    &json!({"outcome": outcome, "agent_id": config.agent, "branch": config.branch}),
                );
                output_json = pretty(
                    &json!({"alert": "blocked_call", "reason": policy_reason, "channel": "local run queue"}),
                );
            } else {
                status = NodeStatus::Skipped;
                detail = "No blocked call".to_string();
            }
        } else {
            status = NodeStatus::Skipped;
            detail = "Unhandled node type".to_string();
        }
        if duration <= 0.0 && status != NodeStatus::Skipped {
            duration = (date_ms() - node_started).max(0.0);
        }
        update_node(
            &mut ui,
            run_id,
            &node_id,
            status,
            duration,
            &detail,
            &input_json,
            &output_json,
        );
        steps.push(RunStep {
            node_id: node_id.clone(),
            label: spec.label.clone(),
            status,
            duration_ms: duration,
            detail: detail.clone(),
            input_json: input_json.clone(),
            output_json: output_json.clone(),
        });
        if !running {
            break;
        }
    }
    let elapsed_total = (date_ms() - started).max(0.0);
    let audit_response = if !ui.read().session_expired && !trace_id.is_empty() {
        Some(api::get_json("/v1/gateway/audit?limit=500", "").await)
    } else {
        None
    };
    let mut state = ui.write();
    if state.run_id == run_id {
        state.running = false;
        state.paused = false;
        state.pending_approval = None;
        state.approval_action.clear();
        state.approve_sql.clear();
        if let Some(audit_response) = audit_response {
            if audit_response.status == 401 {
                state.session_expired = true;
            } else if audit_response.ok {
                let records = audit_response.data.as_array().cloned().unwrap_or_default();
                if !trace_id.is_empty() && !state.seen_traces.contains(&trace_id) {
                    state.seen_traces.push(trace_id.clone());
                }
                state.audit = records;
            }
        }
        let outcome_label = if !result_error.is_empty() {
            if outcome.is_empty() {
                "BLOCKED".to_string()
            } else {
                outcome.clone()
            }
        } else if config.dry_run && outcome != "DENY" && outcome != "REQUIRE_APPROVAL" {
            "DRY_RUN".to_string()
        } else if outcome.is_empty() {
            if blocked {
                "BLOCKED".to_string()
            } else {
                "ALLOW".to_string()
            }
        } else {
            outcome.clone()
        };
        let focus = steps
            .iter()
            .rev()
            .find(|step| step.status == NodeStatus::Blocked)
            .map(|step| step.node_id.clone())
            .or_else(|| {
                steps
                    .iter()
                    .find(|step| step.label == "query_execute" || step.label == "Policy Gate")
                    .map(|step| step.node_id.clone())
            })
            .unwrap_or_default();
        if !focus.is_empty() {
            state.selected = focus;
        }
        state.inspected_step = None;
        let record = RunRecord {
            id: format!("ui-{}-{}", run_id, date_ms() as u64),
            timestamp: now_iso(),
            agent: config.agent.clone(),
            role: config.role.clone(),
            env: config.env.clone(),
            tool: config.tool.clone(),
            sql: sql.clone(),
            outcome: outcome_label.clone(),
            branch: config.branch.clone(),
            engine: config.engine.clone(),
            duration_ms: elapsed_total,
            trace_id: trace_id.clone(),
            source: "UI queue".to_string(),
            steps: steps.clone(),
        };
        state.queue.insert(0, record);
        state.queue.truncate(40);
        state.toast = format!("Run finished · {outcome_label} · {}", fmt_ms(elapsed_total));
    }
    let _ = running;
}

async fn run_aux_tool(
    tool: &str,
    config: &PromptConfig,
    instance: &str,
    sql: &str,
) -> (NodeStatus, f64, String, String, String) {
    let started = date_ms();
    match tool {
        "policy_check_action" => {
            let request = json!({"agent_id": config.agent, "role": config.role, "environment": config.env, "engine": config.engine, "sql": sql});
            let response = api::post_json("/v1/policies/check", "", &request).await;
            let duration = (date_ms() - started).max(0.0);
            let input = pretty(&request);
            if response.ok {
                let decision = response
                    .data
                    .get("decision")
                    .cloned()
                    .unwrap_or(Value::Null);
                let outcome = decision
                    .get("outcome")
                    .and_then(Value::as_str)
                    .unwrap_or("UNKNOWN")
                    .to_string();
                let reason = decision
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let status = if outcome == "DENY" {
                    NodeStatus::Blocked
                } else if outcome == "DRY_RUN" {
                    NodeStatus::DryRun
                } else {
                    NodeStatus::Done
                };
                (
                    status,
                    duration,
                    format!("{outcome} · {reason}"),
                    input,
                    pretty(&json!({"decision": decision, "parsed": response.data.get("parsed")})),
                )
            } else {
                let message = api::error_message(&response);
                (
                    NodeStatus::Blocked,
                    duration,
                    message.clone(),
                    input,
                    pretty(&json!({"error": true, "message": message})),
                )
            }
        }
        "schema_reflect_safe" => {
            let request = json!({"instance": instance, "branch": config.branch, "agent_id": config.agent, "role": config.role});
            let response = api::post_json("/v1/gateway/schema", "", &request).await;
            let duration = (date_ms() - started).max(0.0);
            let input = pretty(&request);
            if response.ok {
                let tables = response.data.as_array().map(Vec::len).unwrap_or(0);
                let data = pretty(&response.data);
                (
                    NodeStatus::Done,
                    duration,
                    format!("{tables} table(s) reflected · branch {}", config.branch),
                    input,
                    data,
                )
            } else {
                let message = api::error_message(&response);
                (
                    NodeStatus::Blocked,
                    duration,
                    message.clone(),
                    input,
                    pretty(&json!({"error": true, "message": message})),
                )
            }
        }
        "branch_list" => {
            let path = format!("/v1/branches?instance={}", api::encode_segment(instance));
            let response = api::get_json(&path, "").await;
            let duration = (date_ms() - started).max(0.0);
            let input = pretty(&json!({"instance": instance}));
            if response.ok {
                let count = response.data.as_array().map(Vec::len).unwrap_or(0);
                let data = pretty(&response.data);
                (
                    NodeStatus::Done,
                    duration,
                    format!("{count} branch(es)"),
                    input,
                    data,
                )
            } else {
                let message = api::error_message(&response);
                (
                    NodeStatus::Blocked,
                    duration,
                    message.clone(),
                    input,
                    pretty(&json!({"error": true, "message": message})),
                )
            }
        }
        "audit_trace_tail" => {
            let response = api::get_json("/v1/gateway/audit?limit=20", "").await;
            let duration = (date_ms() - started).max(0.0);
            let input = pretty(&json!({"limit": 20, "branch": config.branch}));
            if response.ok {
                let count = response.data.as_array().map(Vec::len).unwrap_or(0);
                let data = pretty(&response.data);
                (
                    NodeStatus::Done,
                    duration,
                    format!("{count} recent gateway trace(s)"),
                    input,
                    data,
                )
            } else {
                let message = api::error_message(&response);
                (
                    NodeStatus::Blocked,
                    duration,
                    message.clone(),
                    input,
                    pretty(&json!({"error": true, "message": message})),
                )
            }
        }
        _ => (
            NodeStatus::Skipped,
            0.0,
            "External MCP client tool · not run by the UI executor".to_string(),
            pretty(&json!({"tool": tool, "sql": sql})),
            pretty(&json!({"note": "Connect an external MCP client to call this tool live."})),
        ),
    }
}

pub fn refresh_trigger_state(state: &mut ComfyUi) {
    let approved: Vec<String> = state
        .devices
        .iter()
        .filter(|device| device.get("status").and_then(Value::as_str) == Some("approved"))
        .filter_map(|device| device.get("id").and_then(Value::as_str).map(str::to_string))
        .collect();
    let device_id = state.trigger_device_id.clone();
    let invalid = device_id.is_empty()
        || state.invalidated_devices.contains(&device_id)
        || !approved.contains(&device_id);
    let device = state
        .devices
        .iter()
        .find(|device| device.get("id").and_then(Value::as_str) == Some(device_id.as_str()))
        .cloned();
    let device_name = device
        .as_ref()
        .and_then(|item| item.get("name"))
        .and_then(Value::as_str)
        .unwrap_or("no approved device")
        .to_string();
    let fingerprint = device
        .as_ref()
        .and_then(|item| item.get("public_key_fingerprint"))
        .cloned()
        .unwrap_or(Value::Null);
    let detail = if invalid {
        if device_id.is_empty() {
            "No approved agent device. Register and approve a device to activate the MCP trigger."
                .to_string()
        } else {
            format!("Device '{device_name}' is not active. MCP client trigger invalid.")
        }
    } else {
        format!("Device approved · {device_name}")
    };
    let agent = state.prompt.agent.clone();
    for node in state.graph.nodes.iter_mut() {
        if node.key != "mcp_trigger" {
            continue;
        }
        if invalid {
            node.status = NodeStatus::Blocked;
            node.duration_ms = 0.0;
            node.detail = detail.clone();
            node.input_json = pretty(&json!({"device_id": device_id, "status": "invalid"}));
            node.output_json =
                pretty(&json!({"error": "device_revoked_or_missing", "detail": detail}));
        } else if node.status == NodeStatus::Blocked
            || node.detail.is_empty()
            || node.detail.starts_with("Device approved")
        {
            node.status = NodeStatus::Idle;
            node.duration_ms = 0.0;
            node.detail = detail.clone();
            node.input_json = pretty(&json!({"agent_id": agent, "device_id": device_id}));
            node.output_json = pretty(&json!({"caller": agent, "device_ed25519": fingerprint}));
        }
    }
}

fn mark_session_expired(ui: &mut Signal<ComfyUi>) {
    let mut state = ui.write();
    if state.session_expired {
        return;
    }
    state.session_expired = true;
    state.devices_busy = false;
    state.devices_error.clear();
    state.toast = "Session expired. Live updates paused.".to_string();
}

pub async fn poll_once(mut ui: Signal<ComfyUi>, initial: bool) {
    if ui.read().session_expired {
        return;
    }
    if !initial && ui.read().running {
        return;
    }
    let device_response = api::get_json("/v1/auth/devices", "").await;
    if device_response.status == 401 {
        mark_session_expired(&mut ui);
        return;
    }
    if ui.read().session_expired {
        return;
    }
    if device_response.ok {
        let devices = device_response.data.as_array().cloned().unwrap_or_default();
        let mut state = ui.write();
        state.devices = devices;
        state.devices_error.clear();
        if state.trigger_device_id.is_empty() {
            let approved_first = state
                .devices
                .iter()
                .find(|device| device.get("status").and_then(Value::as_str) == Some("approved"))
                .and_then(|device| device.get("id"))
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(id) = approved_first {
                state.trigger_device_id = id;
            }
        }
        refresh_trigger_state(&mut state);
    } else if device_response.status != 401 {
        ui.write().devices_error = api::error_message(&device_response);
    }
    let audit_response = api::get_json("/v1/gateway/audit?limit=500", "").await;
    if audit_response.status == 401 {
        mark_session_expired(&mut ui);
        return;
    }
    if ui.read().session_expired {
        return;
    }
    if !audit_response.ok {
        return;
    }
    let records = audit_response.data.as_array().cloned().unwrap_or_default();
    if initial {
        let snapshot = ui.read().clone();
        let mut sorted = records.clone();
        sorted.sort_by(|a, b| {
            b.get("timestamp")
                .and_then(Value::as_str)
                .unwrap_or("")
                .cmp(a.get("timestamp").and_then(Value::as_str).unwrap_or(""))
        });
        let mut queue: Vec<RunRecord> = Vec::new();
        for rec in sorted.iter() {
            let trace = rec.get("trace_id").and_then(Value::as_str).unwrap_or("");
            if trace.ends_with("-admitted") {
                continue;
            }
            if queue.len() >= 12 {
                break;
            }
            queue.push(record_from_audit(rec, &snapshot.graph.nodes));
        }
        let mut state = ui.write();
        state.seen_traces = records
            .iter()
            .filter_map(|item| {
                item.get("trace_id")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .collect();
        state.audit = records;
        let existing = state.queue.clone();
        for item in existing.into_iter() {
            if !queue.iter().any(|candidate| candidate.id == item.id) {
                queue.push(item);
            }
        }
        queue.truncate(40);
        state.queue = queue;
        return;
    }
    let snapshot = ui.read().clone();
    let mut fresh: Vec<Value> = Vec::new();
    for rec in records.iter() {
        let trace = rec.get("trace_id").and_then(Value::as_str).unwrap_or("");
        if trace.is_empty()
            || trace.ends_with("-admitted")
            || snapshot.seen_traces.contains(&trace.to_string())
            || fresh
                .iter()
                .any(|item| item.get("trace_id").and_then(Value::as_str) == Some(trace))
        {
            continue;
        }
        fresh.push(rec.clone());
    }
    if fresh.is_empty() {
        ui.write().audit = records;
        return;
    }
    fresh.sort_by(|a, b| {
        a.get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .cmp(b.get("timestamp").and_then(Value::as_str).unwrap_or(""))
    });
    let mut state = ui.write();
    for rec in fresh.iter() {
        if let Some(trace) = rec.get("trace_id").and_then(Value::as_str) {
            if !state.seen_traces.contains(&trace.to_string()) {
                state.seen_traces.push(trace.to_string());
            }
        }
    }
    state.audit = records;
    for rec in fresh.iter() {
        apply_external_event(&mut state, rec);
    }
}

pub fn revoke_device(
    mut ui: Signal<ComfyUi>,
    studio: Signal<StudioState>,
    device_id: String,
    device_name: String,
) {
    if ui.read().devices_busy || ui.read().session_expired {
        return;
    }
    {
        let mut state = ui.write();
        state.devices_busy = true;
        state.clients_note.clear();
        state.devices_error.clear();
    }
    spawn(async move {
        let response = api::post_json(
            &format!(
                "/v1/auth/devices/{}/revoke",
                api::encode_segment(&device_id)
            ),
            "",
            &json!({}),
        )
        .await;
        let current_session_device = {
            let studio_state = studio.read();
            !studio_state.session_device_id.is_empty()
                && studio_state.session_device_id == device_id
        };
        let mut state = ui.write();
        state.devices_busy = false;
        if response.ok {
            if state.trigger_device_id == device_id
                && !state.invalidated_devices.contains(&device_id)
            {
                state.invalidated_devices.push(device_id.clone());
            }
            for device in state.devices.iter_mut() {
                if device.get("id").and_then(Value::as_str) == Some(device_id.as_str()) {
                    device["status"] = json!("revoked");
                }
            }
            refresh_trigger_state(&mut state);
            if current_session_device {
                state.session_expired = true;
                state.devices_error.clear();
                state.clients_note = format!(
                    "Revoked '{device_name}'. This was the current browser session. Live polling is paused until you sign in again."
                );
                state.toast = "Session expired. Live updates paused.".to_string();
            } else {
                state.clients_note = format!(
                    "Revoked '{device_name}'. The MCP Client Trigger node is invalid until a new approved device is selected."
                );
            }
        } else if response.status == 401 {
            state.session_expired = true;
            state.devices_error.clear();
            state.clients_note =
                "Session expired. Sign in again to resume live updates.".to_string();
            state.toast = "Session expired. Live updates paused.".to_string();
        } else {
            state.devices_error = api::error_message(&response);
        }
    });
}

pub fn use_trigger_device(mut ui: Signal<ComfyUi>, device_id: String, device_name: String) {
    if ui.read().session_expired {
        return;
    }
    let mut state = ui.write();
    state.invalidated_devices.retain(|id| id != &device_id);
    state.trigger_device_id = device_id;
    state.clients_note = format!("MCP Client Trigger now uses device '{device_name}'.");
    refresh_trigger_state(&mut state);
}

pub fn record_from_audit(rec: &Value, graph_nodes: &[GNode]) -> RunRecord {
    let outcome = rec
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("ALLOW")
        .to_string();
    let latency_us = rec.get("latency_us").and_then(Value::as_u64).unwrap_or(0);
    let latency_ms = latency_us as f64 / 1000.0;
    let trace_id = rec
        .get("trace_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agent = rec
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let branch = rec
        .get("branch_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let engine = rec
        .get("engine")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let role = rec
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let rows = rec
        .get("rows_returned")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tables = json_string_list(rec, "tables_touched");
    let masked = json_string_list(rec, "columns_masked");
    let sql = rec
        .get("redacted_sql")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let pretty_rec = pretty(rec);
    let mut steps: Vec<RunStep> = Vec::new();
    for node in graph_nodes {
        let Some(spec) = spec_for(&node.key) else {
            continue;
        };
        if !matches!(
            node.key.as_str(),
            "mcp_trigger"
                | "prompt_injector"
                | "cow_branch_gate"
                | "engine_pin"
                | "snapshot_checkpoint"
                | "ast_parser"
                | "policy_gate"
                | "tool:query_execute"
                | "pii_mask"
                | "diff_viewer"
                | "webhook_sink"
                | "audit_sink"
        ) {
            continue;
        }
        let status = match node.key.as_str() {
            "policy_gate" => {
                if outcome == "DENY" {
                    NodeStatus::Blocked
                } else if outcome == "REQUIRE_APPROVAL" {
                    NodeStatus::Awaiting
                } else if outcome == "DRY_RUN" {
                    NodeStatus::DryRun
                } else {
                    NodeStatus::Done
                }
            }
            "pii_mask" | "diff_viewer" => {
                if outcome == "DENY" {
                    NodeStatus::Skipped
                } else {
                    NodeStatus::Done
                }
            }
            "webhook_sink" => {
                if outcome == "DENY" {
                    NodeStatus::Done
                } else {
                    NodeStatus::Skipped
                }
            }
            _ => NodeStatus::Done,
        };
        let detail = match node.key.as_str() {
            "mcp_trigger" | "prompt_injector" => format!("Live call from {agent}"),
            "engine_pin" | "cow_branch_gate" | "snapshot_checkpoint" => {
                format!("branch {branch} · {engine}")
            }
            "ast_parser" => format!(
                "parsed · tables {}",
                if tables.is_empty() {
                    "—".to_string()
                } else {
                    tables.join(", ")
                }
            ),
            "policy_gate" => format!("{outcome} · {} µs", latency_us),
            "tool:query_execute" => format!("{outcome} · {rows} row(s) · {}", fmt_ms(latency_ms)),
            "pii_mask" => {
                if masked.is_empty() {
                    "Pass-through · no columns masked".to_string()
                } else {
                    format!("bw-mask · {} column(s) masked", masked.len())
                }
            }
            "diff_viewer" => format!("{rows} row(s)"),
            "webhook_sink" => "Blocked-call alert recorded".to_string(),
            "audit_sink" => format!("Signed audit event {trace_id}"),
            _ => String::new(),
        };
        steps.push(RunStep {
            node_id: node.id.clone(),
            label: spec.label.clone(),
            status,
            duration_ms: latency_ms,
            detail,
            input_json: pretty_rec.clone(),
            output_json: pretty_rec.clone(),
        });
    }
    RunRecord {
        id: format!("audit-{trace_id}"),
        timestamp: rec
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        agent,
        role,
        env: String::new(),
        tool: "query_execute".to_string(),
        sql,
        outcome,
        branch,
        engine,
        duration_ms: latency_ms,
        trace_id,
        source: "Live audit".to_string(),
        steps,
    }
}

pub fn apply_external_event(state: &mut ComfyUi, rec: &Value) {
    let outcome = rec
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("ALLOW")
        .to_string();
    let trace_id = rec
        .get("trace_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let agent = rec
        .get("agent_id")
        .and_then(Value::as_str)
        .unwrap_or("agent")
        .to_string();
    let branch = rec
        .get("branch_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let latency_us = rec.get("latency_us").and_then(Value::as_u64).unwrap_or(0);
    let latency_ms = latency_us as f64 / 1000.0;
    let rows = rec
        .get("rows_returned")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let masked = json_string_list(rec, "columns_masked");
    let tables = json_string_list(rec, "tables_touched");
    let pretty_rec = pretty(rec);
    let record = record_from_audit(rec, &state.graph.nodes);
    for node in state.graph.nodes.iter_mut() {
        let engine = node.engine.clone();
        match node.key.as_str() {
            "mcp_trigger" | "prompt_injector" => {
                node.status = NodeStatus::Done;
                node.duration_ms = latency_ms;
                node.detail = format!("Live call from {agent}");
                node.input_json = pretty_rec.clone();
                node.output_json = pretty(&json!({"caller": agent, "trace_id": trace_id}));
            }
            "engine_pin" | "cow_branch_gate" | "snapshot_checkpoint" => {
                node.status = NodeStatus::Done;
                node.duration_ms = latency_ms;
                node.detail = format!("CoW branch · {branch}");
                node.input_json = pretty(&json!({"branch": branch, "engine": engine}));
                node.output_json = pretty(&json!({"branch": branch, "trace_id": trace_id}));
            }
            "ast_parser" => {
                node.status = NodeStatus::Done;
                node.duration_ms = latency_ms;
                node.detail = format!("Parsed · {} table(s) touched", tables.len());
                node.input_json = pretty_rec.clone();
                node.output_json = pretty_rec.clone();
            }
            "policy_gate" => {
                node.status = if outcome == "DENY" {
                    NodeStatus::Blocked
                } else if outcome == "REQUIRE_APPROVAL" {
                    NodeStatus::Awaiting
                } else if outcome == "DRY_RUN" {
                    NodeStatus::DryRun
                } else {
                    NodeStatus::Done
                };
                node.duration_ms = latency_ms;
                node.detail = format!("{outcome} · live gateway audit");
                node.input_json = pretty_rec.clone();
                node.output_json = pretty_rec.clone();
            }
            "approval_gate" => {
                node.status = if outcome == "REQUIRE_APPROVAL" {
                    NodeStatus::Awaiting
                } else {
                    NodeStatus::Done
                };
                node.duration_ms = 0.0;
                node.detail = if outcome == "REQUIRE_APPROVAL" {
                    "Approval required by live call".to_string()
                } else {
                    "Not required".to_string()
                };
                node.input_json = pretty_rec.clone();
                node.output_json = pretty(&json!({"outcome": outcome}));
            }
            "tool:query_execute" => {
                node.status = if outcome == "DENY" {
                    NodeStatus::Blocked
                } else if outcome == "DRY_RUN" {
                    NodeStatus::DryRun
                } else {
                    NodeStatus::Done
                };
                node.duration_ms = latency_ms;
                node.detail = format!("{outcome} · {rows} row(s) · {}", fmt_ms(latency_ms));
                node.input_json = pretty_rec.clone();
                node.output_json = pretty_rec.clone();
            }
            key if key.starts_with("tool:") => {}
            "pii_mask" => {
                node.status = if outcome == "DENY" {
                    NodeStatus::Skipped
                } else {
                    NodeStatus::Done
                };
                node.duration_ms = latency_ms;
                node.detail = if masked.is_empty() {
                    "bw-mask · pass-through".to_string()
                } else {
                    format!("bw-mask · {} column(s) masked", masked.len())
                };
                node.input_json = pretty_rec.clone();
                node.output_json =
                    pretty(&json!({"masked_columns": masked, "rows_returned": rows}));
            }
            "result_redactor" => {
                node.status = if outcome == "DENY" || rows == 0 {
                    NodeStatus::Skipped
                } else {
                    NodeStatus::Done
                };
                node.duration_ms = 0.0;
                node.detail = format!("{rows} row(s) checked");
                node.input_json = pretty_rec.clone();
                node.output_json = pretty(&json!({"rows": rows}));
            }
            "audit_sink" => {
                node.status = NodeStatus::Done;
                node.duration_ms = 0.0;
                node.detail = format!("Signed audit event {trace_id}");
                node.input_json = pretty_rec.clone();
                node.output_json = pretty_rec.clone();
            }
            "diff_viewer" => {
                node.status = if outcome == "DENY" {
                    NodeStatus::Skipped
                } else {
                    NodeStatus::Done
                };
                node.duration_ms = latency_ms;
                node.detail = format!("{rows} row(s) · {outcome}");
                node.input_json = pretty_rec.clone();
                node.output_json = pretty_rec.clone();
            }
            "webhook_sink" => {
                node.status = if outcome == "DENY" {
                    NodeStatus::Done
                } else {
                    NodeStatus::Skipped
                };
                node.duration_ms = 0.0;
                node.detail = if outcome == "DENY" {
                    "Blocked-call alert recorded".to_string()
                } else {
                    "No blocked call".to_string()
                };
                node.input_json = pretty_rec.clone();
                node.output_json = pretty_rec.clone();
            }
            _ => {}
        }
    }
    state.queue.insert(0, record);
    state.queue.truncate(40);
    state.toast = format!("Live call observed · {agent} · {outcome}");
    if let Some(node) = state
        .graph
        .nodes
        .iter()
        .rev()
        .find(|node| node.status == NodeStatus::Blocked)
    {
        state.selected = node.id.clone();
    }
    let _ = latency_us;
    let _ = engine_label(&state.prompt.engine);
}

pub fn replay_on_fresh_branch(
    mut ui: Signal<ComfyUi>,
    studio: Signal<StudioState>,
    record: RunRecord,
) {
    if ui.read().running {
        ui.write().toast = "Stop the active run before replaying.".to_string();
        return;
    }
    if record.source != "UI queue" {
        ui.write().toast = "Replay is only available for runs started from this page; audit history SQL is redacted.".to_string();
        return;
    }
    let instance = effective_instance(&studio.read());
    let base_branch = record.branch.clone();
    let suffix: String = record
        .id
        .chars()
        .rev()
        .take(6)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    let new_name = format!("agent/replay-{suffix}");
    let branch_name = new_name.clone();
    ui.write().toast = format!("Creating fresh CoW branch {new_name}...");
    spawn(async move {
        let body = json!({"instance": instance, "name": new_name, "from": base_branch});
        let response = api::post_json("/v1/branches", "", &body).await;
        if !response.ok {
            ui.write().toast = format!(
                "Replay branch not created: {}",
                api::error_message(&response)
            );
            return;
        }
        {
            let mut state = ui.write();
            state.prompt.tool = record.tool.clone();
            state.prompt.agent = record.agent.clone();
            state.prompt.role = record.role.clone();
            state.prompt.env = record.env.clone();
            state.prompt.engine = record.engine.clone();
            state.prompt.branch = branch_name.clone();
            state.prompt.sql = record.sql.clone();
            state.prompt.dry_run = false;
            for node in state.graph.nodes.iter_mut() {
                node.engine = record.engine.clone();
                node.branch = branch_name.clone();
            }
        }
        let snapshot = ui.read().clone();
        persist_ui(&snapshot);
        spawn_refresh(studio);
        queue_run(ui, studio);
    });
}

pub fn viewport_rect() -> (f64, f64, f64, f64) {
    web_sys::window()
        .and_then(|window| window.document())
        .and_then(|document| document.get_element_by_id("comfy-canvas-viewport"))
        .map(|element| {
            let rect = element.get_bounding_client_rect();
            (rect.left(), rect.top(), rect.width(), rect.height())
        })
        .unwrap_or((0.0, 0.0, 900.0, 560.0))
}

pub fn world_from_client(
    client_x: f64,
    client_y: f64,
    pan_x: f64,
    pan_y: f64,
    zoom: f64,
) -> (f64, f64) {
    let (left, top, _, _) = viewport_rect();
    let zoom = zoom.max(0.1);
    (
        (client_x - left - pan_x) / zoom,
        (client_y - top - pan_y) / zoom,
    )
}

pub fn begin_panel_resize(mut ui: Signal<ComfyUi>, kind: &str, start_x: f64) {
    let mut state = ui.write();
    let origin_w = if kind == "dock" {
        state.dock_width
    } else {
        state.palette_width
    };
    state.drag = Some(DragState {
        kind: kind.to_string(),
        node_id: String::new(),
        dir: String::new(),
        start_x,
        start_y: 0.0,
        origin_x: 0.0,
        origin_y: 0.0,
        origin_w,
        origin_h: 0.0,
    });
}

pub fn panel_resize_move(mut ui: Signal<ComfyUi>, x: f64) {
    let mut state = ui.write();
    let Some(drag) = state.drag.clone() else {
        return;
    };
    if drag.kind == "dock" {
        state.dock_width = (drag.origin_w - (x - drag.start_x)).clamp(240.0, 540.0);
    } else if drag.kind == "palette" {
        state.palette_width = (drag.origin_w + (x - drag.start_x)).clamp(170.0, 360.0);
    }
}

pub fn panel_resize_end(mut ui: Signal<ComfyUi>) {
    let should_persist = {
        let mut state = ui.write();
        let kind = state
            .drag
            .as_ref()
            .map(|drag| drag.kind.clone())
            .unwrap_or_default();
        let panel = kind == "dock" || kind == "palette";
        if panel {
            state.drag = None;
        }
        panel
    };
    if should_persist {
        let updated = ui.read().clone();
        persist_ui(&updated);
    }
}

pub fn fit_view(mut ui: Signal<ComfyUi>) {
    let snapshot = ui.read().clone();
    if snapshot.graph.nodes.is_empty() {
        return;
    }
    let mut min_x = f64::MAX;
    let mut min_y = f64::MAX;
    let mut max_x = f64::MIN;
    let mut max_y = f64::MIN;
    for node in snapshot.graph.nodes.iter() {
        let Some(spec) = spec_for(&node.key) else {
            continue;
        };
        min_x = min_x.min(node.x);
        min_y = min_y.min(node.y);
        max_x = max_x.max(node.x + node_visual_width(node));
        max_y = max_y.max(node.y + node_visual_height(node, &spec));
    }
    let (_, _, view_w, view_h) = viewport_rect();
    let width = (max_x - min_x).max(200.0);
    let height = (max_y - min_y).max(160.0);
    let zoom = ((view_w - 40.0) / width)
        .min((view_h - 110.0) / height)
        .clamp(0.3, 1.0);
    let mut state = ui.write();
    state.zoom = zoom;
    state.pan_x = 20.0 - min_x * zoom;
    state.pan_y = 92.0 - min_y * zoom;
}

pub fn apply_auto_layout(mut ui: Signal<ComfyUi>) {
    let positions = auto_layout(&ui.read().graph);
    {
        let mut state = ui.write();
        for (id, x, y) in positions {
            if let Some(node) = state.graph.nodes.iter_mut().find(|node| node.id == id) {
                node.x = x;
                node.y = y;
            }
        }
    }
    fit_view(ui);
    let snapshot = ui.read().clone();
    persist_ui(&snapshot);
}

pub fn load_workflow(mut ui: Signal<ComfyUi>, value: String) {
    let snapshot = ui.read().clone();
    let engine = snapshot.prompt.engine.clone();
    let branch = snapshot.prompt.branch.clone();
    let graph = if let Some(name) = value.strip_prefix("saved:") {
        snapshot
            .custom_workflows
            .iter()
            .find(|(item, _)| item == name)
            .map(|(_, graph)| graph.clone())
    } else if is_preset_name(&value) {
        Some(preset_graph(&value, &engine, &branch))
    } else {
        None
    };
    let Some(mut graph) = graph else { return };
    for node in graph.nodes.iter_mut() {
        node.status = NodeStatus::Idle;
        node.duration_ms = 0.0;
        node.detail.clear();
        node.input_json.clear();
        node.output_json.clear();
        node.engine = engine.clone();
        node.branch = branch.clone();
    }
    {
        let mut state = ui.write();
        state.graph = graph;
        state.workflow = value;
        state.selected.clear();
        state.inspected_step = None;
        state.linking = None;
        state.context_menu = None;
        state.feedback.clear();
        state.flash_node.clear();
        state.pending_approval = None;
    }
    fit_view(ui);
    let updated = ui.read().clone();
    persist_ui(&updated);
}

pub fn reset_workflow(mut ui: Signal<ComfyUi>) {
    let current = ui.read().workflow.clone();
    if current.starts_with("saved:") {
        let name = current.trim_start_matches("saved:");
        let exists = ui
            .read()
            .custom_workflows
            .iter()
            .any(|(item, _)| item == name);
        if !exists {
            load_workflow(ui, PRESETS[0].to_string());
            ui.write().toast = "Graph reset to the default workflow.".to_string();
            return;
        }
    }
    if current.starts_with("saved:") || is_preset_name(&current) {
        load_workflow(ui, current);
    } else {
        load_workflow(ui, PRESETS[0].to_string());
    }
    ui.write().toast = "Graph reset to the selected workflow.".to_string();
}

pub fn add_node(mut ui: Signal<ComfyUi>, key: String, at: Option<(f64, f64)>) {
    let Some(spec) = spec_for(&key) else { return };
    let default_h = node_height(&spec);
    let snapshot = ui.read().clone();
    let count = snapshot.graph.nodes.len();
    let (x, y) = at.unwrap_or((
        40.0 + (count % 5) as f64 * 252.0,
        40.0 + (count / 5) as f64 * 156.0,
    ));
    let id = fresh_node_id(&snapshot.graph);
    let label = spec.label.clone();
    {
        let mut state = ui.write();
        state.graph.nodes.push(GNode {
            id: id.clone(),
            key,
            x,
            y,
            w: NODE_W,
            h: default_h,
            engine: snapshot.prompt.engine.clone(),
            branch: snapshot.prompt.branch.clone(),
            status: NodeStatus::Idle,
            duration_ms: 0.0,
            detail: String::new(),
            input_json: String::new(),
            output_json: String::new(),
        });
        state.selected = id;
        state.inspected_step = None;
        state.context_menu = None;
        state.context_query.clear();
        state.feedback = format!("Added {label}.");
        state.feedback_ok = true;
    }
    let updated = ui.read().clone();
    persist_ui(&updated);
}

pub fn delete_node(mut ui: Signal<ComfyUi>, node_id: String) {
    {
        let mut state = ui.write();
        state.graph.nodes.retain(|node| node.id != node_id);
        state
            .graph
            .edges
            .retain(|edge| edge.from != node_id && edge.to != node_id);
        if state.selected == node_id {
            state.selected.clear();
            state.inspected_step = None;
        }
        state.feedback = "Node removed.".to_string();
        state.feedback_ok = true;
    }
    let updated = ui.read().clone();
    persist_ui(&updated);
}
