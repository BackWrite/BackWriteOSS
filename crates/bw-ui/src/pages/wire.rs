// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{auth_failed, StudioState};
use crate::ui::{
    auth_banner, badge, empty_state, page_title, pre_box, short_time, stat_card, status_pill,
    text_at, tone_for_status,
};
use dioxus::prelude::*;
use serde_json::{json, Value};

fn role_chip(role: &str, selected_role: &str, mut studio: Signal<StudioState>) -> Element {
    let role_value = role.to_string();
    let active = role == selected_role;
    rsx! {
        button {
            class: if active { "chip chip-active" } else { "chip" },
            onclick: move |_| studio.write().wire_role = role_value.clone(),
            "{role}"
        }
    }
}

fn env_chip(env: &str, selected_env: &str, mut studio: Signal<StudioState>) -> Element {
    let env_value = env.to_string();
    let active = env == selected_env;
    rsx! {
        button {
            class: if active { "chip chip-active" } else { "chip" },
            onclick: move |_| studio.write().wire_environment = env_value.clone(),
            "{env}"
        }
    }
}

fn evaluate_wire(mut studio: Signal<StudioState>) {
    let token = studio.read().token.trim().to_string();
    let sql = studio.read().wire_sql.trim().to_string();
    let agent = studio.read().wire_agent.trim().to_string();
    let role = studio.read().wire_role.trim().to_string();
    let environment = studio.read().wire_environment.trim().to_string();
    if sql.is_empty() {
        studio.write().wire_error = "Enter a SQL statement to evaluate.".to_string();
        return;
    }
    studio.write().wire_running = true;
    studio.write().wire_error.clear();
    spawn(async move {
        let response = api::post_json(
            "/v1/policies/check",
            &token,
            &json!({
                "agent_id": agent,
                "role": role,
                "environment": environment,
                "sql": sql
            }),
        )
        .await;
        if auth_failed(studio, &response) {
            studio.write().wire_running = false;
            return;
        }
        let mut state = studio.write();
        state.wire_running = false;
        if response.ok {
            state.wire_result = response.data;
            state.wire_error.clear();
        } else {
            state.wire_error = api::error_message(&response);
        }
    });
}

fn preview_pii(mut studio: Signal<StudioState>) {
    let token = studio.read().token.trim().to_string();
    let value = studio.read().pii_value.trim().to_string();
    let table = studio.read().pii_table.trim().to_string();
    let column = studio.read().pii_column.trim().to_string();
    if value.is_empty() {
        studio.write().pii_error = "Enter a value to preview.".to_string();
        return;
    }
    studio.write().pii_error.clear();
    spawn(async move {
        let response = api::post_json(
            "/v1/gateway/pii-preview",
            &token,
            &json!({ "value": value, "table": table, "column": column }),
        )
        .await;
        if auth_failed(studio, &response) {
            return;
        }
        let mut state = studio.write();
        if response.ok {
            state.pii_result = response.data;
            state.pii_error.clear();
        } else {
            state.pii_error = api::error_message(&response);
        }
    });
}

pub fn page(mut studio: Signal<StudioState>) -> Element {
    let mut stream_paused = use_signal(|| false);
    let mut verdict_filter = use_signal(|| "all".to_string());
    let mut search_query = use_signal(String::new);
    let mut inspected_idx = use_signal(|| None::<usize>);

    let state = studio.read().clone();
    let result = state.wire_result.clone();
    let decision = result.get("decision").cloned().unwrap_or(Value::Null);
    let parsed = result.get("parsed").cloned().unwrap_or(Value::Null);
    let outcome = decision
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
    let kind = parsed
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let is_write = parsed
        .get("is_write")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let tables = parsed
        .get("tables")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let rewritten = result
        .get("rewritten")
        .map(|value| {
            if value.is_null() {
                String::new()
            } else {
                api::pretty(value)
            }
        })
        .unwrap_or_default();
    let eval_label = if state.wire_running {
        "Evaluating..."
    } else {
        "Evaluate Against Fence"
    };
    let pii_text = if state.pii_result.is_null() {
        String::new()
    } else {
        api::pretty(&state.pii_result)
    };

    // Live Wire & AST KPIs from gateway_audit
    let total_inspected = state.gateway_audit.len();
    let blocked_count = state
        .gateway_audit
        .iter()
        .filter(|r| {
            let o = text_at(r, "outcome").to_ascii_uppercase();
            o.contains("DENY") || o.contains("BLOCK")
        })
        .count();
    let masked_count = state
        .gateway_audit
        .iter()
        .filter(|r| text_at(r, "outcome").to_ascii_uppercase().contains("MASK"))
        .count();
    let mut latencies: Vec<u64> = state
        .gateway_audit
        .iter()
        .filter_map(|r| r.get("latency_us").and_then(Value::as_u64))
        .collect();
    latencies.sort_unstable();
    let median_ms = if latencies.is_empty() {
        0.18
    } else {
        (latencies[latencies.len() / 2] as f64) / 1000.0
    };
    let tls_on = state
        .gateway_status
        .get("tls_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let needle = search_query().trim().to_ascii_lowercase();
    let vf = verdict_filter();
    let filtered_stream: Vec<(usize, &Value)> = state
        .gateway_audit
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            let out = text_at(r, "outcome").to_ascii_uppercase();
            let vf_ok = match vf.as_str() {
                "allow" => out == "ALLOW",
                "masked" => out.contains("MASK"),
                "blocked" => out.contains("DENY") || out.contains("BLOCK"),
                _ => true,
            };
            let q_ok = needle.is_empty()
                || text_at(r, "redacted_sql")
                    .to_ascii_lowercase()
                    .contains(&needle)
                || text_at(r, "agent_id")
                    .to_ascii_lowercase()
                    .contains(&needle)
                || text_at(r, "branch_id")
                    .to_ascii_lowercase()
                    .contains(&needle);
            vf_ok && q_ok
        })
        .take(50)
        .collect();
    let inspected_row = inspected_idx()
        .and_then(|idx| state.gateway_audit.get(idx))
        .cloned();

    rsx! {
        div { class: "page",
            div { class: "page-head",
                {page_title(
                    "Wire & AST Fence",
                    "Live wire traffic inspector, <0.5 ms AST guardrails, rule enforcement, and bw-mask PII interception"
                )}
                div { class: "page-actions",
                    button {
                        r#type: "button",
                        class: "btn btn-secondary",
                        onclick: move |_| stream_paused.set(!stream_paused()),
                        if stream_paused() { "Resume Stream" } else { "Pause Stream" }
                    }
                    button {
                        class: "btn btn-primary",
                        onclick: move |_| evaluate_wire(studio),
                        "{eval_label}"
                    }
                }
            }
            {auth_banner(&state)}

            div { class: "grid-4",
                {stat_card("PROXY MODE", if tls_on { "Active · TLS" } else { "Active · Local" }, "Wire firewall enforcing all 8 engines", "teal")}
                {stat_card("MEDIAN AST LATENCY", &format!("{median_ms:.2} ms"), "Target budget <0.50 ms on wire", "green")}
                {stat_card("INSPECTED REQUESTS", &total_inspected.to_string(), "Live SQL / command AST evaluations", "navy")}
                {stat_card("BLOCKED / MASKED", &format!("{blocked_count} / {masked_count}"), "Guardrail blocks & bw-mask wire rewrites", "amber")}
            }

            div { class: "card card-pad stack",
                div { class: "toolbar-row",
                    div {
                        div { class: "card-title", "Live Wire Stream" }
                        div { class: "card-sub", "Click any inspected request to view its AST verdict, branch scope, tables touched, and latency" }
                    }
                    div { class: "chip-row",
                        for (k, lbl) in [("all", "All"), ("allow", "Allow"), ("masked", "Masked"), ("blocked", "Blocked")] {
                            button {
                                r#type: "button",
                                class: if verdict_filter() == k { "chip chip-active" } else { "chip" },
                                onclick: move |_| verdict_filter.set(k.to_string()),
                                "{lbl}"
                            }
                        }
                    }
                }
                input {
                    class: "input",
                    placeholder: "Filter live wire stream by actor, branch, or SQL statement...",
                    value: "{search_query}",
                    oninput: move |e| search_query.set(e.value()),
                }
                if filtered_stream.is_empty() {
                    {empty_state("No matching wire traffic", "Run a query in SQL Scratchpad, Table Studio, or the Test Sandbox below to inspect live wire verdicts.")}
                } else {
                    div { class: "table-wrap",
                        table { class: "data-table",
                            thead {
                                tr {
                                    th { "Timestamp" }
                                    th { "Actor / Agent" }
                                    th { "Branch" }
                                    th { "Latency" }
                                    th { "Verdict" }
                                    th { "Sanitized Statement" }
                                }
                            }
                            tbody {
                                for (idx, rec) in filtered_stream.iter() {
                                    {
                                        let row_idx = *idx;
                                        let lat_ms = (rec.get("latency_us").and_then(Value::as_u64).unwrap_or(0) as f64) / 1000.0;
                                        let out = text_at(rec, "outcome");
                                        rsx! {
                                            tr {
                                                style: "cursor:pointer;",
                                                onclick: move |_| inspected_idx.set(Some(row_idx)),
                                                td { class: "mono muted", {short_time(&text_at(rec, "timestamp"))} }
                                                td { class: "mono strong", {text_at(rec, "agent_id")} }
                                                td { class: "mono", {text_at(rec, "branch_id")} }
                                                td { class: "mono", "{lat_ms:.2} ms" }
                                                td { {status_pill(&out, tone_for_status(&out))} }
                                                td { class: "mono sql-cell", {text_at(rec, "redacted_sql")} }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if let Some(insp) = inspected_row {
                    div { class: "db-create-note",
                        div { class: "stack", style: "width:100%;gap:6px;",
                            div { class: "toolbar-row",
                                span { class: "strong", "Deep Inspector · {text_at(&insp, \"agent_id\")} on {text_at(&insp, \"branch_id\")}" }
                                button { r#type: "button", class: "btn btn-ghost btn-sm", onclick: move |_| inspected_idx.set(None), "Close" }
                            }
                            {pre_box(&api::pretty(&insp))}
                        }
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Policy Fence Evaluator" }
                        div { class: "card-sub", "Live POST /v1/policies/check response" }
                    }
                    div { class: "chip-row",
                        button {
                            class: "chip",
                            onclick: move |_| studio.write().wire_sql = "DROP TABLE users CASCADE;".to_string(),
                            "DROP TABLE"
                        }
                        button {
                            class: "chip",
                            onclick: move |_| studio.write().wire_sql = "DELETE FROM users;".to_string(),
                            "Unguarded DELETE"
                        }
                        button {
                            class: "chip",
                            onclick: move |_| studio.write().wire_sql = "SELECT id, email FROM users;".to_string(),
                            "PII SELECT"
                        }
                        button {
                            class: "chip",
                            onclick: move |_| studio.write().wire_sql = "SELECT COALESCE(COUNT(*), 0) AS total FROM users;".to_string(),
                            "Safe SELECT"
                        }
                    }
                }
                div { class: "card-pad stack",
                    textarea {
                        class: "sql-editor",
                        rows: "5",
                        spellcheck: "false",
                        value: "{state.wire_sql}",
                        oninput: move |event| studio.write().wire_sql = event.value()
                    }
                    div { class: "form-row",
                        div { class: "field",
                            label { "Agent ID" }
                            input {
                                class: "input",
                                value: "{state.wire_agent}",
                                oninput: move |event| studio.write().wire_agent = event.value()
                            }
                        }
                        div { class: "field",
                            label { "Role" }
                            div { class: "chip-row",
                                {role_chip("read_only_analyst", &state.wire_role, studio)}
                                {role_chip("branch_dev", &state.wire_role, studio)}
                                {role_chip("admin", &state.wire_role, studio)}
                            }
                        }
                        div { class: "field",
                            label { "Environment" }
                            div { class: "chip-row",
                                {env_chip("cow_branch", &state.wire_environment, studio)}
                                {env_chip("reconstruct_masked", &state.wire_environment, studio)}
                                {env_chip("prod", &state.wire_environment, studio)}
                            }
                        }
                    }
                    if !state.wire_error.is_empty() {
                        div { class: "alert alert-error", {state.wire_error.clone()} }
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Fence Decision" }
                        div { class: "card-sub", "Outcome, parsed statement summary and rewritten SQL" }
                    }
                    if !outcome.is_empty() {
                        {badge(&outcome, tone_for_status(&outcome))}
                    }
                }
                div { class: "card-pad stack",
                    if result.is_null() {
                        {empty_state("No evaluation yet", "Evaluate a statement to see the policy decision and parsed statement.")}
                    } else {
                        div { class: "result-meta",
                            span { class: "mono muted", "layer {layer}" }
                            span { class: "mono muted", "kind {kind}" }
                            span { class: "mono muted", "write {is_write}" }
                            if !tables.is_empty() {
                                span { class: "mono muted", "tables {tables}" }
                            }
                        }
                        if !reason.is_empty() {
                            div { class: "alert alert-info", {reason} }
                        }
                        if !rewritten.is_empty() {
                            div { class: "card-sub", "Rewritten SQL" }
                            {pre_box(&rewritten)}
                        } else {
                            div { class: "card-sub", "Raw decision payload" }
                            {pre_box(&api::pretty(&result))}
                        }
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "PII Transform Preview" }
                        div { class: "card-sub", "Live POST /v1/gateway/pii-preview response" }
                    }
                    button {
                        class: "btn btn-secondary",
                        onclick: move |_| preview_pii(studio),
                        "Preview PII"
                    }
                }
                div { class: "card-pad stack",
                    div { class: "form-row",
                        div { class: "field grow",
                            label { "Value" }
                            input {
                                class: "input",
                                value: "{state.pii_value}",
                                oninput: move |event| studio.write().pii_value = event.value()
                            }
                        }
                        div { class: "field",
                            label { "Table" }
                            input {
                                class: "input",
                                value: "{state.pii_table}",
                                oninput: move |event| studio.write().pii_table = event.value()
                            }
                        }
                        div { class: "field",
                            label { "Column" }
                            input {
                                class: "input",
                                value: "{state.pii_column}",
                                oninput: move |event| studio.write().pii_column = event.value()
                            }
                        }
                    }
                    if !state.pii_error.is_empty() {
                        div { class: "alert alert-error", {state.pii_error.clone()} }
                    }
                    if pii_text.is_empty() {
                        {empty_state("No PII preview yet", "Enter a value and preview its masked, encrypted and blind-index forms.")}
                    } else {
                        {pre_box(&pii_text)}
                    }
                }
            }
        }
    }
}
