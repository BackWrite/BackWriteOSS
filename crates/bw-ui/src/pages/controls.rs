// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{navigate, spawn_refresh, StudioState};
use crate::ui::{
    auth_banner, icon_markup, page_title, pre_box, stat_card, status_pill, text_at, StyledSelect,
};
use crate::Page;
use dioxus::prelude::*;
use serde_json::{json, Value};

fn default_ruleset(
    name: &str,
    preset: &str,
    environment: &str,
    require_where: bool,
    max_rows: u64,
) -> Value {
    let actions = match preset {
        "restrictive" => vec!["select"],
        "permissive" => vec![
            "select",
            "insert",
            "update",
            "delete",
            "upsert",
            "create",
            "alter_add_col",
            "alter_drop_col",
            "drop",
            "truncate",
            "index_create",
            "index_drop",
        ],
        _ => vec![
            "select",
            "insert",
            "update",
            "delete",
            "upsert",
            "create",
            "alter_add_col",
            "index_create",
        ],
    };
    json!({
        "name": name,
        "allowed_environments": [environment],
        "allowed_db_actions": ["db_connect", "schema_usage", "schema_create"],
        "allowed_table_actions": actions,
        "approval_required_actions": [],
        "column_policies": {
            "email": "BLIND_INDEX_ONLY",
            "phone": "MASK_READ",
            "ssn": "CIPHERTEXT_ONLY",
            "password_hash": "DENY_HIDDEN"
        },
        "row_scope": "all",
        "max_rows": max_rows,
        "require_where": require_where,
        "block_seq_scan": preset != "permissive",
        "allow_bulk_export": preset == "permissive",
        "dry_run_writes": preset == "restrictive",
        "explain_only": false,
        "allow_cdc_read": true,
        "allow_cdc_write": preset == "permissive",
        "allow_vector_search": true
    })
}

pub fn page(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let state = studio.read().clone();
    let roles = state
        .policies
        .get("roles")
        .and_then(Value::as_object)
        .map(|map| map.len())
        .unwrap_or(0);
    let agents = state
        .policies
        .get("agents")
        .and_then(Value::as_object)
        .map(|map| map.len())
        .unwrap_or(0);
    let existing_agents: Vec<String> = state
        .policies
        .get("agents")
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default();
    let gateway_queries = state
        .gateway_status
        .get("metrics")
        .and_then(|metrics| metrics.get("gateway_queries_total"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let active_proxies = state
        .gateway_status
        .get("active_proxies")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);
    let tls_enabled = state
        .gateway_status
        .get("tls_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let listen_addr = text_at(&state.gateway_status, "listen_addr");
    let key_version = state
        .gateway_status
        .get("active_key_version")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let refresh_label = if state.loading {
        "Refreshing..."
    } else {
        "Refresh"
    };

    let reset_agent = existing_agents
        .first()
        .cloned()
        .unwrap_or_else(|| "local-user".to_string());
    let mut editor_agent = use_signal(|| reset_agent.clone());
    let mut editor_preset = use_signal(|| "balanced".to_string());
    let mut editor_environment = use_signal(|| "cow_branch".to_string());
    let mut editor_require_where = use_signal(|| true);
    let mut editor_max_rows = use_signal(|| "1000".to_string());
    let mut editor_busy = use_signal(|| false);
    let mut editor_message = use_signal(String::new);
    let mut editor_error = use_signal(String::new);

    let preset_options = vec![
        (
            "restrictive".to_string(),
            "Restrictive · SELECT only, writes dry-run".to_string(),
        ),
        (
            "balanced".to_string(),
            "Balanced · SELECT/INSERT/UPDATE/DELETE + schema create".to_string(),
        ),
        (
            "permissive".to_string(),
            "Permissive · all SQL actions including DROP/TRUNCATE".to_string(),
        ),
    ];
    let environment_options = vec![
        (
            "cow_branch".to_string(),
            "Cow branch only (env:cow_branch)".to_string(),
        ),
        (
            "reconstruct_masked".to_string(),
            "Masked reconstruction (env:reconstruct_masked)".to_string(),
        ),
        (
            "prod".to_string(),
            "Production (env:prod) · unrestricted target".to_string(),
        ),
    ];

    let save_policy = move |_| {
        if editor_busy() {
            return;
        }
        let agent_id = editor_agent().trim().to_string();
        if agent_id.is_empty() {
            editor_error.set("Enter an agent id before saving.".to_string());
            return;
        }
        let max_rows = match editor_max_rows().trim().parse::<u64>() {
            Ok(value) if value > 0 => value,
            _ => {
                editor_error.set("Max rows must be a whole number of at least 1.".to_string());
                return;
            }
        };
        let preset = editor_preset();
        let environment = editor_environment();
        let require_where = editor_require_where();
        let base_role = if preset == "restrictive" {
            "read_only_analyst"
        } else {
            "branch_dev"
        };
        let roles_map = studio
            .peek()
            .policies
            .get("roles")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        let mut rules = roles_map
            .get(base_role)
            .or_else(|| roles_map.get("branch_dev"))
            .cloned()
            .unwrap_or_else(|| {
                default_ruleset(
                    &format!("ui-{preset}"),
                    &preset,
                    &environment,
                    require_where,
                    max_rows,
                )
            });
        let actions = match preset.as_str() {
            "restrictive" => vec!["select"],
            "permissive" => vec![
                "select",
                "insert",
                "update",
                "delete",
                "upsert",
                "create",
                "alter_add_col",
                "alter_drop_col",
                "drop",
                "truncate",
                "index_create",
                "index_drop",
            ],
            _ => vec![
                "select",
                "insert",
                "update",
                "delete",
                "upsert",
                "create",
                "alter_add_col",
                "index_create",
            ],
        };
        rules["name"] = json!(format!("ui-{preset}"));
        rules["allowed_environments"] = json!([environment]);
        rules["allowed_table_actions"] = json!(actions);
        rules["approval_required_actions"] = json!([]);
        rules["require_where"] = json!(require_where);
        rules["max_rows"] = json!(max_rows);
        rules["dry_run_writes"] = json!(preset == "restrictive");
        rules["explain_only"] = json!(false);
        if preset == "permissive" {
            rules["block_seq_scan"] = json!(false);
        }
        if preset == "restrictive" {
            rules["allow_bulk_export"] = json!(false);
        }
        editor_busy.set(true);
        editor_error.set(String::new());
        editor_message.set(String::new());
        spawn(async move {
            let response = api::put_json(
                &format!("/v1/policies/{}", api::encode_segment(&agent_id)),
                "",
                &rules,
            )
            .await;
            editor_busy.set(false);
            if response.ok {
                editor_message.set(format!(
                    "Saved policy override for '{agent_id}'. It is active now and stored in state/policies.json."
                ));
                spawn_refresh(studio);
            } else {
                editor_error.set(api::error_message(&response));
            }
        });
    };

    let mut remove_override = move |agent_id: String| {
        if editor_busy() {
            return;
        }
        editor_busy.set(true);
        editor_error.set(String::new());
        editor_message.set(String::new());
        spawn(async move {
            let response = api::delete_json(
                &format!("/v1/policies/{}", api::encode_segment(&agent_id)),
                "",
            )
            .await;
            editor_busy.set(false);
            if response.ok {
                editor_message.set(format!(
                    "Removed the override for '{agent_id}'. The role default applies again."
                ));
                spawn_refresh(studio);
            } else {
                editor_error.set(api::error_message(&response));
            }
        });
    };

    rsx! {
        div { class: "page",
            div { class: "page-head",
                {page_title(
                    "Policy & Controls",
                    "Edit persistent agent overrides, gateway status and daemon runtime controls"
                )}
                div { class: "page-actions",
                    button {
                        class: "btn btn-secondary",
                        onclick: move |_| spawn_refresh(studio),
                        {icon_markup("refresh")}
                        span { "{refresh_label}" }
                    }
                    button {
                        class: "btn btn-primary",
                        onclick: move |_| navigate(active, Page::Wire),
                        {icon_markup("shield-tick")}
                        span { "Evaluate SQL" }
                    }
                }
            }
            {auth_banner(&state)}

            div { class: "grid-4",
                {stat_card("Policy Roles", &format!("{roles}"), "Role rule sets in the live policy document", "teal")}
                {stat_card("Agent Overrides", &format!("{agents}"), "Persisted per-agent policy entries", "navy")}
                {stat_card("Gateway Queries", &format!("{gateway_queries}"), &format!("{active_proxies} active proxy(ies)"), "amber")}
                {stat_card("Gateway TLS", if tls_enabled { "Enabled" } else { "Disabled" }, &format!("listen {listen_addr} · key v{key_version}"), "green")}
            }

            div { class: "card card-pad stack",
                div { class: "toolbar-row",
                    div {
                        div { class: "card-title", "One-Click Guardrail Presets & Emergency Controls" }
                        div { class: "card-sub", "Baseline rules enforced by Wire & AST Fence, Migrations, and Agents & MCP" }
                    }
                    div { class: "page-actions",
                        button {
                            r#type: "button",
                            class: "btn btn-secondary btn-sm",
                            onclick: move |_| navigate(active, Page::Agents),
                            "Manage Agent Checklists & Kill Switch"
                        }
                    }
                }
                div { class: "agent-engines-row",
                    {status_pill("Protect Primary (Read-Only)", "green")}
                    {status_pill("Block Destructive DDL (DROP / TRUNCATE)", "green")}
                    {status_pill("Require WHERE on UPDATE / DELETE", "green")}
                    {status_pill("Auto-Cap Unbounded Reads (LIMIT)", "teal")}
                    {status_pill("bw-mask PII Interception Active", "teal")}
                    {status_pill("Valkey Safe Mode (Block FLUSHALL)", "amber")}
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Configure SQL Controls" }
                        div { class: "card-sub", "PUT /v1/policies/<agent_id> · saved to state/policies.json and applied immediately" }
                    }
                    {status_pill("PERSISTENT", "teal")}
                }
                div { class: "card-pad",
                    div { class: "two-grid",
                        div { class: "field",
                            label { "Agent id" }
                            input {
                                class: "input mono",
                                r#type: "text",
                                placeholder: "claude-code",
                                value: "{editor_agent}",
                                oninput: move |event| editor_agent.set(event.value()),
                            }
                            div { class: "field-hint", "Queries from this agent use the override below. Example: claude-code, codex, cursor, mcp-client." }
                        }
                        div { class: "field",
                            label { "Control preset" }
                            StyledSelect {
                                label: "".to_string(),
                                value: editor_preset(),
                                options: preset_options.clone(),
                                on_change: move |value: String| editor_preset.set(value),
                                searchable: false,
                                leading_icon: "shield-check".to_string(),
                                compact: false,
                            }
                            div { class: "field-hint",
                                match editor_preset().as_str() {
                                    "restrictive" => "Only SELECT runs. INSERT, UPDATE, DELETE and DDL are not allowed; writes run as dry-run when permitted. Use this to lock an agent down.",
                                    "permissive" => "All SQL actions run, including DROP, TRUNCATE and ALTER DROP COLUMN. Use only on disposable branches.",
                                    _ => "Read and write rows, create tables and columns, and create indexes. DROP and TRUNCATE are blocked. This is the default working mode.",
                                }
                            }
                        }
                    }
                    div { class: "two-grid",
                        div { class: "field",
                            label { "Target environment" }
                            StyledSelect {
                                label: "".to_string(),
                                value: editor_environment(),
                                options: environment_options.clone(),
                                on_change: move |value: String| editor_environment.set(value),
                                searchable: false,
                                leading_icon: "tree".to_string(),
                                compact: false,
                            }
                            div { class: "field-hint", "The gateway rejects queries whose environment is not listed in the policy." }
                        }
                        div { class: "field",
                            label { "Max rows per query" }
                            input {
                                class: "input",
                                r#type: "number",
                                min: "1",
                                value: "{editor_max_rows}",
                                oninput: move |event| editor_max_rows.set(event.value()),
                            }
                            div { class: "field-hint", "Queries return at most this many rows." }
                        }
                    }
                    div { class: "field",
                        label { "Where guard" }
                        button {
                            r#type: "button",
                            class: if editor_require_where() { "db-toggle db-toggle-on" } else { "db-toggle" },
                            onclick: move |_| editor_require_where.set(!editor_require_where()),
                            span { class: "db-toggle-dot" }
                            span { if editor_require_where() { "Require WHERE on UPDATE and DELETE" } else { "Allow UPDATE and DELETE without WHERE" } }
                        }
                        div { class: "field-hint", "Leave this on unless you deliberately want unfiltered mutations allowed. Unfiltered DELETE still needs this off." }
                    }
                    if !editor_error().is_empty() {
                        div { class: "db-create-error",
                            {icon_markup("circle-warning")}
                            span { "{editor_error}" }
                        }
                    }
                    if !editor_message().is_empty() {
                        div { class: "db-create-note",
                            {icon_markup("info")}
                            span { "{editor_message}" }
                        }
                    }
                    div { class: "page-actions",
                        button {
                            class: "btn btn-primary",
                            disabled: editor_busy(),
                            onclick: save_policy,
                            if editor_busy() { "Saving..." } else { "Save policy override" }
                        }
                        button {
                            class: "btn btn-secondary",
                            disabled: editor_busy(),
                            onclick: move |_| {
                                editor_agent.set(reset_agent.clone());
                                editor_preset.set("balanced".to_string());
                                editor_environment.set("cow_branch".to_string());
                                editor_require_where.set(true);
                                editor_max_rows.set("1000".to_string());
                                editor_error.set(String::new());
                                editor_message.set("Reset the form to the balanced cow-branch defaults. Press Save to apply.".to_string());
                            },
                            "Reset form"
                        }
                    }
                }
            }

            if !existing_agents.is_empty() {
                div { class: "card card-pad",
                    div { class: "card-title", "Saved agent overrides" }
                    div { class: "table-wrap",
                        table { class: "data-table",
                            thead {
                                tr {
                                    th { "Agent id" }
                                    th { "Name" }
                                    th { "Actions" }
                                    th { "Environment" }
                                    th { "Require WHERE" }
                                    th { "Max rows" }
                                    th { "Manage" }
                                }
                            }
                            tbody {
                                for agent_id in existing_agents.iter() {
                                    {
                                        let rules = state.policies.get("agents").and_then(|agents| agents.get(agent_id)).cloned().unwrap_or(Value::Null);
                                        let actions = rules.get("allowed_table_actions").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "—".to_string());
                                        let envs = rules.get("allowed_environments").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_else(|| "—".to_string());
                                        let require_where = rules.get("require_where").and_then(Value::as_bool).unwrap_or(false);
                                        let max_rows = rules.get("max_rows").and_then(Value::as_u64).unwrap_or(0);
                                        let agent_for_remove = agent_id.clone();
                                        let agent_for_edit = agent_id.clone();
                                        rsx! {
                                            tr {
                                                td { class: "mono strong", "{agent_id}" }
                                                td { class: "mono", {text_at(&rules, "name")} }
                                                td { class: "mono muted", "{actions}" }
                                                td { class: "mono muted", "{envs}" }
                                                td { class: "mono", if require_where { "yes" } else { "no" } }
                                                td { class: "mono", "{max_rows}" }
                                                td {
                                                    div { class: "chip-row",
                                                        button {
                                                            class: "btn btn-secondary btn-sm",
                                                            onclick: move |_| {
                                                                editor_agent.set(agent_for_edit.clone());
                                                                editor_message.set(String::new());
                                                                editor_error.set(String::new());
                                                            },
                                                            "Edit"
                                                        }
                                                        button {
                                                            class: "btn btn-secondary btn-sm",
                                                            disabled: editor_busy(),
                                                            onclick: move |_| remove_override(agent_for_remove.clone()),
                                                            "Remove"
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

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Live Policy Document" }
                            div { class: "card-sub", "GET /v1/policies" }
                        }
                        {status_pill("LIVE", "green")}
                    }
                    div { class: "card-pad", {pre_box(&api::pretty(&state.policies))} }
                }
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Gateway Status" }
                            div { class: "card-sub", "GET /v1/gateway/status" }
                        }
                    }
                    div { class: "card-pad", {pre_box(&api::pretty(&state.gateway_status))} }
                }
            }

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Daemon Metrics" }
                            div { class: "card-sub", "GET /v1/metrics" }
                        }
                    }
                    div { class: "card-pad", {pre_box(&api::pretty(&state.metrics))} }
                }
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Harness Controls" }
                            div { class: "card-sub", "GET /v1/harnesses/status" }
                        }
                    }
                    div { class: "card-pad", {pre_box(&api::pretty(&state.harness_status))} }
                }
            }
        }
    }
}
