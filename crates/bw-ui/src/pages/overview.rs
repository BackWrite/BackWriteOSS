// SPDX-License-Identifier: Apache-2.0

use crate::state::{navigate, spawn_load_schema, spawn_refresh, StudioState};
use crate::ui::{
    auth_banner, empty_state, format_bytes, icon_markup, num_at, page_title, pre_box, short_time,
    stat_card, status_pill, text_at, tone_for_status, StyledSelect,
};
use crate::{api, Page};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn nested_num(value: &Value, outer: &str, key: &str) -> u64 {
    value.get(outer).map(|item| num_at(item, key)).unwrap_or(0)
}

fn metric_row(label: &str, value: &str, hint: &str) -> Element {
    rsx! {
        div { class: "metric-row",
            div { class: "metric-row-main",
                div { class: "metric-row-label", "{label}" }
                div { class: "metric-row-hint", "{hint}" }
            }
            div { class: "metric-row-value mono", "{value}" }
        }
    }
}

fn meter_row(label: &str, count: u64, total: u64, detail: &str, tone: &str) -> Element {
    let pct = if total > 0 {
        ((count as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let width = format!("{pct:.1}%");
    let fill_class = format!("meter-fill meter-fill-{tone}");
    rsx! {
        div { class: "meter-row",
            div { class: "meter-head",
                span { class: "mono strong", "{label}" }
                span { class: "mono muted", "{detail}" }
            }
            div { class: "meter-track",
                div { class: "{fill_class}", style: "width: {width};" }
            }
        }
    }
}

fn instance_row(instance: &Value) -> Element {
    let mode = text_at(instance, "mode");
    let running = instance
        .get("running")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let port = num_at(instance, "port");
    let port_text = if port == 0 {
        "embedded".to_string()
    } else {
        port.to_string()
    };
    let state_label = if running { "RUNNING" } else { "STOPPED" };
    rsx! {
        tr {
            td { class: "mono strong", {text_at(instance, "name")} }
            td { {text_at(instance, "engine")} }
            td { class: "mono", {format!("{} ({})", text_at(instance, "version"), mode)} }
            td { class: "mono", "{port_text}" }
            td { {status_pill(state_label, tone_for_status(state_label))} }
            td { class: "mono uri-cell", {text_at(instance, "connection_uri")} }
        }
    }
}

fn branch_row(branch: &Value, studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let name = text_at(branch, "name");
    let sql_name = name.clone();
    let studio_name = name.clone();
    let state_label = text_at(branch, "state");
    let port = num_at(branch, "port");
    let port_text = if port == 0 {
        "embedded".to_string()
    } else {
        port.to_string()
    };
    let parent = branch
        .get("parent_branch")
        .and_then(Value::as_str)
        .unwrap_or("root")
        .to_string();
    rsx! {
        tr {
            td { class: "mono strong", "{name}" }
            td { {text_at(branch, "engine")} }
            td { class: "mono", "{port_text}" }
            td { class: "mono", "{parent}" }
            td { {status_pill(&state_label, tone_for_status(&state_label))} }
            td { class: "mono muted", {short_time(&text_at(branch, "created_at"))} }
            td { class: "row-actions",
                button {
                    class: "btn-link",
                    onclick: move |_| {
                        spawn_load_schema(studio, sql_name.clone());
                        navigate(active, Page::Sql);
                    },
                    {icon_markup("terminal")}
                    span { "SQL" }
                }
                button {
                    class: "btn-link",
                    onclick: move |_| {
                        spawn_load_schema(studio, studio_name.clone());
                        navigate(active, Page::TableStudio);
                    },
                    {icon_markup("database")}
                    span { "Studio" }
                }
            }
        }
    }
}

fn audit_row(record: &Value) -> Element {
    let outcome = text_at(record, "outcome");
    rsx! {
        tr {
            td { class: "mono muted", {short_time(&text_at(record, "timestamp"))} }
            td { class: "mono strong", {text_at(record, "agent_id")} }
            td { class: "mono", {text_at(record, "branch_id")} }
            td { {status_pill(&outcome, tone_for_status(&outcome))} }
            td { class: "mono sql-cell", {text_at(record, "redacted_sql")} }
            td { class: "mono", {format!("{} µs", record.get("latency_us").and_then(Value::as_u64).unwrap_or(0))} }
        }
    }
}

pub fn page(mut studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let state = studio.read().clone();
    let all_branches = state.branches.clone();
    let all_instances = state.instances.clone();
    let refresh_label = if state.loading {
        "Refreshing..."
    } else {
        "Refresh"
    };

    let mut branch_names: BTreeSet<String> = BTreeSet::new();
    let mut branch_state_names: BTreeSet<String> = BTreeSet::new();
    let mut engine_names: BTreeSet<String> = BTreeSet::new();
    for branch in all_branches.iter() {
        let name = text_at(branch, "name");
        if name != "—" {
            branch_names.insert(name);
        }
        let state_label = text_at(branch, "state");
        if state_label != "—" {
            branch_state_names.insert(state_label);
        }
        let engine = text_at(branch, "engine");
        if engine != "—" {
            engine_names.insert(engine);
        }
    }
    for instance in all_instances.iter() {
        let engine = text_at(instance, "engine");
        if engine != "—" {
            engine_names.insert(engine);
        }
    }
    let mut branch_filter_options = vec![("all".to_string(), "All branches".to_string())];
    for name in branch_names.iter() {
        branch_filter_options.push((name.clone(), name.clone()));
    }
    let mut state_filter_options = vec![("all".to_string(), "All states".to_string())];
    for name in branch_state_names.iter() {
        state_filter_options.push((name.clone(), name.clone()));
    }
    let mut engine_filter_options = vec![("all".to_string(), "All engines".to_string())];
    for name in engine_names.iter() {
        engine_filter_options.push((name.clone(), name.clone()));
    }
    let branch_needle = state.overview_branch_search.trim().to_lowercase();
    let branches: Vec<Value> = all_branches
        .iter()
        .filter(|branch| {
            let name = text_at(branch, "name");
            let branch_state = text_at(branch, "state");
            let engine = text_at(branch, "engine");
            let parent = branch
                .get("parent_branch")
                .and_then(Value::as_str)
                .unwrap_or("root")
                .to_string();
            let branch_ok =
                state.overview_branch_filter == "all" || state.overview_branch_filter == name;
            let state_ok =
                state.overview_state_filter == "all" || state.overview_state_filter == branch_state;
            let engine_ok =
                state.overview_engine_filter == "all" || state.overview_engine_filter == engine;
            let search_ok = branch_needle.is_empty()
                || format!("{name} {engine} {branch_state} {parent}")
                    .to_lowercase()
                    .contains(&branch_needle);
            branch_ok && state_ok && engine_ok && search_ok
        })
        .cloned()
        .collect();
    let instances: Vec<Value> = all_instances
        .iter()
        .filter(|instance| {
            state.overview_engine_filter == "all"
                || text_at(instance, "engine") == state.overview_engine_filter
        })
        .cloned()
        .collect();
    let filters_active = state.overview_branch_filter != "all"
        || state.overview_state_filter != "all"
        || state.overview_engine_filter != "all"
        || !branch_needle.is_empty();
    let filter_summary = format!(
        "Showing {} of {} branch(es) · {} of {} engine instance(s)",
        branches.len(),
        all_branches.len(),
        instances.len(),
        all_instances.len()
    );
    let daemon_value = if state.health_ok { "Online" } else { "Offline" };
    let daemon_hint = if state.health_ok {
        format!(
            "{} v{} · instance {} · session {}",
            if state.auth_enabled {
                "Accounts on"
            } else {
                "Accounts off"
            },
            state.version,
            state.instance,
            if state.authenticated {
                "signed in"
            } else {
                "signed out"
            }
        )
    } else {
        "Check daemon logs and local port".to_string()
    };

    let running_instances = instances
        .iter()
        .filter(|instance| {
            instance
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .count();
    let stopped_instances = instances.len().saturating_sub(running_instances);
    let instance_value = format!("{}", instances.len());
    let instance_hint = format!(
        "{running_instances} running · {stopped_instances} stopped · {} catalog release(s)",
        state.catalog.len()
    );

    let branch_value = format!("{}", branches.len());
    let branch_created = num_at(&state.metrics, "branches_created");
    let branch_deleted = num_at(&state.metrics, "branches_deleted");
    let branch_hint = if filters_active {
        format!(
            "showing {} · created {branch_created} · {} lock(s)",
            branches.len(),
            state.locks.len()
        )
    } else {
        format!(
            "created {branch_created} · deleted {branch_deleted} · {} lock(s)",
            state.locks.len()
        )
    };

    let gateway_queries = nested_num(&state.gateway_status, "metrics", "gateway_queries_total");
    let gateway_masked = nested_num(&state.gateway_status, "metrics", "gateway_pii_masked_total");
    let gateway_denied = nested_num(&state.gateway_status, "metrics", "gateway_denied_total");
    let gateway_latency_sum =
        nested_num(&state.gateway_status, "metrics", "gateway_latency_us_sum");
    let gateway_approvals = nested_num(
        &state.gateway_status,
        "metrics",
        "gateway_approvals_required_total",
    );
    let average_latency = if gateway_queries > 0 {
        gateway_latency_sum / gateway_queries
    } else {
        0
    };
    let gateway_value = format!("{gateway_queries}");
    let gateway_hint = format!(
        "denied {gateway_denied} · pii masked {gateway_masked} · approvals {gateway_approvals}"
    );
    let latency_value = format!("{average_latency} µs");
    let latency_hint = format!(
        "sum {gateway_latency_sum} µs · {} gateway rule(s)",
        state
            .policies
            .get("roles")
            .and_then(Value::as_object)
            .map(|map| map.len())
            .unwrap_or(0)
    );

    let policy_denials = num_at(&state.metrics, "policy_denials");
    let lock_contention = num_at(&state.metrics, "lock_contentions");
    let policy_value = format!("{policy_denials}");
    let policy_hint = format!(
        "{lock_contention} lock contention(s) · {} active lock(s)",
        state.locks.len()
    );

    let disk_bytes = num_at(&state.metrics, "available_disk_bytes");
    let disk_value = format_bytes(disk_bytes);
    let import_bytes = num_at(&state.metrics, "import_bytes_total");
    let imports_completed = num_at(&state.metrics, "imports_completed");
    let disk_hint = format!(
        "imports {imports_completed} · {} imported",
        format_bytes(import_bytes)
    );

    let cdc_count = state.cdc_events.len();
    let cdc_value = format!("{cdc_count}");
    let cdc_hint = format!(
        "{} multiplayer event(s) · {} agent lock(s)",
        state.mp_events.len(),
        state.locks.len()
    );

    let schema_tables = state.schema.len();
    let schema_columns: usize = state
        .schema
        .iter()
        .map(|table| {
            table
                .get("columns")
                .and_then(Value::as_array)
                .map(|columns| columns.len())
                .unwrap_or(0)
        })
        .sum();
    let schema_value = format!("{schema_tables}");
    let schema_hint = format!(
        "{schema_columns} column(s) · branch {}",
        if state.selected_branch.is_empty() {
            "main"
        } else {
            &state.selected_branch
        }
    );

    let harness_mail = num_at(&state.harness_status, "mail_count");
    let harness_webhook = num_at(&state.harness_status, "webhook_count");
    let harness_sms = num_at(&state.harness_status, "sms_count");
    let harness_cassettes = num_at(&state.harness_status, "cassette_count");
    let harness_total = harness_mail + harness_webhook + harness_sms + harness_cassettes;
    let harness_value = format!("{harness_total}");
    let harness_hint = format!(
        "mail {harness_mail} · webhook {harness_webhook} · sms {harness_sms} · cassettes {harness_cassettes}"
    );

    let reconstructs_started = num_at(&state.metrics, "reconstructs_started");
    let reconstructs_cancelled = num_at(&state.metrics, "reconstructs_cancelled");

    let listen_addr = text_at(&state.gateway_status, "listen_addr");
    let tls_enabled = state
        .gateway_status
        .get("tls_enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let key_version = num_at(&state.gateway_status, "active_key_version");
    let active_proxies = state
        .gateway_status
        .get("active_proxies")
        .and_then(Value::as_array)
        .map(|items| items.len())
        .unwrap_or(0);

    let mut branch_states: BTreeMap<String, u64> = BTreeMap::new();
    for branch in branches.iter() {
        let label = text_at(branch, "state");
        *branch_states.entry(label).or_insert(0) += 1;
    }
    let branch_total = branches.len() as u64;

    let recent_audit: Vec<Value> = state
        .gateway_audit
        .iter()
        .rev()
        .filter(|record| {
            state.overview_branch_filter == "all"
                || record.get("branch_id").and_then(Value::as_str)
                    == Some(state.overview_branch_filter.as_str())
        })
        .take(8)
        .cloned()
        .collect();

    let mp_events_text = if state.mp_events.is_empty() {
        "No multiplayer events yet.".to_string()
    } else {
        api::pretty(&Value::Array(state.mp_events.clone()))
    };
    let locks_text = if state.locks.is_empty() {
        "No active branch locks.".to_string()
    } else {
        api::pretty(&Value::Array(state.locks.clone()))
    };
    let harness_count = format!(
        "Mail:{harness_mail} · Webhook:{harness_webhook} · SMS:{harness_sms} · Cassettes:{harness_cassettes}"
    );
    let gateway_status_pill = if tls_enabled { "TLS ON" } else { "TLS OFF" };
    let daemon_rss = num_at(&state.metrics, "daemon_rss_bytes");
    let host_ram_total = num_at(&state.metrics, "host_ram_total_bytes");
    let host_ram_used = num_at(&state.metrics, "host_ram_used_bytes");
    let cpu_cores = num_at(&state.metrics, "cpu_cores").max(1);
    let cpu_load_1m = state
        .metrics
        .get("cpu_load_1m")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let bw_storage = num_at(&state.metrics, "backwrite_storage_bytes");
    let free_disk_bytes = num_at(&state.metrics, "available_disk_bytes");
    let host_ram_pct = if host_ram_total > 0 {
        ((host_ram_used as f64 / host_ram_total as f64) * 100.0).round() as u64
    } else {
        0
    };
    let daemon_ram_label = format_bytes(daemon_rss);
    let host_ram_label = format!(
        "{} / {}",
        format_bytes(host_ram_used),
        format_bytes(host_ram_total)
    );
    let cpu_label = format!("{cpu_load_1m:.2} load");
    let cpu_hint = format!("{cpu_cores} logical CPU core(s) · 1m average");
    let bw_storage_label = format_bytes(bw_storage);
    let free_disk_hint = format!("{} free on volume", format_bytes(free_disk_bytes));

    rsx! {
        div { class: "page",
            div { class: "page-head",
                {page_title(
                    "System Overview",
                    "Live developer telemetry for the daemon, engines, branches, gateway fence and harnesses"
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
                        onclick: move |_| navigate(active, Page::Branches),
                        {icon_markup("plus")}
                        span { "New CoW Branch" }
                    }
                }
            }
            {auth_banner(&state)}

            div { class: "card card-pad stack",
                div { class: "toolbar-row",
                    div {
                        div { class: "card-title", "PC & App Resource Footprint" }
                        div { class: "card-sub", "Live local daemon memory, host RAM, CPU load, and ~/.backwrite storage consumption" }
                    }
                    {status_pill(&format!("Host RAM {host_ram_pct}%"), if host_ram_pct > 85 { "amber" } else { "green" })}
                }
                div { class: "grid-4",
                    {stat_card("DAEMON RAM (RSS)", &daemon_ram_label, "Backwrite local control plane process", "teal")}
                    {stat_card("HOST RAM USED", &host_ram_label, &format!("{host_ram_pct}% of system memory in use"), "navy")}
                    {stat_card("CPU LOAD", &cpu_label, &cpu_hint, "amber")}
                    {stat_card("BACKWRITE STORAGE", &bw_storage_label, &free_disk_hint, "green")}
                }
            }

            div { class: "card card-pad overview-filter-bar",
                div { class: "filter-bar-head",
                    div {
                        div { class: "card-title", "Overview Controls & Filters" }
                        div { class: "card-sub", "Scope live branch tables, state distribution, engine instances, audit traces and telemetry" }
                    }
                    div { class: "toolbar-group",
                        span { class: "filter-summary mono muted", "{filter_summary}" }
                        if filters_active {
                            button {
                                class: "btn btn-secondary btn-sm",
                                onclick: move |_| {
                                    let mut current = studio.write();
                                    current.overview_branch_filter = "all".to_string();
                                    current.overview_state_filter = "all".to_string();
                                    current.overview_engine_filter = "all".to_string();
                                    current.overview_branch_search.clear();
                                },
                                {icon_markup("cross")}
                                span { "Clear filters" }
                            }
                        }
                    }
                }
                div { class: "filter-grid",
                    StyledSelect {
                        label: "Branch scope".to_string(),
                        value: state.overview_branch_filter.clone(),
                        options: branch_filter_options.clone(),
                        on_change: move |value: String| studio.write().overview_branch_filter = value,
                        searchable: true,
                        leading_icon: "database".to_string(),
                        compact: false,
                    }
                    StyledSelect {
                        label: "Branch state".to_string(),
                        value: state.overview_state_filter.clone(),
                        options: state_filter_options.clone(),
                        on_change: move |value: String| studio.write().overview_state_filter = value,
                        searchable: false,
                        leading_icon: "git-branch".to_string(),
                        compact: false,
                    }
                    StyledSelect {
                        label: "Engine".to_string(),
                        value: state.overview_engine_filter.clone(),
                        options: engine_filter_options.clone(),
                        on_change: move |value: String| studio.write().overview_engine_filter = value,
                        searchable: true,
                        leading_icon: "server".to_string(),
                        compact: false,
                    }
                    div { class: "bw-select-like",
                        span { class: "bw-select-label", "Search branches" }
                        div { class: "input-with-icon",
                            {icon_markup("search")}
                            input {
                                class: "input input-sm",
                                r#type: "search",
                                placeholder: "Name, engine, parent, state...",
                                value: "{state.overview_branch_search}",
                                oninput: move |event| studio.write().overview_branch_search = event.value(),
                            }
                        }
                    }
                }
            }

            div { class: "grid-4",
                {stat_card("Daemon", daemon_value, &daemon_hint, "teal")}
                {stat_card("Engine Instances", &instance_value, &instance_hint, "navy")}
                {stat_card("CoW Branches", &branch_value, &branch_hint, "green")}
                {stat_card("Gateway Queries", &gateway_value, &gateway_hint, "amber")}
                {stat_card("Avg Gateway Latency", &latency_value, &latency_hint, "teal")}
                {stat_card("Policy Denials", &policy_value, &policy_hint, "amber")}
                {stat_card("Available Disk", &disk_value, &disk_hint, "navy")}
                {stat_card("CDC Events", &cdc_value, &cdc_hint, "green")}
                {stat_card("Schema Tables", &schema_value, &schema_hint, "teal")}
                {stat_card("Harness Captures", &harness_value, &harness_hint, "navy")}
            }

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Traffic & Protection Breakdown" }
                            div { class: "card-sub", "Live gateway counters and policy layers" }
                        }
                        {status_pill(gateway_status_pill, if tls_enabled { "green" } else { "amber" })}
                    }
                    div { class: "card-pad stack",
                        {meter_row("Gateway queries", gateway_queries, gateway_queries.max(1), &format!("{gateway_queries} total"), "teal")}
                        {meter_row("Denied requests", gateway_denied, gateway_queries.max(1), &format!("{gateway_denied} denied"), "red")}
                        {meter_row("PII masked columns", gateway_masked, gateway_queries.max(1), &format!("{gateway_masked} masked"), "amber")}
                        {meter_row("Approvals required", gateway_approvals, gateway_queries.max(1), &format!("{gateway_approvals} approval(s)"), "navy")}
                        div { class: "metric-list",
                            {metric_row("Listen address", &listen_addr, "Gateway bind address")}
                            {metric_row("Active key version", &format!("v{key_version}"), "Column encryption key version")}
                            {metric_row("Active proxies", &format!("{active_proxies}"), "Live gateway proxy connections")}
                        }
                    }
                }

                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Branch State Distribution" }
                            div { class: "card-sub", if filters_active { "Filtered CoW branch lifecycle state" } else { "CoW branch lifecycle state from /v1/branches" } }
                        }
                        span { class: "mono muted", {format!("{branch_total} branch(es)")} }
                    }
                    div { class: "card-pad stack",
                        if branch_states.is_empty() {
                            {empty_state("No branch states", "Create a branch to see live lifecycle distribution.")}
                        } else {
                            for (state_name, count) in branch_states.iter() {
                                {meter_row(
                                    &state_name.to_uppercase(),
                                    *count,
                                    branch_total,
                                    &format!("{count} of {branch_total}"),
                                    &tone_for_status(state_name)
                                )}
                            }
                        }
                        div { class: "metric-list",
                            {metric_row("Branches created", &format!("{branch_created}"), "Daemon lifetime counter")}
                            {metric_row("Branches deleted", &format!("{branch_deleted}"), "Daemon lifetime counter")}
                            {metric_row("Lock contentions", &format!("{lock_contention}"), "Multiplayer lock conflicts")}
                            {metric_row("Policy denials", &format!("{policy_denials}"), "Fence denials recorded")}
                        }
                    }
                }
            }

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Storage & Lifecycle Telemetry" }
                            div { class: "card-sub", "Disk, imports, reconstructs and engine catalog" }
                        }
                    }
                    div { class: "card-pad metric-list",
                        {metric_row("Available disk", &format_bytes(disk_bytes), "Free space on the daemon volume")}
                        {metric_row("Import bytes total", &format_bytes(import_bytes), &format!("{imports_completed} import(s) completed"))}
                        {metric_row("Reconstructs started", &format!("{reconstructs_started}"), "Production reconstruct pipelines")}
                        {metric_row("Reconstructs cancelled", &format!("{reconstructs_cancelled}"), "Cancelled reconstruct pipelines")}
                        {metric_row("Engine catalog", &format!("{}", state.catalog.len()), "Cached engine release definitions")}
                        {metric_row("Engine instances", &format!("{}", instances.len()), &format!("{running_instances} running · {stopped_instances} stopped"))}
                    }
                }
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Schema & Harness Telemetry" }
                            div { class: "card-sub", "Safe schema summary and air-gapped harness captures" }
                        }
                    }
                    div { class: "card-pad metric-list",
                        {metric_row("Schema tables", &format!("{schema_tables}"), &format!("Branch {}", if state.selected_branch.is_empty() { "main" } else { &state.selected_branch }))}
                        {metric_row("Schema columns", &format!("{schema_columns}"), "Columns visible through gateway schema")}
                        {metric_row("CDC events", &format!("{cdc_count}"), "PII-scrubbed logical events")}
                        {metric_row("Multiplayer events", &format!("{}", state.mp_events.len()), "Agent broadcast and presence events")}
                        {metric_row("Harness mail / SMS", &format!("{harness_mail} / {harness_sms}"), "Captured notifications")}
                        {metric_row("Harness webhooks / cassettes", &format!("{harness_webhook} / {harness_cassettes}"), "HTTP cassette and webhook captures")}
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Active Engine Instances" }
                        div { class: "card-sub", "Live instances reported by /v1/engines/instances" }
                    }
                    button {
                        class: "btn-link",
                        onclick: move |_| navigate(active, Page::Databases),
                        {icon_markup("arrow-right")}
                        span { "Manage Engines" }
                    }
                }
                if instances.is_empty() {
                    {empty_state("No engine instances", "Start a local engine with `bw engine up --name app-db --engine <spec>`.")}
                } else {
                    div { class: "table-wrap",
                        table { class: "data-table",
                            thead {
                                tr {
                                    th { "Instance" }
                                    th { "Engine" }
                                    th { "Version" }
                                    th { "Port" }
                                    th { "State" }
                                    th { "Connection URI" }
                                }
                            }
                            tbody {
                                for instance in instances.iter() {
                                    {instance_row(instance)}
                                }
                            }
                        }
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Active CoW Branches" }
                        div { class: "card-sub", "Branches stored by the daemon with their current state and parent" }
                    }
                    button {
                        class: "btn-link",
                        onclick: move |_| navigate(active, Page::Branches),
                        {icon_markup("arrow-right")}
                        span { "All Branches" }
                    }
                }
                if all_branches.is_empty() {
                    {empty_state("No branches found", "Create a CoW branch or start the daemon with an initialized instance.")}
                } else if branches.is_empty() {
                    {empty_state("No branches match these filters", "Adjust the branch scope, state, engine or search field above.")}
                } else {
                    div { class: "table-wrap",
                        table { class: "data-table",
                            thead {
                                tr {
                                    th { "Branch" }
                                    th { "Engine" }
                                    th { "Port" }
                                    th { "Parent" }
                                    th { "State" }
                                    th { "Created" }
                                    th { "Open" }
                                }
                            }
                            tbody {
                                for branch in branches.iter() {
                                    {branch_row(branch, studio, active)}
                                }
                            }
                        }
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Recent Gateway Audit Traces" }
                        div { class: "card-sub", "Latest redacted requests from GET /v1/gateway/audit?limit=100" }
                    }
                    button {
                        class: "btn-link",
                        onclick: move |_| navigate(active, Page::Audit),
                        {icon_markup("arrow-right")}
                        span { "Full Audit" }
                    }
                }
                if recent_audit.is_empty() {
                    {empty_state("No gateway audit traces", "Run a query through the SQL Scratchpad or Wire fence to record a trace.")}
                } else {
                    div { class: "table-wrap",
                        table { class: "data-table",
                            thead {
                                tr {
                                    th { "Timestamp" }
                                    th { "Agent" }
                                    th { "Branch" }
                                    th { "Outcome" }
                                    th { "Redacted SQL" }
                                    th { "Latency" }
                                }
                            }
                            tbody {
                                for record in recent_audit.iter() {
                                    {audit_row(record)}
                                }
                            }
                        }
                    }
                }
            }

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div { class: "card-title", "Multiplayer Agent Events" }
                    }
                    div { class: "card-pad", {pre_box(&mp_events_text)} }
                }
                div { class: "card",
                    div { class: "card-head",
                        div { class: "card-title", "Active Branch Locks" }
                    }
                    div { class: "card-pad", {pre_box(&locks_text)} }
                }
            }

            div { class: "two-grid",
                div { class: "card",
                    div { class: "card-head",
                        div { class: "card-title", "Guardrail Policy Snapshot" }
                    }
                    div { class: "card-pad", {pre_box(&api::pretty(&state.policies))} }
                }
                div { class: "card",
                    div { class: "card-head",
                        div { class: "card-title", "Harness Status" }
                        span { class: "mono muted", "{harness_count}" }
                    }
                    div { class: "card-pad", {pre_box(&api::pretty(&state.harness_status))} }
                }
            }
        }
    }
}
