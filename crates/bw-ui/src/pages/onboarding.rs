// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{auth_failed, navigate, spawn_refresh, StudioState};
use crate::ui::{page_title, pre_box, status_pill, StyledSelect};
use crate::Page;
use dioxus::prelude::*;
use serde_json::{json, Value};

const ENGINES: [(&str, &str); 8] = [
    ("postgres", "PostgreSQL"),
    ("mysql", "MySQL"),
    ("mariadb", "MariaDB"),
    ("sqlite", "SQLite"),
    ("duckdb", "DuckDB"),
    ("clickhouse", "ClickHouse"),
    ("mongodb", "MongoDB"),
    ("valkey", "Valkey"),
];

fn text_at(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn engine_name(engine: &str) -> &'static str {
    ENGINES
        .iter()
        .find(|(id, _)| *id == engine)
        .map(|(_, name)| *name)
        .unwrap_or("Database")
}

fn suggest_name(instances: &[Value]) -> String {
    let taken: Vec<String> = instances.iter().map(|item| text_at(item, "name")).collect();
    if !taken.iter().any(|name| name == "app-db") {
        return "app-db".to_string();
    }
    for suffix in 2..=999u32 {
        let candidate = format!("app-db-{suffix}");
        if !taken.iter().any(|name| name == &candidate) {
            return candidate;
        }
    }
    "app-db-new".to_string()
}

fn engine_check(engine: &str, catalog: &[Value], instances: &[Value]) -> (String, String, String) {
    let entries: Vec<&Value> = catalog
        .iter()
        .filter(|entry| text_at(entry, "engine") == engine)
        .collect();
    let cached = entries
        .iter()
        .filter(|entry| {
            entry
                .get("cached")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .count();
    let running = instances
        .iter()
        .filter(|item| {
            text_at(item, "engine") == engine
                && item
                    .get("running")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        })
        .count();
    if entries.is_empty() {
        return (
            "Not in catalog".to_string(),
            "red".to_string(),
            "No pinned release is defined for this engine.".to_string(),
        );
    }
    let default_entry = entries
        .iter()
        .find(|entry| {
            entry
                .get("is_default")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .copied()
        .unwrap_or(entries[0]);
    let version = text_at(default_entry, "version");
    let full = text_at(default_entry, "full_version");
    if running > 0 {
        return (
            "Running".to_string(),
            "green".to_string(),
            format!("{running} instance(s) running · default {version} ({full})"),
        );
    }
    if cached > 0 {
        return (
            "Installed".to_string(),
            "green".to_string(),
            format!("{cached} cached release(s) · default {version} ({full})"),
        );
    }
    (
        "Ready to download".to_string(),
        "amber".to_string(),
        format!("Default {version} ({full}) · downloads on first create"),
    )
}

pub fn page(studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let state = studio.read().clone();
    let initial_instances = state.instances.clone();

    let mut step = use_signal(|| 1usize);
    let mut checks_rev = use_signal(|| 0u32);
    let mut checks_busy = use_signal(|| false);
    let mut checks_done = use_signal(|| false);
    let mut checks_error = use_signal(String::new);
    let mut catalog = use_signal(|| state.catalog.clone());
    let mut instances = use_signal(|| initial_instances.clone());
    let mut metrics = use_signal(|| state.metrics.clone());

    let mut db_name = use_signal(|| suggest_name(&initial_instances));
    let mut db_engine = use_signal(String::new);
    let mut db_version = use_signal(String::new);
    let mut creating = use_signal(|| false);
    let mut create_error = use_signal(String::new);
    let mut created_result = use_signal(|| None::<Value>);
    let mut selected_db = use_signal(|| {
        initial_instances
            .first()
            .map(|item| text_at(item, "name"))
            .unwrap_or_default()
    });

    let mut agent_id = use_signal(|| "claude-code".to_string());
    let mut agent_role = use_signal(|| "branch_dev".to_string());
    let mut agent_busy = use_signal(|| false);
    let mut agent_error = use_signal(String::new);
    let mut agent_token = use_signal(String::new);
    let mut agent_check = use_signal(String::new);
    let mut agent_connected = use_signal(|| false);

    let mut snapshot_busy = use_signal(|| false);
    let mut snapshot_error = use_signal(String::new);
    let mut snapshot_id = use_signal(String::new);
    let mut snapshot_verification = use_signal(|| Value::Null);
    let mut snapshot_message = use_signal(String::new);
    let mut restore_branch =
        use_signal(|| format!("onboarding-restore-{}", crate::branch_model::now()));
    let mut restored_branch = use_signal(String::new);
    let mut restore_busy = use_signal(|| false);
    let mut restore_error = use_signal(String::new);
    let mut restore_message = use_signal(String::new);
    let mut cleanup_busy = use_signal(|| false);
    let mut cleanup_message = use_signal(String::new);
    let mut cleaned = use_signal(|| false);

    use_effect(move || {
        let _ = checks_rev();
        let token = studio.peek().token.clone();
        checks_busy.set(true);
        checks_error.set(String::new());
        spawn(async move {
            let cat = api::get_json("/v1/engines/catalog", &token).await;
            if auth_failed(studio, &cat) {
                checks_busy.set(false);
                return;
            }
            if !cat.ok {
                checks_error.set(api::error_message(&cat));
                checks_busy.set(false);
                return;
            }
            let inst = api::get_json("/v1/engines/instances", &token).await;
            let met = api::get_json("/v1/metrics", &token).await;
            let entries = cat.data.as_array().cloned().unwrap_or_default();
            catalog.set(entries.clone());
            if inst.ok {
                let list = inst.data.as_array().cloned().unwrap_or_default();
                if selected_db.peek().is_empty() {
                    if let Some(first) = list.first() {
                        selected_db.set(text_at(first, "name"));
                    }
                }
                instances.set(list);
            }
            if met.ok {
                metrics.set(met.data);
            }
            checks_done.set(true);
            checks_busy.set(false);
        });
    });

    let catalog_entries = catalog();
    let instance_list = instances();
    let metrics_data = metrics();
    let catalog_count = catalog_entries.len();
    let cached_count = catalog_entries
        .iter()
        .filter(|entry| {
            entry
                .get("cached")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .count();
    let running_count = instance_list
        .iter()
        .filter(|item| {
            item.get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .count();
    let free_disk = metrics_data
        .get("available_disk_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let free_disk_label = format!("{:.1} GiB", free_disk as f64 / 1_073_741_824.0);

    let mut families: Vec<String> = Vec::new();
    for entry in &catalog_entries {
        let engine = text_at(entry, "engine");
        if !engine.is_empty() && !families.contains(&engine) {
            families.push(engine);
        }
    }
    let default_engine = families
        .iter()
        .find(|engine| engine.as_str() == "postgres")
        .cloned()
        .or_else(|| families.first().cloned())
        .unwrap_or_default();
    let current_engine = db_engine();
    let selected_engine = if families.contains(&current_engine) {
        current_engine
    } else {
        default_engine
    };
    let version_rows: Vec<Value> = catalog_entries
        .iter()
        .filter(|entry| text_at(entry, "engine") == selected_engine)
        .cloned()
        .collect();
    let engine_select_options: Vec<(String, String)> = families
        .iter()
        .map(|engine| (engine.clone(), engine_name(engine).to_string()))
        .collect();
    let version_select_options: Vec<(String, String)> = version_rows
        .iter()
        .map(|entry| {
            let version = text_at(entry, "version");
            let full = text_at(entry, "full_version");
            let cached = entry
                .get("cached")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let label = format!(
                "{version} · {full}{}",
                if cached { " · cached" } else { "" }
            );
            (version, label)
        })
        .collect();
    let current_version = db_version();
    let selected_version = if version_rows
        .iter()
        .any(|entry| text_at(entry, "version") == current_version)
    {
        current_version
    } else {
        version_rows
            .iter()
            .find(|entry| {
                entry
                    .get("is_default")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
            })
            .or_else(|| version_rows.first())
            .map(|entry| text_at(entry, "version"))
            .unwrap_or_default()
    };
    let selected_entry = version_rows
        .iter()
        .find(|entry| text_at(entry, "version") == selected_version);
    let selected_mode = selected_entry
        .map(|entry| text_at(entry, "mode"))
        .unwrap_or_default();
    let selected_port_hint = if selected_mode == "embedded" {
        "Embedded mode. No TCP port is used.".to_string()
    } else {
        format!(
            "TCP port: {}",
            selected_entry
                .map(|entry| entry
                    .get("default_port")
                    .and_then(Value::as_u64)
                    .unwrap_or(0))
                .unwrap_or(0)
        )
    };

    let selected_db_value = {
        let selected = selected_db();
        if selected.trim().is_empty() && !instance_list.is_empty() {
            text_at(&instance_list[0], "name")
        } else {
            selected
        }
    };
    let db_for_snapshot = selected_db_value.clone();
    let db_for_restore = selected_db_value.clone();
    let db_for_cleanup = selected_db_value.clone();
    let selected_db_info = instance_list
        .iter()
        .find(|item| text_at(item, "name") == selected_db_value)
        .cloned()
        .or_else(|| created_result())
        .unwrap_or(Value::Null);
    let selected_db_engine = text_at(&selected_db_info, "engine");
    let selected_engine_for_agent = if selected_db_engine.is_empty() {
        selected_engine.clone()
    } else {
        selected_db_engine.clone()
    };

    let origin = api::current_origin();
    let mcp_config = format!(
        "{{\n  \"mcpServers\": {{\n    \"backwrite\": {{\n      \"command\": \"npx\",\n      \"args\": [\"-y\", \"@backwrite/mcp\"],\n      \"env\": {{\n        \"BACKWRITE_DAEMON_URL\": \"{origin}\"\n      }}\n    }}\n  }}\n}}"
    );
    let cli_command = format!("bw account register --daemon {origin}");

    let snapshot_id_value = snapshot_id();
    let token_value = agent_token();
    let created_port_label = created_result()
        .and_then(|result| result.get("port").and_then(Value::as_u64))
        .map(|port| {
            if port == 0 {
                "embedded".to_string()
            } else {
                port.to_string()
            }
        })
        .unwrap_or_else(|| "—".to_string());
    let current_step = step();
    let check_message = if checks_busy() {
        "Running engine checks...".to_string()
    } else if checks_done() {
        format!(
            "{catalog_count} catalog release(s) · {cached_count} cached · {running_count} running instance(s) · {free_disk_label} free disk"
        )
    } else {
        "Checks have not finished.".to_string()
    };
    let check_error = checks_error();

    let engine_for_create = selected_engine.clone();
    let version_for_create = selected_version.clone();
    let create_database = move |_| {
        if creating() {
            return;
        }
        create_error.set(String::new());
        let name = db_name().trim().to_string();
        if name.is_empty() {
            create_error.set("Enter a database name.".to_string());
            return;
        }
        if instances().iter().any(|item| text_at(item, "name") == name) {
            create_error.set("That database name already exists. Choose another name.".to_string());
            return;
        }
        if engine_for_create.is_empty() || version_for_create.is_empty() {
            create_error.set("Wait for the engine catalog check to finish.".to_string());
            return;
        }
        let token = studio.peek().token.clone();
        let engine = engine_for_create.clone();
        let version = version_for_create.clone();
        let create_name = name.clone();
        creating.set(true);
        spawn(async move {
            let response = api::post_json(
                "/v1/engines/instances",
                &token,
                &json!({
                    "name": create_name,
                    "engine": engine,
                    "version": version,
                    "auto_port": true,
                    "memory_mb": 64,
                    "extensions": [],
                    "auto_switch": true
                }),
            )
            .await;
            if auth_failed(studio, &response) {
                creating.set(false);
                return;
            }
            creating.set(false);
            if !response.ok {
                create_error.set(api::error_message(&response));
                return;
            }
            let created_name = {
                let name = text_at(&response.data, "name");
                if name.is_empty() {
                    create_name.clone()
                } else {
                    name
                }
            };
            let mut merged = response.data.clone();
            if text_at(&merged, "name").is_empty() {
                merged["name"] = json!(created_name);
            }
            created_result.set(Some(merged.clone()));
            {
                let mut list = instances();
                if !list
                    .iter()
                    .any(|item| text_at(item, "name") == created_name)
                {
                    list.push(merged);
                }
                instances.set(list);
            }
            selected_db.set(created_name);
            spawn_refresh(studio);
            step.set(3);
        });
    };

    let test_agent = move |_| {
        if agent_busy() {
            return;
        }
        agent_error.set(String::new());
        agent_check.set(String::new());
        let agent = agent_id().trim().to_string();
        if agent.is_empty() {
            agent_error.set("Enter an app or agent ID.".to_string());
            return;
        }
        let role = agent_role();
        let engine = selected_engine_for_agent.clone();
        let token = studio.peek().token.clone();
        agent_busy.set(true);
        spawn(async move {
            let response = api::post_json(
                "/v1/gateway/tokens",
                &token,
                &json!({
                    "agent_id": agent,
                    "role": role,
                    "ttl_sec": 3600,
                    "jwt": true
                }),
            )
            .await;
            if auth_failed(studio, &response) {
                agent_busy.set(false);
                return;
            }
            if !response.ok {
                agent_error.set(api::error_message(&response));
                agent_busy.set(false);
                return;
            }
            let jwt = response
                .data
                .get("jwt")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            agent_token.set(jwt);
            let check = api::post_json(
                "/v1/policies/check",
                &token,
                &json!({
                    "agent_id": agent,
                    "role": role,
                    "environment": "dev",
                    "engine": engine,
                    "sql": "SELECT 1;"
                }),
            )
            .await;
            if !check.ok {
                agent_error.set(format!(
                    "Agent token was minted, but the gateway policy test failed: {}",
                    api::error_message(&check)
                ));
                agent_connected.set(true);
                agent_busy.set(false);
                return;
            }
            let outcome = check
                .data
                .get("outcome")
                .and_then(Value::as_str)
                .or_else(|| {
                    check
                        .data
                        .get("decision")
                        .and_then(|decision| decision.get("outcome"))
                        .and_then(Value::as_str)
                })
                .unwrap_or("evaluated");
            agent_check.set(format!(
                "Gateway policy test passed for {agent}. Decision: {outcome}."
            ));
            agent_connected.set(true);
            agent_busy.set(false);
        });
    };

    let create_snapshot = move |_| {
        if snapshot_busy() {
            return;
        }
        snapshot_error.set(String::new());
        snapshot_message.set(String::new());
        snapshot_id.set(String::new());
        snapshot_verification.set(Value::Null);
        let database = db_for_snapshot.clone();
        if database.trim().is_empty() {
            snapshot_error.set("Select or create a database first.".to_string());
            return;
        }
        let token = studio.peek().token.clone();
        let author = studio.peek().account_username.clone();
        snapshot_busy.set(true);
        spawn(async move {
            let response = api::post_json(
                "/v1/snapshots",
                &token,
                &json!({
                    "instance": database,
                    "branch": "main",
                    "tag": "onboarding-backup-test",
                    "note": "Onboarding backup and restore test",
                    "author": if author.trim().is_empty() { None } else { Some(author) },
                    "trigger": "manual",
                    "pinned": false,
                    "quiesce": true,
                    "verify": true
                }),
            )
            .await;
            if auth_failed(studio, &response) {
                snapshot_busy.set(false);
                return;
            }
            snapshot_busy.set(false);
            if !response.ok {
                snapshot_error.set(api::error_message(&response));
                return;
            }
            let id = text_at(&response.data, "snapshot_id");
            snapshot_verification.set(
                response
                    .data
                    .get("verification")
                    .cloned()
                    .unwrap_or(Value::Null),
            );
            snapshot_id.set(id.clone());
            snapshot_message.set(format!("Backup snapshot created and verified: {id}"));
            restore_error.set(String::new());
            restore_message.set(String::new());
            restored_branch.set(String::new());
            cleanup_message.set(String::new());
            cleaned.set(false);
        });
    };

    let restore_snapshot = move |_| {
        if restore_busy() {
            return;
        }
        restore_error.set(String::new());
        restore_message.set(String::new());
        let database = db_for_restore.clone();
        let sid = snapshot_id();
        let branch = restore_branch().trim().to_string();
        if database.trim().is_empty() || sid.trim().is_empty() {
            restore_error.set("Create a backup snapshot first.".to_string());
            return;
        }
        if branch.is_empty() {
            restore_error.set("Enter a name for the restore test branch.".to_string());
            return;
        }
        let token = studio.peek().token.clone();
        restore_busy.set(true);
        spawn(async move {
            let response = api::post_json(
                "/v1/snapshots/restore",
                &token,
                &json!({
                    "instance": database,
                    "snapshot": sid,
                    "branch": branch,
                    "mode": "fork",
                    "target_kind": "snapshot",
                    "execute": true
                }),
            )
            .await;
            if auth_failed(studio, &response) {
                restore_busy.set(false);
                return;
            }
            restore_busy.set(false);
            if !response.ok {
                restore_error.set(api::error_message(&response));
                return;
            }
            restored_branch.set(branch.clone());
            restore_message.set(format!(
                "Restore test passed. A new isolated branch '{branch}' was created from the snapshot. The original branch was not changed."
            ));
            cleanup_message.set(String::new());
            cleaned.set(false);
            spawn_refresh(studio);
        });
    };

    let remove_test_branch = move |_| {
        if cleanup_busy() {
            return;
        }
        cleanup_message.set(String::new());
        let database = db_for_cleanup.clone();
        let branch = restored_branch();
        if database.trim().is_empty() || branch.trim().is_empty() {
            return;
        }
        let token = studio.peek().token.clone();
        cleanup_busy.set(true);
        spawn(async move {
            let response = api::delete_json(
                &format!(
                    "/v1/branches/{}?instance={}",
                    api::encode_segment(&branch),
                    api::encode_segment(&database)
                ),
                &token,
            )
            .await;
            cleanup_busy.set(false);
            if auth_failed(studio, &response) {
                return;
            }
            if !response.ok {
                cleanup_message.set(format!(
                    "Test branch was not removed: {}",
                    api::error_message(&response)
                ));
                return;
            }
            cleanup_message.set(format!("Test branch '{branch}' removed."));
            cleaned.set(true);
            spawn_refresh(studio);
        });
    };

    let finish = move |_| {
        let username = studio.peek().account_username.clone();
        api::mark_onboarding_done(&username);
        spawn_refresh(studio);
        navigate(active, Page::Overview);
    };
    let skip = move |_| {
        let username = studio.peek().account_username.clone();
        api::mark_onboarding_done(&username);
        navigate(active, Page::Overview);
    };

    let step_done_1 = checks_done() && checks_error().is_empty();
    let step_done_2 = !selected_db_value.is_empty();
    let step_done_3 = agent_connected();
    let step_done_4 = !restored_branch().is_empty();

    rsx! {
        div { class: "page onboard-page",
            div { class: "page-head",
                {page_title(
                    "First-run setup",
                    "Finish these four checks after owner account setup. You can skip and return later from Ctrl K."
                )}
                div { class: "page-actions",
                    button { class: "btn btn-secondary", onclick: skip, "Skip for now" }
                }
            }

            div { class: "onboard-stepper",
                for (number, title, hint, done) in [
                    (1usize, "Check engines", "Catalog and local readiness", step_done_1),
                    (2usize, "Create database", "Start with a safe local database", step_done_2),
                    (3usize, "Connect app or agent", "MCP config and gateway test", step_done_3),
                    (4usize, "Test backup and restore", "Snapshot and safe fork restore", step_done_4),
                ] {
                    button {
                        r#type: "button",
                        class: if current_step == number {
                            "onboard-step onboard-step-active"
                        } else if done {
                            "onboard-step onboard-step-done"
                        } else {
                            "onboard-step"
                        },
                        onclick: move |_| step.set(number),
                        span { class: "onboard-step-num", {if done && current_step != number { "✓".to_string() } else { number.to_string() }} }
                        span { class: "onboard-step-copy",
                            span { class: "onboard-step-title", "{title}" }
                            span { class: "onboard-step-hint", "{hint}" }
                        }
                    }
                }
            }

            if current_step == 1 {
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Step 1 · Check engines" }
                            div { class: "card-sub", "Confirm the daemon can see the pinned engine catalog and this machine." }
                        }
                        button {
                            class: "btn btn-secondary btn-sm",
                            disabled: checks_busy(),
                            onclick: move |_| checks_rev.set(checks_rev() + 1),
                            if checks_busy() { "Checking..." } else { "Run checks again" }
                        }
                    }
                    div { class: "card-pad stack",
                        if !check_error.is_empty() {
                            div { class: "alert alert-error", "{check_error}" }
                        }
                        div { class: if check_error.is_empty() && checks_done() { "alert alert-info" } else { "onboard-note" },
                            "{check_message}"
                        }
                        div { class: "onboard-engine-grid",
                            for (engine, label) in ENGINES {
                                {
                                    let (status, tone, detail) = engine_check(engine, &catalog_entries, &instance_list);
                                    let logo = crate::engine_logos::engine_logo_data_uri(engine);
                                    rsx! {
                                        div { class: "onboard-engine-card",
                                            div { class: "onboard-engine-top",
                                                if let Some(src) = logo {
                                                    span { class: "onboard-engine-logo", img { src: "{src}", alt: "{label}", aria_hidden: "true" } }
                                                }
                                                div {
                                                    div { class: "onboard-engine-name", "{label}" }
                                                    div { class: "onboard-engine-id mono", "{engine}" }
                                                }
                                            }
                                            {status_pill(&status, &tone)}
                                            div { class: "onboard-engine-detail", "{detail}" }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "onboard-actions",
                            button { class: "btn btn-primary", onclick: move |_| step.set(2), "Continue to database" }
                        }
                    }
                }
            }

            if current_step == 2 {
                div { class: "stack",
                    if !instance_list.is_empty() {
                        div { class: "card",
                            div { class: "card-head",
                                div {
                                    div { class: "card-title", "Use an existing database" }
                                    div { class: "card-sub", "Select a local database for the next steps, or create a new one below." }
                                }
                            }
                            div { class: "card-pad stack",
                                for item in instance_list.iter() {
                                    {
                                        let name = text_at(item, "name");
                                        let engine = text_at(item, "engine");
                                        let version = text_at(item, "version");
                                        let running = item.get("running").and_then(Value::as_bool).unwrap_or(false);
                                        let selected = selected_db_value == name;
                                        rsx! {
                                            div { class: "onboard-db-row",
                                                div {
                                                    div { class: "strong mono", "{name}" }
                                                    div { class: "muted", "{engine_name(&engine)} · {engine}@{version}" }
                                                }
                                                div { class: "row gap-sm", style: "align-items:center;",
                                                    {status_pill(if running { "Running" } else { "Stopped" }, if running { "green" } else { "amber" })}
                                                    button {
                                                        class: if selected { "btn btn-secondary btn-sm" } else { "btn btn-primary btn-sm" },
                                                        onclick: {
                                                            let name = name.clone();
                                                            move |_| {
                                                                selected_db.set(name.clone());
                                                                step.set(3);
                                                            }
                                                        },
                                                        if selected { "Selected" } else { "Use this database" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Step 2 · Create your first database" }
                                div { class: "card-sub", "Choose a pinned engine release. The first create can download the engine." }
                            }
                        }
                        div { class: "card-pad stack",
                            if !create_error().is_empty() {
                                div { class: "alert alert-error", {create_error()} }
                            }
                            if families.is_empty() {
                                div { class: "alert alert-info", "No engine catalog is available yet. Run engine checks again on step 1." }
                            } else {
                                div { class: "form-grid",
                                    div { class: "field",
                                        label { r#for: "onboardDbName", "Database name" }
                                        input {
                                            id: "onboardDbName",
                                            class: "input mono",
                                            placeholder: "app-db",
                                            value: "{db_name}",
                                            oninput: move |event| {
                                                create_error.set(String::new());
                                                db_name.set(event.value());
                                            }
                                        }
                                    }
                                    div { class: "field",
                                        label { r#for: "onboardDbEngine", "Engine" }
                                        StyledSelect {
                                            label: "".to_string(),
                                            value: selected_engine.clone(),
                                            options: engine_select_options.clone(),
                                            on_change: move |value: String| {
                                                db_engine.set(value);
                                                db_version.set(String::new());
                                            },
                                            searchable: false,
                                            leading_icon: "database".to_string(),
                                            compact: false,
                                        }
                                    }
                                    div { class: "field",
                                        label { r#for: "onboardDbVersion", "Version" }
                                        StyledSelect {
                                            label: "".to_string(),
                                            value: selected_version.clone(),
                                            options: version_select_options.clone(),
                                            on_change: move |value: String| db_version.set(value),
                                            searchable: true,
                                            leading_icon: "key".to_string(),
                                            compact: false,
                                        }
                                        div { class: "auth-hint", "{selected_port_hint}" }
                                    }
                                }
                                div { class: "onboard-actions",
                                    button {
                                        class: "btn btn-primary",
                                        disabled: creating() || selected_version.is_empty(),
                                        onclick: create_database,
                                        if creating() { "Creating database..." } else { "Create database" }
                                    }
                                    span { class: "muted", "The database starts on this machine. No cloud account is needed." }
                                }
                            }
                            if let Some(result) = created_result() {
                                div { class: "alert alert-info",
                                    "Database created: "
                                    span { class: "mono strong", {text_at(&result, "name")} }
                                    " · port "
                                    span { class: "mono", "{created_port_label}" }
                                }
                            }
                        }
                    }
                }
            }

            if current_step == 3 {
                div { class: "stack",
                    div { class: "card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Step 3 · Connect an app or agent" }
                                div { class: "card-sub", "Use the selected database with MCP or the CLI. The test mints a local one-hour token." }
                            }
                            div { class: "row gap-sm",
                                button { class: "btn btn-secondary btn-sm", onclick: move |_| step.set(2), "Back" }
                                button { class: "btn btn-primary btn-sm", onclick: move |_| step.set(4), "Continue to backup test" }
                            }
                        }
                        div { class: "card-pad stack",
                            div { class: "onboard-db-chip",
                                span { class: "muted", "Selected database" }
                                span { class: "mono strong", "{selected_db_value}" }
                            }
                            div { class: "onboard-two-col",
                                div { class: "stack",
                                    div { class: "onboard-label-row",
                                        span { class: "strong", "MCP client configuration" }
                                        button {
                                            class: "btn btn-secondary btn-sm",
                                            onclick: {
                                                let config = mcp_config.clone();
                                                move |_| { api::copy_to_clipboard(&config); }
                                            },
                                            "Copy config"
                                        }
                                    }
                                    {pre_box(&mcp_config)}
                                    p { class: "muted", "MCP and the SDK load the registered-device credentials saved by `bw account register` or `bw account setup`." }
                                }
                                div { class: "stack",
                                    div { class: "onboard-label-row",
                                        span { class: "strong", "App or agent terminal command" }
                                        button {
                                            class: "btn btn-secondary btn-sm",
                                            onclick: {
                                                let command = cli_command.clone();
                                                move |_| { api::copy_to_clipboard(&command); }
                                            },
                                            "Copy command"
                                        }
                                    }
                                    {pre_box(&cli_command)}
                                    p { class: "muted", "Run the command, then approve the device in Account & Devices." }
                                }
                            }
                            div { class: "onboard-test-box",
                                div { class: "form-grid",
                                    div { class: "field",
                                        label { r#for: "onboardAgentId", "App or agent ID" }
                                        input {
                                            id: "onboardAgentId",
                                            class: "input mono",
                                            placeholder: "claude-code",
                                            value: "{agent_id}",
                                            oninput: move |event| agent_id.set(event.value())
                                        }
                                    }
                                    div { class: "field",
                                        label { r#for: "onboardAgentRole", "Role" }
                                        StyledSelect {
                                            label: "".to_string(),
                                            value: agent_role(),
                                            options: vec![
                                                ("branch_dev".to_string(), "branch_dev · read and write on branches".to_string()),
                                                ("read_only_analyst".to_string(), "read_only_analyst · read only".to_string()),
                                                ("admin".to_string(), "admin · full gateway access".to_string()),
                                            ],
                                            on_change: move |value: String| agent_role.set(value),
                                            searchable: false,
                                            leading_icon: "padlock".to_string(),
                                            compact: false,
                                        }
                                    }
                                }
                                if !agent_error().is_empty() {
                                    div { class: "alert alert-error", {agent_error()} }
                                }
                                if !agent_check().is_empty() {
                                    div { class: "alert alert-info", {agent_check()} }
                                }
                                div { class: "onboard-actions",
                                    button {
                                        class: "btn btn-primary",
                                        disabled: agent_busy(),
                                        onclick: test_agent,
                                        if agent_busy() { "Testing..." } else { "Mint token and test gateway" }
                                    }
                                    if agent_connected() {
                                        {status_pill("Connected", "green")}
                                    }
                                }
                            }
                            if !token_value.is_empty() {
                                div { class: "stack",
                                    div { class: "onboard-label-row",
                                        span { class: "strong", "Local test token" }
                                        button {
                                            class: "btn btn-secondary btn-sm",
                                            onclick: {
                                                let token = token_value.clone();
                                                move |_| { api::copy_to_clipboard(&token); }
                                            },
                                            "Copy token"
                                        }
                                    }
                                    {pre_box(&token_value)}
                                    p { class: "muted", "This token is valid for one hour and is for this onboarding test. Normal MCP and SDK clients use registered-device credentials." }
                                }
                            }
                        }
                    }
                }
            }

            if current_step == 4 {
                div { class: "stack",
                    div { class: "card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Step 4 · Test backup and restore" }
                                div { class: "card-sub", "Create a verified snapshot of main, then restore it into a separate test branch." }
                            }
                            button { class: "btn btn-secondary btn-sm", onclick: move |_| step.set(3), "Back" }
                        }
                        div { class: "card-pad stack",
                            if selected_db_value.trim().is_empty() {
                                div { class: "alert alert-info",
                                    "No database is selected yet. Go back to step 2 and create or select a database."
                                }
                            } else {
                                div { class: "onboard-db-chip",
                                    span { class: "muted", "Database" }
                                    span { class: "mono strong", "{selected_db_value}" }
                                    span { class: "muted", "· branch main" }
                                }
                            }
                            if !snapshot_error().is_empty() {
                                div { class: "alert alert-error", {snapshot_error()} }
                            }
                            if !snapshot_message().is_empty() {
                                div { class: "alert alert-info", {snapshot_message()} }
                            }
                            div { class: "onboard-test-box",
                                div { class: "onboard-label-row",
                                    span { class: "strong", "1. Backup test" }
                                    button {
                                        class: "btn btn-primary btn-sm",
                                        disabled: snapshot_busy() || selected_db_value.trim().is_empty(),
                                        onclick: create_snapshot,
                                        if snapshot_busy() { "Creating snapshot..." } else { "Create test snapshot" }
                                    }
                                }
                                p { class: "muted", "This creates a sealed and verified snapshot named onboarding-backup-test." }
                                if !snapshot_id_value.is_empty() {
                                    div { class: "mono muted", "Snapshot ID: {snapshot_id_value}" }
                                }
                                if !snapshot_verification().is_null() {
                                    div { class: "onboard-verify-box",
                                        div { class: "strong", "Verification result" }
                                        {pre_box(&api::pretty(&snapshot_verification()))}
                                    }
                                }
                            }
                            if !snapshot_id_value.is_empty() {
                                if !restore_error().is_empty() {
                                    div { class: "alert alert-error", {restore_error()} }
                                }
                                if !restore_message().is_empty() {
                                    div { class: "alert alert-info", {restore_message()} }
                                }
                                div { class: "onboard-test-box",
                                    div { class: "onboard-label-row",
                                        span { class: "strong", "2. Restore test" }
                                        button {
                                            class: "btn btn-primary btn-sm",
                                            disabled: restore_busy() || selected_db_value.trim().is_empty(),
                                            onclick: restore_snapshot,
                                            if restore_busy() { "Restoring..." } else { "Restore to test branch" }
                                        }
                                    }
                                    div { class: "field",
                                        label { r#for: "onboardRestoreBranch", "Test branch name" }
                                        input {
                                            id: "onboardRestoreBranch",
                                            class: "input mono",
                                            value: "{restore_branch}",
                                            oninput: move |event| restore_branch.set(event.value())
                                        }
                                    }
                                    p { class: "muted", "Safe Fork mode creates a new branch. It does not change main or the source database." }
                                }
                            }
                            if !restored_branch().is_empty() {
                                div { class: "onboard-restore-ok",
                                    div { class: "strong", "Backup and restore test passed" }
                                    div { class: "muted", "Restore branch: " span { class: "mono", {restored_branch()} } }
                                    if !cleanup_message().is_empty() {
                                        div { class: "muted", {cleanup_message()} }
                                    }
                                    div { class: "onboard-actions",
                                        if cleaned() {
                                            {status_pill("Test branch removed", "green")}
                                        } else {
                                            button {
                                                class: "btn btn-secondary btn-sm",
                                                disabled: cleanup_busy(),
                                                onclick: remove_test_branch,
                                                if cleanup_busy() { "Removing..." } else { "Remove test branch" }
                                            }
                                        }
                                        button { class: "btn btn-primary btn-sm", onclick: finish, "Finish and open dashboard" }
                                    }
                                }
                            } else {
                                div { class: "onboard-actions",
                                    button { class: "btn btn-secondary", onclick: finish, "Finish and open dashboard" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
