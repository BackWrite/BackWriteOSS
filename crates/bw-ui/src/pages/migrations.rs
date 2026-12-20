// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::branch_model::engine_label;
use crate::state::{auth_failed, spawn_refresh, StudioState};
use crate::ui::{
    auth_banner, empty_state, engine_logo_img, icon_markup, page_title, pre_box, status_pill,
    text_at, tone_for_status, StyledSelect,
};
use dioxus::prelude::*;
use serde_json::{json, Value};

fn revision_placeholder(engine: &str) -> (&'static str, &'static str) {
    match engine {
        "postgres" | "postgresql" => (
            "ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'member';\nCREATE INDEX CONCURRENTLY idx_users_role ON users(role);",
            "ALTER TABLE users DROP COLUMN role;\nDROP INDEX IF EXISTS idx_users_role;",
        ),
        "mysql" | "mariadb" => (
            "ALTER TABLE users ADD COLUMN role VARCHAR(32) DEFAULT 'member', ALGORITHM=INSTANT;",
            "ALTER TABLE users DROP COLUMN role;",
        ),
        "sqlite" => (
            "CREATE TABLE IF NOT EXISTS audit_notes (\n  id INTEGER PRIMARY KEY,\n  note TEXT NOT NULL,\n  created_at TEXT DEFAULT CURRENT_TIMESTAMP\n);",
            "DROP TABLE IF EXISTS audit_notes;",
        ),
        "duckdb" => (
            "CREATE TABLE IF NOT EXISTS metrics_rollup AS\nSELECT 1 AS id, 'ok' AS status;",
            "DROP TABLE IF EXISTS metrics_rollup;",
        ),
        "clickhouse" => (
            "ALTER TABLE events ADD COLUMN IF NOT EXISTS source LowCardinality(String) DEFAULT 'app';",
            "-- ClickHouse PREFERS branch/backup restore over down SQL.",
        ),
        "mongodb" => (
            "{\n  \"collections\": [\n    {\n      \"database\": \"test\",\n      \"collection\": \"users\",\n      \"validator\": { \"$jsonSchema\": { \"bsonType\": \"object\", \"properties\": { \"email\": { \"bsonType\": \"string\" } } } },\n      \"indexes\": [ { \"key\": { \"email\": 1 }, \"name\": \"idx_users_email\", \"unique\": true } ]\n    }\n  ]\n}",
            "{\n  \"collections\": [ { \"database\": \"test\", \"collection\": \"users\", \"drop_indexes\": [\"idx_users_email\"] } ]\n}",
        ),
        "valkey" => (
            "{\n  \"rename_prefix\": { \"from\": \"old:\", \"to\": \"new:\" },\n  \"expire\": { \"session:demo\": 3600 },\n  \"acl\": [ { \"user\": \"app\", \"rules\": [\"on\", \">change-me\", \"~app:*\", \"+get\", \"+set\"] } ],\n  \"save\": true\n}",
            "{\n  \"commands\": [\"ACL DELUSER app\"]\n}",
        ),
        _ => ("", ""),
    }
}

fn engine_note(engine: &str) -> &'static str {
    match engine {
        "postgres" | "postgresql" => "PostgreSQL: transactional DDL when safe; Backwrite takes a pre-apply snapshot and falls back to it for non-transactional operations such as CREATE INDEX CONCURRENTLY.",
        "mysql" => "MySQL: DDL commits implicitly and cannot roll back mid-script. Backwrite always creates a pre-apply snapshot; ALTER without ALGORITHM=INSTANT may rebuild and copy the table.",
        "mariadb" => "MariaDB: DDL commits implicitly. Backwrite takes a pre-apply snapshot; check instant ALTER support, sequences, system-versioned tables, and GTID/replication impact.",
        "sqlite" => "SQLite: unsupported ALTER operations need the copy-table -> swap -> rename -> rebuild-index dance. Backwrite uses an atomic file snapshot for rollback.",
        "duckdb" => "DuckDB: check columnar type casts, attached catalogs, and memory/temp-spill needs for large CTAS rewrites. External Parquet/CSV file references are not captured by snapshots.",
        "clickhouse" => "ClickHouse: ALTER UPDATE/DELETE runs as an asynchronous mutation tracked in system.mutations. ORDER BY and partition keys are immutable. Backwrite uses branch or backup restore, not down SQL.",
        "mongodb" => "MongoDB: JSON validator / index / backfill manifest. Rollback reverts indexes or validators or restores the pre-apply snapshot for document backfills.",
        "valkey" => "Valkey: keyspace / ACL / TTL / persistence manifest, not SQL DDL. Backwrite previews prefix renames, ACL diffs, and RDB/AOF impact; rollback is a reversible manifest diff plus an RDB snapshot.",
        _ => "",
    }
}

fn revision_status_tone(status: &str) -> &'static str {
    match status {
        "applied" => "green",
        "pending" => "amber",
        "failed" => "red",
        "rolled_back" => "navy",
        "locked" => "muted",
        _ => "muted",
    }
}

fn json_u64(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn risk_tone(severity: &str) -> &'static str {
    match severity {
        "block" => "red",
        "warn" => "amber",
        _ => "teal",
    }
}

pub fn page(studio: Signal<StudioState>) -> Element {
    let state = studio.read().clone();
    let default_instance = {
        let preferred = if state.scope_instance != "all" {
            state.scope_instance.clone()
        } else {
            state.instance.clone()
        };
        let known = state
            .instances
            .iter()
            .any(|item| item.get("name").and_then(Value::as_str) == Some(preferred.as_str()));
        if known {
            preferred
        } else {
            state
                .instances
                .iter()
                .find(|item| {
                    state.scope_engine == "all"
                        || item.get("engine").and_then(Value::as_str)
                            == Some(state.scope_engine.as_str())
                })
                .and_then(|item| item.get("name").and_then(Value::as_str))
                .unwrap_or("")
                .to_string()
        }
    };
    let instance_options: Vec<(String, String)> = state
        .instances
        .iter()
        .filter(|item| {
            state.scope_engine == "all"
                || item.get("engine").and_then(Value::as_str) == Some(state.scope_engine.as_str())
        })
        .map(|item| {
            let name = text_at(item, "name");
            let engine = text_at(item, "engine");
            let version = text_at(item, "version");
            (
                name.clone(),
                format!("{name} · {} {version}", engine_label(&engine)),
            )
        })
        .collect();

    let mut reload = use_signal(|| 0u32);
    let mut data = use_signal(|| Value::Null);
    let mut selected_id = use_signal(String::new);
    let mut active_tab = use_signal(|| "script".to_string());
    let mut editor_open = use_signal(|| false);
    let mut draft_name = use_signal(String::new);
    let mut draft_up = use_signal(String::new);
    let mut draft_down = use_signal(String::new);
    let mut busy = use_signal(String::new);
    let mut message = use_signal(String::new);
    let mut error = use_signal(String::new);
    let mut acknowledge = use_signal(|| false);
    let mut instance = use_signal(|| default_instance.clone());
    let mut branch = use_signal(String::new);

    // The instance list loads asynchronously. Adopt the first real instance when
    // the selected name is unknown instead of querying a stale default like app-db.
    use_effect(move || {
        let desired = {
            let studio_state = studio.read();
            let current = instance();
            if studio_state
                .instances
                .iter()
                .any(|item| item.get("name").and_then(Value::as_str) == Some(current.as_str()))
            {
                current
            } else if studio_state.instances.iter().any(|item| {
                item.get("name").and_then(Value::as_str) == Some(studio_state.instance.as_str())
            }) {
                studio_state.instance.clone()
            } else {
                studio_state
                    .instances
                    .first()
                    .and_then(|item| item.get("name").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string()
            }
        };
        if desired != instance() {
            instance.set(desired);
            branch.set(String::new());
            selected_id.set(String::new());
        }
    });

    use_effect(move || {
        let scoped_branch = studio.read().scope_branch.clone();
        if scoped_branch != "all" && scoped_branch != branch() {
            branch.set(scoped_branch);
            selected_id.set(String::new());
        }
    });

    use_effect(move || {
        let tick = reload();
        let inst = instance();
        let br = branch();
        if inst.is_empty() {
            return;
        }
        spawn(async move {
            let query = format!(
                "/v1/migrations?instance={}&branch={}",
                api::encode_segment(&inst),
                api::encode_segment(&br)
            );
            let response = api::get_json(&query, "").await;
            if response.ok {
                let payload = response.data.clone();
                let resolved_branch = payload
                    .get("branch")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let revisions = payload
                    .get("revisions")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let current = selected_id();
                let still_exists = revisions.iter().any(|item| text_at(item, "id") == current);
                if !still_exists {
                    selected_id.set(
                        revisions
                            .first()
                            .map(|item| text_at(item, "id"))
                            .unwrap_or_default(),
                    );
                }
                data.set(payload);
                if !resolved_branch.is_empty() && branch() != resolved_branch {
                    branch.set(resolved_branch);
                }
                error.set(String::new());
                let _ = tick;
            } else {
                if !auth_failed(studio, &response) {
                    error.set(api::error_message(&response));
                }
                data.set(Value::Null);
            }
        });
    });

    let snapshot = data();
    let engine = snapshot
        .get("engine")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let engine_version = snapshot
        .get("engine_version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let default_format = snapshot
        .get("default_format")
        .and_then(Value::as_str)
        .unwrap_or("sql")
        .to_string();
    let branches = snapshot
        .get("branches")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let revisions = snapshot
        .get("revisions")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let summary = snapshot
        .get("summary")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let drift = snapshot.get("drift").cloned().unwrap_or_else(|| json!({}));
    let applied_count = json_u64(&summary, "applied");
    let pending_count = json_u64(&summary, "pending");
    let drifted_count = json_u64(&summary, "drifted");
    let failed_count = json_u64(&summary, "failed");
    let drifted = drift
        .get("drifted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let drift_live_error = drift
        .get("live_error")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let current_id = selected_id();
    let selected = revisions
        .iter()
        .find(|item| text_at(item, "id") == current_id)
        .cloned()
        .unwrap_or_else(|| revisions.first().cloned().unwrap_or(Value::Null));
    let selected = if selected.is_null() {
        Value::Null
    } else {
        selected
    };
    let selected_is_real = !selected.is_null() && !text_at(&selected, "id").is_empty();
    let risks: Vec<Value> = selected
        .get("preflight")
        .and_then(|preflight| preflight.get("risks"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let blocking = selected
        .get("preflight")
        .and_then(|preflight| preflight.get("blocking"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let selected_dry_run = selected.get("dry_run").cloned().unwrap_or(Value::Null);
    let selected_log = selected
        .get("log")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let selected_rollback_log = selected
        .get("rollback_log")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let selected_status = text_at(&selected, "status");
    let pending_ids: Vec<String> = revisions
        .iter()
        .filter(|item| matches!(text_at(item, "status").as_str(), "pending" | "failed"))
        .map(|item| text_at(item, "id"))
        .collect();
    let script_tab = active_tab() == "script";
    let dry_tab = active_tab() == "dry";
    let logs_tab = active_tab() == "logs";
    let (up_placeholder, down_placeholder) = revision_placeholder(&engine);
    let is_sql_engine = matches!(
        engine.as_str(),
        "postgres" | "postgresql" | "mysql" | "mariadb" | "sqlite" | "duckdb" | "clickhouse"
    );
    let format_label = match default_format.as_str() {
        "json" => "JSON / JS spec",
        "manifest" => "Keyspace / ACL / config manifest",
        _ => "SQL (.sql up / down)",
    };
    let engine_pill = if engine.is_empty() {
        "Select a database".to_string()
    } else {
        format!("{} {}", engine_label(&engine), engine_version)
    };
    let current_branch = snapshot
        .get("branch")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let branch_choices: Vec<String> = branches
        .iter()
        .map(|item| text_at(item, "name"))
        .filter(|name| !name.is_empty())
        .collect();
    let branch_select_options: Vec<(String, String)> = if branch_choices.is_empty() {
        vec![(String::new(), "No branches yet".to_string())]
    } else {
        branch_choices
            .iter()
            .map(|name| (name.clone(), name.clone()))
            .collect()
    };

    let open_new = move |_| {
        draft_name.set(String::new());
        draft_up.set(String::new());
        draft_down.set(String::new());
        editor_open.set(true);
        active_tab.set("script".to_string());
        message.set(String::new());
        error.set(String::new());
        acknowledge.set(false);
    };

    let save_new = move |_| {
        if !busy().is_empty() {
            return;
        }
        let inst = instance();
        if inst.is_empty() {
            error.set("Select a database first.".to_string());
            return;
        }
        let up = draft_up();
        if up.trim().is_empty() {
            error.set("Enter the migration up script or spec.".to_string());
            return;
        }
        let payload = json!({
            "instance": inst,
            "branch": branch(),
            "name": draft_name(),
            "format": default_format,
            "up": up,
            "down": draft_down(),
        });
        busy.set("save".to_string());
        error.set(String::new());
        message.set(String::new());
        spawn(async move {
            let response = api::post_json("/v1/migrations", "", &payload).await;
            busy.set(String::new());
            if response.ok {
                let new_id = response
                    .data
                    .get("revision")
                    .and_then(|revision| revision.get("id"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if !new_id.is_empty() {
                    selected_id.set(new_id);
                }
                editor_open.set(false);
                message.set("Migration saved as pending. Review pre-flight risks, then dry-run on a CoW branch or apply.".to_string());
                reload.set(reload() + 1);
            } else {
                error.set(api::error_message(&response));
            }
        });
    };

    let mut dry_run = move |target_id: String| {
        if !busy().is_empty() {
            return;
        }
        let inst = instance();
        let payload = json!({
            "instance": inst,
            "branch": branch(),
            "acknowledge": acknowledge(),
        });
        busy.set(format!("dry:{target_id}"));
        error.set(String::new());
        message.set(String::new());
        spawn(async move {
            let response = api::post_json(
                &format!("/v1/migrations/{}/dry-run", api::encode_segment(&target_id)),
                "",
                &payload,
            )
            .await;
            busy.set(String::new());
            if response.ok {
                let duration = json_u64(&response.data, "duration_ms");
                let rows = json_u64(&response.data, "rows_affected");
                message.set(format!(
                    "CoW dry-run passed in {duration} ms with {rows} row(s) affected. Temporary branch was discarded. Diff rows are shown below."
                ));
            } else {
                error.set(api::error_message(&response));
            }
            reload.set(reload() + 1);
        });
    };

    let mut apply_revision = move |target_id: String| {
        if !busy().is_empty() {
            return;
        }
        let inst = instance();
        let payload = json!({
            "instance": inst,
            "branch": branch(),
            "acknowledge": acknowledge(),
        });
        busy.set(format!("apply:{target_id}"));
        error.set(String::new());
        message.set(String::new());
        spawn(async move {
            let response = api::post_json(
                &format!("/v1/migrations/{}/apply", api::encode_segment(&target_id)),
                "",
                &payload,
            )
            .await;
            busy.set(String::new());
            if response.ok {
                let snapshot_id = text_at(&response.data, "snapshot_id");
                let duration = json_u64(&response.data, "runtime_ms");
                message.set(format!(
                    "Migration applied in {duration} ms. Pre-apply snapshot: {snapshot_id}."
                ));
            } else {
                error.set(api::error_message(&response));
            }
            reload.set(reload() + 1);
        });
    };

    let mut rollback_revision = move |target_id: String| {
        if !busy().is_empty() {
            return;
        }
        let inst = instance();
        let payload = json!({
            "instance": inst,
            "branch": branch(),
            "acknowledge": acknowledge(),
        });
        busy.set(format!("rollback:{target_id}"));
        error.set(String::new());
        message.set(String::new());
        spawn(async move {
            let response = api::post_json(
                &format!(
                    "/v1/migrations/{}/rollback",
                    api::encode_segment(&target_id)
                ),
                "",
                &payload,
            )
            .await;
            busy.set(String::new());
            if response.ok {
                let method = text_at(&response.data, "method");
                message.set(format!("Rollback completed with method: {method}."));
            } else {
                error.set(api::error_message(&response));
            }
            reload.set(reload() + 1);
        });
    };

    let apply_pending = move |_| {
        if !busy().is_empty() {
            return;
        }
        let ids = pending_ids.clone();
        if ids.is_empty() {
            error.set("There are no pending migrations to apply.".to_string());
            return;
        }
        let inst = instance();
        let branch_value = branch();
        let ack = acknowledge();
        busy.set("apply-pending".to_string());
        error.set(String::new());
        message.set(String::new());
        spawn(async move {
            let mut applied = 0usize;
            let mut last_snapshot = String::new();
            let mut failure = None;
            for id in ids {
                let response = api::post_json(
                    &format!("/v1/migrations/{}/apply", api::encode_segment(&id)),
                    "",
                    &json!({"instance": inst, "branch": branch_value, "acknowledge": ack}),
                )
                .await;
                if response.ok {
                    applied += 1;
                    last_snapshot = text_at(&response.data, "snapshot_id");
                } else {
                    failure = Some(api::error_message(&response));
                    break;
                }
            }
            busy.set(String::new());
            if let Some(failure) = failure {
                error.set(failure);
            } else {
                message.set(format!(
                    "Applied {applied} pending migration(s). Last pre-apply snapshot: {last_snapshot}."
                ));
            }
            reload.set(reload() + 1);
        });
    };

    let repair_diff = move |_| {
        if !busy().is_empty() {
            return;
        }
        let inst = instance();
        let payload = json!({"instance": inst, "branch": branch()});
        busy.set("drift".to_string());
        error.set(String::new());
        message.set(String::new());
        spawn(async move {
            let response = api::post_json("/v1/migrations/drift/repair", "", &payload).await;
            busy.set(String::new());
            if response.ok {
                let repair_sql = text_at(&response.data, "repair_sql");
                draft_name.set("drift-repair".to_string());
                draft_up.set(repair_sql);
                draft_down.set(String::new());
                editor_open.set(true);
                active_tab.set("script".to_string());
                message.set(
                    "Drift repair diff generated. Review it and save as a new pending migration."
                        .to_string(),
                );
            } else {
                error.set(api::error_message(&response));
            }
            reload.set(reload() + 1);
        });
    };

    let refresh_label = if busy() == "refresh" {
        "Refreshing..."
    } else {
        "Refresh"
    };
    let dry_run_top_label = if busy() == "dry:pending" {
        "Dry-Running..."
    } else {
        "Dry-Run on CoW Branch"
    };
    let apply_pending_label = if busy() == "apply-pending" {
        "Applying..."
    } else {
        "Apply Pending"
    };
    let selected_instance_stopped = state
        .instances
        .iter()
        .find(|item| text_at(item, "name") == instance())
        .map(|item| {
            !text_at(item, "status").eq_ignore_ascii_case("running")
                && !text_at(item, "mode").eq_ignore_ascii_case("embedded")
        })
        .unwrap_or(false);

    rsx! {
        div { class: "page",
            div { class: "page-head",
                {page_title(
                    "Advanced Migrations",
                    "Engine-aware migration ledger, pre-flight guardrails, CoW dry-run, drift detection and snapshot-backed rollback"
                )}
                div { class: "page-actions",
                    button {
                        class: "btn btn-secondary",
                        disabled: !busy().is_empty(),
                        onclick: move |_| {
                            busy.set("refresh".to_string());
                            spawn_refresh(studio);
                            busy.set(String::new());
                            reload.set(reload() + 1);
                        },
                        {icon_markup("refresh")}
                        span { "{refresh_label}" }
                    }
                    button {
                        class: "btn btn-primary",
                        disabled: !busy().is_empty(),
                        onclick: open_new,
                        {icon_markup("plus")}
                        span { "New Migration" }
                    }
                }
            }
            {auth_banner(&state)}

            div { class: "card card-pad migration-toolbar",
                div { class: "migration-toolbar-top",
                    div { class: "migration-scope-group",
                        div { class: "migration-scope-field",
                            span { class: "field-label", "Engine" }
                            span { class: "migration-engine-badge",
                                {engine_logo_img(&engine, "bw-select-engine-logo")}
                                span { "{engine_pill}" }
                            }
                        }
                        div { class: "migration-scope-field",
                            span { class: "field-label", "Database" }
                            StyledSelect {
                                label: "".to_string(),
                                value: instance(),
                                options: instance_options.clone(),
                                on_change: move |value: String| {
                                    instance.set(value);
                                    branch.set(String::new());
                                    selected_id.set(String::new());
                                    message.set(String::new());
                                    error.set(String::new());
                                },
                                searchable: true,
                                leading_icon: "database".to_string(),
                                compact: true,
                            }
                        }
                        div { class: "migration-scope-field",
                            span { class: "field-label", "Branch" }
                            StyledSelect {
                                label: "".to_string(),
                                value: current_branch.clone(),
                                options: branch_select_options.clone(),
                                on_change: move |value: String| {
                                    branch.set(value);
                                    selected_id.set(String::new());
                                    message.set(String::new());
                                    error.set(String::new());
                                },
                                searchable: true,
                                leading_icon: "tree".to_string(),
                                compact: true,
                            }
                        }
                    }
                    div { class: "chip-row migration-status-chips",
                        {status_pill(&format!("Applied {applied_count}"), "green")}
                        {status_pill(&format!("Pending {pending_count}"), "amber")}
                        {status_pill(&format!("Drifted {drifted_count}"), if drifted { "red" } else { "muted" })}
                        {status_pill(&format!("Failed {failed_count}"), if failed_count > 0 { "red" } else { "muted" })}
                    }
                }
                div { class: "migration-toolbar-actions",
                    div { class: "page-actions migration-actions",
                        button {
                            class: "btn btn-secondary",
                            disabled: pending_count == 0 || !busy().is_empty(),
                            onclick: move |_| dry_run("pending".to_string()),
                            {icon_markup("shield-tick")}
                            span { "{dry_run_top_label}" }
                        }
                        button {
                            class: "btn btn-primary",
                            disabled: !busy().is_empty() || pending_count == 0,
                            onclick: apply_pending,
                            {icon_markup("play")}
                            span { "{apply_pending_label}" }
                        }
                    }
                }
                if !message().is_empty() {
                    div { class: "db-create-note",
                        {icon_markup("info")}
                        span { "{message}" }
                    }
                }
                if !error().is_empty() {
                    div { class: "alert alert-error", "{error}" }
                }
                if !drift_live_error.is_empty() {
                    if selected_instance_stopped {
                        div { class: "db-create-note",
                            {icon_markup("info")}
                            span {
                                "Database {instance} ({engine_pill}) is currently stopped. Start or switch to it in Databases to run live schema drift checks and apply migrations."
                            }
                        }
                    } else {
                        div { class: "alert alert-error",
                            "Live schema drift check unavailable on branch {current_branch}: {drift_live_error}"
                        }
                    }
                }
                if drifted {
                    div { class: "db-primary-warning",
                        {icon_markup("circle-warning")}
                        div {
                            div { class: "strong", "Schema drift detected on branch {current_branch}" }
                            div { class: "muted mono",
                                "expected {text_at(&drift, \"expected_hash\")} · live {text_at(&drift, \"live_hash\")}"
                            }
                            div { class: "muted", "Manual out-of-band edits differ from the migration ledger checksum." }
                            button {
                                class: "btn btn-secondary btn-sm",
                                disabled: !busy().is_empty(),
                                onclick: repair_diff,
                                "Generate Repair Diff"
                            }
                        }
                    }
                }
            }

            if editor_open() {
                div { class: "card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "New Migration" }
                            div { class: "card-sub", "Format: {format_label} · {engine_note(&engine)}" }
                        }
                        {status_pill("DRAFT", "amber")}
                    }
                    div { class: "card-pad stack",
                        div { class: "field",
                            label { "Revision name" }
                            input {
                                class: "input",
                                r#type: "text",
                                placeholder: "add users role column",
                                value: "{draft_name}",
                                oninput: move |event| draft_name.set(event.value()),
                            }
                        }
                        div { style: "display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;",
                            div { class: "field",
                                label { if is_sql_engine { "Up (.sql)" } else { "Up / Apply spec" } }
                                textarea {
                                    class: "sql-editor",
                                    rows: "14",
                                    spellcheck: "false",
                                    placeholder: "{up_placeholder}",
                                    value: "{draft_up}",
                                    oninput: move |event| draft_up.set(event.value()),
                                }
                            }
                            div { class: "field",
                                label { if is_sql_engine { "Down (.sql rollback)" } else { "Rollback spec (optional)" } }
                                textarea {
                                    class: "sql-editor",
                                    rows: "14",
                                    spellcheck: "false",
                                    placeholder: "{down_placeholder}",
                                    value: "{draft_down}",
                                    oninput: move |event| draft_down.set(event.value()),
                                }
                            }
                        }
                        div { class: "db-create-note",
                            {icon_markup("info")}
                            span { "Unsafe operations (drops, truncates, unfiltered mutations, immutable key changes) are blocked by bw-ast pre-flight until an owner or admin acknowledges them." }
                        }
                        div { class: "page-actions",
                            button {
                                class: "btn btn-primary",
                                disabled: !busy().is_empty(),
                                onclick: save_new,
                                if busy() == "save" { "Saving..." } else { "Save Pending Migration" }
                            }
                            button {
                                class: "btn btn-secondary",
                                disabled: !busy().is_empty(),
                                onclick: move |_| editor_open.set(false),
                                "Cancel"
                            }
                        }
                    }
                }
            }

            if snapshot.is_null() {
                div { class: "card card-pad",
                    {empty_state("No database selected", "Create or select a database on the Databases page to manage migrations.")}
                }
            } else {
                div { style: "display:grid;grid-template-columns:minmax(280px,360px) minmax(0,1fr);gap:16px;align-items:start;",
                    div { class: "card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Migration Ledger & Timeline" }
                                div { class: "card-sub", "{revisions.len()} revision(s) on {instance}" }
                            }
                        }
                        div { class: "card-pad",
                            if revisions.is_empty() {
                                {empty_state("No migrations yet", "Create a revision to see its script, pre-flight checks and execution history.")}
                            } else {
                                div { class: "stack",
                                    for revision in revisions.iter() {
                                        {
                                            let rev_id = text_at(revision, "id");
                                            let rev_id_click = rev_id.clone();
                                            let status = text_at(revision, "status");
                                            let checksum = text_at(revision, "checksum");
                                            let checksum_preview = if checksum.len() > 12 { format!("{}…", &checksum[..12]) } else { checksum.clone() };
                                            let is_selected = rev_id == selected_id();
                                            rsx! {
                                                button {
                                                    class: if is_selected { "btn btn-secondary" } else { "btn" },
                                                    style: "width:100%;text-align:left;padding:12px;display:block;",
                                                    onclick: move |_| {
                                                        selected_id.set(rev_id_click.clone());
                                                        acknowledge.set(false);
                                                        message.set(String::new());
                                                        error.set(String::new());
                                                    },
                                                    div { style: "display:flex;justify-content:space-between;gap:8px;align-items:center;",
                                                        span { class: "mono strong", "v{text_at(revision, \"version\")} · {text_at(revision, \"name\")}" }
                                                        {status_pill(&status, revision_status_tone(&status))}
                                                    }
                                                    div { class: "mono muted", style: "margin-top:6px;font-size:12px;",
                                                        "{rev_id}"
                                                    }
                                                    div { class: "mono muted", style: "margin-top:4px;font-size:12px;",
                                                        "checksum {checksum_preview} · actor {text_at(revision, \"actor\")} · {json_u64(revision, \"runtime_ms\")} ms"
                                                    }
                                                    div { class: "mono muted", style: "margin-top:4px;font-size:12px;",
                                                        "{text_at(revision, \"created_at\")}"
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
                                div { class: "card-title", { if selected_is_real { format!("{} · v{}", text_at(&selected, "name"), text_at(&selected, "version")) } else { "Migration Preview".to_string() } } }
                                div { class: "card-sub", "Engine-aware script, pre-flight inspector and execution logs" }
                            }
                            if selected_is_real {
                                div { class: "chip-row",
                                    {status_pill(&selected_status, revision_status_tone(&selected_status))}
                                    {status_pill(&text_at(&selected, "format"), "navy")}
                                }
                            }
                        }
                        div { class: "card-pad stack",
                            div { class: "chip-row",
                                button {
                                    class: if script_tab { "chip chip-active" } else { "chip" },
                                    onclick: move |_| active_tab.set("script".to_string()),
                                    "Script / Spec"
                                }
                                button {
                                    class: if dry_tab { "chip chip-active" } else { "chip" },
                                    onclick: move |_| active_tab.set("dry".to_string()),
                                    "Dry-Run & AST Pre-Flight ({risks.len()})"
                                }
                                button {
                                    class: if logs_tab { "chip chip-active" } else { "chip" },
                                    onclick: move |_| active_tab.set("logs".to_string()),
                                    "Execution History & Logs ({selected_log.len()})"
                                }
                            }

                            if !selected_is_real {
                                {empty_state("Select or create a migration", "The right pane shows the Up/Down script, engine pre-flight risks, CoW dry-run results, and execution history.")}
                            } else if script_tab {
                                div { class: "db-create-note",
                                    {icon_markup("info")}
                                    span { "{engine_note(&engine)}" }
                                }
                                div { class: "mono muted", style: "font-size:12px;",
                                    "checksum {text_at(&selected, \"checksum\")} · target branch {current_branch}"
                                }
                                div { style: "display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;",
                                    div {
                                        div { class: "card-title", if is_sql_engine { "Up · .sql" } else { "Apply spec" } }
                                        {pre_box(&text_at(&selected, "up"))}
                                    }
                                    div {
                                        div { class: "card-title", if is_sql_engine { "Down · rollback .sql" } else { "Rollback spec" } }
                                        if text_at(&selected, "down").is_empty() {
                                            {pre_box("-- No down script or spec. Backwrite uses the pre-apply snapshot for rollback.")}
                                        } else {
                                            {pre_box(&text_at(&selected, "down"))}
                                        }
                                    }
                                }
                                div { class: "page-actions",
                                    button {
                                        class: "btn btn-secondary",
                                        disabled: !busy().is_empty(),
                                        onclick: {
                                            let id = selected_id();
                                            move |_| dry_run(id.clone())
                                        },
                                        if busy() == format!("dry:{}", selected_id()) { "Dry-Running..." } else { "Dry-Run on CoW Branch" }
                                    }
                                    button {
                                        class: "btn btn-primary",
                                        disabled: !busy().is_empty(),
                                        onclick: {
                                            let id = selected_id();
                                            move |_| apply_revision(id.clone())
                                        },
                                        if busy() == format!("apply:{}", selected_id()) { "Applying..." } else if selected_status == "applied" { "Re-apply Migration" } else { "Apply Revision" }
                                    }
                                    if selected_status == "applied" {
                                        button {
                                            class: "btn btn-secondary",
                                            disabled: !busy().is_empty(),
                                            onclick: {
                                                let id = selected_id();
                                                move |_| rollback_revision(id.clone())
                                            },
                                            "Rollback"
                                        }
                                    }
                                }
                            } else if dry_tab {
                                if blocking {
                                    div { class: "db-create-warning",
                                        div { class: "strong", "Owner/admin acknowledgement required" }
                                        div { class: "muted", "This migration has blocking guardrail findings. Acknowledge to allow dry-run or apply." }
                                        button {
                                            r#type: "button",
                                            class: if acknowledge() { "db-toggle db-toggle-on" } else { "db-toggle" },
                                            onclick: move |_| acknowledge.set(!acknowledge()),
                                            span { class: "db-toggle-dot" }
                                            span { if acknowledge() { "Acknowledged as owner/admin" } else { "Acknowledge blocking risks" } }
                                        }
                                    }
                                }
                                if risks.is_empty() {
                                    {empty_state("No pre-flight findings", "The migration passed engine guardrail checks. Run the CoW dry-run to verify runtime behavior.")}
                                } else {
                                    div { class: "stack",
                                        for risk in risks.iter() {
                                            {
                                                let severity = text_at(risk, "severity");
                                                rsx! {
                                                    div { class: "db-policy-item", style: "align-items:flex-start;",
                                                        {status_pill(&severity.to_uppercase(), risk_tone(&severity))}
                                                        div {
                                                            div { class: "strong", {text_at(risk, "title")} }
                                                            div { class: "muted", {text_at(risk, "message")} }
                                                            div { class: "mono muted", style: "font-size:11px;", {text_at(risk, "code")} }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if !selected_dry_run.is_null() {
                                    div { class: "card card-pad",
                                        div { class: "card-title", "CoW Dry-Run Result" }
                                        div { class: "mono muted",
                                            "branch {text_at(&selected_dry_run, \"dry_run_branch\")} · {json_u64(&selected_dry_run, \"duration_ms\")} ms · rows {json_u64(&selected_dry_run, \"rows_affected\")} · discarded {selected_dry_run.get(\"discarded\").and_then(Value::as_bool).unwrap_or(true)}"
                                        }
                                        if !selected_dry_run.get("log").is_none() {
                                            {pre_box(&api::pretty(selected_dry_run.get("log").unwrap_or(&Value::Null)))}
                                        }
                                    }
                                }
                            } else {
                                if selected_log.is_empty() && selected_rollback_log.is_empty() {
                                    {empty_state("No execution history yet", "Apply this migration to record per-statement timing, logs and the pre-apply snapshot ID.")}
                                } else {
                                    if !text_at(&selected, "snapshot_id").is_empty() {
                                        div { class: "db-create-note",
                                            {icon_markup("shield-tick")}
                                            span { "Pre-apply snapshot: {text_at(&selected, \"snapshot_id\")} · applied on {text_at(&selected, \"applied_branch\")} at {text_at(&selected, \"applied_at\")}" }
                                        }
                                    }
                                    div { class: "table-wrap",
                                        table { class: "data-table",
                                            thead {
                                                tr {
                                                    th { "Statement" }
                                                    th { "Status" }
                                                    th { "Duration" }
                                                    th { "Detail" }
                                                }
                                            }
                                            tbody {
                                                for entry in selected_log.iter() {
                                                    tr {
                                                        td { class: "mono sql-cell", {text_at(entry, "statement")} }
                                                        td { {status_pill(if entry.get("ok").and_then(Value::as_bool).unwrap_or(false) { "OK" } else { "FAIL" }, if entry.get("ok").and_then(Value::as_bool).unwrap_or(false) { "green" } else { "red" })} }
                                                        td { class: "mono", "{json_u64(entry, \"duration_ms\")} ms" }
                                                        td { class: "mono muted", {text_at(entry, "detail")} }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    if !selected_rollback_log.is_empty() {
                                        div { class: "card-title", "Rollback Log" }
                                        div { class: "table-wrap",
                                            table { class: "data-table",
                                                thead {
                                                    tr {
                                                        th { "Statement" }
                                                        th { "Status" }
                                                        th { "Duration" }
                                                    }
                                                }
                                                tbody {
                                                    for entry in selected_rollback_log.iter() {
                                                        tr {
                                                            td { class: "mono sql-cell", {text_at(entry, "statement")} }
                                                            td { class: "mono", if entry.get("ok").and_then(Value::as_bool).unwrap_or(false) { "OK" } else { "FAIL" } }
                                                            td { class: "mono", "{json_u64(entry, \"duration_ms\")} ms" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "page-actions",
                                    button {
                                        class: "btn btn-secondary",
                                        disabled: !busy().is_empty() || selected_status != "applied",
                                        onclick: {
                                            let id = selected_id();
                                            move |_| rollback_revision(id.clone())
                                        },
                                        if busy() == format!("rollback:{}", selected_id()) { "Rolling back..." } else { "Rollback with Down / Snapshot" }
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
                                div { class: "card-title", "Changesets" }
                                div { class: "card-sub", "Live GET /v1/changesets" }
                            }
                        }
                        div { class: "card-pad",
                            if state.changesets.is_empty() {
                                {empty_state("No changesets", "Capture or save a changeset through the daemon or CLI to see it here.")}
                            } else {
                                div { class: "table-wrap",
                                    table { class: "data-table",
                                        thead {
                                            tr {
                                                th { "ID" }
                                                th { "Name" }
                                                th { "Status" }
                                                th { "Created" }
                                            }
                                        }
                                        tbody {
                                            for item in state.changesets.iter() {
                                                tr {
                                                    td { class: "mono strong", {text_at(item, "id")} }
                                                    td { {text_at(item, "name")} }
                                                    td { {status_pill(&text_at(item, "status"), tone_for_status(&text_at(item, "status")))} }
                                                    td { class: "mono muted", {text_at(item, "created_at")} }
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
                                div { class: "card-title", "Releases" }
                                div { class: "card-sub", "Live GET /v1/releases" }
                            }
                        }
                        div { class: "card-pad",
                            if state.releases.is_empty() {
                                {empty_state("No releases", "Create a release through the daemon API or CLI to see it here.")}
                            } else {
                                div { class: "table-wrap",
                                    table { class: "data-table",
                                        thead {
                                            tr {
                                                th { "ID" }
                                                th { "Title" }
                                                th { "Status" }
                                                th { "Created" }
                                            }
                                        }
                                        tbody {
                                            for item in state.releases.iter() {
                                                tr {
                                                    td { class: "mono strong", {text_at(item, "id")} }
                                                    td { {text_at(item, "title")} }
                                                    td { {status_pill(&text_at(item, "status"), tone_for_status(&text_at(item, "status")))} }
                                                    td { class: "mono muted", {text_at(item, "created_at")} }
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
