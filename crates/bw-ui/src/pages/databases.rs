// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{navigate, spawn_load_schema, spawn_refresh, StudioState};
use crate::ui::{
    auth_banner, badge, empty_state, format_bytes, icon_markup, num_at, page_title, stat_card,
    status_pill, text_at, StyledSelect,
};
use crate::Page;
use dioxus::prelude::*;
use serde_json::{json, Value};

const BRANCH_LIMIT: usize = 50;

fn suggest_instance_name(instances: &[Value]) -> String {
    let taken: Vec<String> = instances
        .iter()
        .map(|instance| text_at(instance, "name"))
        .collect();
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

fn engine_display_name(engine: &str) -> &'static str {
    match engine {
        "postgres" => "PostgreSQL",
        "mysql" => "MySQL",
        "mariadb" => "MariaDB",
        "sqlite" => "SQLite",
        "duckdb" => "DuckDB",
        "valkey" => "Valkey",
        "mongodb" => "MongoDB",
        "clickhouse" => "ClickHouse",
        _ => "Database",
    }
}

fn engine_logo(engine: &str) -> Element {
    if let Some(src) = crate::engine_logos::engine_logo_data_uri(engine) {
        rsx! { img { class: "db-engine-logo", src, alt: "", aria_hidden: "true" } }
    } else {
        icon_markup("database")
    }
}

fn engine_tone(engine: &str) -> &'static str {
    match engine {
        "postgres" => "blue",
        "mysql" => "amber",
        "mariadb" => "brown",
        "sqlite" => "teal",
        "duckdb" => "violet",
        "valkey" => "red",
        "mongodb" => "green",
        "clickhouse" => "slate",
        _ => "slate",
    }
}

fn create_stage_label(stage: &str) -> &'static str {
    match stage {
        "resolving" => "Resolving engine release",
        "downloading" => "Downloading engine",
        "verifying" => "Verifying download",
        "configuring" => "Configuring database",
        "starting" => "Starting database",
        "importing" => "Importing source data",
        "ready" => "Database ready",
        "error" => "Creation failed",
        _ => "Preparing database",
    }
}

const IMPORT_PROVIDERS: [(&str, &str, &str, &str); 10] = [
    (
        "neon",
        "Neon",
        "postgresql://user:password@ep-example.region.aws.neon.tech/dbname?sslmode=require",
        "PostgreSQL · TLS verified",
    ),
    (
        "supabase",
        "Supabase",
        "postgresql://postgres:password@db.<project-ref>.supabase.co:5432/postgres?sslmode=require",
        "PostgreSQL · TLS verified",
    ),
    (
        "postgres",
        "PostgreSQL · RDS · Cloud SQL · on-prem",
        "postgresql://user:password@host:5432/dbname?sslmode=require",
        "PostgreSQL family",
    ),
    (
        "mysql",
        "MySQL",
        "mysql://user:password@host:3306/dbname",
        "MySQL family",
    ),
    (
        "mariadb",
        "MariaDB",
        "mariadb://user:password@host:3306/dbname",
        "MariaDB family",
    ),
    (
        "sqlite",
        "SQLite file",
        "file:///absolute/path/to/database.sqlite",
        "Local SQLite file",
    ),
    (
        "duckdb",
        "DuckDB file",
        "file:///absolute/path/to/database.duckdb",
        "Local DuckDB file",
    ),
    (
        "mongodb",
        "MongoDB · Atlas · on-prem",
        "mongodb://user:password@host:27017/dbname",
        "MongoDB document database",
    ),
    (
        "valkey",
        "Valkey · Redis-compatible",
        "valkey://user:password@host:6379/0",
        "Valkey key-value store",
    ),
    (
        "clickhouse",
        "ClickHouse · Cloud · on-prem",
        "clickhouse://user:password@host:8123/dbname",
        "ClickHouse analytical database",
    ),
];

fn import_provider_entry(provider: &str) -> (&'static str, &'static str, &'static str) {
    IMPORT_PROVIDERS
        .iter()
        .find(|(id, _, _, _)| *id == provider)
        .map(|(_, label, placeholder, hint)| (*label, *placeholder, *hint))
        .unwrap_or((
            "External database",
            "postgresql://user:password@host:5432/dbname",
            "",
        ))
}

fn reset_import_ui(
    mut source_mode: Signal<String>,
    mut provider: Signal<String>,
    mut uri: Signal<String>,
    mut mode: Signal<String>,
    mut row_limit: Signal<String>,
    mut mask_pii: Signal<bool>,
) {
    source_mode.set("empty".to_string());
    provider.set("neon".to_string());
    uri.set(String::new());
    mode.set("full_mirror".to_string());
    row_limit.set("1000".to_string());
    mask_pii.set(true);
}

fn engine_is_primary_daemon(engine: &str) -> bool {
    matches!(
        engine,
        "postgres" | "mysql" | "mariadb" | "mongodb" | "clickhouse"
    )
}

fn engine_supports_extensions(engine: &str) -> bool {
    matches!(engine, "postgres" | "duckdb")
}

fn capability_labels(entry: &Value) -> Vec<&'static str> {
    let Some(caps) = entry.get("capabilities") else {
        return Vec::new();
    };
    let mut labels = Vec::new();
    let checks = [
        ("supports_networking", "TCP"),
        ("supports_replication", "CDC"),
        ("supports_point_in_time_recovery", "PITR"),
        ("supports_logical_backup", "Backup"),
        ("supports_extensions", "Extensions"),
        ("supports_hot_upgrade", "Hot upgrade"),
        ("supports_transactions", "Transactions"),
        ("supports_multi_database", "Multi-DB"),
    ];
    for (key, label) in checks {
        if caps.get(key).and_then(Value::as_bool).unwrap_or(false) {
            labels.push(label);
        }
    }
    labels
}

fn engine_groups(catalog: &[Value], needle: &str) -> Vec<(String, Vec<Value>)> {
    let mut groups: Vec<(String, Vec<Value>)> = Vec::new();
    for entry in catalog.iter() {
        let engine = text_at(entry, "engine");
        if let Some((_, versions)) = groups.iter_mut().find(|(name, _)| name == &engine) {
            versions.push(entry.clone());
        } else {
            groups.push((engine, vec![entry.clone()]));
        }
    }
    if needle.is_empty() {
        return groups;
    }
    groups
        .into_iter()
        .filter(|(engine, versions)| {
            let mut haystack = format!("{} {}", engine, engine_display_name(engine));
            for entry in versions {
                haystack.push(' ');
                haystack.push_str(&text_at(entry, "version"));
                haystack.push(' ');
                haystack.push_str(&text_at(entry, "full_version"));
                haystack.push(' ');
                haystack.push_str(&text_at(entry, "notes"));
            }
            haystack.to_lowercase().contains(needle)
        })
        .collect()
}

fn default_version_for(catalog: &[Value], engine: &str) -> String {
    catalog
        .iter()
        .find(|entry| {
            text_at(entry, "engine") == engine
                && entry
                    .get("is_default")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
        })
        .or_else(|| {
            catalog
                .iter()
                .find(|entry| text_at(entry, "engine") == engine)
        })
        .map(|entry| text_at(entry, "version"))
        .unwrap_or_default()
}

fn catalog_entry<'a>(catalog: &'a [Value], engine: &str, version: &str) -> Option<&'a Value> {
    catalog
        .iter()
        .find(|entry| text_at(entry, "engine") == engine && text_at(entry, "version") == version)
}

fn branches_for_instance(state: &StudioState, name: &str) -> Vec<Value> {
    if let Some(entry) = state
        .instance_branches
        .iter()
        .find(|item| text_at(item, "instance") == name)
    {
        return entry
            .get("branches")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
    }
    if name == state.instance {
        return state.branches.clone();
    }
    Vec::new()
}

fn branch_names(branches: &[Value]) -> Vec<String> {
    branches
        .iter()
        .filter_map(|branch| branch.get("name").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

fn quota_percent(non_main_count: usize) -> f64 {
    ((non_main_count as f64 / BRANCH_LIMIT as f64) * 100.0).clamp(0.0, 100.0)
}

fn submit_create(
    mut studio: Signal<StudioState>,
    name: String,
    engine: String,
    version: String,
    port: Option<u16>,
    auto_port: bool,
    memory_mb: Option<u32>,
    extensions: Vec<String>,
    auto_switch: bool,
    import_request: Option<Value>,
    mut creating: Signal<bool>,
    mut create_error: Signal<String>,
    mut create_result: Signal<Option<Value>>,
    mut create_progress: Signal<Option<Value>>,
) {
    let token = studio.read().token.trim().to_string();
    creating.set(true);
    create_error.set(String::new());
    create_progress.set(Some(json!({
        "stage": "resolving",
        "pct": 1,
        "message": "Starting database creation..."
    })));
    let display_name = name.clone();
    let progress_id = format!("create-{}", chrono::Utc::now().timestamp_millis());
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));

    let poll_stop = stop.clone();
    let poll_token = token.clone();
    let poll_id = progress_id.clone();
    spawn(async move {
        for _ in 0..2400 {
            api::sleep_ms(300).await;
            if poll_stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            let response = api::get_json(
                &format!("/v1/engines/create-progress/{poll_id}"),
                &poll_token,
            )
            .await;
            if poll_stop.load(std::sync::atomic::Ordering::Relaxed) {
                break;
            }
            if response.ok && response.data.get("stage").and_then(Value::as_str).is_some() {
                let stage = response
                    .data
                    .get("stage")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                create_progress.set(Some(response.data));
                if stage == "ready" || stage == "error" {
                    break;
                }
            }
        }
    });

    spawn(async move {
        let payload = json!({
            "name": name,
            "engine": engine,
            "version": version,
            "port": port,
            "auto_port": auto_port,
            "memory_mb": memory_mb,
            "extensions": extensions,
            "auto_switch": auto_switch,
            "progress_id": progress_id,
        });
        let response = api::post_json("/v1/engines/instances", &token, &payload).await;
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if response.status == 401 {
            creating.set(false);
            let message = api::error_message(&response);
            studio.write().auth_blocked = true;
            studio.write().auth_message = message.clone();
            create_error.set(message.clone());
            create_progress.set(Some(json!({
                "stage": "error",
                "pct": 100,
                "message": message
            })));
            return;
        }
        if response.ok {
            if let Some(request) = import_request {
                let provider_label = request
                    .get("provider_label")
                    .and_then(Value::as_str)
                    .unwrap_or("source")
                    .to_string();
                create_progress.set(Some(json!({
                    "stage": "importing",
                    "pct": 92,
                    "message": format!("Copying schema and data from {provider_label} into '{display_name}' (read-only source session)...")
                })));
                let import_payload = json!({
                    "instance": display_name,
                    "source_uri": request.get("source_uri").and_then(Value::as_str).unwrap_or(""),
                    "mode": request.get("mode").cloned().unwrap_or(json!({})),
                });
                let import_response = api::post_json("/v1/import", &token, &import_payload).await;
                creating.set(false);
                if import_response.status == 401 {
                    let message = api::error_message(&import_response);
                    studio.write().auth_blocked = true;
                    studio.write().auth_message = message.clone();
                    create_error.set(message.clone());
                    create_progress.set(Some(json!({
                        "stage": "error",
                        "pct": 100,
                        "message": message
                    })));
                    return;
                }
                if !import_response.ok {
                    let message = format!(
                        "Local database '{display_name}' was created, but importing from {provider_label} failed: {}. The source database was not changed.",
                        api::error_message(&import_response)
                    );
                    create_error.set(message.clone());
                    create_progress.set(Some(json!({
                        "stage": "error",
                        "pct": 100,
                        "message": message
                    })));
                    spawn_refresh(studio);
                    return;
                }
                let receipt = import_response.data.clone();
                let mut merged = response.data.clone();
                let ready = format!(
                    "Imported {} table(s) and {} row(s) from {}. The source was read only.",
                    num_at(&receipt, "tables_imported"),
                    num_at(&receipt, "rows_imported"),
                    provider_label
                );
                merged["import"] = receipt;
                create_progress.set(Some(json!({
                    "stage": "ready",
                    "pct": 100,
                    "message": ready
                })));
                create_result.set(Some(merged));
                studio.write().studio_toast =
                    format!("Database '{display_name}' created and imported");
                spawn_refresh(studio);
                return;
            }
            creating.set(false);
            let port = num_at(&response.data, "port");
            let ready = if port == 0 {
                "Database provisioned and ready in embedded mode".to_string()
            } else {
                format!("Database provisioned and ready on :{port}")
            };
            create_progress.set(Some(json!({
                "stage": "ready",
                "pct": 100,
                "message": ready
            })));
            create_result.set(Some(response.data.clone()));
            studio.write().studio_toast = format!("Database '{display_name}' created");
            spawn_refresh(studio);
        } else {
            creating.set(false);
            let message = api::error_message(&response);
            create_error.set(message.clone());
            create_progress.set(Some(json!({
                "stage": "error",
                "pct": 100,
                "message": message
            })));
        }
    });
}

pub fn page(mut studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let state = studio.read().clone();
    let needle = state.engine_filter.trim().to_lowercase();
    let mut groups = engine_groups(&state.catalog, &needle);
    if state.scope_engine != "all" {
        groups.retain(|(engine, _)| engine == &state.scope_engine);
    }
    let scoped_instances: Vec<Value> = state
        .instances
        .iter()
        .filter(|instance| {
            let engine = text_at(instance, "engine");
            let name = text_at(instance, "name");
            (state.scope_engine == "all" || engine == state.scope_engine)
                && (state.scope_instance == "all" || name == state.scope_instance)
        })
        .cloned()
        .collect();
    let catalog_match_count: usize = groups.iter().map(|(_, versions)| versions.len()).sum();
    let cached_count = state
        .catalog
        .iter()
        .filter(|entry| {
            entry
                .get("cached")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .count();
    let running_count = scoped_instances
        .iter()
        .filter(|instance| {
            instance
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .count();
    let total_instances = format!("{}", scoped_instances.len());
    let instance_hint = format!(
        "{running_count} running · {} owned · {cached_count} catalog release(s) cached",
        state.instances.len()
    );
    let engine_family_count = format!("{}", groups.len());
    let engine_hint = format!("{catalog_match_count} pinned release(s) available");
    let non_main_branches = state
        .branches
        .iter()
        .filter(|branch| text_at(branch, "name") != "main")
        .count();
    let branch_value = format!("{non_main_branches}");
    let branch_hint = format!("{non_main_branches} / {BRANCH_LIMIT} branch slots used");
    let free_disk = num_at(&state.metrics, "available_disk_bytes");
    let free_disk_label = format_bytes(free_disk);
    let refresh_label = if state.loading {
        "Refreshing..."
    } else {
        "Refresh"
    };

    let active_primary = state
        .instances
        .iter()
        .find(|instance| {
            instance
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && engine_is_primary_daemon(&text_at(instance, "engine"))
        })
        .cloned();

    let mut active_tab = use_signal(|| "instances".to_string());
    let mut view_mode = use_signal(|| "cards".to_string());
    let mut create_open = use_signal(|| false);
    let mut create_step = use_signal(|| 1usize);
    let mut create_name = use_signal(|| suggest_instance_name(&state.instances));
    let mut create_engine = use_signal(String::new);
    let mut create_version = use_signal(String::new);
    let mut create_port = use_signal(String::new);
    let mut create_auto_port = use_signal(|| true);
    let mut create_memory = use_signal(|| "64".to_string());
    let mut create_extensions = use_signal(String::new);
    let mut create_auto_switch = use_signal(|| false);
    let mut create_advanced = use_signal(|| false);
    let mut create_error = use_signal(String::new);
    let creating = use_signal(|| false);
    let mut create_result = use_signal(|| None::<Value>);
    let create_progress = use_signal(|| None::<Value>);
    let mut create_source_mode = use_signal(|| "empty".to_string());
    let mut import_provider = use_signal(|| "neon".to_string());
    let mut import_conn_method = use_signal(|| "uri".to_string());
    let mut import_uri = use_signal(String::new);
    let mut import_uri_reveal = use_signal(|| false);
    let mut import_host = use_signal(String::new);
    let mut import_port = use_signal(|| "5432".to_string());
    let mut import_dbname = use_signal(|| "postgres".to_string());
    let mut import_user = use_signal(|| "postgres".to_string());
    let mut import_password = use_signal(String::new);
    let mut import_ssl = use_signal(|| "require".to_string());
    let mut import_sb_ref = use_signal(String::new);
    let mut import_sb_region = use_signal(|| "us-east-1".to_string());
    let mut import_sb_pool = use_signal(|| "5432".to_string());
    let mut import_env_blob = use_signal(String::new);
    let mut import_file_path = use_signal(String::new);
    let mut import_mode = use_signal(|| "full_mirror".to_string());
    let mut import_row_limit = use_signal(|| "1000".to_string());
    let mut import_mask_pii = use_signal(|| true);
    let mut connect_open = use_signal(|| false);
    let mut connect_name = use_signal(String::new);
    let mut connect_engine = use_signal(String::new);
    let mut connect_version = use_signal(String::new);
    let mut connect_provider = use_signal(|| "postgres".to_string());
    let mut connect_uri = use_signal(String::new);
    let mut connect_mode = use_signal(|| "full_mirror".to_string());
    let mut connect_row_limit = use_signal(|| "1000".to_string());
    let mut connect_mask_pii = use_signal(|| true);
    let mut connect_cfg = use_signal(ConnectFormState::default);
    let mut connect_error = use_signal(String::new);
    let mut connect_creating = use_signal(|| false);
    let mut connect_result = use_signal(|| None::<Value>);
    let mut connect_progress = use_signal(|| None::<Value>);

    use_effect(move || {
        let catalog = studio.read().catalog.clone();
        if catalog.is_empty() {
            return;
        }
        let current_engine = create_engine();
        let current_version = create_version();
        let valid = catalog.iter().any(|entry| {
            text_at(entry, "engine") == current_engine
                && text_at(entry, "version") == current_version
        });
        if !valid {
            let default = catalog
                .iter()
                .find(|entry| {
                    entry
                        .get("is_default")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                })
                .or_else(|| catalog.first());
            if let Some(entry) = default {
                create_engine.set(text_at(entry, "engine"));
                create_version.set(text_at(entry, "version"));
            }
        }
    });

    let engine_ids: Vec<String> = groups.iter().map(|(engine, _)| engine.clone()).collect();
    let engine_options: Vec<(String, String)> = groups
        .iter()
        .map(|(engine, versions)| {
            (
                engine.clone(),
                format!(
                    "{} · {} pinned versions",
                    engine_display_name(engine),
                    versions.len()
                ),
            )
        })
        .collect();
    let selected_engine = {
        let current = create_engine();
        if current.is_empty() {
            engine_ids.first().cloned().unwrap_or_default()
        } else {
            current
        }
    };
    let version_options: Vec<(String, String)> = state
        .catalog
        .iter()
        .filter(|entry| text_at(entry, "engine") == selected_engine)
        .map(|entry| {
            let version = text_at(entry, "version");
            let full = text_at(entry, "full_version");
            let cached = entry
                .get("cached")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let lts = entry
                .get("upstream_lts")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let label = format!(
                "{version} · {full}{}{}",
                if lts { " · LTS" } else { "" },
                if cached {
                    " · cached"
                } else {
                    " · not cached"
                }
            );
            (version, label)
        })
        .collect();
    let selected_version = {
        let current = create_version();
        if version_options
            .iter()
            .any(|(version, _)| version == &current)
        {
            current
        } else {
            version_options
                .first()
                .map(|(version, _)| version.clone())
                .unwrap_or_default()
        }
    };
    let selected_entry =
        catalog_entry(&state.catalog, &selected_engine, &selected_version).cloned();
    let selected_mode = selected_entry
        .as_ref()
        .map(|entry| text_at(entry, "mode"))
        .unwrap_or_default();
    let selected_is_embedded = selected_mode == "embedded";
    let selected_default_port = selected_entry
        .as_ref()
        .map(|entry| num_at(entry, "default_port"))
        .unwrap_or(0);
    let selected_default_port_label = if selected_default_port == 0 {
        "embedded".to_string()
    } else {
        selected_default_port.to_string()
    };
    let selected_idle_ram = selected_entry
        .as_ref()
        .map(|entry| text_at(entry, "idle_ram_mb"))
        .unwrap_or_default();
    let selected_source = selected_entry
        .as_ref()
        .map(|entry| text_at(entry, "upstream_source"))
        .unwrap_or_default();
    let review_port_label = if selected_is_embedded {
        "embedded".to_string()
    } else if create_auto_port() {
        "auto".to_string()
    } else if create_port().trim().is_empty() {
        selected_default_port.to_string()
    } else {
        create_port().trim().to_string()
    };
    let selected_primary = engine_is_primary_daemon(&selected_engine);
    let selected_supports_extensions = engine_supports_extensions(&selected_engine);
    let active_primary_name = active_primary
        .as_ref()
        .map(|instance| text_at(instance, "name"))
        .unwrap_or_default();
    let active_primary_spec = active_primary
        .as_ref()
        .map(|instance| {
            format!(
                "{}@{}",
                text_at(instance, "engine"),
                text_at(instance, "version")
            )
        })
        .unwrap_or_default();
    let name_conflicts_with_active = active_primary
        .as_ref()
        .map(|instance| text_at(instance, "name") == create_name().trim())
        .unwrap_or(false);
    let create_name_conflict = state
        .instances
        .iter()
        .any(|instance| text_at(instance, "name") == create_name().trim());
    let will_conflict = active_primary.is_some()
        && selected_primary
        && !name_conflicts_with_active
        && !create_auto_switch();
    let provider_options: Vec<(String, String)> = IMPORT_PROVIDERS
        .iter()
        .map(|(id, label, _, _)| ((*id).to_string(), (*label).to_string()))
        .collect();
    let import_mode_options = if selected_engine == "duckdb" {
        vec![(
            "full_mirror".to_string(),
            "Full mirror · schema and rows".to_string(),
        )]
    } else {
        vec![
            (
                "full_mirror".to_string(),
                "Full mirror · schema and rows".to_string(),
            ),
            (
                "schema_only".to_string(),
                "Schema only · no rows".to_string(),
            ),
            (
                "bounded_subset".to_string(),
                "Bounded subset · row limit".to_string(),
            ),
        ]
    };
    let import_provider_id = import_provider();
    let (import_provider_label, import_provider_placeholder, import_provider_hint) =
        import_provider_entry(&import_provider_id);
    let import_check = if create_source_mode() == "external" {
        let uri = import_uri();
        if !uri.trim().is_empty() {
            crate::branch_model::validate_import_source(&import_provider_id, &selected_engine, &uri)
                .err()
                .unwrap_or_default()
                .to_string()
        } else if crate::branch_model::import_provider_target(&import_provider_id)
            .is_some_and(|target| target != selected_engine)
        {
            format!(
                "The selected provider needs a {} target engine. Select it in step 1 or choose the matching provider.",
                crate::branch_model::import_provider_target(&import_provider_id).unwrap_or("matching")
            )
        } else {
            String::new()
        }
    } else {
        String::new()
    };
    let create_disabled = creating()
        || selected_entry.is_none()
        || will_conflict
        || create_name().trim().is_empty()
        || create_name_conflict
        || !import_check.is_empty()
        || (create_source_mode() == "external" && import_uri().trim().is_empty());

    let connect_engine_value = {
        let current = connect_engine();
        if engine_ids.contains(&current) {
            current
        } else if engine_ids.iter().any(|engine| engine == "postgres") {
            "postgres".to_string()
        } else {
            engine_ids.first().cloned().unwrap_or_default()
        }
    };
    let connect_version_options: Vec<(String, String)> = state
        .catalog
        .iter()
        .filter(|entry| text_at(entry, "engine") == connect_engine_value)
        .map(|entry| {
            let version = text_at(entry, "version");
            let full = text_at(entry, "full_version");
            let cached = entry
                .get("cached")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let lts = entry
                .get("upstream_lts")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let label = format!(
                "{version} · {full}{}{}",
                if lts { " · LTS" } else { "" },
                if cached {
                    " · cached"
                } else {
                    " · not cached"
                }
            );
            (version, label)
        })
        .collect();
    let connect_version_value = {
        let current = connect_version();
        if connect_version_options
            .iter()
            .any(|(version, _)| version == &current)
        {
            current
        } else {
            connect_version_options
                .first()
                .map(|(version, _)| version.clone())
                .unwrap_or_default()
        }
    };
    let connect_provider_value = connect_provider();
    let (connect_provider_label, connect_provider_placeholder, _connect_provider_hint) =
        import_provider_entry(&connect_provider_value);
    let connect_mode_options: Vec<(String, String)> = if connect_engine_value == "duckdb" {
        vec![(
            "full_mirror".to_string(),
            "Full mirror · schema and rows".to_string(),
        )]
    } else {
        vec![
            (
                "full_mirror".to_string(),
                "Full mirror · schema and rows".to_string(),
            ),
            (
                "schema_only".to_string(),
                "Schema only · no rows".to_string(),
            ),
            (
                "bounded_subset".to_string(),
                "Bounded subset · row limit".to_string(),
            ),
        ]
    };
    let connect_validation = if connect_uri().trim().is_empty() {
        String::new()
    } else {
        crate::branch_model::validate_import_source(
            &connect_provider_value,
            &connect_engine_value,
            &connect_uri(),
        )
        .err()
        .unwrap_or("")
        .to_string()
    };
    let connect_name_conflict = state
        .instances
        .iter()
        .any(|instance| text_at(instance, "name") == connect_name().trim());
    let connect_disabled = connect_creating()
        || connect_name().trim().is_empty()
        || connect_uri().trim().is_empty()
        || connect_name_conflict
        || !connect_validation.is_empty();

    let metrics_branches_created = num_at(&state.metrics, "branches_created");
    let metrics_branches_deleted = num_at(&state.metrics, "branches_deleted");
    let metrics_imports = num_at(&state.metrics, "imports_completed");
    let metrics_import_bytes = format_bytes(num_at(&state.metrics, "import_bytes_total"));
    let metrics_policy_denials = num_at(&state.metrics, "policy_denials");

    rsx! {
        div { class: "page db-page",
            div { class: "page-head",
                {page_title(
                    "Databases",
                    "Create a real local database, choose a pinned engine build, and manage CoW branches"
                )}
                div { class: "page-actions",
                    button {
                        class: "btn btn-secondary",
                        onclick: move |_| spawn_refresh(studio),
                        {icon_markup("refresh")}
                        span { "{refresh_label}" }
                    }
                    button {
                        id: "db-connect-open",
                        class: "btn btn-secondary",
                        onclick: move |_| {
                            let st = studio.peek();
                            let engine = if st.catalog.iter().any(|entry| text_at(entry, "engine") == "postgres") {
                                "postgres".to_string()
                            } else {
                                st.catalog.first().map(|entry| text_at(entry, "engine")).unwrap_or_default()
                            };
                            let version = default_version_for(&st.catalog, &engine);
                            connect_name.set(suggest_instance_name(&st.instances));
                            connect_engine.set(engine);
                            connect_version.set(version);
                            connect_provider.set("postgres".to_string());
                            connect_uri.set(String::new());
                            connect_mode.set("full_mirror".to_string());
                            connect_row_limit.set("1000".to_string());
                            connect_error.set(String::new());
                            connect_creating.set(false);
                            connect_result.set(None);
                            connect_progress.set(None);
                            connect_open.set(true);
                        },
                        {icon_markup("database")}
                        span { "Connect existing database" }
                    }
                    button {
                        class: "btn btn-primary",
                        onclick: move |_| {
                            create_name.set(suggest_instance_name(&studio.peek().instances));
                            create_error.set(String::new());
                            create_result.set(None);
                            create_step.set(1);
                            reset_import_ui(create_source_mode, import_provider, import_uri, import_mode, import_row_limit, import_mask_pii);
                            create_open.set(true);
                        },
                        {icon_markup("plus")}
                        span { "New database" }
                    }
                }
            }
            {auth_banner(&state)}

            div { class: "db-policy-strip",
                div { class: "db-policy-item",
                    span { class: "db-policy-dot" }
                    div {
                        div { class: "strong", "OSS local mode" }
                        div { class: "muted", "One active primary database at a time. Saved instances stay on disk and can be switched." }
                    }
                }
                div { class: "db-policy-item",
                    span { class: "db-policy-dot db-policy-dot-teal" }
                    div {
                        div { class: "strong", "Copy-on-Write branches" }
                        div { class: "muted", "Up to {BRANCH_LIMIT} branches per instance, isolated from main." }
                    }
                }
                if let Some(active) = active_primary.clone() {
                    div { class: "db-policy-item db-policy-active",
                        span { class: "db-policy-dot db-policy-dot-amber" }
                        div {
                            div { class: "strong", "Active primary: {text_at(&active, \"name\")}" }
                            div { class: "muted mono", "{text_at(&active, \"engine\")}@{text_at(&active, \"version\")} · port {num_at(&active, \"port\")}" }
                        }
                    }
                }
            }

            div { class: "grid-4",
                {stat_card("Local Databases", &total_instances, &instance_hint, "teal")}
                {stat_card("Engine Families", &engine_family_count, &engine_hint, "navy")}
                {stat_card("CoW Branches", &branch_value, &branch_hint, "green")}
                {stat_card("Free Disk", &free_disk_label, "Available to the daemon home", "amber")}
            }

            div { class: "db-metrics-strip",
                div { class: "db-metric-item",
                    span { class: "db-meta-label", "Branches created" }
                    span { class: "mono strong", "{metrics_branches_created}" }
                }
                div { class: "db-metric-item",
                    span { class: "db-meta-label", "Branches deleted" }
                    span { class: "mono strong", "{metrics_branches_deleted}" }
                }
                div { class: "db-metric-item",
                    span { class: "db-meta-label", "Imports" }
                    span { class: "mono strong", "{metrics_imports}" }
                    span { class: "mono muted", "{metrics_import_bytes}" }
                }
                div { class: "db-metric-item",
                    span { class: "db-meta-label", "Policy denials" }
                    span { class: "mono strong", "{metrics_policy_denials}" }
                }
                div { class: "db-metric-item",
                    span { class: "db-meta-label", "Daemon disk free" }
                    span { class: "mono strong", "{free_disk_label}" }
                }
            }

            div { class: "db-tabs-row",
                div { class: "db-tabs",
                    button {
                        r#type: "button",
                        class: if active_tab() == "instances" { "db-tab db-tab-active" } else { "db-tab" },
                        onclick: move |_| active_tab.set("instances".to_string()),
                        {icon_markup("database")}
                        span { "Databases" }
                        span { class: "db-tab-count", "{scoped_instances.len()}" }
                    }
                    button {
                        r#type: "button",
                        class: if active_tab() == "catalog" { "db-tab db-tab-active" } else { "db-tab" },
                        onclick: move |_| active_tab.set("catalog".to_string()),
                        {icon_markup("layout-grid")}
                        span { "Engine Catalog" }
                        span { class: "db-tab-count", "{groups.len()}" }
                    }
                }
                div { class: "db-view-toggle",
                    button {
                        r#type: "button",
                        class: if view_mode() == "cards" { "db-view-btn db-view-btn-active" } else { "db-view-btn" },
                        onclick: move |_| view_mode.set("cards".to_string()),
                        {icon_markup("layout-grid")}
                        span { "Cards" }
                    }
                    button {
                        r#type: "button",
                        class: if view_mode() == "table" { "db-view-btn db-view-btn-active" } else { "db-view-btn" },
                        onclick: move |_| view_mode.set("table".to_string()),
                        {icon_markup("results-table")}
                        span { "Table" }
                    }
                }
            }

            if active_tab() == "instances" {
                if state.instances.is_empty() {
                    div { class: "card",
                        div { class: "db-empty-card",
                            div { class: "db-empty-icon", {icon_markup("database")} }
                            div { class: "strong", "No local database yet" }
                            div { class: "muted", "Create a real local database with a pinned engine build. Choosing an engine downloads it automatically when needed, verifies it, configures it, starts it, and confirms the live version." }
                            div { class: "row gap-sm",
                                button {
                                    class: "btn btn-secondary",
                                    onclick: move |_| {
                                        let st = studio.peek();
                                        let engine = if st.catalog.iter().any(|entry| text_at(entry, "engine") == "postgres") {
                                            "postgres".to_string()
                                        } else {
                                            st.catalog.first().map(|entry| text_at(entry, "engine")).unwrap_or_default()
                                        };
                                        let version = default_version_for(&st.catalog, &engine);
                                        connect_name.set(suggest_instance_name(&st.instances));
                                        connect_engine.set(engine);
                                        connect_version.set(version);
                                        connect_provider.set("postgres".to_string());
                                        connect_uri.set(String::new());
                                        connect_mode.set("full_mirror".to_string());
                                        connect_row_limit.set("1000".to_string());
                                        connect_error.set(String::new());
                                        connect_creating.set(false);
                                        connect_result.set(None);
                                        connect_progress.set(None);
                                        connect_open.set(true);
                                    },
                                    {icon_markup("database")}
                                    span { "Connect existing database" }
                                }
                                button {
                                    class: "btn btn-primary",
                                    onclick: move |_| {
                                        create_name.set(suggest_instance_name(&studio.peek().instances));
                                        create_error.set(String::new());
                                        create_result.set(None);
                                        create_step.set(1);
                                        reset_import_ui(create_source_mode, import_provider, import_uri, import_mode, import_row_limit, import_mask_pii);
                                        create_open.set(true);
                                    },
                                    {icon_markup("plus")}
                                    span { "Create database" }
                                }
                            }
                        }
                    }
                } else if scoped_instances.is_empty() {
                    div { class: "card",
                        div { class: "card-pad",
                            {empty_state("No databases match this scope", "Change or clear the engine and database filters above.")}
                        }
                    }
                } else if view_mode() == "cards" {
                    div { class: "db-instance-grid",
                        for instance in scoped_instances.iter() {
                            {
                                let name = text_at(instance, "name");
                                let engine = text_at(instance, "engine");
                                let version = text_at(instance, "version");
                                let full_version = catalog_entry(&state.catalog, &engine, &version)
                                    .map(|entry| text_at(entry, "full_version"))
                                    .unwrap_or_else(|| version.clone());
                                let running = instance.get("running").and_then(Value::as_bool).unwrap_or(false);
                                let mode = text_at(instance, "mode");
                                let port = num_at(instance, "port");
                                let port_label = if port == 0 { "embedded".to_string() } else { port.to_string() };
                                let runtime = text_at(instance, "runtime_version");
                                let boot_ms = num_at(instance, "boot_ms");
                                let boot_label = if boot_ms > 0 { format!("{boot_ms} ms") } else { "—".to_string() };
                                let uri = crate::branch_model::masked_uri(&text_at(instance, "connection_uri"));
                                let data_dir = text_at(instance, "data_dir");
                                let branches = branches_for_instance(&state, &name);
                                let all_names = branch_names(&branches);
                                let names: Vec<String> = if state.scope_branch == "all" {
                                    all_names.clone()
                                } else {
                                    all_names
                                        .iter()
                                        .filter(|item| item.as_str() == state.scope_branch.as_str())
                                        .cloned()
                                        .collect()
                                };
                                let non_main = all_names.iter().filter(|item| item.as_str() != "main").count();
                                let quota_pct = quota_percent(non_main);
                                let quota_style = format!("width: {quota_pct:.1}%;");
                                let shown_branches: Vec<String> = names.iter().take(8).cloned().collect();
                                let extra_branches = names.len().saturating_sub(shown_branches.len());
                                let is_default = name == state.instance;
                                let card_class = if is_default { "db-instance-card db-instance-card-active" } else { "db-instance-card" };
                                let icon_class = format!("db-engine-icon db-engine-icon-{}", engine_tone(&engine));

                                let engine_label = engine_display_name(&engine);
                                let state_label = if running { "RUNNING" } else { "STOPPED" };
                                let state_tone = if running { "green" } else { "slate" };
                                let sql_page = Page::Sql;
                                let studio_page = Page::TableStudio;
                                rsx! {
                                    div { class: "{card_class}",
                                        div { class: "db-instance-card-head",
                                            div { class: "{icon_class}", {engine_logo(&engine)} }
                                            div { class: "db-instance-card-title",
                                                div { class: "db-instance-name-row",
                                                    span { class: "mono strong", "{name}" }
                                                    if is_default {
                                                        span { class: "db-active-chip", "DEFAULT" }
                                                    }
                                                }
                                                div { class: "muted", "{engine_label} · {full_version}" }
                                            }
                                            {status_pill(state_label, state_tone)}
                                            crate::management::DatabaseManagement { key: "{name}", instance: instance.clone(), studio, active }
                                        }
                                        div { class: "db-instance-meta",
                                            div { class: "db-meta-item",
                                                span { class: "db-meta-label", "Engine" }
                                                span { class: "mono", "{engine_label}" }
                                            }
                                            div { class: "db-meta-item",
                                                span { class: "db-meta-label", "Version" }
                                                span { class: "mono", "{version}" }
                                            }
                                            div { class: "db-meta-item",
                                                span { class: "db-meta-label", "Mode" }
                                                span { class: "mono", "{mode}" }
                                            }
                                            div { class: "db-meta-item",
                                                span { class: "db-meta-label", "Port" }
                                                span { class: "mono", "{port_label}" }
                                            }
                                        }
                                        div { class: "db-branch-block",
                                            div { class: "db-branch-head",
                                                span { class: "db-meta-label", "Available branches" }
                                                span { class: "mono muted", "{non_main} / {BRANCH_LIMIT} quota" }
                                            }
                                            div { class: "db-quota-bar",
                                                div { class: "db-quota-fill", style: "{quota_style}" }
                                            }
                                            div { class: "db-branch-chips",
                                                for branch in shown_branches.iter() {
                                                    span {
                                                        class: if branch.as_str() == "main" { "db-branch-chip db-branch-chip-main" } else { "db-branch-chip" },
                                                        "{branch}"
                                                    }
                                                }
                                                if extra_branches > 0 {
                                                    span { class: "db-branch-chip db-branch-chip-more", "+{extra_branches} more" }
                                                }
                                                if names.is_empty() {
                                                    span { class: "muted", "No branches loaded" }
                                                }
                                            }
                                        }
                                        div { class: "db-instance-metrics",
                                            div { class: "db-metric-row",
                                                span { class: "db-meta-label", "Runtime" }
                                                span { class: "mono", "{runtime}" }
                                            }
                                            div { class: "db-metric-row",
                                                span { class: "db-meta-label", "Boot" }
                                                span { class: "mono", "{boot_label}" }
                                            }
                                            div { class: "db-metric-row",
                                                span { class: "db-meta-label", "Data dir" }
                                                span { class: "mono db-ellipsis", title: "{data_dir}", "{data_dir}" }
                                            }
                                            div { class: "db-metric-row",
                                                span { class: "db-meta-label", "Connection" }
                                                span { class: "mono db-ellipsis", title: "{uri}", "{uri}" }
                                            }
                                        }
                                        div { class: "db-instance-card-foot",
                                            button {
                                                class: "btn btn-secondary btn-sm",
                                                onclick: { let db=name.clone(); move |_| {studio.write().sql_instance=db.clone();spawn_load_schema(studio,"main".to_string());navigate(active,sql_page);} },
                                                {icon_markup("terminal")}
                                                span { "SQL" }
                                            }
                                            button {
                                                class: "btn btn-secondary btn-sm",
                                                onclick: { let db=name.clone(); move |_| {studio.write().sql_instance=db.clone();spawn_load_schema(studio,"main".to_string());navigate(active,studio_page);} },
                                                {icon_markup("layout-grid")}
                                                span { "Table Studio" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    div { class: "card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Local Databases" }
                                div { class: "card-sub", "Grouped by instance with engine, version, branch quota and runtime consumption" }
                            }
                            div { class: "inline-field",
                                span { class: "muted", "Filter" }
                                input {
                                    class: "input input-sm",
                                    placeholder: "engine, version or note...",
                                    value: "{state.engine_filter}",
                                    oninput: move |event| studio.write().engine_filter = event.value()
                                }
                            }
                        }
                        div { class: "table-wrap",
                            table { class: "data-table db-instance-table",
                                thead {
                                    tr {
                                        th { "Instance" }
                                        th { "Engine" }
                                        th { "Version" }
                                        th { "Mode" }
                                        th { "Port" }
                                        th { "State" }
                                        th { "Branches" }
                                        th { "Runtime" }
                                        th { "Connection URI" }
                                        th { "Open" }
                                    }
                                }
                                tbody {
                                    for instance in scoped_instances.iter() {
                                        {
                                            let name = text_at(instance, "name");
                                            let engine = text_at(instance, "engine");
                                            let version = text_at(instance, "version");
                                            let running = instance.get("running").and_then(Value::as_bool).unwrap_or(false);
                                            let mode = text_at(instance, "mode");
                                            let port = num_at(instance, "port");
                                            let port_label = if port == 0 { "embedded".to_string() } else { port.to_string() };
                                            let runtime = text_at(instance, "runtime_version");
                                            let uri = crate::branch_model::masked_uri(&text_at(instance, "connection_uri"));
                                            let branches = branches_for_instance(&state, &name);
                                            let names = branch_names(&branches);
                                            let non_main = names.iter().filter(|item| item.as_str() != "main").count();
                                            let quota_pct = quota_percent(non_main);
                                            let quota_style = format!("width: {quota_pct:.1}%;");
                                            let state_label = if running { "RUNNING" } else { "STOPPED" };
                                            let state_tone = if running { "green" } else { "slate" };
                                            let sql_page = Page::Sql;
                                            let studio_page = Page::TableStudio;
                                            rsx! {
                                                tr {
                                                    td { class: "mono strong", "{name}" }
                                                    td { {engine_display_name(&engine)} }
                                                    td { class: "mono", "{version}" }
                                                    td { class: "mono", "{mode}" }
                                                    td { class: "mono", "{port_label}" }
                                                    td { {status_pill(state_label, state_tone)} }
                                                    td {
                                                        div { class: "db-table-branch",
                                                            span { class: "mono", "{non_main} / {BRANCH_LIMIT}" }
                                                            div { class: "db-quota-bar db-quota-bar-sm",
                                                                div { class: "db-quota-fill", style: "{quota_style}" }
                                                            }
                                                        }
                                                    }
                                                    td { class: "mono", "{runtime}" }
                                                    td { class: "mono uri-cell", title: "{uri}", "{uri}" }
                                                    td {
                                                        div { class: "row-actions wrap",
                                                            button {
                                                                class: "btn-link",
                                                                onclick: { let db=name.clone(); move |_| {studio.write().sql_instance=db.clone();spawn_load_schema(studio,"main".to_string());navigate(active,sql_page);} },
                                                                {icon_markup("terminal")}
                                                                span { "SQL" }
                                                            }
                                                            button {
                                                                class: "btn-link",
                                                                onclick: { let db=name.clone(); move |_| {studio.write().sql_instance=db.clone();spawn_load_schema(studio,"main".to_string());navigate(active,studio_page);} },
                                                                {icon_markup("layout-grid")}
                                                                span { "Studio" }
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
            } else {
                if groups.is_empty() {
                    div { class: "card",
                        {empty_state("No catalog entries match this filter", "Clear the filter or refresh the daemon catalog.")}
                    }
                } else if view_mode() == "cards" {
                    div { class: "db-engine-grid",
                        for (engine, versions) in groups.iter() {
                            {
                                let engine_name = engine.clone();
                                let engine_label = engine_display_name(&engine_name);

                                let icon_class = format!("db-engine-icon db-engine-icon-{}", engine_tone(&engine_name));
                                let default_version = default_version_for(&state.catalog, &engine_name);
                                let mode = versions.first().map(|entry| text_at(entry, "mode")).unwrap_or_default();
                                let tier = versions.first().map(|entry| text_at(entry, "tier")).unwrap_or_default();
                                let notes = versions.first().map(|entry| text_at(entry, "notes")).unwrap_or_default();
                                let idle_ram = versions.first().map(|entry| text_at(entry, "idle_ram_mb")).unwrap_or_default();
                                let default_port = versions.first().map(|entry| num_at(entry, "default_port")).unwrap_or(0);
                                let default_port_label = if default_port == 0 { "embedded".to_string() } else { default_port.to_string() };
                                let cached_versions = versions.iter().filter(|entry| entry.get("cached").and_then(Value::as_bool).unwrap_or(false)).count();
                                let pick_engine = engine_name.clone();
                                let pick_version = default_version.clone();
                                rsx! {
                                    div { class: "db-engine-card-v2",
                                        div { class: "db-engine-card-head",
                                            div { class: "{icon_class}", {engine_logo(&engine_name)} }
                                            div { class: "db-engine-card-title-wrap",
                                                div { class: "db-engine-card-title", "{engine_label}" }
                                                div { class: "muted", "{mode} · {tier} · {versions.len()} pinned version(s)" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "btn btn-primary btn-sm",
                                                onclick: move |_| {
                                                    create_name.set(suggest_instance_name(&studio.peek().instances));
                                                    create_engine.set(pick_engine.clone());
                                                    create_version.set(pick_version.clone());
                                                    create_error.set(String::new());
                                                    create_result.set(None);
                                                    create_step.set(1);
                                                    reset_import_ui(create_source_mode, import_provider, import_uri, import_mode, import_row_limit, import_mask_pii);
                                                    create_open.set(true);
                                                },
                                                {icon_markup("plus")}
                                                span { "Create" }
                                            }
                                        }
                                        div { class: "db-engine-card-notes", "{notes}" }
                                        div { class: "db-version-list",
                                            for entry in versions.iter() {
                                                {
                                                    let version = text_at(entry, "version");
                                                    let full = text_at(entry, "full_version");
                                                    let cached = entry.get("cached").and_then(Value::as_bool).unwrap_or(false);
                                                    let lts = entry.get("upstream_lts").and_then(Value::as_bool).unwrap_or(false);
                                                    let is_default = entry.get("is_default").and_then(Value::as_bool).unwrap_or(false);
                                                    rsx! {
                                                        div { class: "db-version-row",
                                                            div { class: "db-version-main",
                                                                span { class: "mono strong", "{version}" }
                                                                span { class: "mono muted", "{full}" }
                                                                if lts {
                                                                    {badge("LTS", "teal")}
                                                                }
                                                                if is_default {
                                                                    {badge("DEFAULT", "slate")}
                                                                }
                                                            }
                                                            if cached {
                                                                {status_pill("CACHED", "green")}
                                                            } else {
                                                                {status_pill("NOT CACHED", "slate")}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "db-engine-card-foot",
                                            span { class: "mono muted", "port {default_port_label} · idle {idle_ram} MB" }
                                            span { class: "mono muted", "{cached_versions}/{versions.len()} cached" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    div { class: "card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Engine Catalog" }
                                div { class: "card-sub", "Grouped engine families with all available pinned versions" }
                            }
                            div { class: "muted mono", {format!("{} engine family(ies)", groups.len())} }
                        }
                        div { class: "table-wrap",
                            table { class: "data-table db-engine-table",
                                thead {
                                    tr {
                                        th { "Engine" }
                                        th { "Mode" }
                                        th { "Tier" }
                                        th { "Available versions" }
                                        th { "Cached" }
                                        th { "Default port" }
                                        th { "Idle RAM" }
                                        th { "Create" }
                                    }
                                }
                                tbody {
                                    for (engine, versions) in groups.iter() {
                                        {
                                            let engine_name = engine.clone();
                                            let engine_label = engine_display_name(&engine_name);

                                            let icon_class = format!("db-engine-icon db-engine-icon-sm db-engine-icon-{}", engine_tone(&engine_name));
                                            let default_version = default_version_for(&state.catalog, &engine_name);
                                            let mode = versions.first().map(|entry| text_at(entry, "mode")).unwrap_or_default();
                                            let tier = versions.first().map(|entry| text_at(entry, "tier")).unwrap_or_default();
                                            let idle_ram = versions.first().map(|entry| text_at(entry, "idle_ram_mb")).unwrap_or_default();
                                            let default_port = versions.first().map(|entry| num_at(entry, "default_port")).unwrap_or(0);
                                            let default_port_label = if default_port == 0 { "embedded".to_string() } else { default_port.to_string() };
                                            let cached_versions = versions.iter().filter(|entry| entry.get("cached").and_then(Value::as_bool).unwrap_or(false)).count();
                                            let pick_engine = engine_name.clone();
                                            let pick_version = default_version.clone();
                                            rsx! {
                                                tr {
                                                    td {
                                                        div { class: "db-engine-table-name",
                                                            div { class: "{icon_class}", {engine_logo(&engine_name)} }
                                                            span { class: "strong", "{engine_label}" }
                                                        }
                                                    }
                                                    td { class: "mono", "{mode}" }
                                                    td { {status_pill(&tier.to_uppercase(), "slate")} }
                                                    td {
                                                        div { class: "db-version-chips",
                                                            for entry in versions.iter() {
                                                                {
                                                                    let version = text_at(entry, "version");
                                                                    let full = text_at(entry, "full_version");
                                                                    let cached = entry.get("cached").and_then(Value::as_bool).unwrap_or(false);
                                                                    let chip_class = if cached { "db-version-chip db-version-chip-cached" } else { "db-version-chip" };
                                                                    rsx! {
                                                                        span { class: "{chip_class}", title: "{full}",
                                                                            span { class: "mono strong", "{version}" }
                                                                            span { class: "mono muted", "{full}" }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    td { class: "mono", "{cached_versions}/{versions.len()}" }
                                                    td { class: "mono", "{default_port_label}" }
                                                    td { class: "mono", "{idle_ram} MB" }
                                                    td {
                                                        button {
                                                            r#type: "button",
                                                            class: "btn btn-secondary btn-sm",
                                                            onclick: move |_| {
                                                                create_name.set(suggest_instance_name(&studio.peek().instances));
                                                                create_engine.set(pick_engine.clone());
                                                                create_version.set(pick_version.clone());
                                                                create_error.set(String::new());
                                                                create_result.set(None);
                                                                create_step.set(1);
                                                                reset_import_ui(create_source_mode, import_provider, import_uri, import_mode, import_row_limit, import_mask_pii);
                                                                create_open.set(true);
                                                            },
                                                            {icon_markup("plus")}
                                                            span { "Create" }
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

            if connect_open() {
                div { class: "db-create-backdrop",
                    onclick: move |_| {
                        if !connect_creating() {
                            connect_open.set(false);
                        }
                    },
                    div { class: "db-create-modal db-connect-modal",
                        onclick: move |event| event.stop_propagation(),
                        div { class: "db-create-hero",
                            div { class: "db-create-hero-icon", {icon_markup("database")} }
                            div { class: "db-create-hero-copy",
                                div { class: "db-create-kicker mono", "CONNECT EXISTING DATABASE" }
                                h2 { "Connect an existing database" }
                                p { "Connect to an existing PostgreSQL, MySQL, MariaDB, SQLite, DuckDB, MongoDB, Valkey or ClickHouse source. Backwrite copies it read-only into a new local CoW instance." }
                            }
                            button {
                                r#type: "button",
                                class: "db-create-close",
                                title: "Close",
                                onclick: move |_| {
                                    if !connect_creating() {
                                        connect_open.set(false);
                                    }
                                },
                                {icon_markup("cross")}
                            }
                        }

                        if let Some(result) = connect_result() {
                            div { class: "db-create-success",
                                div { class: "db-success-mark", {icon_markup("tick")} }
                                div { class: "db-success-title", "Database connected" }
                                div { class: "db-success-sub", "The daemon created a local instance and copied the existing source read-only." }
                                div { class: "db-success-grid",
                                    div { class: "db-success-item",
                                        span { class: "db-success-label", "Instance" }
                                        span { class: "mono strong", {text_at(&result, "name")} }
                                    }
                                    div { class: "db-success-item",
                                        span { class: "db-success-label", "Engine" }
                                        span { class: "mono", {format!("{}@{}", text_at(&result, "engine"), text_at(&result, "version"))} }
                                    }
                                    if let Some(receipt) = result.get("import").filter(|value| !value.is_null()) {
                                        div { class: "db-success-item",
                                            span { class: "db-success-label", "Imported tables" }
                                            span { class: "mono strong", "{num_at(receipt, \"tables_imported\")}" }
                                        }
                                        div { class: "db-success-item",
                                            span { class: "db-success-label", "Imported rows" }
                                            span { class: "mono strong", "{num_at(receipt, \"rows_imported\")}" }
                                        }
                                        div { class: "db-success-item db-success-item-wide",
                                            span { class: "db-success-label", "Source (redacted)" }
                                            span { class: "mono", "{text_at(receipt, \"redacted_uri\")}" }
                                        }
                                    }
                                }
                                div { class: "db-success-note",
                                    "The source database was not changed. Create an isolated branch before giving an app or agent SQL access."
                                }
                                div { class: "db-create-actions",
                                    button {
                                        class: "btn btn-secondary",
                                        onclick: move |_| {
                                            connect_open.set(false);
                                            connect_result.set(None);
                                        },
                                        "Done"
                                    }
                                    button {
                                        class: "btn btn-primary",
                                        onclick: move |_| {
                                            connect_open.set(false);
                                            connect_result.set(None);
                                            navigate(active, Page::Sql);
                                        },
                                        {icon_markup("terminal")}
                                        span { "Open SQL Scratchpad" }
                                    }
                                }
                            }
                        } else {
                            if connect_creating() {
                                if let Some(progress) = connect_progress() {
                                    {
                                        let pct = num_at(&progress, "pct").clamp(0, 100);
                                        let stage = text_at(&progress, "stage");
                                        let message = text_at(&progress, "message");
                                        let fill_style = format!("width: {pct}%;");
                                        rsx! {
                                            div { class: "db-create-progress",
                                                div { class: "db-create-progress-head",
                                                    span { class: "db-create-progress-stage", {create_stage_label(&stage)} }
                                                    span { class: "db-create-progress-pct mono", "{pct}%" }
                                                }
                                                div { class: "db-create-progress-track",
                                                    div { class: "db-create-progress-fill", style: "{fill_style}" }
                                                }
                                                div { class: "db-create-progress-message muted", "{message}" }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "db-create-body", style: "max-height: 58vh; overflow-y: auto; padding-right: 6px;",
                                {
                                    let cfg = connect_cfg();
                                    let tab = cfg.active_tab.clone();
                                    let tab_items: [(&str, &str); 6] = [
                                        ("general", "General"),
                                        ("auth", "Authentication"),
                                        ("security", "Security & Network"),
                                        ("pooling", "Pooling & Timeouts"),
                                        ("init", "Init & Replication"),
                                        ("import", "Import & Review"),
                                    ];
                                    let resolved_preview = if !connect_uri().trim().is_empty() {
                                        crate::branch_model::masked_uri(&connect_uri())
                                    } else {
                                        "Enter host & credentials or select a connection method".to_string()
                                    };
                                    let sync_uri = move |next: &ConnectFormState, eng: &str| {
                                        let mut target_uri = connect_uri;
                                        let built = next.build_uri(eng);
                                        if !built.is_empty() {
                                            target_uri.set(built);
                                        }
                                    };
                                    rsx! {
                                        div { class: "row gap-xs", style: "flex-wrap: wrap; margin-bottom: 14px; border-bottom: 1px solid var(--border); padding-bottom: 10px;",
                                            for (tid, tlabel) in tab_items {
                                                {
                                                    let active_t = tab == tid;
                                                    let tid_s = tid.to_string();
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: if active_t { "btn btn-primary btn-sm" } else { "btn btn-ghost btn-sm" },
                                                            onclick: move |_| {
                                                                let mut next = connect_cfg();
                                                                next.active_tab = tid_s.clone();
                                                                connect_cfg.set(next);
                                                            },
                                                            "{tlabel}"
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        if tab == "general" {
                                            div { class: "db-create-section",
                                                div { class: "db-create-section-head",
                                                    div { class: "db-create-section-title", "General & Connection Credentials" }
                                                    div { class: "muted", "Configure host, port, database, schema, and connection mode — no raw URL required." }
                                                }
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "Connection / Instance Name" }
                                                        input {
                                                            id: "db-connect-name",
                                                            class: "input mono",
                                                            placeholder: "prod-primary",
                                                            value: "{connect_name}",
                                                            oninput: move |event| {
                                                                connect_error.set(String::new());
                                                                connect_name.set(event.value());
                                                            }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Source Provider" }
                                                        StyledSelect {
                                                            id: Some("db-connect-provider".to_string()),
                                                            label: "".to_string(),
                                                            value: connect_provider_value.clone(),
                                                            options: provider_options.clone(),
                                                            on_change: move |value: String| {
                                                                connect_error.set(String::new());
                                                                connect_provider.set(value.clone());
                                                                let st = studio.peek();
                                                                if let Some(target) = crate::branch_model::import_provider_target(&value) {
                                                                    if st.catalog.iter().any(|entry| text_at(entry, "engine") == target) {
                                                                        let version = default_version_for(&st.catalog, target);
                                                                        connect_engine.set(target.to_string());
                                                                        connect_version.set(version);
                                                                        if target == "duckdb" {
                                                                            connect_mode.set("full_mirror".to_string());
                                                                        }
                                                                    }
                                                                }
                                                            },
                                                            searchable: true,
                                                            leading_icon: "database".to_string(),
                                                            compact: false,
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Target Engine" }
                                                        StyledSelect {
                                                            id: Some("db-connect-engine".to_string()),
                                                            label: "".to_string(),
                                                            value: connect_engine_value.clone(),
                                                            options: engine_options.clone(),
                                                            on_change: move |value: String| {
                                                                connect_error.set(String::new());
                                                                let st = studio.peek();
                                                                let version = default_version_for(&st.catalog, &value);
                                                                connect_engine.set(value.clone());
                                                                connect_version.set(version);
                                                                let mut next = connect_cfg();
                                                                next.port = default_port_for_engine(&value).to_string();
                                                                sync_uri(&next, &value);
                                                                connect_cfg.set(next);
                                                            },
                                                            searchable: true,
                                                            leading_icon: "database".to_string(),
                                                            compact: false,
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Pinned Version" }
                                                        StyledSelect {
                                                            id: Some("db-connect-version".to_string()),
                                                            label: "".to_string(),
                                                            value: connect_version_value.clone(),
                                                            options: connect_version_options.clone(),
                                                            on_change: move |value: String| connect_version.set(value),
                                                            searchable: true,
                                                            leading_icon: "key".to_string(),
                                                            compact: false,
                                                        }
                                                    }
                                                }
                                                div { class: "field",
                                                    label { "Connection Method" }
                                                    StyledSelect {
                                                        label: "Connection Method".to_string(),
                                                        value: cfg.conn_method.clone(),
                                                        options: vec![
                                                            ("direct".to_string(), "Direct Connection (Host, Port & Credentials)".to_string()),
                                                            ("session_pool".to_string(), "Session Pooling (PgBouncer / Supavisor :5432)".to_string()),
                                                            ("tx_pool".to_string(), "Transaction Pooling (:6543)".to_string()),
                                                            ("supabase_pooler".to_string(), "Supabase IPv4 Session Pooler".to_string()),
                                                            ("proxy".to_string(), "Connection Proxy (Cloud SQL / RDS Proxy)".to_string()),
                                                            ("ssh_tunnel".to_string(), "SSH Tunnel Connection".to_string()),
                                                            ("unix_socket".to_string(), "Unix Socket / Local File Path".to_string()),
                                                            ("env".to_string(), "Paste .env / DATABASE_URL Snippet".to_string()),
                                                            ("uri".to_string(), "Raw Connection String (URI)".to_string()),
                                                        ],
                                                        searchable: false,
                                                        compact: false,
                                                        leading_icon: "link".to_string(),
                                                        on_change: {
                                                            let eng = connect_engine_value.clone();
                                                            move |value: String| {
                                                                let mut next = connect_cfg();
                                                                next.conn_method = value.clone();
                                                                if value == "tx_pool" { next.port = "6543".to_string(); }
                                                                else if value == "supabase_pooler" {
                                                                    connect_provider.set("supabase".to_string());
                                                                    connect_engine.set("postgres".to_string());
                                                                    next.port = "5432".to_string();
                                                                }
                                                                sync_uri(&next, &eng);
                                                                connect_cfg.set(next);
                                                            }
                                                        },
                                                    }
                                                }

                                                if cfg.conn_method == "supabase_pooler" {
                                                    div { class: "db-create-grid-2",
                                                        div { class: "field",
                                                            label { "Supabase Project Ref" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "abcdefghijklmnopqrst",
                                                                value: "{cfg.sb_ref}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.sb_ref = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "AWS Region" }
                                                            StyledSelect {
                                                                label: "AWS Region".to_string(),
                                                                value: cfg.sb_region.clone(),
                                                                options: vec![
                                                                    ("us-east-1".to_string(), "us-east-1 (N. Virginia)".to_string()),
                                                                    ("us-west-1".to_string(), "us-west-1 (N. California)".to_string()),
                                                                    ("eu-central-1".to_string(), "eu-central-1 (Frankfurt)".to_string()),
                                                                    ("eu-west-1".to_string(), "eu-west-1 (Ireland)".to_string()),
                                                                    ("eu-west-2".to_string(), "eu-west-2 (London)".to_string()),
                                                                    ("ap-southeast-1".to_string(), "ap-southeast-1 (Singapore)".to_string()),
                                                                    ("ap-northeast-1".to_string(), "ap-northeast-1 (Tokyo)".to_string()),
                                                                ],
                                                                searchable: true,
                                                                compact: false,
                                                                leading_icon: "globe".to_string(),
                                                                on_change: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |v: String| {
                                                                        let mut next = connect_cfg();
                                                                        next.sb_region = v;
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Pooler Port" }
                                                            StyledSelect {
                                                                label: "Pooler Port".to_string(),
                                                                value: cfg.port.clone(),
                                                                options: vec![
                                                                    ("5432".to_string(), "5432 (Session Pooler — recommended)".to_string()),
                                                                    ("6543".to_string(), "6543 (Transaction Pooler)".to_string()),
                                                                ],
                                                                searchable: false,
                                                                compact: false,
                                                                leading_icon: "server".to_string(),
                                                                on_change: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |v: String| {
                                                                        let mut next = connect_cfg();
                                                                        next.port = v;
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Database Password" }
                                                            input {
                                                                class: "input mono",
                                                                r#type: if cfg.reveal_secret { "text" } else { "password" },
                                                                placeholder: "••••••••••••",
                                                                value: "{cfg.password}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.password = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                    }
                                                } else if cfg.conn_method == "unix_socket" {
                                                    div { class: "field",
                                                        label { "Unix Socket or Local Database File Path" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "/var/run/postgresql or C:\\data\\app.sqlite",
                                                            value: "{cfg.socket_or_file}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.socket_or_file = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                } else if cfg.conn_method == "env" {
                                                    div { class: "field",
                                                        label { "Paste .env / DATABASE_URL Snippet" }
                                                        textarea {
                                                            class: "input mono",
                                                            rows: "3",
                                                            placeholder: "DATABASE_URL=postgresql://user:pass@host:5432/postgres?sslmode=require",
                                                            value: "{cfg.env_blob}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.env_blob = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                } else if cfg.conn_method == "uri" {
                                                    div { class: "field",
                                                        label { "Connection URI" }
                                                        input {
                                                            id: "db-connect-uri",
                                                            class: "input mono",
                                                            r#type: if cfg.reveal_secret { "text" } else { "password" },
                                                            placeholder: "{connect_provider_placeholder}",
                                                            value: "{connect_uri}",
                                                            oninput: move |event| {
                                                                connect_error.set(String::new());
                                                                connect_uri.set(event.value());
                                                            }
                                                        }
                                                    }
                                                } else {
                                                    div { class: "db-create-grid-2",
                                                        div { class: "field",
                                                            label { "Host / Endpoint" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "db.internal.acme.com",
                                                                value: "{cfg.host}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.host = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Port" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "5432",
                                                                value: "{cfg.port}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.port = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Database Name" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "postgres",
                                                                value: "{cfg.database}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.database = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Default Schema / Search Path" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "public",
                                                                value: "{cfg.default_schema}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.default_schema = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                        }
                                                        if cfg.conn_method == "ssh_tunnel" {
                                                            div { class: "field",
                                                                label { "SSH Bastion Host (user@host:22)" }
                                                                input {
                                                                    class: "input mono",
                                                                    placeholder: "bastion@jump.acme.com:22",
                                                                    value: "{cfg.ssh_host}",
                                                                    oninput: move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.ssh_host = e.value();
                                                                        connect_cfg.set(next);
                                                                    },
                                                                }
                                                            }
                                                            div { class: "field",
                                                                label { "SSH Private Key Path" }
                                                                input {
                                                                    class: "input mono",
                                                                    placeholder: "~/.ssh/id_ed25519",
                                                                    value: "{cfg.ssh_key_path}",
                                                                    oninput: move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.ssh_key_path = e.value();
                                                                        connect_cfg.set(next);
                                                                    },
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        } else if tab == "auth" {
                                            div { class: "db-create-section",
                                                div { class: "db-create-section-head",
                                                    div { class: "db-create-section-title", "Authentication & Role Access" }
                                                    div { class: "muted", "Credentials, authentication mechanism, role, and read/write session permissions." }
                                                }
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "Authentication Method" }
                                                        StyledSelect {
                                                            label: "Authentication Method".to_string(),
                                                            value: cfg.auth_method.clone(),
                                                            options: vec![
                                                                ("scram-sha-256".to_string(), "SCRAM-SHA-256 (Recommended)".to_string()),
                                                                ("password".to_string(), "Password Authentication".to_string()),
                                                                ("md5".to_string(), "MD5 (Legacy)".to_string()),
                                                                ("iam".to_string(), "IAM Token Authentication (AWS/GCP)".to_string()),
                                                                ("mtls".to_string(), "Client Certificate (mTLS)".to_string()),
                                                                ("kerberos".to_string(), "Kerberos / GSSAPI".to_string()),
                                                                ("ldap".to_string(), "LDAP Authentication".to_string()),
                                                                ("oauth".to_string(), "OAuth 2.0 / OIDC".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "shield".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut next = connect_cfg();
                                                                next.auth_method = v;
                                                                connect_cfg.set(next);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Access Mode" }
                                                        StyledSelect {
                                                            label: "Access Mode".to_string(),
                                                            value: cfg.access_mode.clone(),
                                                            options: vec![
                                                                ("read-only".to_string(), "Read-Only (Safe for Prod Import)".to_string()),
                                                                ("read-write".to_string(), "Read-Write".to_string()),
                                                                ("replication".to_string(), "Replication Stream".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "lock".to_string(),
                                                            on_change: {
                                                                let eng = connect_engine_value.clone();
                                                                move |v: String| {
                                                                    let mut next = connect_cfg();
                                                                    next.access_mode = v;
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Username" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "postgres",
                                                            value: "{cfg.username}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.username = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Password / Token" }
                                                        div { class: "row gap-xs",
                                                            input {
                                                                class: "input mono",
                                                                r#type: if cfg.reveal_secret { "text" } else { "password" },
                                                                placeholder: "••••••••••••",
                                                                value: "{cfg.password}",
                                                                oninput: {
                                                                    let eng = connect_engine_value.clone();
                                                                    move |e| {
                                                                        let mut next = connect_cfg();
                                                                        next.password = e.value();
                                                                        sync_uri(&next, &eng);
                                                                        connect_cfg.set(next);
                                                                    }
                                                                },
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "btn btn-ghost btn-sm",
                                                                onclick: move |_| {
                                                                    let mut next = connect_cfg();
                                                                    next.reveal_secret = !next.reveal_secret;
                                                                    connect_cfg.set(next);
                                                                },
                                                                if cfg.reveal_secret { "Hide" } else { "Show" }
                                                            }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Authentication Database" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "admin / postgres",
                                                            value: "{cfg.auth_database}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.auth_database = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Role / RBAC Scope" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "readonly_replicator",
                                                            value: "{cfg.role}",
                                                            oninput: move |e| {
                                                                let mut next = connect_cfg();
                                                                next.role = e.value();
                                                                connect_cfg.set(next);
                                                            },
                                                        }
                                                    }
                                                }
                                            }
                                        } else if tab == "security" {
                                            div { class: "db-create-section",
                                                div { class: "db-create-section-head",
                                                    div { class: "db-create-section-title", "SSL / TLS & Network Configuration" }
                                                    div { class: "muted", "Transport encryption, mTLS certificates, hostname verification, and network routing." }
                                                }
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "SSL / TLS Mode" }
                                                        StyledSelect {
                                                            label: "SSL Mode".to_string(),
                                                            value: cfg.ssl_mode.clone(),
                                                            options: vec![
                                                                ("require".to_string(), "require (Encrypted TLS)".to_string()),
                                                                ("verify-full".to_string(), "verify-full (CA + Hostname Verified)".to_string()),
                                                                ("verify-ca".to_string(), "verify-ca (CA Verified)".to_string()),
                                                                ("prefer".to_string(), "prefer (Opportunistic TLS)".to_string()),
                                                                ("disable".to_string(), "disable (Local / Private Loopback Only)".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "shield".to_string(),
                                                            on_change: {
                                                                let eng = connect_engine_value.clone();
                                                                move |v: String| {
                                                                    let mut next = connect_cfg();
                                                                    next.ssl_mode = v;
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "TLS Minimum Version" }
                                                        StyledSelect {
                                                            label: "TLS Min Version".to_string(),
                                                            value: cfg.tls_min_version.clone(),
                                                            options: vec![
                                                                ("1.3".to_string(), "TLS 1.3 (Strict)".to_string()),
                                                                ("1.2".to_string(), "TLS 1.2 (Compatible)".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "lock".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut next = connect_cfg();
                                                                next.tls_min_version = v;
                                                                connect_cfg.set(next);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Network Topology" }
                                                        StyledSelect {
                                                            label: "Network Topology".to_string(),
                                                            value: cfg.network_access.clone(),
                                                            options: vec![
                                                                ("private".to_string(), "Private Network / VPC Endpoint".to_string()),
                                                                ("public".to_string(), "Public Network (TLS Required)".to_string()),
                                                                ("vpn".to_string(), "VPN / Tailscale / WireGuard".to_string()),
                                                                ("peering".to_string(), "VPC Peering / PrivateLink".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "globe".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut next = connect_cfg();
                                                                next.network_access = v;
                                                                connect_cfg.set(next);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Allowed IPs / VPC Subnet" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "10.0.0.0/16, 127.0.0.1/32",
                                                            value: "{cfg.ip_allowlist}",
                                                            oninput: move |e| {
                                                                let mut next = connect_cfg();
                                                                next.ip_allowlist = e.value();
                                                                connect_cfg.set(next);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Root CA Certificate Path" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "/etc/ssl/certs/ca-root.pem",
                                                            value: "{cfg.ssl_root_cert}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.ssl_root_cert = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Client Certificate Path (mTLS)" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "/etc/ssl/certs/client.crt",
                                                            value: "{cfg.ssl_client_cert}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.ssl_client_cert = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Client Key Path (mTLS)" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "/etc/ssl/private/client.key",
                                                            value: "{cfg.ssl_client_key}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut next = connect_cfg();
                                                                    next.ssl_client_key = e.value();
                                                                    sync_uri(&next, &eng);
                                                                    connect_cfg.set(next);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Hostname Verification" }
                                                        button {
                                                            r#type: "button",
                                                            class: if cfg.verify_hostname { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                            onclick: move |_| {
                                                                let mut next = connect_cfg();
                                                                next.verify_hostname = !next.verify_hostname;
                                                                connect_cfg.set(next);
                                                            },
                                                            span { class: "db-toggle-dot" }
                                                            span { if cfg.verify_hostname { "Verify TLS server hostname" } else { "Skip hostname verification" } }
                                                        }
                                                    }
                                                }
                                            }
                                        } else if tab == "pooling" {
                                            div { class: "db-create-section",
                                                div { class: "db-create-section-head",
                                                    div { class: "db-create-section-title", "Connection Pool, Timeouts & Driver Protocol" }
                                                    div { class: "muted", "Pool sizing, statement/socket timeouts, TCP keepalive, retry backoff, and wire protocol." }
                                                }
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "Max / Min Connections" }
                                                        div { class: "row gap-xs",
                                                            input { class: "input mono", placeholder: "max: 20", value: "{cfg.pool_max}", oninput: move |e| { let mut n = connect_cfg(); n.pool_max = e.value(); connect_cfg.set(n); } }
                                                            input { class: "input mono", placeholder: "min: 2", value: "{cfg.pool_min}", oninput: move |e| { let mut n = connect_cfg(); n.pool_min = e.value(); connect_cfg.set(n); } }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Max Idle / Lifetime (sec)" }
                                                        div { class: "row gap-xs",
                                                            input { class: "input mono", placeholder: "idle: 300", value: "{cfg.pool_idle_timeout}", oninput: move |e| { let mut n = connect_cfg(); n.pool_idle_timeout = e.value(); connect_cfg.set(n); } }
                                                            input { class: "input mono", placeholder: "max: 1800", value: "{cfg.pool_max_lifetime}", oninput: move |e| { let mut n = connect_cfg(); n.pool_max_lifetime = e.value(); connect_cfg.set(n); } }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Connect Timeout (sec)" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "15",
                                                            value: "{cfg.connect_timeout}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut n = connect_cfg();
                                                                    n.connect_timeout = e.value();
                                                                    sync_uri(&n, &eng);
                                                                    connect_cfg.set(n);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Statement / Query Timeout (ms)" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "30000",
                                                            value: "{cfg.statement_timeout_ms}",
                                                            oninput: move |e| {
                                                                let mut n = connect_cfg();
                                                                n.statement_timeout_ms = e.value();
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "TCP Keepalive Interval (sec)" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "60",
                                                            value: "{cfg.keepalive_secs}",
                                                            oninput: move |e| {
                                                                let mut n = connect_cfg();
                                                                n.keepalive_secs = e.value();
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Retry Strategy & Attempts" }
                                                        StyledSelect {
                                                            label: "Backoff".to_string(),
                                                            value: cfg.retry_backoff.clone(),
                                                            options: vec![
                                                                ("exponential".to_string(), "Exponential Backoff (3 retries)".to_string()),
                                                                ("linear".to_string(), "Linear Backoff (3 retries)".to_string()),
                                                                ("none".to_string(), "No Automatic Retry".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "rotate-clockwise".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut n = connect_cfg();
                                                                n.retry_backoff = v;
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Application Name" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "backwrite-studio",
                                                            value: "{cfg.application_name}",
                                                            oninput: {
                                                                let eng = connect_engine_value.clone();
                                                                move |e| {
                                                                    let mut n = connect_cfg();
                                                                    n.application_name = e.value();
                                                                    sync_uri(&n, &eng);
                                                                    connect_cfg.set(n);
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Wire Protocol & Prepared Statements" }
                                                        StyledSelect {
                                                            label: "Protocol".to_string(),
                                                            value: cfg.query_protocol.clone(),
                                                            options: vec![
                                                                ("binary_prepared".to_string(), "Binary Protocol + Prepared Statements".to_string()),
                                                                ("simple_text".to_string(), "Simple Query Protocol (Pooler-Safe)".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "terminal".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut n = connect_cfg();
                                                                n.query_protocol = v;
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                }
                                            }
                                        } else if tab == "init" {
                                            div { class: "db-create-section",
                                                div { class: "db-create-section-head",
                                                    div { class: "db-create-section-title", "Initialization, Replication & Backup" }
                                                    div { class: "muted", "Encoding, locale, extensions, replication mode, failover, and PITR backup schedule." }
                                                }
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "Encoding / Timezone" }
                                                        div { class: "row gap-xs",
                                                            input { class: "input mono", placeholder: "UTF8", value: "{cfg.encoding}", oninput: move |e| { let mut n = connect_cfg(); n.encoding = e.value(); connect_cfg.set(n); } }
                                                            input { class: "input mono", placeholder: "UTC", value: "{cfg.timezone}", oninput: move |e| { let mut n = connect_cfg(); n.timezone = e.value(); connect_cfg.set(n); } }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Extensions (comma-separated)" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "pgvector, uuid-ossp, pg_stat_statements",
                                                            value: "{cfg.extensions}",
                                                            oninput: move |e| {
                                                                let mut n = connect_cfg();
                                                                n.extensions = e.value();
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Replication Mode" }
                                                        StyledSelect {
                                                            label: "Replication".to_string(),
                                                            value: cfg.replication_mode.clone(),
                                                            options: vec![
                                                                ("none".to_string(), "Standalone / No Replication".to_string()),
                                                                ("logical_wal".to_string(), "Logical Replication (WAL / CDC)".to_string()),
                                                                ("read_replica".to_string(), "Read Replica Routing".to_string()),
                                                                ("physical".to_string(), "Physical Streaming Replication".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "branch".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut n = connect_cfg();
                                                                n.replication_mode = v;
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Backup Schedule & Retention" }
                                                        StyledSelect {
                                                            label: "Backup".to_string(),
                                                            value: cfg.backup_schedule.clone(),
                                                            options: vec![
                                                                ("daily_14d".to_string(), "Daily Snapshot + 14-Day Retention + PITR".to_string()),
                                                                ("hourly_7d".to_string(), "Hourly Snapshot + 7-Day Retention".to_string()),
                                                                ("weekly_30d".to_string(), "Weekly Snapshot + 30-Day Retention".to_string()),
                                                                ("manual".to_string(), "Manual Snapshots Only".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "history".to_string(),
                                                            on_change: move |v: String| {
                                                                let mut n = connect_cfg();
                                                                n.backup_schedule = v;
                                                                connect_cfg.set(n);
                                                            },
                                                        }
                                                    }
                                                }
                                                div { class: "field",
                                                    label { "Initialization SQL Script (optional)" }
                                                    textarea {
                                                        class: "input mono",
                                                        rows: "3",
                                                        placeholder: "-- Optional SQL executed after local CoW instance initializes",
                                                        value: "{cfg.init_sql}",
                                                        oninput: move |e| {
                                                            let mut n = connect_cfg();
                                                            n.init_sql = e.value();
                                                            connect_cfg.set(n);
                                                        },
                                                    }
                                                }
                                            }
                                        } else {
                                            div { class: "db-create-section",
                                                div { class: "db-create-section-head",
                                                    div { class: "db-create-section-title", "Import Mode, Monitoring & Review" }
                                                    div { class: "muted", "Choose how much data to mirror locally and verify the resolved connection before importing." }
                                                }
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "Import / Copy Mode" }
                                                        StyledSelect {
                                                            id: Some("db-connect-mode".to_string()),
                                                            label: "".to_string(),
                                                            value: connect_mode(),
                                                            options: connect_mode_options.clone(),
                                                            on_change: move |value: String| connect_mode.set(value),
                                                            searchable: false,
                                                            leading_icon: "rotate-clockwise".to_string(),
                                                            compact: false,
                                                        }
                                                    }
                                                    if connect_mode() == "bounded_subset" {
                                                        div { class: "field",
                                                            label { "Row Limit per Table" }
                                                            input {
                                                                id: "db-connect-row-limit",
                                                                class: "input mono",
                                                                r#type: "number",
                                                                min: "1",
                                                                value: "{connect_row_limit}",
                                                                oninput: move |event| connect_row_limit.set(event.value())
                                                            }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Wire PII Masking" }
                                                        button {
                                                            r#type: "button",
                                                            class: if connect_mask_pii() { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                            onclick: move |_| connect_mask_pii.set(!connect_mask_pii()),
                                                            span { class: "db-toggle-dot" }
                                                            span { if connect_mask_pii() { "Mask PII fields automatically on import" } else { "Copy raw values unmasked" } }
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Health & Slow-Query Monitoring" }
                                                        button {
                                                            r#type: "button",
                                                            class: if cfg.enable_monitoring { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                            onclick: move |_| {
                                                                let mut n = connect_cfg();
                                                                n.enable_monitoring = !n.enable_monitoring;
                                                                connect_cfg.set(n);
                                                            },
                                                            span { class: "db-toggle-dot" }
                                                            span { if cfg.enable_monitoring { "Track latency, health & slow queries" } else { "Minimal connection logging" } }
                                                        }
                                                    }
                                                }
                                            }
                                        }

                                        div { class: "db-advanced-panel", style: "margin-top: 12px;",
                                            div { class: "db-advanced-row",
                                                span { class: "muted", "Resolved target (redacted)" }
                                                span { class: "mono", "{resolved_preview}" }
                                            }
                                            div { class: "db-advanced-row",
                                                span { class: "muted", "Method · Auth · TLS" }
                                                span { class: "mono", "{cfg.conn_method} · {cfg.auth_method} · sslmode={cfg.ssl_mode} (TLS {cfg.tls_min_version}+)" }
                                            }
                                        }
                                        if !connect_validation.is_empty() {
                                            div { class: "alert alert-error", style: "margin-top: 10px;", "{connect_validation}" }
                                        }
                                        if connect_name_conflict {
                                            div { class: "alert alert-error", style: "margin-top: 10px;", "An instance named '{connect_name().trim()}' already exists. Choose a different name." }
                                        }
                                        if !connect_error().is_empty() {
                                            div { class: "alert alert-error", style: "margin-top: 10px;", "{connect_error}" }
                                        }
                                    }
                                }
                            }
                            div { class: "db-create-foot",
                                button {
                                    class: "btn btn-secondary",
                                    disabled: connect_creating(),
                                    onclick: move |_| connect_open.set(false),
                                    "Cancel"
                                }
                                div { class: "db-create-foot-spacer" }
                                button {
                                    id: "db-connect-submit",
                                    class: "btn btn-primary db-create-submit",
                                    disabled: connect_disabled,
                                    onclick: move |_| {
                                        let name = connect_name().trim().to_string();
                                        let engine = connect_engine_value.clone();
                                        let version = connect_version_value.clone();
                                        let provider = connect_provider();
                                        let uri = connect_uri().trim().to_string();
                                        let mode_choice = connect_mode();
                                        if name.is_empty() {
                                            connect_error.set("Instance name is required.".to_string());
                                            return;
                                        }
                                        if studio.peek().instances.iter().any(|instance| text_at(instance, "name") == name) {
                                            connect_error.set("That database instance already exists. Choose a different name.".to_string());
                                            return;
                                        }
                                        if let Err(message) = crate::branch_model::validate_import_source(&provider, &engine, &uri) {
                                            connect_error.set(message.to_string());
                                            return;
                                        }
                                        if engine == "duckdb" && mode_choice != "full_mirror" {
                                            connect_error.set("DuckDB file import supports Full mirror only in this release.".to_string());
                                            return;
                                        }
                                        let mode = match mode_choice.as_str() {
                                            "schema_only" => json!({"mode": "schema_only"}),
                                            "bounded_subset" => {
                                                let limit = match crate::branch_model::scope_row_limit("subset", &connect_row_limit()) {
                                                    Ok(Some(value)) => value,
                                                    _ => {
                                                        connect_error.set("Row limit must be a whole number of at least 1.".to_string());
                                                        return;
                                                    }
                                                };
                                                json!({
                                                    "mode": "bounded_subset",
                                                    "filter_where": null,
                                                    "since_days": null,
                                                    "row_limit": limit,
                                                    "mask_pii": connect_mask_pii(),
                                                })
                                            }
                                            _ => json!({
                                                "mode": "full_mirror",
                                                "parallel_streams": 2,
                                                "verify_checksums": true,
                                            }),
                                        };
                                        let import_request = Some(json!({
                                            "source_uri": uri,
                                            "mode": mode,
                                            "provider_label": connect_provider_label,
                                        }));
                                        submit_create(
                                            studio,
                                            name,
                                            engine,
                                            version,
                                            None,
                                            true,
                                            Some(64),
                                            Vec::new(),
                                            false,
                                            import_request,
                                            connect_creating,
                                            connect_error,
                                            connect_result,
                                            connect_progress,
                                        );
                                    },
                                    if connect_creating() {
                                        span { class: "studio-spinner" }
                                        span { "Connecting..." }
                                    } else {
                                        {icon_markup("database")}
                                        span { "Connect & import" }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if create_open() {
                div { class: "db-create-backdrop",
                    onclick: move |_| {
                        if !creating() {
                            create_open.set(false);
                        }
                    },
                    div { class: "db-create-modal",
                        onclick: move |event| event.stop_propagation(),
                        div { class: "db-create-hero",
                            div { class: "db-create-hero-icon", {icon_markup("database")} }
                            div { class: "db-create-hero-copy",
                                div { class: "db-create-kicker mono", "NEW LOCAL DATABASE" }
                                h2 { "Create a database" }
                                p { "Pick an exact pinned build, tune the local instance, and optionally import an existing production database with CoW branching ready." }
                            }
                            button {
                                r#type: "button",
                                class: "db-create-close",
                                title: "Close",
                                onclick: move |_| {
                                    if !creating() {
                                        create_open.set(false);
                                    }
                                },
                                {icon_markup("cross")}
                            }
                        }

                        if let Some(result) = create_result() {
                            div { class: "db-create-success",
                                div { class: "db-success-mark", {icon_markup("tick")} }
                                div { class: "db-success-title", "Database is ready" }
                                div { class: "db-success-sub", { if result.get("import").is_some() && !result.get("import").unwrap_or(&Value::Null).is_null() { "The daemon created and verified the local instance, then copied the source database read-only." } else { "The daemon created and verified the local instance." } } }
                                div { class: "db-success-grid",
                                    div { class: "db-success-item",
                                        span { class: "db-success-label", "Instance" }
                                        span { class: "mono strong", {text_at(&result, "name")} }
                                    }
                                    div { class: "db-success-item",
                                        span { class: "db-success-label", "Engine" }
                                        span { class: "mono", {format!("{}@{}", text_at(&result, "engine"), text_at(&result, "version"))} }
                                    }
                                    div { class: "db-success-item",
                                        span { class: "db-success-label", "Runtime version" }
                                        span { class: "mono", {text_at(&result, "runtime_version")} }
                                    }
                                    div { class: "db-success-item",
                                        span { class: "db-success-label", "Port" }
                                        span { class: "mono", {
                                            let port = num_at(&result, "port");
                                            if port == 0 { "embedded".to_string() } else { port.to_string() }
                                        } }
                                    }
                                    div { class: "db-success-item db-success-item-wide",
                                        span { class: "db-success-label", "Connection URI" }
                                        span { class: "mono", {text_at(&result, "connection_uri")} }
                                    }
                                    div { class: "db-success-item db-success-item-wide",
                                        span { class: "db-success-label", "Data directory" }
                                        span { class: "mono", {text_at(&result, "data_dir")} }
                                    }
                                }
                                if let Some(receipt) = result.get("import").filter(|value| !value.is_null()) {
                                    div { class: "db-success-grid",
                                        div { class: "db-success-item",
                                            span { class: "db-success-label", "Imported tables" }
                                            span { class: "mono strong", "{num_at(receipt, \"tables_imported\")}" }
                                        }
                                        div { class: "db-success-item",
                                            span { class: "db-success-label", "Imported rows" }
                                            span { class: "mono strong", "{num_at(receipt, \"rows_imported\")}" }
                                        }
                                        div { class: "db-success-item",
                                            span { class: "db-success-label", "Source vendor" }
                                            span { class: "mono", "{text_at(receipt, \"vendor\")}" }
                                        }
                                        div { class: "db-success-item",
                                            span { class: "db-success-label", "Masked columns" }
                                            span { class: "mono", "{num_at(receipt, \"pii_columns_masked\")}" }
                                        }
                                        div { class: "db-success-item db-success-item-wide",
                                            span { class: "db-success-label", "Source (redacted)" }
                                            span { class: "mono", "{text_at(receipt, \"redacted_uri\")}" }
                                        }
                                    }
                                    div { class: "db-success-note",
                                        "The source production database was read only and remains untouched. Create an isolated branch before giving an agent SQL access."
                                    }
                                }
                                div { class: "db-success-note",
                                    "Branch quota: {num_at(&result, \"branch_limit\")} branches. Main is registered automatically when the branch list refreshes."
                                }
                                div { class: "db-create-actions",
                                    button {
                                        class: "btn btn-secondary",
                                        onclick: move |_| {
                                            create_open.set(false);
                                            create_result.set(None);
                                        },
                                        "Done"
                                    }
                                    button {
                                        class: "btn btn-secondary",
                                        onclick: move |_| {
                                            create_open.set(false);
                                            create_result.set(None);
                                            navigate(active, Page::TableStudio);
                                        },
                                        {icon_markup("layout-grid")}
                                        span { "Open Table Studio" }
                                    }
                                    button {
                                        class: "btn btn-primary",
                                        onclick: move |_| {
                                            create_open.set(false);
                                            create_result.set(None);
                                            navigate(active, Page::Sql);
                                        },
                                        {icon_markup("terminal")}
                                        span { "Open SQL Scratchpad" }
                                    }
                                }
                            }
                        } else {
                            div { class: "db-create-steps",
                                for (step, label) in [(1usize, "Engine & version"), (2usize, "Instance settings"), (3usize, "Review & create")] {
                                    {
                                        let active_step = create_step() == step;
                                        let done_step = create_step() > step;
                                        let class_name = if active_step {
                                            "db-create-step db-create-step-active"
                                        } else if done_step {
                                            "db-create-step db-create-step-done"
                                        } else {
                                            "db-create-step"
                                        };
                                        rsx! {
                                            button {
                                                r#type: "button",
                                                class: "{class_name}",
                                                onclick: move |_| create_step.set(step),
                                                span { class: "db-create-step-num", if done_step { {icon_markup("tick")} } else { "{step}" } }
                                                span { "{label}" }
                                            }
                                        }
                                    }
                                }
                            }

                            if creating() {
                                if let Some(progress) = create_progress() {
                                    {
                                        let pct = num_at(&progress, "pct").clamp(0, 100);
                                        let stage = text_at(&progress, "stage");
                                        let message = text_at(&progress, "message");
                                        let fill_style = format!("width: {pct}%;");
                                        rsx! {
                                            div { class: "db-create-progress",
                                                div { class: "db-create-progress-head",
                                                    span { class: "db-create-progress-stage", {create_stage_label(&stage)} }
                                                    span { class: "db-create-progress-pct mono", "{pct}%" }
                                                }
                                                div { class: "db-create-progress-track",
                                                    div { class: "db-create-progress-fill", style: "{fill_style}" }
                                                }
                                                div { class: "db-create-progress-message muted", "{message}" }
                                            }
                                        }
                                    }
                                }
                            }

                            div { class: "db-create-body",
                                if create_step() == 1 {
                                    div { class: "db-create-section",
                                        div { class: "db-create-section-head",
                                            div { class: "db-create-section-title", "Choose the engine family" }
                                            div { class: "muted", "Every option is a pinned Backwrite catalog build, never an OS package default." }
                                        }
                                        div { class: "db-engine-quick-picks",
                                            for (engine, versions) in groups.iter() {
                                                {
                                                    let pick_engine = engine.clone();
                                                    let pick_version = default_version_for(&state.catalog, engine);
                                                    let active_pick = selected_engine == *engine;
                                                    let pick_class = if active_pick { "db-engine-pick db-engine-pick-active" } else { "db-engine-pick" };

                                                    let icon_class = format!("db-engine-icon db-engine-icon-sm db-engine-icon-{}", engine_tone(engine));
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "{pick_class}",
                                                            onclick: move |_| {
                                                                create_engine.set(pick_engine.clone());
                                                                create_version.set(pick_version.clone());
                                                            },
                                                            div { class: "{icon_class}", {engine_logo(engine)} }
                                                            span { class: "strong", {engine_display_name(engine)} }
                                                            span { class: "mono muted", "{versions.len()} versions" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "db-create-grid-2",
                                            div { class: "field",
                                                label { "Engine" }
                                                StyledSelect {
                                                    label: "Engine".to_string(),
                                                    value: selected_engine.clone(),
                                                    options: engine_options.clone(),
                                                    on_change: move |value: String| {
                                                        create_engine.set(value.clone());
                                                        let catalog = studio.read().catalog.clone();
                                                        let default_version = catalog
                                                            .iter()
                                                            .find(|entry| text_at(entry, "engine") == value && entry.get("is_default").and_then(Value::as_bool).unwrap_or(false))
                                                            .or_else(|| catalog.iter().find(|entry| text_at(entry, "engine") == value));
                                                        if let Some(entry) = default_version {
                                                            create_version.set(text_at(entry, "version"));
                                                        }
                                                    },
                                                    searchable: true,
                                                    leading_icon: "database".to_string(),
                                                    compact: false,
                                                }
                                            }
                                            div { class: "field",
                                                label { "Pinned version" }
                                                StyledSelect {
                                                    label: "Version".to_string(),
                                                    value: selected_version.clone(),
                                                    options: version_options.clone(),
                                                    on_change: move |value: String| create_version.set(value),
                                                    searchable: false,
                                                    leading_icon: "key".to_string(),
                                                    compact: false,
                                                }
                                            }
                                        }
                                        if let Some(entry) = selected_entry.clone() {
                                            div { class: "db-engine-card",
                                                div { class: "db-engine-card-head",
                                                    div {
                                                        div { class: "db-engine-card-title", {format!("{} {}", engine_display_name(&selected_engine), text_at(&entry, "full_version"))} }
                                                        div { class: "muted mono", {text_at(&entry, "spec")} }
                                                    }
                                                    div { class: "db-engine-card-badges",
                                                        {status_pill(&text_at(&entry, "mode").to_uppercase(), if selected_is_embedded { "teal" } else { "slate" })}
                                                        {status_pill(&text_at(&entry, "tier").to_uppercase(), "slate")}
                                                        if entry.get("cached").and_then(Value::as_bool).unwrap_or(false) {
                                                            {status_pill("CACHED", "green")}
                                                        } else {
                                                            {status_pill("NOT CACHED", "amber")}
                                                        }
                                                    }
                                                }
                                                div { class: "db-engine-card-notes", {text_at(&entry, "notes")} }
                                                div { class: "db-engine-card-meta",
                                                    span { class: "mono", {format!("default port: {selected_default_port_label}")} }
                                                    span { class: "mono", {format!("idle RAM: {selected_idle_ram} MB")} }
                                                    span { class: "mono", {format!("source: {selected_source}")} }
                                                }
                                                div { class: "db-capability-row",
                                                    for label in capability_labels(&entry) {
                                                        {badge(label, "teal")}
                                                    }
                                                }
                                                if selected_engine == "sqlite" && !entry.get("cached").and_then(Value::as_bool).unwrap_or(false) {
                                                    div { class: "db-engine-warning",
                                                        {icon_markup("info")}
                                                        span { "The official sqlite.org tools archive will be downloaded, checked against its pinned SHA3-256 digest, unpacked, and verified with sqlite3 --version before first start." }
                                                    }
                                                } else if !entry.get("cached").and_then(Value::as_bool).unwrap_or(false) && !selected_is_embedded {
                                                    div { class: "db-engine-warning",
                                                        {icon_markup("info")}
                                                        span { "Creation downloads the exact pinned build from the official source, verifies its checksum and binary version, configures it, starts it, and confirms the live server version." }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else if create_step() == 2 {
                                    div { class: "db-create-section",
                                        div { class: "db-create-section-head",
                                            div { class: "db-create-section-title", "Configure the local instance" }
                                            div { class: "muted", "The daemon writes configs under the Backwrite home and binds only to 127.0.0.1." }
                                        }
                                        div { class: "db-create-grid-2",
                                            div { class: "field",
                                                label { "Instance name" }
                                                input {
                                                    class: "input",
                                                    r#type: "text",
                                                    placeholder: "app-db",
                                                    value: "{create_name}",
                                                    oninput: move |event| create_name.set(event.value()),
                                                }
                                                div { class: "field-hint", "1–63 ASCII letters, digits, '-' or '_'." }
                                                if create_name_conflict {
                                                    div { class: "alert alert-error", role: "alert", "An instance named '{create_name().trim()}' already exists. Choose a different name." }
                                                }
                                            }
                                            div { class: "field",
                                                label { "Memory cap (MB)" }
                                                input {
                                                    class: "input",
                                                    r#type: "number",
                                                    min: "16",
                                                    max: "4096",
                                                    value: "{create_memory}",
                                                    oninput: move |event| create_memory.set(event.value()),
                                                }
                                                div { class: "field-hint", "Lightweight local cap. Default is 64 MB." }
                                            }
                                        }
                                        div { class: "db-create-grid-2",
                                            div { class: "field",
                                                label { "Port" }
                                                input {
                                                    class: "input",
                                                    r#type: "number",
                                                    min: "1",
                                                    max: "65535",
                                                    placeholder: if selected_is_embedded { "embedded".to_string() } else { format!("auto ({selected_default_port})") },
                                                    disabled: selected_is_embedded || create_auto_port(),
                                                    value: "{create_port}",
                                                    oninput: move |event| create_port.set(event.value()),
                                                }
                                                div { class: "field-hint", if selected_is_embedded { "Embedded engines use a local file and no TCP port." } else { "Leave blank to use the engine default or auto-allocate the next free port." } }
                                            }
                                            div { class: "field",
                                                label { "Port allocation" }
                                                button {
                                                    r#type: "button",
                                                    class: if create_auto_port() { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                    disabled: selected_is_embedded,
                                                    onclick: move |_| create_auto_port.set(!create_auto_port()),
                                                    span { class: "db-toggle-dot" }
                                                    span { if create_auto_port() { "Auto-allocate a free port" } else { "Use the exact port above" } }
                                                }
                                                div { class: "field-hint", "Auto-allocation skips ports reserved by other saved instances." }
                                            }
                                        }
                                        if selected_supports_extensions {
                                            div { class: "field",
                                                label { "Extensions" }
                                                input {
                                                    class: "input",
                                                    r#type: "text",
                                                    placeholder: if selected_engine == "postgres" { "pgvector, pg_trgm" } else { "httpfs, parquet" },
                                                    value: "{create_extensions}",
                                                    oninput: move |event| create_extensions.set(event.value()),
                                                }
                                                div { class: "field-hint", "Comma-separated identifiers. Applied once after first boot." }
                                            }
                                        }
                                        div { class: "field",
                                            label { "Data source" }
                                            div { class: "db-create-grid-2",
                                                button {
                                                    r#type: "button",
                                                    class: if create_source_mode() == "empty" { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                    disabled: creating(),
                                                    onclick: move |_| create_source_mode.set("empty".to_string()),
                                                    span { class: "db-toggle-dot" }
                                                    span { "Start empty local database" }
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: if create_source_mode() == "external" { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                    disabled: creating(),
                                                    onclick: move |_| create_source_mode.set("external".to_string()),
                                                    span { class: "db-toggle-dot" }
                                                    span { "Connect and import production database" }
                                                }
                                            }
                                            div { class: "field-hint", "Import copies a provider database into a new local Backwrite instance. The production database is never modified." }
                                        }
                                        if create_source_mode() == "external" {
                                            div { class: "db-import-panel",
                                                div { class: "db-create-grid-2",
                                                    div { class: "field",
                                                        label { "Provider" }
                                                        StyledSelect {
                                                            label: "Provider".to_string(),
                                                            value: import_provider(),
                                                            options: provider_options.clone(),
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "database".to_string(),
                                                            on_change: move |value: String| {
                                                                import_provider.set(value.clone());
                                                                let target = crate::branch_model::import_provider_target(&value).unwrap_or("postgres");
                                                                create_engine.set(target.to_string());
                                                                if target == "duckdb" {
                                                                    import_mode.set("full_mirror".to_string());
                                                                }
                                                                let catalog = studio.read().catalog.clone();
                                                                if let Some(entry) = catalog
                                                                    .iter()
                                                                    .find(|entry| text_at(entry, "engine") == target && entry.get("is_default").and_then(Value::as_bool).unwrap_or(false))
                                                                    .or_else(|| catalog.iter().find(|entry| text_at(entry, "engine") == target))
                                                                {
                                                                    create_version.set(text_at(entry, "version"));
                                                                }
                                                            },
                                                        }
                                                    }
                                                    div { class: "field",
                                                        label { "Copy mode" }
                                                        StyledSelect {
                                                            label: "Copy mode".to_string(),
                                                            value: import_mode(),
                                                            options: import_mode_options.clone(),
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "download".to_string(),
                                                            on_change: move |value: String| import_mode.set(value),
                                                        }
                                                    }
                                                }
                                                    div { class: "field",
                                                        label { "Connection method" }
                                                        StyledSelect {
                                                            label: "Connection method".to_string(),
                                                            value: import_conn_method(),
                                                            options: vec![
                                                                ("uri".to_string(), "Connection String (URI)".to_string()),
                                                                ("fields".to_string(), "Host, Port & Credentials".to_string()),
                                                                ("supabase_pooler".to_string(), "Supabase IPv4 Session Pooler".to_string()),
                                                                ("env".to_string(), "Paste .env / DATABASE_URL".to_string()),
                                                                ("file".to_string(), "Local File / Unix Socket".to_string()),
                                                            ],
                                                            searchable: false,
                                                            compact: false,
                                                            leading_icon: "link".to_string(),
                                                            on_change: move |value: String| {
                                                                import_conn_method.set(value.clone());
                                                                if value == "supabase_pooler" {
                                                                    import_provider.set("supabase".to_string());
                                                                    create_engine.set("postgres".to_string());
                                                                }
                                                            },
                                                        }
                                                    }
                                                if import_conn_method() == "uri" {
                                                    div { class: "field",
                                                        label { "Production connection URI" }
                                                        div { class: "db-create-grid-2",
                                                            input {
                                                                class: "input mono",
                                                                r#type: if import_uri_reveal() { "text" } else { "password" },
                                                                autocomplete: "off",
                                                                placeholder: "{import_provider_placeholder}",
                                                                value: "{import_uri}",
                                                                oninput: move |event| import_uri.set(event.value()),
                                                            }
                                                            button {
                                                                r#type: "button",
                                                                class: "btn btn-ghost",
                                                                onclick: move |_| import_uri_reveal.set(!import_uri_reveal()),
                                                                if import_uri_reveal() { "Hide URI" } else { "Show URI" }
                                                            }
                                                        }
                                                        div { class: "field-hint", "{import_provider_hint}. Paste the full provider connection string. It is sent only to your local daemon and is redacted from receipts and logs." }
                                                    }
                                                } else if import_conn_method() == "fields" {
                                                    div { class: "db-create-grid-2",
                                                        div { class: "field",
                                                            label { "Hostname" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "db.example.com",
                                                                value: "{import_host}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_host.set(v.clone());
                                                                    import_uri.set(compose_structured_uri(&create_engine(), &v, &import_port(), &import_dbname(), &import_user(), &import_password(), &import_ssl()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Port" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "5432",
                                                                value: "{import_port}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_port.set(v.clone());
                                                                    import_uri.set(compose_structured_uri(&create_engine(), &import_host(), &v, &import_dbname(), &import_user(), &import_password(), &import_ssl()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Database name" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "postgres",
                                                                value: "{import_dbname}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_dbname.set(v.clone());
                                                                    import_uri.set(compose_structured_uri(&create_engine(), &import_host(), &import_port(), &v, &import_user(), &import_password(), &import_ssl()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Username" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "postgres",
                                                                value: "{import_user}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_user.set(v.clone());
                                                                    import_uri.set(compose_structured_uri(&create_engine(), &import_host(), &import_port(), &import_dbname(), &v, &import_password(), &import_ssl()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Password" }
                                                            input {
                                                                class: "input mono",
                                                                r#type: "password",
                                                                autocomplete: "off",
                                                                placeholder: "Database password",
                                                                value: "{import_password}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_password.set(v.clone());
                                                                    import_uri.set(compose_structured_uri(&create_engine(), &import_host(), &import_port(), &import_dbname(), &import_user(), &v, &import_ssl()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "SSL / TLS mode" }
                                                            StyledSelect {
                                                                label: "SSL mode".to_string(),
                                                                value: import_ssl(),
                                                                options: vec![
                                                                    ("require".to_string(), "require (TLS encrypted · Recommended)".to_string()),
                                                                    ("verify-full".to_string(), "verify-full (Strict CA)".to_string()),
                                                                    ("prefer".to_string(), "prefer".to_string()),
                                                                    ("disable".to_string(), "disable (Local / VPN only)".to_string()),
                                                                ],
                                                                searchable: false,
                                                                compact: false,
                                                                leading_icon: "padlock".to_string(),
                                                                on_change: move |v: String| {
                                                                    import_ssl.set(v.clone());
                                                                    import_uri.set(compose_structured_uri(&create_engine(), &import_host(), &import_port(), &import_dbname(), &import_user(), &import_password(), &v));
                                                                },
                                                            }
                                                        }
                                                    }
                                                } else if import_conn_method() == "supabase_pooler" {
                                                    div { class: "db-create-grid-2",
                                                        div { class: "field",
                                                            label { "Supabase Project Ref" }
                                                            input {
                                                                class: "input mono",
                                                                placeholder: "yuqkdpirrzyhazrahkci",
                                                                value: "{import_sb_ref}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_sb_ref.set(v.clone());
                                                                    import_uri.set(compose_supabase_pooler_uri(&v, &import_sb_region(), &import_sb_pool(), &import_password()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "AWS Region" }
                                                            StyledSelect {
                                                                label: "Region".to_string(),
                                                                value: import_sb_region(),
                                                                options: vec![
                                                                    ("us-east-1".to_string(), "us-east-1 (N. Virginia)".to_string()),
                                                                    ("us-west-1".to_string(), "us-west-1 (N. California)".to_string()),
                                                                    ("eu-west-1".to_string(), "eu-west-1 (Ireland)".to_string()),
                                                                    ("eu-central-1".to_string(), "eu-central-1 (Frankfurt)".to_string()),
                                                                    ("ap-southeast-1".to_string(), "ap-southeast-1 (Singapore)".to_string()),
                                                                    ("ap-south-1".to_string(), "ap-south-1 (Mumbai)".to_string()),
                                                                ],
                                                                searchable: false,
                                                                compact: false,
                                                                leading_icon: "globe".to_string(),
                                                                on_change: move |v: String| {
                                                                    import_sb_region.set(v.clone());
                                                                    import_uri.set(compose_supabase_pooler_uri(&import_sb_ref(), &v, &import_sb_pool(), &import_password()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Pooler port" }
                                                            StyledSelect {
                                                                label: "Pooler port".to_string(),
                                                                value: import_sb_pool(),
                                                                options: vec![
                                                                    ("5432".to_string(), "Session Pooler (:5432 · IPv4)".to_string()),
                                                                    ("6543".to_string(), "Transaction Pooler (:6543)".to_string()),
                                                                ],
                                                                searchable: false,
                                                                compact: false,
                                                                leading_icon: "database".to_string(),
                                                                on_change: move |v: String| {
                                                                    import_sb_pool.set(v.clone());
                                                                    import_uri.set(compose_supabase_pooler_uri(&import_sb_ref(), &import_sb_region(), &v, &import_password()));
                                                                },
                                                            }
                                                        }
                                                        div { class: "field",
                                                            label { "Database Password" }
                                                            input {
                                                                class: "input mono",
                                                                r#type: "password",
                                                                autocomplete: "off",
                                                                placeholder: "Supabase DB password",
                                                                value: "{import_password}",
                                                                oninput: move |event| {
                                                                    let v = event.value();
                                                                    import_password.set(v.clone());
                                                                    import_uri.set(compose_supabase_pooler_uri(&import_sb_ref(), &import_sb_region(), &import_sb_pool(), &v));
                                                                },
                                                            }
                                                        }
                                                    }
                                                    div { class: "field-hint", "Uses Supabase's IPv4-compatible Supavisor pooler so IPv4-only Wi-Fi and corporate networks connect cleanly." }
                                                } else if import_conn_method() == "env" {
                                                    div { class: "field",
                                                        label { "Paste .env snippet (DATABASE_URL / POSTGRES_URL / MYSQL_URL)" }
                                                        textarea {
                                                            class: "input mono",
                                                            rows: "3",
                                                            placeholder: "DATABASE_URL=\"postgresql://user:pass@host:5432/postgres?sslmode=require\"",
                                                            value: "{import_env_blob}",
                                                            oninput: move |event| {
                                                                let v = event.value();
                                                                import_env_blob.set(v.clone());
                                                                if let Some(found) = extract_env_uri(&v) {
                                                                    import_uri.set(found);
                                                                }
                                                            },
                                                        }
                                                    }
                                                } else {
                                                    div { class: "field",
                                                        label { "Local database file or Unix socket path" }
                                                        input {
                                                            class: "input mono",
                                                            placeholder: "/path/to/app.sqlite or C:\\data\\analytics.duckdb",
                                                            value: "{import_file_path}",
                                                            oninput: move |event| {
                                                                let v = event.value();
                                                                import_file_path.set(v.clone());
                                                                import_uri.set(normalize_local_file_uri(&v));
                                                            },
                                                        }
                                                    }
                                                }
                                                div { class: "field",
                                                    if !import_uri().trim().is_empty() {
                                                        div { class: "field-hint mono", "Preview: {crate::branch_model::masked_uri(&import_uri())}" }
                                                    }
                                                    if !import_check.is_empty() {
                                                        div { class: "db-create-error",
                                                            {icon_markup("circle-warning")}
                                                            span { "{import_check}" }
                                                        }
                                                    }
                                                }
                                                if import_mode() == "bounded_subset" {
                                                    div { class: "db-create-grid-2",
                                                        div { class: "field",
                                                            label { "Row limit per table" }
                                                            input {
                                                                class: "input",
                                                                r#type: "number",
                                                                min: "1",
                                                                value: "{import_row_limit}",
                                                                oninput: move |event| import_row_limit.set(event.value()),
                                                            }
                                                            div { class: "field-hint", "The importer reads at most this many rows from each table." }
                                                        }
                                                        div { class: "field",
                                                            label { "Sensitive data" }
                                                            button {
                                                                r#type: "button",
                                                                class: if import_mask_pii() { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                                onclick: move |_| import_mask_pii.set(!import_mask_pii()),
                                                                span { class: "db-toggle-dot" }
                                                                span { if import_mask_pii() { "Mask sensitive columns during import" } else { "Copy values unmasked" } }
                                                            }
                                                            div { class: "field-hint", "Masks common email, phone, token, password, and identifier fields in the imported copy." }
                                                        }
                                                    }
                                                }
                                                div { class: "db-create-note",
                                                    {icon_markup("info")}
                                                    span { "Backwrite first creates the new local instance. Then it opens a read-only source session and copies schema and data into local main. It never runs migrations or writes to the production database." }
                                                }
                                            }
                                        } else {
                                            div { class: "db-create-note",
                                                {icon_markup("info")}
                                                span { "Initial data: this creates an empty main schema. After creation, use Table Studio, SQL Scratchpad, or the import flow to add tables and rows." }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "db-advanced-toggle",
                                            onclick: move |_| create_advanced.set(!create_advanced()),
                                            {icon_markup("chevron-down")}
                                            span { if create_advanced() { "Hide advanced details" } else { "Show advanced details" } }
                                        }
                                        if create_advanced() {
                                            div { class: "db-advanced-panel",
                                                div { class: "db-advanced-row",
                                                    span { class: "muted", "Engine spec" }
                                                    span { class: "mono", {format!("{}@{}", selected_engine, selected_version)} }
                                                }
                                                div { class: "db-advanced-row",
                                                    span { class: "muted", "Runtime mode" }
                                                    span { class: "mono", "{selected_mode}" }
                                                }
                                                div { class: "db-advanced-row",
                                                    span { class: "muted", "Connection flow" }
                                                    span { class: "mono", { if create_source_mode() == "external" { format!("Connect and import from {} into local {}", import_provider_label, selected_engine) } else { "Create empty local instance".to_string() } } }
                                                }
                                                if create_source_mode() == "external" {
                                                    div { class: "db-advanced-row",
                                                        span { class: "muted", "Source URI (masked)" }
                                                        span { class: "mono", { if import_uri().trim().is_empty() { "not entered".to_string() } else { crate::branch_model::masked_uri(&import_uri()) } } }
                                                    }
                                                    div { class: "db-advanced-row",
                                                        span { class: "muted", "Source transport" }
                                                        span { class: "mono", { let uri = import_uri().to_ascii_lowercase(); if uri.contains("sslmode=require") || uri.starts_with("https://") || uri.starts_with("mongodb+srv://") { "TLS required".to_string() } else { "URI default".to_string() } } }
                                                    }
                                                }
                                                div { class: "db-advanced-row",
                                                    span { class: "muted", "Port policy" }
                                                    span { class: "mono", { if selected_is_embedded { "embedded".to_string() } else if create_auto_port() { format!("auto · default {}", selected_default_port_label) } else { format!("fixed · {}", review_port_label) } } }
                                                }
                                                div { class: "db-advanced-row",
                                                    span { class: "muted", "Branch quota" }
                                                    span { class: "mono", "{BRANCH_LIMIT} branches per instance" }
                                                }
                                                div { class: "db-advanced-row",
                                                    span { class: "muted", "Config directory" }
                                                    span { class: "mono", "~/.backwrite/instances/<name>/config/" }
                                                }
                                                if selected_supports_extensions {
                                                    div { class: "db-advanced-row",
                                                        span { class: "muted", "Extensions" }
                                                        span { class: "mono", { if create_extensions().trim().is_empty() { "none".to_string() } else { create_extensions() } } }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                } else {
                                    div { class: "db-create-section",
                                        div { class: "db-create-section-head",
                                            div { class: "db-create-section-title", "Review and create" }
                                            div { class: "muted", "The daemon will install or verify the pinned build, initialize main, start the instance, and confirm the live runtime version." }
                                        }
                                        div { class: "db-review-grid",
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Instance name" }
                                                span { class: "mono strong", "{create_name}" }
                                            }
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Engine" }
                                                span { class: "mono strong", {format!("{}@{}", selected_engine, selected_version)} }
                                            }
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Mode" }
                                                span { class: "mono", "{selected_mode}" }
                                            }
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Port" }
                                                span { class: "mono", "{review_port_label}" }
                                            }
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Memory cap" }
                                                span { class: "mono", "{create_memory} MB" }
                                            }
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Branch quota" }
                                                span { class: "mono", "{BRANCH_LIMIT} branches" }
                                            }
                                            div { class: "db-review-item",
                                                span { class: "db-review-label", "Data source" }
                                                span { class: "mono", { if create_source_mode() == "external" { format!("Import from {} · {}", import_provider_label, crate::branch_model::masked_uri(&import_uri())) } else { "Empty local database".to_string() } } }
                                            }
                                        }
                                        if selected_supports_extensions && !create_extensions().trim().is_empty() {
                                            div { class: "db-review-wide",
                                                span { class: "db-review-label", "Extensions" }
                                                span { class: "mono", "{create_extensions}" }
                                            }
                                        }
                                        if create_source_mode() == "external" {
                                            div { class: "db-create-note",
                                                {icon_markup("info")}
                                                span { "Backwrite copies schema and data from the source using a read-only session. The original production database stays untouched. Create an isolated branch before giving an agent SQL access." }
                                            }
                                        }
                                        if let Some(_active) = active_primary.clone() {
                                            if selected_primary && !name_conflicts_with_active {
                                                div { class: "db-primary-warning",
                                                    {icon_markup("circle-warning")}
                                                    div {
                                                        div { class: "strong", "OSS runs one active primary database at a time" }
                                                        div { class: "muted", "Active primary: {active_primary_name} ({active_primary_spec}). Stop it first, or let Backwrite stop it and switch to this new instance." }
                                                        button {
                                                            r#type: "button",
                                                            class: if create_auto_switch() { "db-toggle db-toggle-on" } else { "db-toggle" },
                                                            onclick: move |_| create_auto_switch.set(!create_auto_switch()),
                                                            span { class: "db-toggle-dot" }
                                                            span { if create_auto_switch() { "Stop active primary and switch to this database" } else { "Keep active primary running (creation will be blocked)" } }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if selected_is_embedded {
                                            div { class: "db-create-note",
                                                {icon_markup("info")}
                                                span { "Embedded engines do not count as an active primary daemon, so they can be created while a primary daemon is running." }
                                            }
                                        }
                                        if create_name_conflict {
                                            div { class: "db-create-error",
                                                {icon_markup("circle-warning")}
                                                span { "An instance named '{create_name().trim()}' already exists. Go back and choose a different name." }
                                            }
                                        }
                                        if !create_error().is_empty() {
                                            div { class: "db-create-error",
                                                {icon_markup("circle-warning")}
                                                span { "{create_error}" }
                                            }
                                        }
                                    }
                                }
                            }

                            div { class: "db-create-foot",
                                if create_step() > 1 {
                                    button {
                                        class: "btn btn-secondary",
                                        disabled: creating(),
                                        onclick: move |_| create_step.set(create_step().saturating_sub(1)),
                                        {icon_markup("arrow-left")}
                                        span { "Back" }
                                    }
                                } else {
                                    button {
                                        class: "btn btn-secondary",
                                        disabled: creating(),
                                        onclick: move |_| create_open.set(false),
                                        "Cancel"
                                    }
                                }
                                div { class: "db-create-foot-spacer" }
                                if create_step() < 3 {
                                    button {
                                        class: "btn btn-primary",
                                        disabled: selected_entry.is_none(),
                                        onclick: move |_| create_step.set((create_step() + 1).min(3)),
                                        span { "Continue" }
                                        {icon_markup("arrow-right")}
                                    }
                                } else {
                                    button {
                                        class: "btn btn-primary db-create-submit",
                                        disabled: create_disabled,
                                        onclick: move |_| {
                                            let name = create_name().trim().to_string();
                                            if name.is_empty() {
                                                create_error.set("Instance name is required.".to_string());
                                                return;
                                            }
                                            let port_text = create_port().trim().to_string();
                                            let port = if selected_is_embedded || create_auto_port() || port_text.is_empty() {
                                                None
                                            } else {
                                                match port_text.parse::<u16>() {
                                                    Ok(value) if value > 0 => Some(value),
                                                    _ => {
                                                        create_error.set("Port must be a number between 1 and 65535.".to_string());
                                                        return;
                                                    }
                                                }
                                            };
                                            let memory_text = create_memory().trim().to_string();
                                            let memory_mb = if memory_text.is_empty() {
                                                None
                                            } else {
                                                match memory_text.parse::<u32>() {
                                                    Ok(value) if (16..=4096).contains(&value) => Some(value),
                                                    _ => {
                                                        create_error.set("Memory cap must be between 16 and 4096 MB.".to_string());
                                                        return;
                                                    }
                                                }
                                            };
                                            let extensions: Vec<String> = if selected_supports_extensions {
                                                create_extensions()
                                                    .split(',')
                                                    .map(str::trim)
                                                    .filter(|item| !item.is_empty())
                                                    .map(str::to_string)
                                                    .collect()
                                            } else {
                                                Vec::new()
                                            };
                                            let import_request = if create_source_mode() == "external" {
                                                let provider = import_provider();
                                                if let Err(message) = crate::branch_model::validate_import_source(&provider, &selected_engine, &import_uri()) {
                                                    create_error.set(message.to_string());
                                                    return;
                                                }
                                                if selected_engine == "duckdb" && import_mode() != "full_mirror" {
                                                    create_error.set("DuckDB file import supports Full mirror only in this release.".to_string());
                                                    return;
                                                }
                                                let mode = match import_mode().as_str() {
                                                    "schema_only" => json!({"mode": "schema_only"}),
                                                    "bounded_subset" => {
                                                        let limit = match crate::branch_model::scope_row_limit("subset", &import_row_limit()) {
                                                            Ok(Some(value)) => value,
                                                            _ => {
                                                                create_error.set("Row limit must be a whole number of at least 1.".to_string());
                                                                return;
                                                            }
                                                        };
                                                        json!({
                                                            "mode": "bounded_subset",
                                                            "filter_where": null,
                                                            "since_days": null,
                                                            "row_limit": limit,
                                                            "mask_pii": import_mask_pii(),
                                                        })
                                                    }
                                                    _ => json!({
                                                        "mode": "full_mirror",
                                                        "parallel_streams": 2,
                                                        "verify_checksums": true,
                                                    }),
                                                };
                                                Some(json!({
                                                    "source_uri": import_uri().trim().to_string(),
                                                    "mode": mode,
                                                    "provider_label": import_provider_label,
                                                }))
                                            } else {
                                                None
                                            };
                                            submit_create(
                                                studio,
                                                name,
                                                selected_engine.clone(),
                                                selected_version.clone(),
                                                port,
                                                create_auto_port(),
                                                memory_mb,
                                                extensions,
                                                create_auto_switch(),
                                                import_request,
                                                creating,
                                                create_error,
                                                create_result,
                                                create_progress,
                                            );
                                        },
                                        if creating() {
                                            span { class: "studio-spinner" }
                                            span { "Creating..." }
                                        } else {
                                            {icon_markup("plus")}
                                            span { "Create database" }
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

#[derive(Clone, Debug, PartialEq)]
struct ConnectFormState {
    active_tab: String,
    conn_method: String,
    host: String,
    port: String,
    database: String,
    default_schema: String,
    username: String,
    password: String,
    reveal_secret: bool,
    auth_method: String,
    auth_database: String,
    role: String,
    access_mode: String,
    ssl_mode: String,
    tls_min_version: String,
    verify_hostname: bool,
    ssl_root_cert: String,
    ssl_client_cert: String,
    ssl_client_key: String,
    network_access: String,
    ip_allowlist: String,
    ssh_host: String,
    ssh_key_path: String,
    sb_ref: String,
    sb_region: String,
    socket_or_file: String,
    env_blob: String,
    pool_max: String,
    pool_min: String,
    pool_idle_timeout: String,
    pool_max_lifetime: String,
    connect_timeout: String,
    statement_timeout_ms: String,
    keepalive_secs: String,
    retry_backoff: String,
    application_name: String,
    query_protocol: String,
    encoding: String,
    timezone: String,
    extensions: String,
    replication_mode: String,
    backup_schedule: String,
    init_sql: String,
    enable_monitoring: bool,
}

impl Default for ConnectFormState {
    fn default() -> Self {
        Self {
            active_tab: "general".to_string(),
            conn_method: "direct".to_string(),
            host: String::new(),
            port: "5432".to_string(),
            database: "postgres".to_string(),
            default_schema: "public".to_string(),
            username: "postgres".to_string(),
            password: String::new(),
            reveal_secret: false,
            auth_method: "scram-sha-256".to_string(),
            auth_database: String::new(),
            role: String::new(),
            access_mode: "read-only".to_string(),
            ssl_mode: "require".to_string(),
            tls_min_version: "1.3".to_string(),
            verify_hostname: true,
            ssl_root_cert: String::new(),
            ssl_client_cert: String::new(),
            ssl_client_key: String::new(),
            network_access: "private".to_string(),
            ip_allowlist: String::new(),
            ssh_host: String::new(),
            ssh_key_path: String::new(),
            sb_ref: String::new(),
            sb_region: "us-east-1".to_string(),
            socket_or_file: String::new(),
            env_blob: String::new(),
            pool_max: "20".to_string(),
            pool_min: "2".to_string(),
            pool_idle_timeout: "300".to_string(),
            pool_max_lifetime: "1800".to_string(),
            connect_timeout: "15".to_string(),
            statement_timeout_ms: "30000".to_string(),
            keepalive_secs: "60".to_string(),
            retry_backoff: "exponential".to_string(),
            application_name: "backwrite-studio".to_string(),
            query_protocol: "binary_prepared".to_string(),
            encoding: "UTF8".to_string(),
            timezone: "UTC".to_string(),
            extensions: String::new(),
            replication_mode: "none".to_string(),
            backup_schedule: "daily_14d".to_string(),
            init_sql: String::new(),
            enable_monitoring: true,
        }
    }
}

fn default_port_for_engine(engine: &str) -> &'static str {
    match engine {
        "mysql" | "mariadb" => "3306",
        "mongodb" => "27017",
        "clickhouse" => "8123",
        "valkey" => "6379",
        "sqlite" | "duckdb" => "",
        _ => "5432",
    }
}

impl ConnectFormState {
    fn build_uri(&self, engine: &str) -> String {
        match self.conn_method.as_str() {
            "supabase_pooler" => compose_supabase_pooler_uri(
                &self.sb_ref,
                &self.sb_region,
                &self.port,
                &self.password,
            ),
            "unix_socket" => normalize_local_file_uri(&self.socket_or_file),
            "env" => extract_env_uri(&self.env_blob).unwrap_or_default(),
            "uri" => String::new(),
            _ => {
                let mut base = compose_structured_uri(
                    engine,
                    &self.host,
                    &self.port,
                    &self.database,
                    &self.username,
                    &self.password,
                    &self.ssl_mode,
                );
                if base.is_empty() {
                    return base;
                }
                let mut extra: Vec<String> = Vec::new();
                if !self.connect_timeout.trim().is_empty() {
                    extra.push(format!("connect_timeout={}", self.connect_timeout.trim()));
                }
                if !self.application_name.trim().is_empty() && engine == "postgres" {
                    extra.push(format!("application_name={}", self.application_name.trim()));
                }
                if self.access_mode == "read-only" && engine == "postgres" {
                    extra.push("target_session_attrs=read-only".to_string());
                }
                if !self.ssl_root_cert.trim().is_empty() {
                    extra.push(format!("sslrootcert={}", self.ssl_root_cert.trim()));
                }
                if !self.ssl_client_cert.trim().is_empty() {
                    extra.push(format!("sslcert={}", self.ssl_client_cert.trim()));
                }
                if !self.ssl_client_key.trim().is_empty() {
                    extra.push(format!("sslkey={}", self.ssl_client_key.trim()));
                }
                if !self.auth_database.trim().is_empty() && engine == "mongodb" {
                    extra.push(format!("authSource={}", self.auth_database.trim()));
                }
                if !extra.is_empty() {
                    let sep = if base.contains('?') { "&" } else { "?" };
                    base.push_str(sep);
                    base.push_str(&extra.join("&"));
                }
                base
            }
        }
    }
}

fn compose_structured_uri(
    engine: &str,
    host: &str,
    port: &str,
    dbname: &str,
    user: &str,
    password: &str,
    ssl: &str,
) -> String {
    let host = host.trim();
    if host.is_empty() {
        return String::new();
    }
    let scheme = match engine {
        "mysql" | "mariadb" => "mysql",
        "mongodb" => "mongodb",
        "clickhouse" => "https",
        "valkey" => "redis",
        _ => "postgresql",
    };
    let port_seg = if port.trim().is_empty() {
        String::new()
    } else {
        format!(":{}", port.trim())
    };
    let auth = match (user.trim().is_empty(), password.is_empty()) {
        (true, true) => String::new(),
        (false, true) => format!("{}@", user.trim()),
        (true, false) => format!(":{password}@"),
        (false, false) => format!("{}:{password}@", user.trim()),
    };
    let db_seg = if dbname.trim().is_empty() {
        String::new()
    } else {
        format!("/{}", dbname.trim().trim_start_matches('/'))
    };
    let query = if scheme == "postgresql" && !ssl.trim().is_empty() {
        format!("?sslmode={}", ssl.trim())
    } else {
        String::new()
    };
    format!("{scheme}://{auth}{host}{port_seg}{db_seg}{query}")
}

fn compose_supabase_pooler_uri(
    project_ref: &str,
    region: &str,
    port: &str,
    password: &str,
) -> String {
    let pref = project_ref.trim();
    if pref.is_empty() {
        return String::new();
    }
    let reg = if region.trim().is_empty() {
        "us-east-1"
    } else {
        region.trim()
    };
    let p = if port.trim().is_empty() {
        "5432"
    } else {
        port.trim()
    };
    format!("postgresql://postgres.{pref}:{password}@aws-0-{reg}.pooler.supabase.com:{p}/postgres?sslmode=require")
}

fn extract_env_uri(blob: &str) -> Option<String> {
    for line in blob.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let candidate = trimmed
            .split_once('=')
            .map(|(_, rhs)| rhs.trim())
            .unwrap_or(trimmed)
            .trim_matches('"')
            .trim_matches('\'');
        if candidate.contains("://") {
            return Some(candidate.to_string());
        }
    }
    None
}

fn normalize_local_file_uri(path: &str) -> String {
    let clean = path.trim();
    if clean.is_empty() {
        return String::new();
    }
    if clean.starts_with("file://") {
        clean.to_string()
    } else {
        format!("file://{clean}")
    }
}
