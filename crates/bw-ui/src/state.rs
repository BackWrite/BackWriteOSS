// SPDX-License-Identifier: Apache-2.0

use crate::{api, Page};
use dioxus::prelude::*;
use serde_json::{json, Value};

#[derive(Clone, PartialEq)]
pub struct SqlSnippet {
    pub id: String,
    pub name: String,
    pub sql: String,
    pub saved_sql: String,
    pub is_favorite: bool,
    pub folder_id: String,
    pub group_id: String,
}

#[derive(Clone, PartialEq)]
pub struct SqlFolder {
    pub id: String,
    pub name: String,
    pub color: String,
}

#[derive(Clone, PartialEq)]
pub struct SqlGroup {
    pub id: String,
    pub name: String,
    pub folder_id: String,
    pub color: String,
}

pub const SQL_INITIAL_SQL: &str = "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name LIMIT 100;";

pub use crate::sql_quoting::quote_ident_for_engine;

pub fn default_sql_for_schema(schema: &[Value], limit: u32, engine: &str) -> String {
    let table = schema.iter().find_map(|item| {
        let name = item.get("table").and_then(Value::as_str)?;
        if name.is_empty() || name == "—" {
            None
        } else {
            Some(name.to_string())
        }
    });
    match table {
        Some(name) => format!(
            "SELECT * FROM {} LIMIT {};",
            quote_ident_for_engine(engine, &name),
            limit
        ),
        None => match engine {
            "postgres" | "postgresql" => "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name LIMIT 100;".to_string(),
            "mysql" | "mariadb" => "SHOW TABLES;".to_string(),
            "clickhouse" => "SHOW TABLES;".to_string(),
            "duckdb" => "SELECT table_name FROM information_schema.tables ORDER BY table_name LIMIT 100;".to_string(),
            _ => SQL_INITIAL_SQL.to_string(),
        },
    }
}

pub fn set_active_sql(mut studio: Signal<StudioState>, value: String) {
    let mut state = studio.write();
    state.sql_input = value.clone();
    let active_id = state.sql_active_id.clone();
    if let Some(snippet) = state
        .sql_snippets
        .iter_mut()
        .find(|item| item.id == active_id)
    {
        snippet.sql = value;
    }
}

#[derive(Clone, PartialEq)]
pub struct SqlQueryLog {
    pub id: String,
    pub sql: String,
    pub ok: bool,
    pub rows: usize,
    pub ms: u64,
    pub error: String,
}

#[derive(Clone, PartialEq)]
pub struct StudioState {
    pub token: String,
    pub loading: bool,
    pub health_ok: bool,
    pub health_text: String,
    pub instance: String,
    pub scope_engine: String,
    pub scope_instance: String,
    pub scope_branch: String,
    pub version: String,
    pub auth_enabled: bool,
    pub auth_blocked: bool,
    pub auth_message: String,
    pub auth_busy: bool,
    pub auth_ready: bool,
    pub authenticated: bool,
    pub setup_required: bool,
    pub account_username: String,
    pub account_email: String,
    pub account_role: String,
    pub session_device_id: String,
    pub csrf_token: String,
    pub last_error: String,
    pub metrics: Value,
    pub catalog: Vec<Value>,
    pub instances: Vec<Value>,
    pub branches: Vec<Value>,
    pub instance_branches: Vec<Value>,
    pub selected_branch: String,
    pub schema: Vec<Value>,
    pub schema_error: String,
    pub selected_table: String,
    pub studio_rows: Value,
    pub studio_error: String,
    pub studio_tab: String,
    pub studio_toast: String,
    pub locks: Vec<Value>,
    pub mp_events: Vec<Value>,
    pub cdc_events: Vec<Value>,
    pub overview_branch_filter: String,
    pub overview_state_filter: String,
    pub overview_engine_filter: String,
    pub overview_branch_search: String,
    pub overview_toast: String,
    pub sql_snippets: Vec<SqlSnippet>,
    pub sql_folders: Vec<SqlFolder>,
    pub sql_groups: Vec<SqlGroup>,
    pub sql_active_id: String,
    pub sql_history: Vec<SqlQueryLog>,
    pub sql_sidebar_open: bool,
    pub sql_advanced_open: bool,
    pub sql_folder_filter: String,
    pub sql_group_filter: String,
    pub sql_favorites_only: bool,
    pub sql_query_sort: String,
    pub sql_history_filter: String,
    pub sql_starter_view: String,
    pub sql_starter_category: String,
    pub sql_instance: String,
    pub sql_environment: String,
    pub sql_result_search: String,
    pub sql_folder_modal: bool,
    pub sql_folder_name: String,
    pub sql_folder_color: String,
    pub sql_group_modal: bool,
    pub sql_group_name: String,
    pub sql_group_folder: String,
    pub sql_group_color: String,
    pub sql_organize_modal: bool,
    pub sql_organize_id: String,
    pub sql_organize_name: String,
    pub sql_organize_folder: String,
    pub sql_organize_group: String,
    pub sql_sidebar_search: String,
    pub sql_row_limit: u32,
    pub sql_result_tab: String,
    pub sql_plan: String,
    pub sql_plan_error: String,
    pub sql_plan_running: bool,
    pub sql_sort_col: i32,
    pub sql_sort_asc: bool,
    pub sql_page: usize,
    pub sql_chart_type: String,
    pub sql_definition_table: String,
    pub sql_toast: String,
    pub sql_logs_open: bool,
    pub sql_starters_open: bool,
    pub sql_tables_open: bool,
    pub sql_editor_theme: String,
    pub sql_close_modal: bool,
    pub sql_close_id: String,
    pub policies: Value,
    pub gateway_status: Value,
    pub harness_status: Value,
    pub gateway_audit: Vec<Value>,
    pub unified_audit: Vec<Value>,
    pub audit_log: Vec<Value>,
    pub changesets: Vec<Value>,
    pub releases: Vec<Value>,
    pub prometheus: String,
    pub branch_name: String,
    pub branch_parent: String,
    pub branch_filter: String,
    pub branch_view: String,
    pub branch_delete_confirm: String,
    pub branch_result: String,
    pub branch_error: String,
    pub branch_diff: String,
    pub snapshot_tag: String,
    pub snapshot_wal: String,
    pub snapshots: Vec<Value>,
    pub snapshot_result: String,
    pub snapshot_error: String,
    pub sql_input: String,
    pub sql_role: String,
    pub sql_agent: String,
    pub sql_result: Value,
    pub sql_error: String,
    pub sql_running: bool,
    pub wire_sql: String,
    pub wire_agent: String,
    pub wire_role: String,
    pub wire_environment: String,
    pub wire_result: Value,
    pub wire_error: String,
    pub wire_running: bool,
    pub pii_value: String,
    pub pii_table: String,
    pub pii_column: String,
    pub pii_result: Value,
    pub pii_error: String,
    pub migration_sql: String,
    pub migration_result: Value,
    pub migration_error: String,
    pub migration_running: bool,
    pub mcp_agent: String,
    pub mcp_role: String,
    pub mcp_token: Value,
    pub mcp_error: String,
    pub engine_filter: String,
    pub audit_tab: String,
    pub refreshed_at: String,
}

impl StudioState {
    /// Branch choices always follow the SQL/Studio database, not the daemon default.
    pub fn sql_branches(&self) -> Vec<Value> {
        let instance = if self.sql_instance.is_empty() {
            &self.instance
        } else {
            &self.sql_instance
        };
        self.instance_branches
            .iter()
            .find(|v| v.get("instance").and_then(Value::as_str) == Some(instance.as_str()))
            .and_then(|v| v.get("branches"))
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_else(|| {
                if instance == &self.instance {
                    self.branches.clone()
                } else {
                    Vec::new()
                }
            })
    }

    /// Returns the engine for the active SQL/Studio branch.
    pub fn selected_engine(&self) -> String {
        let branch = if self.selected_branch.trim().is_empty() {
            "main"
        } else {
            self.selected_branch.trim()
        };
        self.sql_branches()
            .iter()
            .find(|item| item.get("name").and_then(Value::as_str) == Some(branch))
            .and_then(|item| item.get("engine").and_then(Value::as_str))
            .filter(|engine| !engine.is_empty() && *engine != "—")
            .unwrap_or("sqlite")
            .to_string()
    }

    pub fn new() -> Self {
        Self {
            token: String::new(),
            loading: false,
            health_ok: false,
            health_text: "Daemon: checking...".to_string(),
            instance: "app-db".to_string(),
            scope_engine: "all".to_string(),
            scope_instance: "all".to_string(),
            scope_branch: "all".to_string(),
            version: String::new(),
            auth_enabled: false,
            auth_blocked: false,
            auth_message: String::new(),
            auth_busy: false,
            auth_ready: false,
            authenticated: false,
            setup_required: false,
            account_username: String::new(),
            account_email: String::new(),
            account_role: String::new(),
            session_device_id: String::new(),
            csrf_token: api::stored_csrf(),
            last_error: String::new(),
            metrics: Value::Null,
            catalog: Vec::new(),
            instances: Vec::new(),
            branches: Vec::new(),
            instance_branches: Vec::new(),
            selected_branch: "main".to_string(),
            schema: Vec::new(),
            schema_error: String::new(),
            selected_table: String::new(),
            studio_rows: Value::Null,
            studio_error: String::new(),
            studio_tab: "data".to_string(),
            studio_toast: String::new(),
            locks: Vec::new(),
            mp_events: Vec::new(),
            cdc_events: Vec::new(),
            overview_branch_filter: "all".to_string(),
            overview_state_filter: "all".to_string(),
            overview_engine_filter: "all".to_string(),
            overview_branch_search: String::new(),
            overview_toast: String::new(),
            sql_snippets: vec![SqlSnippet {
                id: "query-1".to_string(),
                name: "Query 1".to_string(),
                sql: SQL_INITIAL_SQL.to_string(),
                saved_sql: SQL_INITIAL_SQL.to_string(),
                is_favorite: false,
                folder_id: "f_core".to_string(),
                group_id: "g_core".to_string(),
            }],
            sql_folders: vec![SqlFolder {
                id: "f_core".to_string(),
                name: "Queries".to_string(),
                color: "#10b981".to_string(),
            }],
            sql_groups: vec![SqlGroup {
                id: "g_core".to_string(),
                name: "Ad-hoc".to_string(),
                folder_id: "f_core".to_string(),
                color: "#10b981".to_string(),
            }],
            sql_active_id: "query-1".to_string(),
            sql_history: Vec::new(),
            sql_sidebar_open: true,
            sql_advanced_open: false,
            sql_folder_filter: "all".to_string(),
            sql_group_filter: "all".to_string(),
            sql_favorites_only: false,
            sql_query_sort: "folder".to_string(),
            sql_history_filter: "all".to_string(),
            sql_starter_view: "live".to_string(),
            sql_starter_category: "all".to_string(),
            sql_instance: String::new(),
            sql_environment: "cow_branch".to_string(),
            sql_result_search: String::new(),
            sql_folder_modal: false,
            sql_folder_name: String::new(),
            sql_folder_color: "#10b981".to_string(),
            sql_group_modal: false,
            sql_group_name: String::new(),
            sql_group_folder: "f_core".to_string(),
            sql_group_color: "#0d9488".to_string(),
            sql_organize_modal: false,
            sql_organize_id: String::new(),
            sql_organize_name: String::new(),
            sql_organize_folder: "f_core".to_string(),
            sql_organize_group: String::new(),
            sql_sidebar_search: String::new(),
            sql_row_limit: 100,
            sql_result_tab: "results".to_string(),
            sql_plan: String::new(),
            sql_plan_error: String::new(),
            sql_plan_running: false,
            sql_sort_col: -1,
            sql_sort_asc: true,
            sql_page: 1,
            sql_chart_type: "bar".to_string(),
            sql_definition_table: String::new(),
            sql_toast: String::new(),
            sql_logs_open: true,
            sql_starters_open: true,
            sql_tables_open: true,
            sql_editor_theme: "light".to_string(),
            sql_close_modal: false,
            sql_close_id: String::new(),
            policies: json!({}),
            gateway_status: json!({}),
            harness_status: json!({}),
            gateway_audit: Vec::new(),
            unified_audit: Vec::new(),
            audit_log: Vec::new(),
            changesets: Vec::new(),
            releases: Vec::new(),
            prometheus: String::new(),
            branch_name: String::new(),
            branch_parent: "main".to_string(),
            branch_filter: String::new(),
            branch_view: "cards".to_string(),
            branch_delete_confirm: String::new(),
            branch_result: String::new(),
            branch_error: String::new(),
            branch_diff: String::new(),
            snapshot_tag: String::new(),
            snapshot_wal: String::new(),
            snapshots: Vec::new(),
            snapshot_result: String::new(),
            snapshot_error: String::new(),
            sql_input: SQL_INITIAL_SQL.to_string(),
            sql_role: "branch_dev".to_string(),
            sql_agent: "local-user".to_string(),
            sql_result: Value::Null,
            sql_error: String::new(),
            sql_running: false,
            wire_sql: "DROP TABLE users CASCADE;".to_string(),
            wire_agent: "local-user".to_string(),
            wire_role: "branch_dev".to_string(),
            wire_environment: "cow_branch".to_string(),
            wire_result: Value::Null,
            wire_error: String::new(),
            wire_running: false,
            pii_value: "alice@acme.com".to_string(),
            pii_table: "users".to_string(),
            pii_column: "email".to_string(),
            pii_result: Value::Null,
            pii_error: String::new(),
            migration_sql: String::new(),
            migration_result: Value::Null,
            migration_error: String::new(),
            migration_running: false,
            mcp_agent: "local-user".to_string(),
            mcp_role: "branch_dev".to_string(),
            mcp_token: Value::Null,
            mcp_error: String::new(),
            engine_filter: String::new(),
            audit_tab: "unified".to_string(),
            refreshed_at: String::new(),
        }
    }
}

pub fn auth_failed(mut studio: Signal<StudioState>, response: &api::ApiResponse) -> bool {
    if response.status != 401 {
        return false;
    }
    let message = api::error_message(response);
    let mut state = studio.write();
    state.auth_blocked = true;
    state.auth_message = message;
    state.loading = false;
    true
}

pub async fn refresh_all(mut studio: Signal<StudioState>, token: String) {
    let token = token.trim().to_string();
    studio.write().loading = true;
    studio.write().auth_busy = false;
    studio.write().last_error.clear();
    studio.write().auth_message.clear();
    studio.write().auth_blocked = false;

    let auth_status = api::get_json("/v1/auth/status", "").await;
    if auth_status.ok {
        let mut state = studio.write();
        state.setup_required = auth_status
            .data
            .get("setup_required")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.auth_enabled = auth_status
            .data
            .get("accounts_exist")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }

    let session = api::get_json("/v1/auth/session?probe=true", "").await;
    let session_authenticated = session.ok
        && session
            .data
            .get("authenticated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    if !session_authenticated {
        let health = api::get_json("/v1/health", "").await;
        if health.ok {
            let mut state = studio.write();
            let instance = health
                .data
                .get("default_instance")
                .and_then(Value::as_str)
                .unwrap_or("app-db")
                .to_string();
            state.health_ok = true;
            state.instance = instance.clone();
            state.version = health
                .data
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            state.health_text = format!("Daemon: healthy ({instance})");
        }
        let mut state = studio.write();
        state.authenticated = false;
        state.auth_ready = true;
        state.auth_blocked = true;
        state.session_device_id.clear();
        state.loading = false;
        state.auth_message = if state.setup_required {
            "Welcome to Backwrite. Create the owner account for this local installation."
                .to_string()
        } else if session.ok || session.status == 401 {
            "Sign in with your username and password to continue.".to_string()
        } else {
            api::error_message(&session)
        };
        return;
    }

    let health = api::get_json("/v1/health", "").await;
    {
        let mut state = studio.write();
        if health.ok {
            let instance = health
                .data
                .get("default_instance")
                .and_then(Value::as_str)
                .unwrap_or("app-db")
                .to_string();
            state.health_ok = true;
            state.instance = instance.clone();
            state.version = health
                .data
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            state.health_text = format!("Daemon: healthy ({instance})");
        } else {
            state.health_ok = false;
            state.health_text = if health.status == 0 {
                "Daemon: unreachable".to_string()
            } else {
                format!("Daemon: HTTP {}", health.status)
            };
            state.last_error = api::error_message(&health);
        }
        state.authenticated = true;
        state.token = "cookie-session".to_string();
        state.auth_ready = true;
        state.auth_blocked = false;
        state.auth_message.clear();
        state.account_username = session
            .data
            .get("account")
            .and_then(|account| account.get("username"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        state.account_email = session
            .data
            .get("account")
            .and_then(|account| account.get("email"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        state.account_role = session
            .data
            .get("account")
            .and_then(|account| account.get("role"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        state.session_device_id = session
            .data
            .get("session")
            .and_then(|item| item.get("device_id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let csrf = session
            .data
            .get("session")
            .and_then(|item| item.get("csrf_token"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !csrf.is_empty() {
            api::store_csrf(&csrf);
        }
        state.csrf_token = csrf;
    }

    macro_rules! fetch_value {
        ($path:expr, $field:ident) => {{
            let response = api::get_json($path, &token).await;
            if auth_failed(studio, &response) {
                return;
            }
            if response.ok {
                studio.write().$field = response.data;
            } else {
                studio.write().last_error = api::error_message(&response);
            }
        }};
    }

    macro_rules! fetch_list {
        ($path:expr, $field:ident) => {{
            let response = api::get_json($path, &token).await;
            if auth_failed(studio, &response) {
                return;
            }
            if response.ok {
                let items = response.data.as_array().cloned().unwrap_or_default();
                studio.write().$field = items;
            } else {
                studio.write().last_error = api::error_message(&response);
            }
        }};
    }

    fetch_value!("/v1/metrics", metrics);
    fetch_list!("/v1/engines/catalog", catalog);
    fetch_list!("/v1/engines/instances", instances);
    if studio.read().instances.is_empty() {
        studio.write().branches.clear();
    } else {
        fetch_list!("/v1/branches", branches);
    }
    let instance_names: Vec<String> = studio
        .read()
        .instances
        .iter()
        .filter_map(|item| item.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();
    let mut per_instance_branches = Vec::new();
    for name in instance_names {
        let response = api::get_json(
            &format!("/v1/branches?instance={}", api::encode_segment(&name)),
            &token,
        )
        .await;
        if auth_failed(studio, &response) {
            return;
        }
        if response.ok {
            per_instance_branches.push(json!({
                "instance": name,
                "branches": response.data
            }));
        }
    }
    studio.write().instance_branches = per_instance_branches;
    fetch_value!("/v1/policies", policies);
    fetch_value!("/v1/gateway/status", gateway_status);
    fetch_list!("/v1/multiplayer/locks", locks);
    fetch_list!("/v1/multiplayer/events", mp_events);
    fetch_list!("/v1/cdc/events", cdc_events);
    fetch_value!("/v1/harnesses/status", harness_status);
    fetch_list!("/v1/gateway/audit?limit=100", gateway_audit);
    fetch_list!("/v1/audit/unified?limit=200", unified_audit);
    fetch_list!("/v1/audit?limit=100", audit_log);
    fetch_list!("/v1/changesets", changesets);
    fetch_list!("/v1/releases", releases);

    let prometheus = api::get_json("/v1/metrics/prometheus", &token).await;
    if auth_failed(studio, &prometheus) {
        return;
    }
    if prometheus.ok {
        studio.write().prometheus = api::pretty(&prometheus.data);
    }

    let schema_branch = {
        let mut state = studio.write();
        let instance_known = state.instances.iter().any(|item| {
            item.get("name").and_then(Value::as_str) == Some(state.sql_instance.as_str())
        });
        if state.sql_instance.trim().is_empty() || !instance_known {
            state.sql_instance = state
                .instances
                .iter()
                .find(|item| {
                    item.get("name").and_then(Value::as_str) == Some(state.instance.as_str())
                })
                .or_else(|| state.instances.first())
                .and_then(|item| item.get("name").and_then(Value::as_str))
                .unwrap_or(&state.instance)
                .to_string();
        }
        let scoped_branches = state.sql_branches();
        let selected_ok = scoped_branches.iter().any(|branch| {
            branch.get("name").and_then(Value::as_str) == Some(state.selected_branch.as_str())
        });
        if !selected_ok {
            state.selected_branch = scoped_branches
                .iter()
                .find(|branch| branch.get("name").and_then(Value::as_str) == Some("main"))
                .or_else(|| scoped_branches.first())
                .and_then(|branch| branch.get("name").and_then(Value::as_str))
                .unwrap_or("main")
                .to_string();
        }
        state.selected_branch.clone()
    };

    if !studio.read().sql_branches().is_empty() {
        load_schema_for(studio, &token, &schema_branch).await;
    } else {
        studio.write().schema.clear();
        studio.write().schema_error =
            "No branch is available on this daemon instance yet.".to_string();
    }

    let mut state = studio.write();
    state.loading = false;
    state.refreshed_at = "Live".to_string();
}

async fn load_schema_for(mut studio: Signal<StudioState>, token: &str, branch: &str) {
    let branch = branch.trim().to_string();
    if branch.is_empty() {
        return;
    }
    studio.write().schema_error.clear();
    let instance = studio.read().sql_instance.trim().to_string();
    let actor = studio.read().account_username.trim().to_string();
    let agent_id = if actor.is_empty() {
        "studio-user".to_string()
    } else {
        actor
    };
    let mut schema_payload = json!({
        "branch": branch,
        "agent_id": agent_id,
        "role": "branch_dev"
    });
    if !instance.is_empty() {
        schema_payload["instance"] = json!(instance);
    }
    let response = api::post_json("/v1/gateway/schema", token, &schema_payload).await;
    if auth_failed(studio, &response) {
        return;
    }
    if studio.peek().sql_instance.trim() != instance || studio.peek().selected_branch != branch {
        return;
    }
    let mut state = studio.write();
    if response.ok {
        let tables = response.data.as_array().cloned().unwrap_or_default();
        state.schema = tables;
        state.schema_error.clear();
        if state.sql_input.trim() == SQL_INITIAL_SQL.trim() && !state.schema.is_empty() {
            let engine = state.selected_engine();
            let sql = default_sql_for_schema(&state.schema, state.sql_row_limit, &engine);
            state.sql_input = sql.clone();
            let active_id = state.sql_active_id.clone();
            if let Some(snippet) = state
                .sql_snippets
                .iter_mut()
                .find(|item| item.id == active_id)
            {
                if snippet.saved_sql.trim() == SQL_INITIAL_SQL.trim() {
                    snippet.sql = sql.clone();
                    snippet.saved_sql = sql;
                }
            }
        }
        let table_ok = state.schema.iter().any(|table| {
            table.get("table").and_then(Value::as_str) == Some(state.selected_table.as_str())
        });
        if !table_ok {
            state.selected_table = state
                .schema
                .first()
                .and_then(|table| table.get("table").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
        }
    } else {
        state.schema.clear();
        state.schema_error = api::error_message(&response);
    }
}

pub fn spawn_refresh(studio: Signal<StudioState>) {
    spawn(async move {
        let _ = dioxus::core::spawn_forever(async move {
            refresh_all(studio, String::new()).await;
        });
    });
}

pub fn require_sign_in_again(mut studio: Signal<StudioState>, message: &str) {
    let mut state = studio.write();
    state.authenticated = false;
    state.auth_ready = true;
    state.auth_blocked = true;
    state.loading = false;
    state.auth_message = message.to_string();
    state.token.clear();
    state.account_username.clear();
    state.account_email.clear();
    state.account_role.clear();
    state.session_device_id.clear();
}

pub fn spawn_load_schema(mut studio: Signal<StudioState>, branch: String) {
    studio.write().selected_branch = branch.clone();
    spawn(async move {
        load_schema_for(studio, "", &branch).await;
    });
}

pub fn submit_login(
    mut studio: Signal<StudioState>,
    username: String,
    password: String,
    device_name: String,
) {
    studio.write().auth_busy = true;
    spawn(async move {
        let mut body = json!({"username": username, "password": password});
        if !device_name.trim().is_empty() {
            body["device_name"] = json!(device_name.trim());
        }
        let response = api::post_json("/v1/auth/login", "", &body).await;
        if !response.ok {
            let message = api::error_message(&response);
            let mut state = studio.write();
            state.auth_message = message.clone();
            state.last_error = message;
            state.auth_busy = false;
            return;
        }
        if let Some(csrf) = response
            .data
            .get("session")
            .and_then(|item| item.get("csrf_token"))
            .and_then(Value::as_str)
        {
            api::store_csrf(csrf);
        }
        let _ = dioxus::core::spawn_forever(async move {
            refresh_all(studio, String::new()).await;
        });
    });
}

pub fn submit_setup(
    mut studio: Signal<StudioState>,
    username: String,
    display_name: String,
    email: String,
    password: String,
) {
    studio.write().auth_busy = true;
    spawn(async move {
        let mut body = json!({
            "username": username,
            "password": password
        });
        if !display_name.trim().is_empty() {
            body["display_name"] = json!(display_name.trim());
        }
        if !email.trim().is_empty() {
            body["email"] = json!(email.trim());
        }
        let response = api::post_json("/v1/auth/setup", "", &body).await;
        if !response.ok {
            let message = api::error_message(&response);
            let mut state = studio.write();
            state.auth_message = message.clone();
            state.last_error = message;
            state.auth_busy = false;
            return;
        }
        if let Some(csrf) = response
            .data
            .get("session")
            .and_then(|item| item.get("csrf_token"))
            .and_then(Value::as_str)
        {
            api::store_csrf(csrf);
        }
        api::set_onboarding_pending(true);
        let _ = dioxus::core::spawn_forever(async move {
            refresh_all(studio, String::new()).await;
        });
    });
}

pub fn submit_register(
    mut studio: Signal<StudioState>,
    username: String,
    display_name: String,
    password: String,
) {
    studio.write().auth_busy = true;
    spawn(async move {
        let mut body = json!({
            "username": username,
            "password": password
        });
        if !display_name.trim().is_empty() {
            body["display_name"] = json!(display_name.trim());
        }
        let response = api::post_json("/v1/auth/register", "", &body).await;
        if !response.ok {
            let message = api::error_message(&response);
            let mut state = studio.write();
            state.auth_message = message.clone();
            state.last_error = message;
            state.auth_busy = false;
            return;
        }
        let login = api::post_json(
            "/v1/auth/login",
            "",
            &json!({"username": username, "password": password}),
        )
        .await;
        if !login.ok {
            let message = api::error_message(&login);
            let mut state = studio.write();
            state.auth_message = format!("Account created. Sign in to continue. {message}");
            state.last_error = state.auth_message.clone();
            state.auth_busy = false;
            return;
        }
        if let Some(csrf) = login
            .data
            .get("session")
            .and_then(|item| item.get("csrf_token"))
            .and_then(Value::as_str)
        {
            api::store_csrf(csrf);
        }
        let _ = dioxus::core::spawn_forever(async move {
            refresh_all(studio, String::new()).await;
        });
    });
}

pub fn logout_account(mut studio: Signal<StudioState>) {
    spawn(async move {
        let _ = api::post_json("/v1/auth/logout", "", &json!({})).await;
        api::clear_csrf();
        let mut state = studio.write();
        state.authenticated = false;
        state.auth_blocked = true;
        state.auth_message = "Signed out. Sign in to continue.".to_string();
        state.token.clear();
        state.csrf_token.clear();
        state.account_username.clear();
        state.account_email.clear();
        state.account_role.clear();
        state.session_device_id.clear();
        state.catalog.clear();
        state.instances.clear();
        state.branches.clear();
        state.instance_branches.clear();
        state.schema.clear();
        state.gateway_audit.clear();
        state.unified_audit.clear();
        state.audit_log.clear();
        state.changesets.clear();
        state.releases.clear();
        state.locks.clear();
        state.mp_events.clear();
        state.cdc_events.clear();
    });
}

pub fn navigate(mut active: Signal<Page>, page: Page) {
    api::push_route(&page.path());
    active.set(page);
}
