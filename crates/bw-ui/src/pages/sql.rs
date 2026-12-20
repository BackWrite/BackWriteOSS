// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::sql_editor::SqlEditorPane;
use crate::sql_lsp::format_sql;
use crate::sql_templates::{category_label, POPSQL_CATEGORIES, POPSQL_TEMPLATES};
use crate::state::{
    auth_failed, default_sql_for_schema, set_active_sql, spawn_load_schema, SqlFolder, SqlGroup,
    SqlQueryLog, SqlSnippet, StudioState,
};
use crate::ui::{icon_markup, text_at, StyledSelect};
use dioxus::prelude::*;
use serde_json::{json, Value};

const SQL_COLORS: [(&str, &str); 7] = [
    ("Emerald", "#10b981"),
    ("Teal", "#0d9488"),
    ("Indigo", "#6366f1"),
    ("Amber", "#f59e0b"),
    ("Rose", "#f43f5e"),
    ("Purple", "#a855f7"),
    ("Sky", "#0ea5e9"),
];

fn value_text(cell: &Value) -> String {
    match cell {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

fn compare_cells(left: Option<&Value>, right: Option<&Value>) -> std::cmp::Ordering {
    let left_null = left.map(Value::is_null).unwrap_or(true);
    let right_null = right.map(Value::is_null).unwrap_or(true);
    if left_null && right_null {
        return std::cmp::Ordering::Equal;
    }
    if left_null {
        return std::cmp::Ordering::Greater;
    }
    if right_null {
        return std::cmp::Ordering::Less;
    }
    let left_text = left.map(value_text).unwrap_or_default();
    let right_text = right.map(value_text).unwrap_or_default();
    if let (Ok(a), Ok(b)) = (left_text.parse::<f64>(), right_text.parse::<f64>()) {
        return a.partial_cmp(&b).unwrap_or(std::cmp::Ordering::Equal);
    }
    left_text.cmp(&right_text)
}

fn parse_created_table(sql: &str) -> Option<String> {
    let lower = sql.to_lowercase();
    let marker = "create table";
    let start = lower.find(marker)? + marker.len();
    let mut rest = sql[start..].trim_start();
    if rest.to_lowercase().starts_with("if not exists") {
        rest = rest[13..].trim_start();
    }
    let name: String = rest
        .chars()
        .take_while(|ch| !ch.is_whitespace() && *ch != '(' && *ch != ';')
        .collect();
    let clean = name
        .trim_matches('"')
        .trim_matches('`')
        .rsplit('.')
        .next()
        .unwrap_or(&name)
        .trim_matches('"')
        .trim_matches('`')
        .to_string();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn schema_columns(table: &Value) -> Vec<String> {
    table
        .get("columns")
        .and_then(Value::as_array)
        .map(|columns| {
            columns
                .iter()
                .map(|column| text_at(column, "name"))
                .filter(|name| !name.is_empty() && name != "—")
                .collect()
        })
        .unwrap_or_default()
}

fn first_schema_table(tables: &[Value]) -> (String, Vec<String>) {
    match tables.first() {
        Some(table) => {
            let name = text_at(table, "table");
            let name = if name.is_empty() || name == "—" {
                "users".to_string()
            } else {
                name
            };
            let columns = schema_columns(table);
            (name, columns)
        }
        None => ("users".to_string(), Vec::new()),
    }
}

fn quote_ident(engine: &str, name: &str) -> String {
    crate::state::quote_ident_for_engine(engine, name)
}

fn build_templates(engine: &str, tables: &[Value], limit: u32) -> Vec<(String, String)> {
    let (table, columns) = first_schema_table(tables);
    let quoted_table = quote_ident(engine, &table);
    let first_col = columns.first().cloned();
    let order_clause = match &first_col {
        Some(column) => format!(" ORDER BY {} DESC", quote_ident(engine, column)),
        None => String::new(),
    };
    let profile_col = columns
        .iter()
        .find(|column| {
            !column.eq_ignore_ascii_case("id")
                && !column.eq_ignore_ascii_case("is_protected")
                && !column.eq_ignore_ascii_case("email")
        })
        .or_else(|| columns.get(1))
        .or_else(|| columns.first())
        .cloned()
        .unwrap_or_else(|| "id".to_string());
    let index_col = first_col.clone().unwrap_or_else(|| profile_col.clone());
    let index_name = format!(
        "idx_{}_{}",
        table
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
            .collect::<String>(),
        profile_col
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
            .collect::<String>()
    );
    vec![
        (
            "Select rows".to_string(),
            format!("SELECT * FROM {quoted_table} LIMIT {limit};"),
        ),
        (
            "Count rows".to_string(),
            format!("SELECT COUNT(*) AS total_rows FROM {quoted_table} LIMIT {limit};"),
        ),
        (
            "Latest rows".to_string(),
            format!("SELECT * FROM {quoted_table}{order_clause} LIMIT 20;"),
        ),
        (
            "Profile values".to_string(),
            format!(
                "SELECT {} AS value, COUNT(*) AS total FROM {quoted_table} GROUP BY {} ORDER BY total DESC LIMIT 20;",
                quote_ident(engine, &profile_col),
                quote_ident(engine, &profile_col)
            ),
        ),
        (
            "Inspect schema".to_string(),
            "SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
                .to_string(),
        ),
        (
            "Create table".to_string(),
            "CREATE TABLE IF NOT EXISTS \"bw_new_table\" (\n  \"id\" INTEGER PRIMARY KEY,\n  \"name\" TEXT NOT NULL,\n  \"created_at\" TEXT DEFAULT CURRENT_TIMESTAMP\n);"
                .to_string(),
        ),
        (
            "Add column".to_string(),
            format!("ALTER TABLE {quoted_table} ADD COLUMN \"bw_notes\" TEXT;"),
        ),
        (
            "Index column".to_string(),
            format!(
                "CREATE INDEX IF NOT EXISTS {} ON {quoted_table} ({});",
                quote_ident(engine, &index_name),
                quote_ident(engine, &index_col)
            ),
        ),
    ]
}

fn query_payload(state: &StudioState, sql: String) -> Value {
    let branch = if state.selected_branch.trim().is_empty() {
        "main".to_string()
    } else {
        state.selected_branch.trim().to_string()
    };
    let environment = if state.sql_environment.trim().is_empty() {
        "cow_branch".to_string()
    } else {
        state.sql_environment.trim().to_string()
    };
    let mut payload = json!({
        "branch": branch,
        "sql": sql,
        "agent_id": state.sql_agent.trim(),
        "role": state.sql_role.trim(),
        "environment": environment,
    });
    let instance = state.sql_instance.trim();
    if !instance.is_empty() {
        payload["instance"] = json!(instance);
    }
    payload
}

fn format_current_sql(studio: Signal<StudioState>) {
    let formatted = format_sql(&studio.read().sql_input);
    set_active_sql(studio, formatted);
    show_toast(studio, "Formatted SQL");
}

fn clear_sql_filters(mut studio: Signal<StudioState>) {
    let mut state = studio.write();
    state.sql_folder_filter = "all".to_string();
    state.sql_group_filter = "all".to_string();
    state.sql_favorites_only = false;
    state.sql_history_filter = "all".to_string();
    state.sql_starter_category = "all".to_string();
    state.sql_result_search.clear();
    state.sql_sidebar_search.clear();
    state.sql_toast = "Filters cleared".to_string();
}

fn create_folder(mut studio: Signal<StudioState>) {
    let name = studio.read().sql_folder_name.trim().to_string();
    if name.is_empty() {
        show_toast(studio, "Folder name is required");
        return;
    }
    let mut state = studio.write();
    if state
        .sql_folders
        .iter()
        .any(|folder| folder.name.eq_ignore_ascii_case(&name))
    {
        state.sql_toast = format!("Folder \"{name}\" already exists");
        return;
    }
    let mut next = state.sql_folders.len() + 1;
    while state
        .sql_folders
        .iter()
        .any(|folder| folder.id == format!("folder-{next}"))
    {
        next += 1;
    }
    let id = format!("folder-{next}");
    let color = state.sql_folder_color.clone();
    state.sql_folders.push(SqlFolder {
        id: id.clone(),
        name: name.clone(),
        color,
    });
    state.sql_group_folder = id;
    state.sql_folder_modal = false;
    state.sql_folder_name.clear();
    state.sql_toast = format!("Folder \"{name}\" created");
}

fn create_group(mut studio: Signal<StudioState>) {
    let name = studio.read().sql_group_name.trim().to_string();
    if name.is_empty() {
        show_toast(studio, "Group name is required");
        return;
    }
    let mut state = studio.write();
    let folder_id = if state.sql_group_folder.trim().is_empty()
        || !state
            .sql_folders
            .iter()
            .any(|folder| folder.id == state.sql_group_folder)
    {
        state
            .sql_folders
            .first()
            .map(|folder| folder.id.clone())
            .unwrap_or_default()
    } else {
        state.sql_group_folder.clone()
    };
    if state
        .sql_groups
        .iter()
        .any(|group| group.folder_id == folder_id && group.name.eq_ignore_ascii_case(&name))
    {
        state.sql_toast = format!("Group \"{name}\" already exists in this folder");
        return;
    }
    let mut next = state.sql_groups.len() + 1;
    while state
        .sql_groups
        .iter()
        .any(|group| group.id == format!("group-{next}"))
    {
        next += 1;
    }
    let color = state.sql_group_color.clone();
    state.sql_groups.push(SqlGroup {
        id: format!("group-{next}"),
        name: name.clone(),
        folder_id,
        color,
    });
    state.sql_group_modal = false;
    state.sql_group_name.clear();
    state.sql_toast = format!("Group \"{name}\" created");
}

fn open_organize_snippet(mut studio: Signal<StudioState>, target_id: String) {
    let mut state = studio.write();
    let Some(snippet) = state
        .sql_snippets
        .iter()
        .find(|item| item.id == target_id)
        .cloned()
    else {
        return;
    };
    let fallback_folder = state
        .sql_folders
        .first()
        .map(|folder| folder.id.clone())
        .unwrap_or_default();
    state.sql_organize_modal = true;
    state.sql_organize_id = snippet.id;
    state.sql_organize_name = snippet.name;
    state.sql_organize_folder = if snippet.folder_id.is_empty() {
        fallback_folder
    } else {
        snippet.folder_id
    };
    state.sql_organize_group = snippet.group_id;
}

fn save_organize_snippet(mut studio: Signal<StudioState>) {
    let mut state = studio.write();
    let name = state.sql_organize_name.trim().to_string();
    if name.is_empty() {
        state.sql_toast = "Query name is required".to_string();
        return;
    }
    let id = state.sql_organize_id.clone();
    let folder = state.sql_organize_folder.clone();
    let group = state.sql_organize_group.clone();
    if let Some(snippet) = state.sql_snippets.iter_mut().find(|item| item.id == id) {
        snippet.name = name;
        snippet.folder_id = folder;
        snippet.group_id = group;
    }
    state.sql_organize_modal = false;
    state.sql_toast = "Query organization updated".to_string();
}

fn load_popsql_template(mut studio: Signal<StudioState>, name: String, sql: String) {
    let mut state = studio.write();
    let mut next = state.sql_snippets.len() + 1;
    while state
        .sql_snippets
        .iter()
        .any(|item| item.id == format!("query-{next}"))
    {
        next += 1;
    }
    let id = format!("query-{next}");
    state.sql_snippets.push(SqlSnippet {
        id: id.clone(),
        name,
        sql: sql.clone(),
        saved_sql: String::new(),
        is_favorite: false,
        folder_id: "f_core".to_string(),
        group_id: "g_core".to_string(),
    });
    state.sql_active_id = id;
    state.sql_input = sql;
    state.sql_result_tab = "results".to_string();
    state.sql_error.clear();
    state.sql_toast = "PopSQL template opened in a new query tab".to_string();
}

fn show_toast(mut studio: Signal<StudioState>, message: &str) {
    studio.write().sql_toast = message.to_string();
}

fn toggle_sql_flag(mut studio: Signal<StudioState>, flag: &str) {
    let mut state = studio.write();
    match flag {
        "tables" => state.sql_tables_open = !state.sql_tables_open,
        "logs" => state.sql_logs_open = !state.sql_logs_open,
        "starters" => state.sql_starters_open = !state.sql_starters_open,
        "sidebar" => state.sql_sidebar_open = !state.sql_sidebar_open,
        _ => {}
    }
}

fn save_active_snippet(mut studio: Signal<StudioState>) {
    let mut state = studio.write();
    let active_id = state.sql_active_id.clone();
    let sql = state.sql_input.clone();
    if let Some(snippet) = state
        .sql_snippets
        .iter_mut()
        .find(|item| item.id == active_id)
    {
        snippet.sql = sql.clone();
        snippet.saved_sql = sql;
        state.sql_toast = format!("Saved {}", snippet.name);
    }
}

fn save_snippet_by_id(mut studio: Signal<StudioState>, target_id: &str) {
    let mut state = studio.write();
    if let Some(snippet) = state
        .sql_snippets
        .iter_mut()
        .find(|item| item.id == target_id)
    {
        snippet.saved_sql = snippet.sql.clone();
    }
}

fn create_snippet(mut studio: Signal<StudioState>) {
    let (sql, folder_id, group_id) = {
        let state = studio.read();
        let engine = state.selected_engine();
        let sql = default_sql_for_schema(&state.schema, state.sql_row_limit, &engine);
        let folder_id = if state.sql_folder_filter != "all" {
            state.sql_folder_filter.clone()
        } else {
            state
                .sql_folders
                .first()
                .map(|folder| folder.id.clone())
                .unwrap_or_default()
        };
        let group_id = if state.sql_group_filter != "all" {
            state.sql_group_filter.clone()
        } else {
            state
                .sql_groups
                .iter()
                .find(|group| group.folder_id == folder_id)
                .or_else(|| state.sql_groups.first())
                .map(|group| group.id.clone())
                .unwrap_or_default()
        };
        (sql, folder_id, group_id)
    };
    let mut state = studio.write();
    let mut next = state.sql_snippets.len() + 1;
    while state
        .sql_snippets
        .iter()
        .any(|item| item.id == format!("query-{next}"))
    {
        next += 1;
    }
    let id = format!("query-{next}");
    state.sql_snippets.push(SqlSnippet {
        id: id.clone(),
        name: format!("Query {next}"),
        sql: sql.clone(),
        saved_sql: sql.clone(),
        is_favorite: false,
        folder_id,
        group_id,
    });
    state.sql_active_id = id;
    state.sql_input = sql;
    state.sql_toast = format!("Created Query {next}");
}

fn select_snippet(mut studio: Signal<StudioState>, target_id: String) {
    let mut state = studio.write();
    if let Some(snippet) = state
        .sql_snippets
        .iter()
        .find(|item| item.id == target_id)
        .cloned()
    {
        state.sql_active_id = target_id;
        state.sql_input = snippet.sql;
    }
}

fn remove_snippet(mut studio: Signal<StudioState>, target_id: String) {
    let fallback = {
        let state = studio.read();
        (
            default_sql_for_schema(&state.schema, state.sql_row_limit, &state.selected_engine()),
            state
                .sql_folders
                .first()
                .map(|folder| folder.id.clone())
                .unwrap_or_default(),
            state
                .sql_groups
                .first()
                .map(|group| group.id.clone())
                .unwrap_or_default(),
        )
    };
    let mut state = studio.write();
    let was_active = state.sql_active_id == target_id;
    state.sql_snippets.retain(|item| item.id != target_id);
    if state.sql_snippets.is_empty() {
        state.sql_snippets.push(SqlSnippet {
            id: "query-1".to_string(),
            name: "Query 1".to_string(),
            sql: fallback.0.clone(),
            saved_sql: fallback.0.clone(),
            is_favorite: false,
            folder_id: fallback.1,
            group_id: fallback.2,
        });
        state.sql_active_id = "query-1".to_string();
        state.sql_input = fallback.0;
        return;
    }
    if was_active {
        if let Some(first) = state.sql_snippets.first().cloned() {
            state.sql_active_id = first.id;
            state.sql_input = first.sql;
        }
    }
}

fn request_close_snippet(mut studio: Signal<StudioState>, target_id: String) {
    let dirty = studio
        .read()
        .sql_snippets
        .iter()
        .find(|item| item.id == target_id)
        .map(|item| item.sql != item.saved_sql)
        .unwrap_or(false);
    if dirty {
        let mut state = studio.write();
        state.sql_close_id = target_id;
        state.sql_close_modal = true;
    } else {
        remove_snippet(studio, target_id);
    }
}

fn toggle_favorite(mut studio: Signal<StudioState>, target_id: String) {
    let mut state = studio.write();
    if let Some(snippet) = state
        .sql_snippets
        .iter_mut()
        .find(|item| item.id == target_id)
    {
        snippet.is_favorite = !snippet.is_favorite;
    }
}

fn execute_query(mut studio: Signal<StudioState>) {
    let token = studio.read().token.trim().to_string();
    let sql = studio.read().sql_input.trim().to_string();
    let branch = studio.read().selected_branch.trim().to_string();
    let branch = if branch.is_empty() {
        "main".to_string()
    } else {
        branch
    };
    if sql.is_empty() {
        studio.write().sql_error = "Enter a SQL statement first.".to_string();
        studio.write().sql_result = Value::Null;
        return;
    }
    if studio.read().sql_running {
        return;
    }
    {
        let mut state = studio.write();
        state.sql_running = true;
        state.sql_error.clear();
        state.sql_plan_error.clear();
        state.sql_sort_col = -1;
        state.sql_page = 1;
        state.sql_result_tab = "results".to_string();
    }
    let payload = {
        let state = studio.read();
        query_payload(&state, sql.clone())
    };
    spawn(async move {
        let response = api::post_json("/v1/gateway/query", &token, &payload).await;
        if auth_failed(studio, &response) {
            let mut state = studio.write();
            state.sql_running = false;
            state.sql_error = "Daemon authentication failed.".to_string();
            return;
        }
        let data = if response.ok {
            response.data.clone()
        } else {
            Value::Null
        };
        let outcome = data
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let denied = outcome.to_uppercase().contains("DENY");
        let ok = response.ok && !denied;
        let error_message = if ok {
            String::new()
        } else if response.ok {
            data.get("error")
                .and_then(Value::as_str)
                .filter(|text| !text.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("Gateway denied the statement ({outcome})"))
        } else {
            api::error_message(&response)
        };
        let latency_us = data.get("latency_us").and_then(Value::as_u64).unwrap_or(0);
        let ms = if latency_us > 0 {
            (latency_us + 999) / 1000
        } else {
            0
        };
        let row_count = data
            .get("rows")
            .and_then(Value::as_array)
            .map(|rows| rows.len())
            .unwrap_or(0);
        let created_table = if ok { parse_created_table(&sql) } else { None };
        {
            let mut state = studio.write();
            state.sql_running = false;
            let log_id = format!("log-{}-{}", state.sql_history.len() + 1, latency_us);
            state.sql_history.insert(
                0,
                SqlQueryLog {
                    id: log_id,
                    sql: sql.clone(),
                    ok,
                    rows: row_count,
                    ms,
                    error: error_message.clone(),
                },
            );
            state.sql_history.truncate(50);
            if ok {
                state.sql_result = data;
                state.sql_error.clear();
                if let Some(table) = created_table.clone() {
                    state.sql_definition_table = table;
                    state.sql_result_tab = "definition".to_string();
                } else {
                    state.sql_result_tab = "results".to_string();
                }
            } else {
                state.sql_result = Value::Null;
                state.sql_error = error_message;
                state.sql_result_tab = "results".to_string();
            }
        }
        if created_table.is_some() {
            spawn_load_schema(studio, branch);
        }
    });
}

fn explain_query(mut studio: Signal<StudioState>) {
    let token = studio.read().token.trim().to_string();
    let sql = studio
        .read()
        .sql_input
        .trim()
        .trim_end_matches(';')
        .to_string();
    if sql.is_empty() || studio.read().sql_plan_running {
        return;
    }
    {
        let mut state = studio.write();
        state.sql_plan_running = true;
        state.sql_plan_error.clear();
        state.sql_result_tab = "explain".to_string();
    }
    let payload = {
        let state = studio.read();
        query_payload(&state, format!("EXPLAIN QUERY PLAN {sql};"))
    };
    spawn(async move {
        let response = api::post_json("/v1/gateway/query", &token, &payload).await;
        if auth_failed(studio, &response) {
            studio.write().sql_plan_running = false;
            studio.write().sql_plan_error = "Daemon authentication failed.".to_string();
            return;
        }
        let mut state = studio.write();
        state.sql_plan_running = false;
        if response.ok {
            let rows = response
                .data
                .get("rows")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let plan = rows
                .iter()
                .map(|row| {
                    row.as_array()
                        .map(|cells| cells.iter().map(value_text).collect::<Vec<_>>().join(" "))
                        .unwrap_or_else(|| value_text(row))
                })
                .collect::<Vec<_>>()
                .join("\n");
            state.sql_plan = plan;
            state.sql_plan_error.clear();
        } else {
            state.sql_plan.clear();
            state.sql_plan_error = api::error_message(&response);
        }
    });
}

fn build_ddl(engine: &str, table_name: &str, columns: &[Value]) -> String {
    if columns.is_empty() {
        return String::new();
    }
    let mut text = format!("CREATE TABLE {} (\n", quote_ident(engine, table_name));
    let lines: Vec<String> = columns
        .iter()
        .map(|column| {
            format!(
                "  \"{}\" {}",
                text_at(column, "name").replace('"', "\"\""),
                text_at(column, "data_type")
            )
        })
        .collect();
    text.push_str(&lines.join(",\n"));
    text.push_str("\n);");
    text
}

struct SqlFolderBucket {
    folder: SqlFolder,
    groups: Vec<(SqlGroup, Vec<SqlSnippet>)>,
    unfiled: Vec<SqlSnippet>,
}

fn build_folder_buckets(
    state: &StudioState,
    snippets: &[SqlSnippet],
) -> (Vec<SqlFolderBucket>, Vec<SqlSnippet>) {
    let mut buckets: Vec<SqlFolderBucket> = Vec::new();
    for folder in state.sql_folders.iter() {
        if state.sql_folder_filter != "all" && folder.id != state.sql_folder_filter {
            continue;
        }
        let folder_groups: Vec<SqlGroup> = state
            .sql_groups
            .iter()
            .filter(|group| group.folder_id == folder.id)
            .cloned()
            .collect();
        let mut groups: Vec<(SqlGroup, Vec<SqlSnippet>)> = Vec::new();
        for group in folder_groups.iter() {
            if state.sql_group_filter != "all" && group.id != state.sql_group_filter {
                continue;
            }
            let items = snippets
                .iter()
                .filter(|snippet| snippet.folder_id == folder.id && snippet.group_id == group.id)
                .cloned()
                .collect();
            groups.push((group.clone(), items));
        }
        let unfiled = if state.sql_group_filter == "all" {
            snippets
                .iter()
                .filter(|snippet| {
                    snippet.folder_id == folder.id
                        && (snippet.group_id.is_empty()
                            || !folder_groups
                                .iter()
                                .any(|group| group.id == snippet.group_id))
                })
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        buckets.push(SqlFolderBucket {
            folder: folder.clone(),
            groups,
            unfiled,
        });
    }
    let known_folders: Vec<String> = state
        .sql_folders
        .iter()
        .map(|folder| folder.id.clone())
        .collect();
    let unfiled_folder = if state.sql_folder_filter == "all" && state.sql_group_filter == "all" {
        snippets
            .iter()
            .filter(|snippet| {
                snippet.folder_id.is_empty()
                    || !known_folders.iter().any(|id| id == &snippet.folder_id)
            })
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    (buckets, unfiled_folder)
}

fn snippet_item(
    snippet: &SqlSnippet,
    active_id: &str,
    color: &str,
    studio: Signal<StudioState>,
) -> Element {
    let name = snippet.name.clone();
    let snippet_id = snippet.id.clone();
    let select_id = snippet.id.clone();
    let favorite_id = snippet.id.clone();
    let organize_id = snippet.id.clone();
    let active_item = snippet_id == active_id;
    let item_class = if active_item {
        "sql-tree-item sql-tree-item-active"
    } else {
        "sql-tree-item"
    };
    let star_class = if snippet.is_favorite {
        "sql-star-btn sql-star-active"
    } else {
        "sql-star-btn"
    };
    let color = color.to_string();
    rsx! {
        div {
            class: "{item_class}",
            role: "button",
            tabindex: "0",
            onclick: move |_| select_snippet(studio, select_id.clone()),
            span { class: "sql-tree-item-main",
                span { class: "sql-folder-dot", style: "background: {color};" }
                span { class: "sql-tree-name mono", "{name}" }
            }
            span { class: "sql-tree-actions",
                button {
                    r#type: "button",
                    class: "sql-star-btn",
                    title: "Organize query",
                    onclick: move |event| {
                        event.stop_propagation();
                        open_organize_snippet(studio, organize_id.clone());
                    },
                    {icon_markup("pencil")}
                }
                button {
                    r#type: "button",
                    class: "{star_class}",
                    title: "Toggle favorite",
                    onclick: move |event| {
                        event.stop_propagation();
                        toggle_favorite(studio, favorite_id.clone());
                    },
                    {icon_markup("star")}
                }
            }
        }
    }
}

pub fn page(mut studio: Signal<StudioState>) -> Element {
    let state = studio.read().clone();
    let sql_engine = state.selected_engine();
    let snippets = state.sql_snippets.clone();
    let active_snippet = snippets
        .iter()
        .find(|item| item.id == state.sql_active_id)
        .cloned();
    let active_name = active_snippet
        .as_ref()
        .map(|item| item.name.clone())
        .unwrap_or_else(|| "Query".to_string());
    let active_favorite = active_snippet
        .as_ref()
        .map(|item| item.is_favorite)
        .unwrap_or(false);
    let dirty = active_snippet
        .as_ref()
        .map(|item| item.sql != item.saved_sql)
        .unwrap_or(false);
    let needle = state.sql_sidebar_search.trim().to_lowercase();

    let selected_instance = if state.sql_instance.trim().is_empty() {
        state.instance.clone()
    } else {
        state.sql_instance.clone()
    };
    let mut instance_options: Vec<(String, String)> = state
        .instances
        .iter()
        .filter(|item| {
            (state.scope_engine == "all"
                || item.get("engine").and_then(Value::as_str) == Some(state.scope_engine.as_str()))
                && (state.scope_instance == "all"
                    || item.get("name").and_then(Value::as_str)
                        == Some(state.scope_instance.as_str()))
        })
        .map(|item| {
            let name = text_at(item, "name");
            (name.clone(), name)
        })
        .filter(|(value, _)| !value.is_empty() && value != "—")
        .collect();
    if instance_options.is_empty() {
        let fallback = if selected_instance.trim().is_empty() {
            "app-db".to_string()
        } else {
            selected_instance.clone()
        };
        instance_options.push((fallback.clone(), fallback));
    }
    let mut branch_options: Vec<(String, String)> = state
        .sql_branches()
        .iter()
        .filter(|branch| {
            let branch_instance = branch.get("instance").and_then(Value::as_str).unwrap_or("");
            branch_instance.is_empty() || branch_instance == selected_instance
        })
        .map(|branch| {
            let name = text_at(branch, "name");
            (name.clone(), name)
        })
        .collect();
    if branch_options.is_empty() {
        let fallback = if state.selected_branch.trim().is_empty() {
            "main".to_string()
        } else {
            state.selected_branch.clone()
        };
        branch_options.push((fallback.clone(), fallback));
    }
    let role_options = vec![
        (
            "read_only_analyst".to_string(),
            "read_only_analyst · masked".to_string(),
        ),
        (
            "branch_dev".to_string(),
            "branch_dev · DDL + reads".to_string(),
        ),
        ("admin".to_string(), "admin · full access".to_string()),
    ];
    let environment_options = vec![
        (
            "cow_branch".to_string(),
            "cow_branch · branch copy".to_string(),
        ),
        (
            "reconstruct_masked".to_string(),
            "reconstruct_masked".to_string(),
        ),
        ("prod".to_string(), "prod · policy guarded".to_string()),
    ];
    let mut real_agents: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if let Some(agents) = state.policies.get("agents").and_then(Value::as_object) {
        for key in agents.keys() {
            if !key.trim().is_empty() {
                real_agents.insert(key.clone());
            }
        }
    }
    for record in state.gateway_audit.iter().chain(state.unified_audit.iter()) {
        for key in ["agent_id", "actor"] {
            if let Some(value) = record.get(key).and_then(Value::as_str) {
                if !value.trim().is_empty() && value != "human" {
                    real_agents.insert(value.to_string());
                }
            }
        }
    }
    for lock in state.locks.iter() {
        if let Some(value) = lock.get("agent_id").and_then(Value::as_str) {
            if !value.trim().is_empty() {
                real_agents.insert(value.to_string());
            }
        }
    }
    for branch in state.sql_branches().iter() {
        if let Some(value) = branch.get("author").and_then(Value::as_str) {
            if !value.trim().is_empty() && value != "human" {
                real_agents.insert(value.to_string());
            }
        }
    }
    let mut agent_options: Vec<(String, String)> = real_agents
        .iter()
        .map(|name| (name.clone(), name.clone()))
        .collect();
    let current_agent = if state.sql_agent.trim().is_empty() {
        if state.account_username.trim().is_empty() {
            "local-user".to_string()
        } else {
            state.account_username.clone()
        }
    } else {
        state.sql_agent.trim().to_string()
    };
    if !agent_options
        .iter()
        .any(|(value, _)| value == &current_agent)
    {
        agent_options.insert(0, (current_agent.clone(), current_agent.clone()));
    }
    let limit_options = vec![
        ("25".to_string(), "Limit 25".to_string()),
        ("50".to_string(), "Limit 50".to_string()),
        ("100".to_string(), "Limit 100".to_string()),
        ("500".to_string(), "Limit 500".to_string()),
        ("1000".to_string(), "Limit 1000".to_string()),
    ];
    let mut folder_filter_options = vec![("all".to_string(), "All folders".to_string())];
    for folder in state.sql_folders.iter() {
        folder_filter_options.push((folder.id.clone(), folder.name.clone()));
    }
    let mut group_filter_options = vec![("all".to_string(), "All groups".to_string())];
    for group in state.sql_groups.iter().filter(|group| {
        state.sql_folder_filter == "all" || group.folder_id == state.sql_folder_filter
    }) {
        group_filter_options.push((group.id.clone(), group.name.clone()));
    }
    let query_sort_options = vec![
        ("folder".to_string(), "Group by folder".to_string()),
        ("name".to_string(), "Name A-Z".to_string()),
        ("favorite".to_string(), "Favorites first".to_string()),
    ];
    let history_filter_options = vec![
        ("all".to_string(), "All logs".to_string()),
        ("ok".to_string(), "Success only".to_string()),
        ("error".to_string(), "Errors only".to_string()),
    ];
    let mut starter_category_options = vec![("all".to_string(), "All categories".to_string())];
    for (value, label) in POPSQL_CATEGORIES.iter() {
        starter_category_options.push((value.to_string(), label.to_string()));
    }

    let filtered_tables: Vec<Value> = state
        .schema
        .iter()
        .filter(|table| {
            if needle.is_empty() {
                return true;
            }
            let name = text_at(table, "table").to_lowercase();
            let column_match = table
                .get("columns")
                .and_then(Value::as_array)
                .map(|columns| {
                    columns
                        .iter()
                        .any(|column| text_at(column, "name").to_lowercase().contains(&needle))
                })
                .unwrap_or(false);
            name.contains(&needle) || column_match
        })
        .cloned()
        .collect();
    let mut filtered_snippets: Vec<SqlSnippet> = snippets
        .iter()
        .filter(|snippet| {
            let search_ok = needle.is_empty()
                || snippet.name.to_lowercase().contains(&needle)
                || snippet.sql.to_lowercase().contains(&needle);
            let folder_ok =
                state.sql_folder_filter == "all" || snippet.folder_id == state.sql_folder_filter;
            let group_ok =
                state.sql_group_filter == "all" || snippet.group_id == state.sql_group_filter;
            let favorite_ok = !state.sql_favorites_only || snippet.is_favorite;
            search_ok && folder_ok && group_ok && favorite_ok
        })
        .cloned()
        .collect();
    match state.sql_query_sort.as_str() {
        "name" => filtered_snippets
            .sort_by(|left, right| left.name.to_lowercase().cmp(&right.name.to_lowercase())),
        "favorite" => filtered_snippets.sort_by(|left, right| {
            right
                .is_favorite
                .cmp(&left.is_favorite)
                .then(left.name.to_lowercase().cmp(&right.name.to_lowercase()))
        }),
        _ => {}
    }
    let (folder_buckets, unfiled_bucket) = build_folder_buckets(&state, &filtered_snippets);
    let active_id = state.sql_active_id.clone();
    let filtered_history: Vec<SqlQueryLog> = state
        .sql_history
        .iter()
        .filter(|entry| {
            let search_ok = needle.is_empty()
                || entry.sql.to_lowercase().contains(&needle)
                || entry.error.to_lowercase().contains(&needle);
            let status_ok = match state.sql_history_filter.as_str() {
                "ok" => entry.ok,
                "error" => !entry.ok,
                _ => true,
            };
            search_ok && status_ok
        })
        .take(12)
        .cloned()
        .collect();
    let template_list: Vec<(String, String)> =
        build_templates(&sql_engine, &state.schema, state.sql_row_limit)
            .into_iter()
            .filter(|(name, sql)| {
                needle.is_empty()
                    || name.to_lowercase().contains(&needle)
                    || sql.to_lowercase().contains(&needle)
            })
            .collect();
    let popsql_list: Vec<&crate::sql_templates::SqlTemplate> = POPSQL_TEMPLATES
        .iter()
        .filter(|template| {
            let category_ok = state.sql_starter_category == "all"
                || template.category == state.sql_starter_category;
            let search_ok = needle.is_empty()
                || template.name.to_lowercase().contains(&needle)
                || template.article.to_lowercase().contains(&needle)
                || template.sql.to_lowercase().contains(&needle)
                || template.category.to_lowercase().contains(&needle);
            category_ok && search_ok
        })
        .collect();
    let starter_count = if state.sql_starter_view == "popsql" {
        popsql_list.len()
    } else {
        template_list.len()
    };

    let result = state.sql_result.clone();
    let result_columns: Vec<String> = result
        .get("columns")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let result_rows: Vec<Vec<Value>> = result
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|row| row.as_array().cloned().unwrap_or_default())
                .collect()
        })
        .unwrap_or_default();
    let outcome = result
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let trace_id = result
        .get("trace_id")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let latency_us = result
        .get("latency_us")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let latency_ms = if latency_us > 0 {
        (latency_us + 999) / 1000
    } else {
        0
    };
    let rewrites = result
        .get("rewrites_applied")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let masked = result
        .get("columns_masked")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    let has_result = !result.is_null() && state.sql_error.is_empty();

    let page_size = 50usize;
    let result_needle = state.sql_result_search.trim().to_lowercase();
    let mut sorted_rows: Vec<Vec<Value>> = result_rows
        .iter()
        .filter(|row| {
            result_needle.is_empty()
                || row
                    .iter()
                    .any(|cell| value_text(cell).to_lowercase().contains(&result_needle))
        })
        .cloned()
        .collect();
    if state.sql_sort_col >= 0 && !sorted_rows.is_empty() {
        let sort_index = state.sql_sort_col as usize;
        sorted_rows.sort_by(|left, right| {
            let order = compare_cells(left.get(sort_index), right.get(sort_index));
            if state.sql_sort_asc {
                order
            } else {
                order.reverse()
            }
        });
    }
    let total_rows = sorted_rows.len();
    let total_pages = if total_rows == 0 {
        1
    } else {
        (total_rows + page_size - 1) / page_size
    };
    let current_page = state.sql_page.clamp(1, total_pages);
    let start_index = (current_page - 1) * page_size;
    let visible_rows: Vec<Vec<Value>> = sorted_rows
        .iter()
        .skip(start_index)
        .take(page_size)
        .cloned()
        .collect();

    let csv_export = if has_result && !result_columns.is_empty() {
        let csv_cell = |value: &str| format!("\"{}\"", value.replace('"', "\"\""));
        let header = result_columns
            .iter()
            .map(|column| csv_cell(column))
            .collect::<Vec<_>>()
            .join(",");
        let body = result_rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|cell| csv_cell(&value_text(cell)))
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join("\n");
        format!("{header}\n{body}")
    } else {
        String::new()
    };
    let json_export = serde_json::to_string_pretty(
        &result
            .get("rows")
            .cloned()
            .unwrap_or(Value::Array(Vec::new())),
    )
    .unwrap_or_default();

    let def_table_name = if state.sql_definition_table.is_empty() {
        state.selected_table.clone()
    } else {
        state.sql_definition_table.clone()
    };
    let def_table = state
        .schema
        .iter()
        .find(|table| text_at(table, "table") == def_table_name)
        .cloned();
    let def_columns = def_table
        .as_ref()
        .and_then(|table| table.get("columns"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let def_ddl = if def_table_name.is_empty() {
        String::new()
    } else {
        build_ddl(&sql_engine, &def_table_name, &def_columns)
    };

    let mut chart_items: Vec<(String, f64)> = Vec::new();
    if has_result && !result_rows.is_empty() && !result_columns.is_empty() {
        let numeric_index = result_columns
            .iter()
            .enumerate()
            .find(|(index, _)| {
                result_rows.iter().any(|row| {
                    row.get(*index)
                        .map(|value| {
                            if value.is_null() {
                                return false;
                            }
                            let text = value_text(value);
                            !text.trim().is_empty() && text.trim().parse::<f64>().is_ok()
                        })
                        .unwrap_or(false)
                })
            })
            .map(|(index, _)| index);
        let y_index = numeric_index.unwrap_or(if result_columns.len() > 1 { 1 } else { 0 });
        let x_index = if y_index == 0 && result_columns.len() > 1 {
            1
        } else {
            0
        };
        for row in result_rows.iter().take(20) {
            let label = value_text(row.get(x_index).unwrap_or(&Value::Null));
            let value = row
                .get(y_index)
                .map(value_text)
                .and_then(|text| text.parse::<f64>().ok())
                .unwrap_or(0.0);
            chart_items.push((
                if label.is_empty() {
                    "—".to_string()
                } else {
                    label
                },
                value,
            ));
        }
    }
    let chart_max = chart_items
        .iter()
        .map(|(_, value)| *value)
        .fold(1.0_f64, f64::max)
        .max(1.0);
    let has_chart = !chart_items.is_empty();

    let folder_choice_options: Vec<(String, String)> = state
        .sql_folders
        .iter()
        .map(|folder| (folder.id.clone(), folder.name.clone()))
        .collect();
    let mut organize_group_options = vec![("".to_string(), "No group".to_string())];
    for group in state
        .sql_groups
        .iter()
        .filter(|group| group.folder_id == state.sql_organize_folder)
    {
        organize_group_options.push((group.id.clone(), group.name.clone()));
    }
    let workbench_class = "sql-workbench sql-workbench-light";
    let run_disabled = state.sql_running || state.sql_input.trim().is_empty();
    let explain_disabled =
        state.sql_running || state.sql_plan_running || state.sql_input.trim().is_empty();
    let line_count = state.sql_input.lines().count().max(1);
    let tab_badge = result_rows.len();
    let results_tab_class = if state.sql_result_tab == "results" {
        "sql-result-tab sql-result-tab-active"
    } else {
        "sql-result-tab"
    };
    let explain_tab_class = if state.sql_result_tab == "explain" {
        "sql-result-tab sql-result-tab-active"
    } else {
        "sql-result-tab"
    };
    let def_tab_class = if state.sql_result_tab == "definition" {
        "sql-result-tab sql-result-tab-active"
    } else {
        "sql-result-tab"
    };
    let chart_tab_class = if state.sql_result_tab == "chart" {
        "sql-result-tab sql-result-tab-active"
    } else {
        "sql-result-tab"
    };
    let branch_label = if state.selected_branch.is_empty() {
        "main".to_string()
    } else {
        state.selected_branch.clone()
    };
    let schema_count = state.schema.len();
    let toolbar_favorite_id = active_id.clone();
    let toolbar_organize_id = active_id.clone();
    let rows_affected_note = format!(
        "Query executed successfully. Rows affected: {}",
        result
            .get("rows_affected")
            .and_then(Value::as_u64)
            .unwrap_or(0)
    );

    rsx! {
        div { class: "{workbench_class}",
            if state.sql_sidebar_open {
                aside { class: "sql-sidebar",
                    div { class: "sql-sidebar-head",
                        div { class: "sql-sidebar-title",
                            {icon_markup("terminal")}
                            span { "SQL Workbench" }
                        }
                        div { class: "sql-sidebar-head-actions",
                            button {
                                r#type: "button",
                                class: "sql-mini-btn",
                                title: "New folder",
                                onclick: move |_| {
                                    let mut current = studio.write();
                                    current.sql_folder_modal = true;
                                    current.sql_folder_name.clear();
                                    current.sql_folder_color = "#10b981".to_string();
                                },
                                {icon_markup("folder")}
                            }
                            button {
                                r#type: "button",
                                class: "sql-mini-btn",
                                title: "New group",
                                onclick: move |_| {
                                    let mut current = studio.write();
                                    current.sql_group_modal = true;
                                    current.sql_group_name.clear();
                                    current.sql_group_color = "#0d9488".to_string();
                                    let fallback = current
                                        .sql_folders
                                        .first()
                                        .map(|folder| folder.id.clone())
                                        .unwrap_or_default();
                                    if current.sql_group_folder.is_empty()
                                        || !current
                                            .sql_folders
                                            .iter()
                                            .any(|folder| folder.id == current.sql_group_folder)
                                    {
                                        current.sql_group_folder = fallback;
                                    }
                                },
                                {icon_markup("layout-grid")}
                            }
                            button {
                                r#type: "button",
                                class: "sql-mini-btn",
                                title: "New query",
                                onclick: move |_| create_snippet(studio),
                                {icon_markup("plus")}
                            }
                        }
                    }
                    div { class: "sql-sidebar-search",
                        div { class: "input-with-icon",
                            {icon_markup("search")}
                            input {
                                class: "input input-sm",
                                r#type: "search",
                                placeholder: "Search tables, queries, logs, templates...",
                                value: "{state.sql_sidebar_search}",
                                oninput: move |event| studio.write().sql_sidebar_search = event.value(),
                            }
                        }
                    }
                    div { class: "sql-sidebar-tree",
                        div { class: "sql-side-section",
                            button {
                                r#type: "button",
                                class: "sql-side-head",
                                onclick: move |_| toggle_sql_flag(studio, "tables"),
                                div { class: "sql-side-head-left",
                                    {icon_markup("database")}
                                    span { "Schema · {branch_label}" }
                                }
                                div { class: "sql-side-head-right",
                                    span { class: "mono muted", "({schema_count})" }
                                    {icon_markup(if state.sql_tables_open { "chevron-down" } else { "chevron-right" })}
                                }
                            }
                            if state.sql_tables_open {
                                div { class: "sql-side-list",
                                    if !state.schema_error.is_empty() {
                                        div { class: "sql-side-empty", "{state.schema_error}" }
                                    } else if state.loading && state.schema.is_empty() {
                                        div { class: "sql-side-empty", "Loading schema..." }
                                    } else if filtered_tables.is_empty() {
                                        div { class: "sql-side-empty",
                                            if needle.is_empty() { "No tables in schema" } else { "No matching tables" }
                                        }
                                    } else {
                                        for table in filtered_tables.iter() {
                                            {
                                                let table_name = text_at(table, "table");
                                                let column_count = schema_columns(table).len();
                                                let select_table_name = table_name.clone();
                                                let select_sql = format!(
                                                    "SELECT * FROM {} LIMIT {};",
                                                    quote_ident(&sql_engine, &table_name),
                                                    state.sql_row_limit
                                                );
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: "sql-tree-item",
                                                        onclick: move |_| {
                                                            set_active_sql(studio, select_sql.clone());
                                                            show_toast(studio, &format!("Loaded table {select_table_name}"));
                                                        },
                                                        span { class: "sql-tree-item-main",
                                                            {icon_markup("layout-grid")}
                                                            span { class: "sql-tree-name mono", "{table_name}" }
                                                        }
                                                        span { class: "sql-tree-meta mono", "{column_count} cols" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "sql-side-section",
                            div { class: "sql-side-head sql-side-head-static",
                                div { class: "sql-side-head-left",
                                    {icon_markup("file-code")}
                                    span { "Saved Queries" }
                                }
                                div { class: "sql-side-head-right",
                                    span { class: "mono muted", "({filtered_snippets.len()})" }
                                    button {
                                        r#type: "button",
                                        class: "sql-mini-btn",
                                        title: "New folder",
                                        onclick: move |_| {
                                            let mut current = studio.write();
                                            current.sql_folder_modal = true;
                                            current.sql_folder_name.clear();
                                            current.sql_folder_color = "#10b981".to_string();
                                        },
                                        {icon_markup("folder")}
                                    }
                                    button {
                                        r#type: "button",
                                        class: "sql-mini-btn",
                                        title: "New group",
                                        onclick: move |_| {
                                            let mut current = studio.write();
                                            current.sql_group_modal = true;
                                            current.sql_group_name.clear();
                                            current.sql_group_color = "#0d9488".to_string();
                                        },
                                        {icon_markup("layout-grid")}
                                    }
                                }
                            }
                            if filtered_snippets.is_empty()
                                && (state.sql_folder_filter != "all"
                                    || state.sql_group_filter != "all"
                                    || state.sql_favorites_only
                                    || !needle.is_empty())
                            {
                                div { class: "sql-side-empty", "No saved queries match the filters." }
                            }
                            if folder_buckets.is_empty() {
                                div { class: "sql-side-empty", "No folders created yet." }
                            } else {
                                for bucket in folder_buckets.iter() {
                                    {
                                        let folder_name = bucket.folder.name.clone();
                                        let folder_color = bucket.folder.color.clone();
                                        let folder_id = bucket.folder.id.clone();
                                        let folder_count = bucket
                                            .groups
                                            .iter()
                                            .map(|(_, items)| items.len())
                                            .sum::<usize>()
                                            + bucket.unfiled.len();
                                        let group_list = bucket.groups.clone();
                                        let unfiled_list = bucket.unfiled.clone();
                                        let folder_color_for_groups = folder_color.clone();
                                        rsx! {
                                            div { class: "sql-folder-block",
                                                div { class: "sql-folder-head",
                                                    span { class: "sql-folder-dot", style: "background: {folder_color};" }
                                                    span { class: "sql-folder-name", "{folder_name}" }
                                                    span { class: "sql-folder-count mono", "({folder_count})" }
                                                    button {
                                                        r#type: "button",
                                                        class: "sql-mini-btn",
                                                        title: "New group in {folder_name}",
                                                        onclick: move |_| {
                                                            let mut current = studio.write();
                                                            current.sql_group_modal = true;
                                                            current.sql_group_name.clear();
                                                            current.sql_group_color = "#0d9488".to_string();
                                                            current.sql_group_folder = folder_id.clone();
                                                        },
                                                        {icon_markup("plus")}
                                                    }
                                                }
                                                for (group, items) in group_list.iter() {
                                                    {
                                                        let group_name = group.name.clone();
                                                        let group_color = group.color.clone();
                                                        let group_items = items.clone();
                                                        let color_for_items = folder_color_for_groups.clone();
                                                        rsx! {
                                                            div { class: "sql-group-head",
                                                                span { class: "sql-folder-dot", style: "background: {group_color};" }
                                                                span { class: "sql-group-name", "{group_name}" }
                                                                span { class: "sql-folder-count mono", "({group_items.len()})" }
                                                            }
                                                            if group_items.is_empty() {
                                                                div { class: "sql-side-empty sql-group-empty", "No queries in this group" }
                                                            } else {
                                                                div { class: "sql-side-list",
                                                                    for item in group_items.iter() {
                                                                        {snippet_item(item, &active_id, &color_for_items, studio)}
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                                if !unfiled_list.is_empty() {
                                                    div { class: "sql-group-head",
                                                        span { class: "sql-folder-dot", style: "background: {folder_color};" }
                                                        span { class: "sql-group-name", "Ungrouped" }
                                                        span { class: "sql-folder-count mono", "({unfiled_list.len()})" }
                                                    }
                                                    div { class: "sql-side-list",
                                                        for item in unfiled_list.iter() {
                                                            {snippet_item(item, &active_id, &folder_color, studio)}
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if !unfiled_bucket.is_empty() {
                                div { class: "sql-folder-block",
                                    div { class: "sql-folder-head",
                                        span { class: "sql-folder-dot", style: "background: #94a3b8;" }
                                        span { class: "sql-folder-name", "Unfiled" }
                                        span { class: "sql-folder-count mono", "({unfiled_bucket.len()})" }
                                    }
                                    div { class: "sql-side-list",
                                        for item in unfiled_bucket.iter() {
                                            {snippet_item(item, &active_id, "#94a3b8", studio)}
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "sql-side-section",
                            button {
                                r#type: "button",
                                class: "sql-side-head",
                                onclick: move |_| toggle_sql_flag(studio, "logs"),
                                div { class: "sql-side-head-left",
                                    {icon_markup("clock")}
                                    span { "Execution Logs" }
                                }
                                div { class: "sql-side-head-right",
                                    span { class: "mono muted", "({state.sql_history.len()})" }
                                    {icon_markup(if state.sql_logs_open { "chevron-down" } else { "chevron-right" })}
                                }
                            }
                            if state.sql_logs_open {
                                div { class: "sql-side-list",
                                    if filtered_history.is_empty() {
                                        div { class: "sql-side-empty", "No execution logs match the filter" }
                                    } else {
                                        for entry in filtered_history.iter() {
                                            {
                                                let log_sql = entry.sql.clone();
                                                let log_class = if entry.ok {
                                                    "sql-log-item"
                                                } else {
                                                    "sql-log-item sql-log-error"
                                                };
                                                let status_class = if entry.ok { "sql-log-ok" } else { "sql-log-bad" };
                                                let status_text = if entry.ok { "SUCCESS" } else { "ERROR" };
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: "{log_class}",
                                                        onclick: move |_| {
                                                            set_active_sql(studio, log_sql.clone());
                                                            show_toast(studio, "Loaded query from execution logs");
                                                        },
                                                        div { class: "sql-log-head",
                                                            span { class: "{status_class}", "{status_text}" }
                                                            span { class: "mono muted", "{entry.ms}ms" }
                                                        }
                                                        div { class: "sql-log-sql mono", "{entry.sql}" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        div { class: "sql-side-section",
                            button {
                                r#type: "button",
                                class: "sql-side-head",
                                onclick: move |_| toggle_sql_flag(studio, "starters"),
                                div { class: "sql-side-head-left",
                                    {icon_markup("starter-template")}
                                    span { "SQL Starters" }
                                }
                                div { class: "sql-side-head-right",
                                    span { class: "mono muted", "({starter_count})" }
                                    {icon_markup(if state.sql_starters_open { "chevron-down" } else { "chevron-right" })}
                                }
                            }
                            if state.sql_starters_open {
                                div { class: "sql-starter-controls",
                                    div { class: "sql-segmented",
                                        button {
                                            r#type: "button",
                                            class: if state.sql_starter_view == "live" { "sql-seg-btn sql-seg-btn-active" } else { "sql-seg-btn" },
                                            onclick: move |_| studio.write().sql_starter_view = "live".to_string(),
                                            "Live schema"
                                        }
                                        button {
                                            r#type: "button",
                                            class: if state.sql_starter_view == "popsql" { "sql-seg-btn sql-seg-btn-active" } else { "sql-seg-btn" },
                                            onclick: move |_| studio.write().sql_starter_view = "popsql".to_string(),
                                            "PopSQL"
                                        }
                                    }
                                    if state.sql_starter_view == "popsql" {
                                        StyledSelect {
                                            label: "Starter category".to_string(),
                                            value: state.sql_starter_category.clone(),
                                            options: starter_category_options.clone(),
                                            on_change: move |value: String| studio.write().sql_starter_category = value,
                                            searchable: false,
                                            leading_icon: "filter".to_string(),
                                            compact: true,
                                        }
                                    }
                                }
                                div { class: "sql-side-list",
                                    if state.sql_starter_view == "popsql" {
                                        if popsql_list.is_empty() {
                                            div { class: "sql-side-empty", "No matching PopSQL templates" }
                                        } else {
                                            for template in popsql_list.iter() {
                                                {
                                                    let template_name = template.name.to_string();
                                                    let template_sql = template.sql.to_string();
                                                    let template_title = format!("{} — {}", template.article, template.heading);
                                                    let template_category = category_label(template.category).to_string();
                                                    let template_url = template.source_url.to_string();
                                                    let click_name = template_name.clone();
                                                    let click_sql = template_sql.clone();
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: "sql-starter-item",
                                                            title: "{template_title} · {template_url}",
                                                            onclick: move |_| load_popsql_template(studio, click_name.clone(), click_sql.clone()),
                                                            span { class: "sql-starter-row",
                                                                span { class: "sql-starter-icon", {icon_markup("starter-template")} }
                                                                span { class: "sql-starter-name", "{template_name}" }
                                                            }
                                                            span { class: "sql-starter-meta mono", "{template_category} · opens tab" }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else if template_list.is_empty() {
                                        div { class: "sql-side-empty", "No matching live-schema starters" }
                                    } else {
                                        for (template_name, template_sql) in template_list.iter() {
                                            {
                                                let click_name = template_name.clone();
                                                let click_sql = template_sql.clone();
                                                let title_text = format!("{template_name} — load into the active query");
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: "sql-starter-item",
                                                        title: "{title_text}",
                                                        onclick: move |_| {
                                                            set_active_sql(studio, click_sql.clone());
                                                            studio.write().sql_result_tab = "results".to_string();
                                                            show_toast(studio, &format!("Loaded starter: {click_name}"));
                                                        },
                                                        span { class: "sql-starter-row",
                                                            span { class: "sql-starter-icon", {icon_markup("starter-template")} }
                                                            span { class: "sql-starter-name", "{template_name}" }
                                                        }
                                                        span { class: "sql-starter-meta mono", "live branch schema" }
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

            main { class: "sql-main",
                div { class: "sql-tabbar",
                    div { class: "sql-tabs",
                        button {
                            r#type: "button",
                            class: "sql-toolbar-icon-btn",
                            title: "Toggle sidebar",
                            onclick: move |_| toggle_sql_flag(studio, "sidebar"),
                            {icon_markup("layout-sidebar")}
                        }
                        for snippet in snippets.iter() {
                            {
                                let select_id = snippet.id.clone();
                                let close_id = snippet.id.clone();
                                let is_active_tab = snippet.id == state.sql_active_id;
                                let is_dirty_tab = snippet.sql != snippet.saved_sql;
                                let tab_class = if is_active_tab {
                                    "sql-query-tab sql-query-tab-active"
                                } else {
                                    "sql-query-tab"
                                };
                                rsx! {
                                    div {
                                        class: "{tab_class}",
                                        onclick: move |_| select_snippet(studio, select_id.clone()),
                                        span { class: "sql-query-tab-name mono", "{snippet.name}" }
                                        if is_dirty_tab {
                                            span { class: "sql-dirty-dot", title: "Unsaved changes" }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "sql-tab-close",
                                            title: "Close query",
                                            onclick: move |event| {
                                                event.stop_propagation();
                                                request_close_snippet(studio, close_id.clone());
                                            },
                                            {icon_markup("cross")}
                                        }
                                    }
                                }
                            }
                        }
                        button {
                            r#type: "button",
                            class: "sql-new-tab-btn",
                            onclick: move |_| create_snippet(studio),
                            {icon_markup("plus")}
                            span { "New" }
                        }
                    }
                    div { class: "sql-toolbar",
                        button {
                            r#type: "button",
                            class: if active_favorite { "sql-toolbar-icon-btn sql-fav-active" } else { "sql-toolbar-icon-btn" },
                            title: "Save to favorites",
                            onclick: move |_| toggle_favorite(studio, toolbar_favorite_id.clone()),
                            {icon_markup("heart")}
                        }
                        button {
                            r#type: "button",
                            class: "sql-toolbar-icon-btn",
                            title: "Organize query",
                            onclick: move |_| open_organize_snippet(studio, toolbar_organize_id.clone()),
                            {icon_markup("folder")}
                        }
                        StyledSelect {
                            label: "Row limit".to_string(),
                            value: state.sql_row_limit.to_string(),
                            options: limit_options.clone(),
                            on_change: move |value: String| {
                                if let Ok(limit) = value.parse::<u32>() {
                                    studio.write().sql_row_limit = limit;
                                }
                            },
                            searchable: false,
                            leading_icon: "layout-rows".to_string(),
                            compact: true,
                        }
                        button {
                            r#type: "button",
                            class: "sql-toolbar-icon-btn",
                            title: "Format SQL (Ctrl+Shift+F)",
                            onclick: move |_| format_current_sql(studio),
                            {icon_markup("pencil")}
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-secondary btn-sm",
                            onclick: move |_| save_active_snippet(studio),
                            {icon_markup("floppy-disk")}
                            span { "Save" }
                            span { class: "kbd", "Ctrl S" }
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-secondary btn-sm sql-explain-btn",
                            disabled: explain_disabled,
                            onclick: move |_| explain_query(studio),
                            {icon_markup(if state.sql_plan_running { "rotate-clockwise" } else { "explain" })}
                            span { if state.sql_plan_running { "Explaining..." } else { "Explain" } }
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary btn-sm",
                            disabled: run_disabled,
                            onclick: move |_| execute_query(studio),
                            {icon_markup(if state.sql_running { "rotate-clockwise" } else { "media-play" })}
                            span { if state.sql_running { "Running..." } else { "Run" } }
                            span { class: "kbd kbd-on-primary", "Ctrl ↵" }
                        }
                    }
                }

                div { class: "sql-context-wrap",
                    div { class: "sql-contextbar",
                        div { class: "sql-context-group",
                            span { class: "sql-context-label", "Gateway context" }
                            StyledSelect {
                                label: "Database".to_string(),
                                value: selected_instance.clone(),
                                options: instance_options.clone(),
                                on_change: move |value: String| {
                                    let next_branch = {
                                        let mut current = studio.write();
                                        current.sql_instance = value.clone();
                                        let matched = current
                                            .sql_branches()
                                            .iter()
                                            .find(|branch| {
                                                branch.get("instance").and_then(Value::as_str)
                                                    == Some(value.as_str())
                                            })
                                            .and_then(|branch| {
                                                branch.get("name").and_then(Value::as_str)
                                            })
                                            .map(str::to_string);
                                        if let Some(branch) = matched {
                                            current.selected_branch = branch.clone();
                                            branch
                                        } else {
                                            current.selected_branch.clone()
                                        }
                                    };
                                    spawn_load_schema(studio, next_branch);
                                },
                                searchable: true,
                                leading_icon: "database".to_string(),
                                compact: true,
                            }
                            StyledSelect {
                                label: "Branch".to_string(),
                                value: state.selected_branch.clone(),
                                options: branch_options.clone(),
                                on_change: move |value: String| spawn_load_schema(studio, value),
                                searchable: true,
                                leading_icon: "git-branch".to_string(),
                                compact: true,
                            }
                            StyledSelect {
                                label: "Environment".to_string(),
                                value: state.sql_environment.clone(),
                                options: environment_options.clone(),
                                on_change: move |value: String| studio.write().sql_environment = value,
                                searchable: false,
                                leading_icon: "globe".to_string(),
                                compact: true,
                            }
                            StyledSelect {
                                label: "Role".to_string(),
                                value: state.sql_role.clone(),
                                options: role_options.clone(),
                                on_change: move |value: String| studio.write().sql_role = value,
                                searchable: false,
                                leading_icon: "padlock".to_string(),
                                compact: true,
                            }
                            StyledSelect {
                                label: "Agent".to_string(),
                                value: state.sql_agent.clone(),
                                options: agent_options.clone(),
                                on_change: move |value: String| studio.write().sql_agent = value,
                                searchable: false,
                                leading_icon: "terminal".to_string(),
                                compact: true,
                            }
                        }
                        div { class: "sql-context-actions",
                            span { class: "sql-context-chip mono", "{selected_instance} / {branch_label}" }
                            span { class: "sql-context-chip mono", if state.sql_running { "executing..." } else if dirty { "unsaved changes" } else { "saved" } }
                            button {
                                r#type: "button",
                                class: if state.sql_advanced_open { "btn btn-secondary btn-sm sql-filter-toggle sql-filter-toggle-active" } else { "btn btn-secondary btn-sm sql-filter-toggle" },
                                onclick: move |_| {
                                    let next = !studio.read().sql_advanced_open;
                                    studio.write().sql_advanced_open = next;
                                },
                                {icon_markup("filter")}
                                span { "Advanced filters" }
                            }
                        }
                    }
                    if state.sql_advanced_open {
                        div { class: "sql-advanced-bar",
                            div { class: "sql-advanced-group",
                                span { class: "sql-context-label", "Advanced filters" }
                                StyledSelect {
                                    label: "Folder".to_string(),
                                    value: state.sql_folder_filter.clone(),
                                    options: folder_filter_options.clone(),
                                    on_change: move |value: String| {
                                        let mut current = studio.write();
                                        current.sql_folder_filter = value.clone();
                                        let keep_group = current.sql_group_filter == "all"
                                            || current.sql_groups.iter().any(|group| {
                                                group.id == current.sql_group_filter
                                                    && (value == "all"
                                                        || group.folder_id == value)
                                            });
                                        if !keep_group {
                                            current.sql_group_filter = "all".to_string();
                                        }
                                    },
                                    searchable: false,
                                    leading_icon: "folder".to_string(),
                                    compact: true,
                                }
                                StyledSelect {
                                    label: "Group".to_string(),
                                    value: state.sql_group_filter.clone(),
                                    options: group_filter_options.clone(),
                                    on_change: move |value: String| studio.write().sql_group_filter = value,
                                    searchable: false,
                                    leading_icon: "layout-grid".to_string(),
                                    compact: true,
                                }
                                StyledSelect {
                                    label: "Query sort".to_string(),
                                    value: state.sql_query_sort.clone(),
                                    options: query_sort_options.clone(),
                                    on_change: move |value: String| studio.write().sql_query_sort = value,
                                    searchable: false,
                                    leading_icon: "swap-vertical".to_string(),
                                    compact: true,
                                }
                                StyledSelect {
                                    label: "Log status".to_string(),
                                    value: state.sql_history_filter.clone(),
                                    options: history_filter_options.clone(),
                                    on_change: move |value: String| studio.write().sql_history_filter = value,
                                    searchable: false,
                                    leading_icon: "clock".to_string(),
                                    compact: true,
                                }
                            }
                            div { class: "sql-advanced-group",
                                button {
                                    r#type: "button",
                                    class: if state.sql_favorites_only { "sql-filter-chip sql-filter-chip-active" } else { "sql-filter-chip" },
                                    onclick: move |_| {
                                        let next = !studio.read().sql_favorites_only;
                                        studio.write().sql_favorites_only = next;
                                    },
                                    {icon_markup("heart")}
                                    span { "Favorites only" }
                                }
                                button {
                                    r#type: "button",
                                    class: "sql-filter-chip",
                                    onclick: move |_| clear_sql_filters(studio),
                                    {icon_markup("cross")}
                                    span { "Clear filters" }
                                }
                            }
                        }
                    }
                }

                div { class: "sql-editor-shell",
                    div { class: "sql-editor-meta",
                        span { class: "mono", "{active_name} · SQL editor" }
                        div { class: "sql-editor-meta-right",
                            span { class: "sql-lsp-badge mono",
                                {icon_markup("terminal")}
                                span { "SQL LSP ready · {schema_count} table(s)" }
                            }
                            button {
                                r#type: "button",
                                class: "btn-link sql-meta-btn",
                                title: "Format SQL (Ctrl+Shift+F)",
                                onclick: move |_| format_current_sql(studio),
                                {icon_markup("pencil")}
                                span { "Format" }
                            }
                            span { class: "mono muted", "{line_count} line(s)" }
                        }
                    }
                    SqlEditorPane {
                        studio,
                        on_execute: move |_| execute_query(studio),
                        on_save: move |_| save_active_snippet(studio),
                    }
                }

                div { class: "sql-results-panel",
                    div { class: "sql-results-head",
                        div { class: "sql-result-tabs", role: "tablist", "aria-label": "SQL result views",
                            button {
                                r#type: "button",
                                role: "tab",
                                "aria-selected": if state.sql_result_tab == "results" { "true" } else { "false" },
                                class: "{results_tab_class}",
                                onclick: move |_| studio.write().sql_result_tab = "results".to_string(),
                                span { class: "sql-result-tab-icon", {icon_markup("results-table")} }
                                span { class: "sql-result-tab-copy",
                                    span { class: "sql-result-tab-label", "Results" }
                                    span { class: "sql-result-tab-sub mono", if has_result { "{result_rows.len()} rows" } else { "Grid + export" } }
                                }
                                if has_result && tab_badge > 0 {
                                    span { class: "sql-tab-badge mono", "{tab_badge}" }
                                }
                            }
                            button {
                                r#type: "button",
                                role: "tab",
                                "aria-selected": if state.sql_result_tab == "explain" { "true" } else { "false" },
                                class: "{explain_tab_class}",
                                onclick: move |_| studio.write().sql_result_tab = "explain".to_string(),
                                span { class: "sql-result-tab-icon", {icon_markup("explain")} }
                                span { class: "sql-result-tab-copy",
                                    span { class: "sql-result-tab-label", "Query Plan" }
                                    span { class: "sql-result-tab-sub mono", if state.sql_plan.is_empty() { "EXPLAIN QUERY PLAN" } else { "Plan ready" } }
                                }
                                if !state.sql_plan.is_empty() || !state.sql_plan_error.is_empty() {
                                    span { class: "sql-tab-badge sql-tab-badge-teal mono", "EXPLAIN" }
                                }
                            }
                            button {
                                r#type: "button",
                                role: "tab",
                                "aria-selected": if state.sql_result_tab == "definition" { "true" } else { "false" },
                                class: "{def_tab_class}",
                                onclick: move |_| studio.write().sql_result_tab = "definition".to_string(),
                                span { class: "sql-result-tab-icon", {icon_markup("table-definition")} }
                                span { class: "sql-result-tab-copy",
                                    span { class: "sql-result-tab-label", "Table Definition" }
                                    span { class: "sql-result-tab-sub mono", if def_table_name.is_empty() { "Schema + DDL" } else { "Live branch schema" } }
                                }
                                if !def_table_name.is_empty() {
                                    span { class: "sql-tab-badge sql-tab-badge-green mono", "{def_table_name}" }
                                }
                            }
                            button {
                                r#type: "button",
                                role: "tab",
                                "aria-selected": if state.sql_result_tab == "chart" { "true" } else { "false" },
                                class: "{chart_tab_class}",
                                onclick: move |_| studio.write().sql_result_tab = "chart".to_string(),
                                span { class: "sql-result-tab-icon", {icon_markup("visual-chart")} }
                                span { class: "sql-result-tab-copy",
                                    span { class: "sql-result-tab-label", "Visual Chart" }
                                    span { class: "sql-result-tab-sub mono", if has_result { "Bar + line" } else { "Chart results" } }
                                }
                            }
                        }
                        if has_result {
                            div { class: "sql-result-telemetry mono",
                                span { class: "sql-telemetry-ok",
                                    {icon_markup("tick")}
                                    span { "Success" }
                                }
                                span { "·" }
                                span { "{result_rows.len()} rows" }
                                span { "·" }
                                span { "{latency_ms} ms" }
                                if !outcome.is_empty() {
                                    span { "·" }
                                    span { class: "sql-telemetry-outcome", "{outcome}" }
                                }
                                if trace_id != "—" {
                                    span { "· trace {trace_id}" }
                                }
                                if !rewrites.is_empty() {
                                    span { "· rewrites {rewrites}" }
                                }
                                if !masked.is_empty() {
                                    span { "· masked {masked}" }
                                }
                                button {
                                    r#type: "button",
                                    class: "sql-toolbar-icon-btn",
                                    title: "Download CSV",
                                    onclick: move |_| {
                                        let content = csv_export.clone();
                                        if api::download_text("query_results.csv", &content, "text/csv") {
                                            show_toast(studio, "Downloaded results as CSV");
                                        } else {
                                            show_toast(studio, "CSV download failed");
                                        }
                                    },
                                    {icon_markup("download")}
                                }
                                button {
                                    r#type: "button",
                                    class: "sql-toolbar-icon-btn",
                                    title: "Copy JSON",
                                    onclick: move |_| {
                                        if api::copy_to_clipboard(&json_export) {
                                            show_toast(studio, "Copied results as JSON");
                                        } else {
                                            show_toast(studio, "Clipboard unavailable");
                                        }
                                    },
                                    {icon_markup("copy")}
                                }
                                button {
                                    r#type: "button",
                                    class: "sql-toolbar-icon-btn",
                                    title: "Copy query",
                                    onclick: move |_| {
                                        let sql_copy = studio.read().sql_input.clone();
                                        if api::copy_to_clipboard(&sql_copy) {
                                            show_toast(studio, "Query copied to clipboard");
                                        } else {
                                            show_toast(studio, "Clipboard unavailable");
                                        }
                                    },
                                    {icon_markup("share")}
                                }
                            }
                        } else if !state.sql_error.is_empty() {
                            div { class: "sql-result-telemetry mono",
                                span { class: "sql-telemetry-bad", "Execution error" }
                            }
                        }
                    }

                    div { class: "sql-results-body",
                        if state.sql_result_tab == "explain" {
                            div { class: "sql-plan-pane",
                                div { class: "sql-plan-head",
                                    span { class: "sql-plan-title", "SQLite Execution Plan (EXPLAIN QUERY PLAN)" }
                                    button {
                                        r#type: "button",
                                        class: "btn-link",
                                        onclick: move |_| {
                                            let plan = studio.read().sql_plan.clone();
                                            if plan.is_empty() {
                                                show_toast(studio, "No plan to copy");
                                            } else if api::copy_to_clipboard(&plan) {
                                                show_toast(studio, "Query plan copied to clipboard");
                                            } else {
                                                show_toast(studio, "Clipboard unavailable");
                                            }
                                        },
                                        {icon_markup("copy")}
                                        span { "Copy plan" }
                                    }
                                }
                                pre { class: "sql-plan-box",
                                    if !state.sql_plan_error.is_empty() {
                                        "{state.sql_plan_error}"
                                    } else if state.sql_plan_running {
                                        "Building query plan..."
                                    } else if state.sql_plan.is_empty() {
                                        "Click Explain to inspect the query plan without executing the statement."
                                    } else {
                                        "{state.sql_plan}"
                                    }
                                }
                            }
                        } else if !state.sql_error.is_empty() {
                            div { class: "sql-error-box mono", "{state.sql_error}" }
                        } else if !has_result {
                            div { class: "sql-results-empty",
                                "Click "
                                code { class: "sql-kbd-code", "Run" }
                                " or press Ctrl+Enter to execute the statement through /v1/gateway/query."
                            }
                        } else if state.sql_result_tab == "results" {
                            if result_columns.is_empty() {
                                div { class: "sql-results-empty", "{rows_affected_note}" }


                            } else {
                                div { class: "sql-result-filter-row",
                                    div { class: "input-with-icon",
                                        {icon_markup("search")}
                                        input {
                                            class: "input input-sm",
                                            r#type: "search",
                                            placeholder: "Filter result rows...",
                                            value: "{state.sql_result_search}",
                                            oninput: move |event| {
                                                let value = event.value();
                                                let mut current = studio.write();
                                                current.sql_result_search = value;
                                                current.sql_page = 1;
                                            },
                                        }
                                    }
                                    span { class: "mono muted", "{total_rows} of {result_rows.len()} row(s)" }
                                    if !state.sql_result_search.is_empty() {
                                        button {
                                            r#type: "button",
                                            class: "btn-link",
                                            onclick: move |_| {
                                                let mut current = studio.write();
                                                current.sql_result_search.clear();
                                                current.sql_page = 1;
                                            },
                                            {icon_markup("cross")}
                                            span { "Clear result filter" }
                                        }
                                    }
                                }
                                div { class: "sql-grid-wrap",
                                    table { class: "sql-grid",
                                        thead {
                                            tr {
                                                th { class: "sql-grid-index", "#" }
                                                for (col_index, column) in result_columns.iter().enumerate() {
                                                    {
                                                        let idx = col_index as i32;
                                                        let is_sorted = state.sql_sort_col == idx;
                                                        let sort_icon = if is_sorted && !state.sql_sort_asc { "chevron-down" } else { "chevron-up" };
                                                        rsx! {
                                                            th {
                                                                class: "sql-grid-th",
                                                                onclick: move |_| {
                                                                    let mut current = studio.write();
                                                                    if current.sql_sort_col == idx {
                                                                        current.sql_sort_asc = !current.sql_sort_asc;
                                                                    } else {
                                                                        current.sql_sort_col = idx;
                                                                        current.sql_sort_asc = true;
                                                                    }
                                                                    current.sql_page = 1;
                                                                },
                                                                div { class: "sql-grid-th-inner",
                                                                    span { "{column}" }
                                                                    if is_sorted {
                                                                        span { class: "sql-sort-icon", {icon_markup(sort_icon)} }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        tbody {
                                            for (row_index, row) in visible_rows.iter().enumerate() {
                                                tr {
                                                    td { class: "sql-grid-index", "{start_index + row_index + 1}" }
                                                    for (cell_index, cell) in row.iter().enumerate() {
                                                        {
                                                            let _ = cell_index;
                                                            let cell_class = if cell.is_null() { "sql-grid-cell sql-cell-null" } else { "sql-grid-cell" };
                                                            let shown = match cell {
                                                                Value::Null => "null".to_string(),
                                                                Value::String(text) if text.is_empty() => "''".to_string(),
                                                                other => value_text(other),
                                                            };
                                                            rsx! {
                                                                td { class: "{cell_class}", title: "{shown}", "{shown}" }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if total_rows > page_size {
                                    div { class: "sql-grid-footer",
                                        span { "Showing {start_index + 1}–{(start_index + visible_rows.len()).min(total_rows)} of {total_rows} rows" }
                                        div { class: "sql-grid-pager",
                                            button {
                                                r#type: "button",
                                                class: "btn btn-secondary btn-sm",
                                                disabled: current_page <= 1,
                                                onclick: move |_| {
                                                    let page = studio.read().sql_page.saturating_sub(1).max(1);
                                                    studio.write().sql_page = page;
                                                },
                                                {icon_markup("chevron-left")}
                                                span { "Prev" }
                                            }
                                            span { class: "mono", "Page {current_page} of {total_pages}" }
                                            button {
                                                r#type: "button",
                                                class: "btn btn-secondary btn-sm",
                                                disabled: current_page >= total_pages,
                                                onclick: move |_| {
                                                    let mut current = studio.write();
                                                    current.sql_page = (current.sql_page + 1).min(total_pages);
                                                },
                                                span { "Next" }
                                                {icon_markup("chevron-right")}
                                            }
                                        }
                                    }
                                }
                            }
                        } else if state.sql_result_tab == "definition" {
                            if def_table_name.is_empty() {
                                div { class: "sql-results-empty", "No table definition selected. Run CREATE TABLE or choose a table in Table Studio." }
                            } else if def_table.is_none() {
                                div { class: "sql-results-empty", "Table definition for {def_table_name} is not loaded in the current branch schema." }
                            } else {
                                div { class: "sql-def-pane",
                                    div { class: "sql-def-head",
                                        div { class: "sql-def-head-main",
                                            div { class: "sql-def-icon", {icon_markup("table-definition")} }
                                            div {
                                                div { class: "sql-def-title-row",
                                                    span { class: "mono", "public.{def_table_name}" }
                                                    span { class: "sql-def-verified", "Verified" }
                                                }
                                                span { class: "muted", "{def_columns.len()} columns defined in the current branch schema" }
                                            }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "btn btn-secondary btn-sm",
                                            onclick: move |_| {
                                                if api::copy_to_clipboard(&def_ddl) {
                                                    show_toast(studio, "DDL copied to clipboard");
                                                } else {
                                                    show_toast(studio, "Clipboard unavailable");
                                                }
                                            },
                                            {icon_markup("copy")}
                                            span { "Copy DDL" }
                                        }
                                    }
                                    div { class: "sql-def-grid",
                                        div { class: "sql-def-columns",
                                            table { class: "sql-grid",
                                                thead {
                                                    tr {
                                                        th { "#" }
                                                        th { "Column Name" }
                                                        th { "Data Type" }
                                                        th { "Access Policy" }
                                                    }
                                                }
                                                tbody {
                                                    for (index, column) in def_columns.iter().enumerate() {
                                                        tr {
                                                            td { class: "mono muted", "{index + 1}" }
                                                            td { class: "mono strong", {text_at(column, "name")} }
                                                            td { class: "mono sql-def-type", {text_at(column, "data_type")} }
                                                            td {
                                                                span { class: "sql-policy-badge", {text_at(column, "policy")} }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "sql-def-ddl",
                                            div { class: "card-sub", "Generated DDL preview" }
                                            pre { class: "sql-plan-box", "{def_ddl}" }
                                        }
                                    }
                                }
                            }
                        } else {
                            if !has_chart {
                                div { class: "sql-results-empty", "Visual Chart needs a result set with a numeric column." }
                            } else {
                                div { class: "sql-chart-pane",
                                    div { class: "sql-chart-toolbar",
                                        div { class: "sql-chart-toggle",
                                            button {
                                                r#type: "button",
                                                class: if state.sql_chart_type == "bar" { "sql-chart-btn sql-chart-btn-active" } else { "sql-chart-btn" },
                                                onclick: move |_| studio.write().sql_chart_type = "bar".to_string(),
                                                "Bar"
                                            }
                                            button {
                                                r#type: "button",
                                                class: if state.sql_chart_type == "line" { "sql-chart-btn sql-chart-btn-active" } else { "sql-chart-btn" },
                                                onclick: move |_| studio.write().sql_chart_type = "line".to_string(),
                                                "Line"
                                            }
                                        }
                                        span { class: "mono muted", "{chart_items.len()} data point(s) · max {chart_max}" }
                                    }
                                    div { class: "sql-chart-body",
                                        if state.sql_chart_type == "bar" {
                                            div { class: "sql-chart-bars",
                                                for (label, value) in chart_items.iter() {
                                                    {
                                                        let pct = ((value / chart_max) * 100.0).clamp(5.0, 100.0);
                                                        let height = format!("{pct:.1}%");
                                                        rsx! {
                                                            div { class: "sql-chart-col", title: "{label}: {value}",
                                                                div { class: "sql-chart-bar-wrap",
                                                                    div { class: "sql-chart-bar", style: "height: {height};" }
                                                                }
                                                                span { class: "sql-chart-label mono", "{label}" }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        } else {
                                            {
                                                let count = chart_items.len();
                                                let points = chart_items
                                                    .iter()
                                                    .enumerate()
                                                    .map(|(index, (_, value))| {
                                                        let x = if count <= 1 {
                                                            50.0
                                                        } else {
                                                            (index as f64 / (count - 1) as f64) * 100.0
                                                        };
                                                        let y = 96.0 - ((value / chart_max) * 88.0).clamp(0.0, 88.0);
                                                        format!("{x:.1},{y:.1}")
                                                    })
                                                    .collect::<Vec<_>>()
                                                    .join(" ");
                                                rsx! {
                                                    div { class: "sql-chart-line-wrap",
                                                        svg { class: "sql-chart-line", view_box: "0 0 100 100", preserve_aspect_ratio: "none",
                                                            polyline { points: "{points}", fill: "none", stroke: "#00c49f", stroke_width: "1.5", vector_effect: "non-scaling-stroke" }
                                                        }
                                                        div { class: "sql-chart-line-labels",
                                                            for (label, _) in chart_items.iter() {
                                                                span { class: "sql-chart-label mono", "{label}" }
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

            if state.sql_folder_modal {
                div { class: "modal-backdrop",
                    div { class: "modal sql-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Create New Folder" }
                                div { class: "modal-sub", "Organize query snippets into grouped categories" }
                            }
                            button {
                                r#type: "button",
                                class: "icon-btn",
                                onclick: move |_| studio.write().sql_folder_modal = false,
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body stack",
                            div { class: "field",
                                label { "Folder Name" }
                                input {
                                    class: "input",
                                    r#type: "text",
                                    placeholder: "e.g. Analytics, Migrations, Audits",
                                    value: "{state.sql_folder_name}",
                                    oninput: move |event| studio.write().sql_folder_name = event.value(),
                                }
                            }
                            div { class: "field",
                                label { "Color Theme" }
                                div { class: "sql-color-row",
                                    for (color_name, color_hex) in SQL_COLORS.iter() {
                                        {
                                            let is_selected = state.sql_folder_color == *color_hex;
                                            let swatch_class = if is_selected {
                                                "sql-color-swatch sql-color-swatch-active"
                                            } else {
                                                "sql-color-swatch"
                                            };
                                            let hex = color_hex.to_string();
                                            let label = color_name.to_string();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "{swatch_class}",
                                                    style: "background: {hex};",
                                                    title: "{label}",
                                                    onclick: move |_| studio.write().sql_folder_color = hex.clone(),
                                                    if is_selected {
                                                        span { class: "sql-color-dot" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "sql-folder-preview",
                                span { class: "sql-folder-dot", style: "background: {state.sql_folder_color};" }
                                span { class: "mono strong",
                                    if state.sql_folder_name.trim().is_empty() {
                                        "Preview Folder Name"
                                    } else {
                                        "{state.sql_folder_name}"
                                    }
                                }
                                span { class: "mono muted", "saved queries grouped by folder" }
                            }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| studio.write().sql_folder_modal = false,
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: state.sql_folder_name.trim().is_empty(),
                                onclick: move |_| create_folder(studio),
                                {icon_markup("folder")}
                                span { "Create Folder" }
                            }
                        }
                    }
                }
            }

            if state.sql_group_modal {
                div { class: "modal-backdrop",
                    div { class: "modal sql-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Create New Group" }
                                div { class: "modal-sub", "Group related queries inside a folder" }
                            }
                            button {
                                r#type: "button",
                                class: "icon-btn",
                                onclick: move |_| studio.write().sql_group_modal = false,
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body stack",
                            div { class: "field",
                                label { "Group Name" }
                                input {
                                    class: "input",
                                    r#type: "text",
                                    placeholder: "e.g. Revenue reports, Access reviews",
                                    value: "{state.sql_group_name}",
                                    oninput: move |event| studio.write().sql_group_name = event.value(),
                                }
                            }
                            StyledSelect {
                                label: "Parent Folder".to_string(),
                                value: state.sql_group_folder.clone(),
                                options: folder_choice_options.clone(),
                                on_change: move |value: String| studio.write().sql_group_folder = value,
                                searchable: false,
                                leading_icon: "folder".to_string(),
                                compact: false,
                            }
                            div { class: "field",
                                label { "Color Theme" }
                                div { class: "sql-color-row",
                                    for (color_name, color_hex) in SQL_COLORS.iter() {
                                        {
                                            let is_selected = state.sql_group_color == *color_hex;
                                            let swatch_class = if is_selected {
                                                "sql-color-swatch sql-color-swatch-active"
                                            } else {
                                                "sql-color-swatch"
                                            };
                                            let hex = color_hex.to_string();
                                            let label = color_name.to_string();
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    class: "{swatch_class}",
                                                    style: "background: {hex};",
                                                    title: "{label}",
                                                    onclick: move |_| studio.write().sql_group_color = hex.clone(),
                                                    if is_selected {
                                                        span { class: "sql-color-dot" }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "sql-folder-preview",
                                span { class: "sql-folder-dot", style: "background: {state.sql_group_color};" }
                                span { class: "mono strong",
                                    if state.sql_group_name.trim().is_empty() {
                                        "Preview Group Name"
                                    } else {
                                        "{state.sql_group_name}"
                                    }
                                }
                                span { class: "mono muted", "grouped queries inside folder" }
                            }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| studio.write().sql_group_modal = false,
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: state.sql_group_name.trim().is_empty(),
                                onclick: move |_| create_group(studio),
                                {icon_markup("layout-grid")}
                                span { "Create Group" }
                            }
                        }
                    }
                }
            }

            if state.sql_organize_modal {
                div { class: "modal-backdrop",
                    div { class: "modal sql-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Organize Query" }
                                div { class: "modal-sub", "Rename and assign this query to a folder and group" }
                            }
                            button {
                                r#type: "button",
                                class: "icon-btn",
                                onclick: move |_| studio.write().sql_organize_modal = false,
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body stack",
                            div { class: "field",
                                label { "Query Name" }
                                input {
                                    class: "input",
                                    r#type: "text",
                                    value: "{state.sql_organize_name}",
                                    oninput: move |event| studio.write().sql_organize_name = event.value(),
                                }
                            }
                            StyledSelect {
                                label: "Folder".to_string(),
                                value: state.sql_organize_folder.clone(),
                                options: folder_choice_options.clone(),
                                on_change: move |value: String| {
                                    let mut current = studio.write();
                                    current.sql_organize_folder = value.clone();
                                    let keep_group = current.sql_organize_group.is_empty()
                                        || current.sql_groups.iter().any(|group| {
                                            group.id == current.sql_organize_group
                                                && group.folder_id == value
                                        });
                                    if !keep_group {
                                        current.sql_organize_group = current
                                            .sql_groups
                                            .iter()
                                            .find(|group| group.folder_id == value)
                                            .map(|group| group.id.clone())
                                            .unwrap_or_default();
                                    }
                                },
                                searchable: false,
                                leading_icon: "folder".to_string(),
                                compact: false,
                            }
                            StyledSelect {
                                label: "Group".to_string(),
                                value: state.sql_organize_group.clone(),
                                options: organize_group_options.clone(),
                                on_change: move |value: String| studio.write().sql_organize_group = value,
                                searchable: false,
                                leading_icon: "layout-grid".to_string(),
                                compact: false,
                            }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| studio.write().sql_organize_modal = false,
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: state.sql_organize_name.trim().is_empty(),
                                onclick: move |_| save_organize_snippet(studio),
                                {icon_markup("floppy-disk")}
                                span { "Save Changes" }
                            }
                        }
                    }
                }
            }

            if state.sql_close_modal {
                div { class: "modal-backdrop",
                    div { class: "modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Unsaved changes in {active_name}" }
                                div { class: "modal-sub", "This query has changes that have not been saved." }
                            }
                        }
                        div { class: "modal-body",
                            p { class: "muted", "Save before closing the tab, or discard the changes." }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| {
                                    let mut current = studio.write();
                                    current.sql_close_modal = false;
                                    current.sql_close_id.clear();
                                },
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-ghost danger-text",
                                onclick: move |_| {
                                    let target = studio.read().sql_close_id.clone();
                                    studio.write().sql_close_modal = false;
                                    studio.write().sql_close_id.clear();
                                    remove_snippet(studio, target);
                                },
                                "Discard & Close"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                onclick: move |_| {
                                    let target = studio.read().sql_close_id.clone();
                                    if !target.is_empty() {
                                        save_snippet_by_id(studio, &target);
                                        remove_snippet(studio, target);
                                    }
                                    studio.write().sql_close_modal = false;
                                    studio.write().sql_close_id.clear();
                                },
                                "Save & Close"
                            }
                        }
                    }
                }
            }

            if !state.sql_toast.is_empty() {
                div { class: "sql-toast",
                    span { "{state.sql_toast}" }
                    button {
                        r#type: "button",
                        class: "sql-toast-close",
                        onclick: move |_| studio.write().sql_toast.clear(),
                        {icon_markup("cross")}
                    }
                }
            }
        }
    }
}
