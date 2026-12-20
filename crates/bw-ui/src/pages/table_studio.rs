// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{spawn_load_schema, StudioState};
use crate::ui::{badge, icon_markup, text_at, tone_for_status, StyledSelect};
use crate::Page;
use dioxus::prelude::*;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

#[derive(Clone, PartialEq)]
struct ColumnDraft {
    name: String,
    data_type: String,
    primary_key: bool,
    not_null: bool,
    unique: bool,
    default_value: String,
}

#[derive(Clone, PartialEq)]
struct EditColumnDraft {
    original_name: String,
    name: String,
    data_type: String,
}

#[component]
fn BwCheck(checked: bool, label: String, on_toggle: EventHandler<bool>) -> Element {
    let class = if checked {
        "bw-check bw-check-on"
    } else {
        "bw-check"
    };
    rsx! {
        button {
            r#type: "button",
            class: "{class}",
            role: "checkbox",
            "aria-checked": if checked { "true" } else { "false" },
            "aria-label": "{label}",
            onclick: move |_| on_toggle.call(!checked),
            if checked {
                {icon_markup("tick")}
            }
        }
    }
}

fn quote_ident(engine: &str, name: &str) -> String {
    crate::state::quote_ident_for_engine(engine, name)
}

fn canonical_name(name: &str) -> String {
    name.chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect()
}

fn sql_literal_for_type(value: &str, data_type: &str) -> String {
    let trimmed = value.trim();
    if trimmed.eq_ignore_ascii_case("NULL") {
        return "NULL".to_string();
    }
    let upper_type = data_type.to_ascii_uppercase();
    if (upper_type.contains("INT")
        || upper_type.contains("REAL")
        || upper_type.contains("NUM")
        || upper_type.contains("DEC")
        || upper_type.contains("FLOAT")
        || upper_type.contains("DOUBLE")
        || upper_type.contains("BOOL"))
        && trimmed.parse::<f64>().is_ok()
    {
        return trimmed.to_string();
    }
    format!("'{}'", trimmed.replace('\'', "''"))
}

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

fn current_branch(studio: Signal<StudioState>) -> String {
    let branch = studio.read().selected_branch.clone();
    if branch.is_empty() {
        "main".to_string()
    } else {
        branch
    }
}

fn current_table_value(studio: Signal<StudioState>) -> Option<Value> {
    let state = studio.read();
    state
        .schema
        .iter()
        .find(|table| text_at(table, "table") == state.selected_table)
        .cloned()
}

fn current_display_columns(studio: Signal<StudioState>) -> Vec<String> {
    let state = studio.read();
    let result_columns = result_columns_of(&state.studio_rows);
    if result_columns.is_empty() {
        state
            .schema
            .iter()
            .find(|table| text_at(table, "table") == state.selected_table)
            .map(table_column_names)
            .unwrap_or_default()
    } else {
        result_columns
    }
}

fn current_menu_table_name(menu: Signal<Option<(String, f64, f64)>>) -> String {
    menu().map(|item| item.0).unwrap_or_default()
}

fn column_glyph(name: &str, data_type: &str) -> &'static str {
    let lower_name = name.to_lowercase();
    let lower_type = data_type.to_lowercase();
    if lower_name == "id" || lower_name.ends_with("_id") {
        "key"
    } else if lower_type.contains("int")
        || lower_type.contains("num")
        || lower_type.contains("real")
        || lower_type.contains("double")
        || lower_type.contains("decimal")
    {
        "hash"
    } else if lower_type.contains("date") || lower_type.contains("time") {
        "calendar"
    } else {
        "layout-columns"
    }
}

fn policy_tone(policy: &str) -> &'static str {
    let upper = policy.to_ascii_uppercase();
    if upper.contains("DENY") {
        "red"
    } else if upper.contains("BLIND") || upper.contains("MASK") || upper.contains("ENCRYPT") {
        "amber"
    } else {
        "green"
    }
}

fn table_columns(table: &Value) -> Vec<Value> {
    table
        .get("columns")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn column_is_primary(column: &Value) -> bool {
    column
        .get("primary_key")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || text_at(column, "name").eq_ignore_ascii_case("id")
}

fn primary_key_column(table: &Value) -> String {
    let columns = table_columns(table);
    columns
        .iter()
        .find(|column| {
            column
                .get("primary_key")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .map(|column| text_at(column, "name"))
        .or_else(|| {
            columns
                .iter()
                .map(|column| text_at(column, "name"))
                .find(|name| name.eq_ignore_ascii_case("id"))
        })
        .or_else(|| columns.first().map(|column| text_at(column, "name")))
        .unwrap_or_else(|| "rowid".to_string())
}

fn table_column_names(table: &Value) -> Vec<String> {
    table_columns(table)
        .iter()
        .map(|column| text_at(column, "name"))
        .collect()
}

fn build_ddl(engine: &str, table_name: &str, columns: &[Value]) -> String {
    if columns.is_empty() {
        return String::new();
    }
    let mut text = format!("CREATE TABLE {} (\n", quote_ident(engine, table_name));
    let lines: Vec<String> = columns
        .iter()
        .map(|column| {
            let name = text_at(column, "name");
            let data_type = text_at(column, "data_type");
            let mut line = format!("  {} {}", quote_ident(engine, &name), data_type);
            if column_is_primary(column) {
                line.push_str(" PRIMARY KEY");
            }
            if column
                .get("not_null")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                line.push_str(" NOT NULL");
            }
            if column
                .get("unique")
                .and_then(Value::as_bool)
                .unwrap_or(false)
                && !column_is_primary(column)
            {
                line.push_str(" UNIQUE");
            }
            if let Some(default_value) = column.get("default_value").and_then(Value::as_str) {
                if !default_value.trim().is_empty() {
                    line.push_str(&format!(" DEFAULT {default_value}"));
                }
            }
            line
        })
        .collect();
    text.push_str(&lines.join(",\n"));
    text.push_str("\n);");
    text
}

fn draft_sql(engine: &str, table_name: &str, description: &str, columns: &[ColumnDraft]) -> String {
    let mut lines: Vec<String> = Vec::new();
    if !description.trim().is_empty() {
        lines.push(format!("-- {}", description.trim()));
    }
    lines.push(format!(
        "CREATE TABLE {} (",
        quote_ident(engine, table_name)
    ));
    let mut defs: Vec<String> = Vec::new();
    for column in columns {
        let name = column.name.trim();
        if name.is_empty() {
            continue;
        }
        let mut line = format!(
            "  {} {}",
            quote_ident(engine, name),
            column.data_type.to_uppercase()
        );
        if column.primary_key {
            line.push_str(" PRIMARY KEY");
        }
        if column.not_null {
            line.push_str(" NOT NULL");
        }
        if column.unique && !column.primary_key {
            line.push_str(" UNIQUE");
        }
        if !column.default_value.trim().is_empty() {
            line.push_str(&format!(" DEFAULT {}", column.default_value.trim()));
        }
        defs.push(line);
    }
    if defs.is_empty() {
        defs.push("  -- Add at least one column".to_string());
    }
    lines.push(defs.join(",\n"));
    lines.push(");".to_string());
    lines.join("\n")
}

fn row_map(row: &[Value], columns: &[String]) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    for (index, name) in columns.iter().enumerate() {
        map.insert(name.clone(), row.get(index).cloned().unwrap_or(Value::Null));
    }
    map
}

fn row_where_clause(engine: &str, table: &Value, row: &BTreeMap<String, Value>) -> Option<String> {
    let pk = primary_key_column(table);
    let value = row.get(&pk)?;
    if value.is_null() {
        return None;
    }
    Some(format!(
        "{} = {}",
        quote_ident(engine, &pk),
        sql_literal_for_type(&value_text(value), "TEXT")
    ))
}

fn result_rows_of(value: &Value) -> Vec<Vec<Value>> {
    value
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|row| row.as_array().cloned().unwrap_or_default())
                .collect()
        })
        .unwrap_or_default()
}

fn result_columns_of(value: &Value) -> Vec<String> {
    value
        .get("columns")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn csv_cell(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

fn build_csv(columns: &[String], rows: &[Vec<Value>]) -> String {
    let header = columns
        .iter()
        .map(|column| csv_cell(column))
        .collect::<Vec<_>>()
        .join(",");
    let body = rows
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
}

fn build_insert_sql(
    engine: &str,
    table: &Value,
    row: &BTreeMap<String, Value>,
) -> Result<String, String> {
    let table_name = text_at(table, "table");
    if table_name.is_empty() || table_name == "—" {
        return Err("No table selected.".to_string());
    }
    let columns = table_columns(table);
    let mut names: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    for column in columns.iter() {
        let name = text_at(column, "name");
        if let Some(value) = row.get(&name) {
            if value.is_null() {
                names.push(quote_ident(engine, &name));
                values.push("NULL".to_string());
            } else {
                let text = value_text(value);
                if !text.is_empty() {
                    names.push(quote_ident(engine, &name));
                    values.push(sql_literal_for_type(&text, &text_at(column, "data_type")));
                }
            }
        }
    }
    if names.is_empty() {
        return Ok(format!(
            "INSERT INTO {} DEFAULT VALUES;",
            quote_ident(engine, &table_name)
        ));
    }
    Ok(format!(
        "INSERT INTO {} ({}) VALUES ({});",
        quote_ident(engine, &table_name),
        names.join(", "),
        values.join(", ")
    ))
}

fn build_json_rows(columns: &[String], rows: &[Vec<Value>]) -> String {
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut object = Map::new();
            for (index, column) in columns.iter().enumerate() {
                object.insert(
                    column.clone(),
                    row.get(index).cloned().unwrap_or(Value::Null),
                );
            }
            Value::Object(object)
        })
        .collect();
    serde_json::to_string_pretty(&Value::Array(items)).unwrap_or_default()
}

fn build_sql_inserts(
    engine: &str,
    table_name: &str,
    columns: &[String],
    rows: &[Vec<Value>],
) -> String {
    rows.iter()
        .map(|row| {
            let names: Vec<String> = columns
                .iter()
                .map(|column| quote_ident(engine, column))
                .collect();
            let values: Vec<String> = row
                .iter()
                .map(|cell| {
                    if cell.is_null() {
                        "NULL".to_string()
                    } else {
                        sql_literal_for_type(&value_text(cell), "TEXT")
                    }
                })
                .collect();
            format!(
                "INSERT INTO {} ({}) VALUES ({});",
                quote_ident(engine, table_name),
                names.join(", "),
                values.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes {
                    if chars.peek() == Some(&'"') {
                        field.push('"');
                        chars.next();
                    } else {
                        in_quotes = false;
                    }
                } else if field.trim().is_empty() {
                    field.clear();
                    in_quotes = true;
                } else {
                    field.push('"');
                }
            }
            ',' if !in_quotes => {
                current_row.push(field.trim().to_string());
                field.clear();
            }
            '\r' => {}
            '\n' if !in_quotes => {
                current_row.push(field.trim().to_string());
                field.clear();
                if !current_row.iter().all(|cell| cell.is_empty()) {
                    rows.push(current_row.clone());
                }
                current_row.clear();
            }
            _ => field.push(ch),
        }
    }
    if !field.is_empty() || !current_row.is_empty() {
        current_row.push(field.trim().to_string());
        if !current_row.iter().all(|cell| cell.is_empty()) {
            rows.push(current_row);
        }
    }
    if rows.len() < 2 {
        return Err("CSV needs a header row and at least one data row.".to_string());
    }
    Ok(rows)
}

async fn gateway_execute(
    studio: Signal<StudioState>,
    branch: String,
    role: String,
    sql: String,
) -> Result<Value, String> {
    let token = studio.read().token.trim().to_string();
    let instance = studio.read().sql_instance.trim().to_string();
    let actor = studio.read().account_username.trim().to_string();
    let agent_id = if actor.is_empty() {
        "studio-user".to_string()
    } else {
        actor
    };
    let mut payload = json!({
        "branch": branch,
        "sql": sql,
        "agent_id": agent_id,
        "role": role,
    });
    if !instance.is_empty() {
        payload["instance"] = json!(instance);
    }
    let response = api::post_json("/v1/gateway/query", &token, &payload).await;
    if response.status == 401 {
        return Err("Daemon authentication failed.".to_string());
    }
    if !response.ok {
        return Err(api::error_message(&response));
    }
    let outcome = response
        .data
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if outcome.to_ascii_uppercase().contains("DENY") {
        let message = response
            .data
            .get("error")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Gateway denied the statement ({outcome})"));
        return Err(message);
    }
    Ok(response.data)
}

fn export_table_data(
    mut studio: Signal<StudioState>,
    branch: String,
    role: String,
    table: String,
    format: String,
) {
    let engine = studio.read().selected_engine();
    spawn(async move {
        let sql = format!("SELECT * FROM {} LIMIT 1000;", quote_ident(&engine, &table));
        match gateway_execute(studio, branch, role, sql).await {
            Ok(data) => {
                let columns = result_columns_of(&data);
                let rows = result_rows_of(&data);
                let (extension, mime, content) = match format.as_str() {
                    "csv" => ("csv", "text/csv", build_csv(&columns, &rows)),
                    "json" => ("json", "application/json", build_json_rows(&columns, &rows)),
                    _ => (
                        "sql",
                        "application/sql",
                        build_sql_inserts(&engine, &table, &columns, &rows),
                    ),
                };
                if api::download_text(
                    &format!("{}.{}", canonical_name(&table), extension),
                    &content,
                    mime,
                ) {
                    studio.write().studio_toast = format!(
                        "Downloaded {} row(s) as {}",
                        rows.len(),
                        extension.to_uppercase()
                    );
                }
            }
            Err(error) => studio.write().studio_error = error,
        }
    });
}

fn load_rows(
    mut studio: Signal<StudioState>,
    branch: String,
    role: String,
    table: String,
    limit: u32,
    mut rows_loading: Signal<bool>,
) {
    if table.trim().is_empty() {
        return;
    }
    let engine = studio.read().selected_engine();
    let sql = format!(
        "SELECT * FROM {} LIMIT {};",
        quote_ident(&engine, &table),
        limit
    );
    rows_loading.set(true);
    spawn(async move {
        match gateway_execute(studio, branch, role, sql).await {
            Ok(data) => {
                let mut state = studio.write();
                state.studio_rows = data;
                state.studio_error.clear();
            }
            Err(error) => {
                let mut state = studio.write();
                state.studio_rows = Value::Null;
                state.studio_error = error;
            }
        }
        rows_loading.set(false);
    });
}

fn run_mutation_simple<F>(
    mut studio: Signal<StudioState>,
    branch: String,
    role: String,
    sql: String,
    success_message: String,
    refresh_table: String,
    limit: u32,
    mut rows_loading: Signal<bool>,
    mut op_running: Signal<bool>,
    on_success: F,
) where
    F: FnOnce(Value) + 'static,
{
    op_running.set(true);
    studio.write().studio_error.clear();
    let engine = studio.read().selected_engine();
    spawn(async move {
        match gateway_execute(studio, branch.clone(), role.clone(), sql).await {
            Ok(data) => {
                {
                    let mut state = studio.write();
                    state.studio_toast = success_message;
                    state.studio_error.clear();
                }
                on_success(data);
                spawn_load_schema(studio, branch.clone());
                if !refresh_table.trim().is_empty() {
                    let sql = format!(
                        "SELECT * FROM {} LIMIT {};",
                        quote_ident(&engine, &refresh_table),
                        limit
                    );
                    rows_loading.set(true);
                    match gateway_execute(studio, branch, role, sql).await {
                        Ok(rows) => {
                            let mut state = studio.write();
                            state.studio_rows = rows;
                            state.studio_error.clear();
                        }
                        Err(error) => studio.write().studio_error = error,
                    }
                    rows_loading.set(false);
                }
            }
            Err(error) => {
                studio.write().studio_error = error;
            }
        }
        op_running.set(false);
    });
}

fn save_cell_value(
    mut studio: Signal<StudioState>,
    branch: String,
    role: String,
    table: Value,
    display_columns: Vec<String>,
    row_index: usize,
    column: String,
    value: String,
    rows_loading: Signal<bool>,
    op_running: Signal<bool>,
    mut editing_cell: Signal<Option<(usize, String, String)>>,
) {
    let rows = result_rows_of(&studio.read().studio_rows);
    let Some(row) = rows.get(row_index) else {
        return;
    };
    let map = row_map(row, &display_columns);
    let engine = studio.read().selected_engine();
    let Some(where_clause) = row_where_clause(&engine, &table, &map) else {
        studio.write().studio_error =
            "This table needs a primary key value to edit a row.".to_string();
        return;
    };
    let data_type = table_columns(&table)
        .iter()
        .find(|item| text_at(item, "name") == column)
        .map(|item| text_at(item, "data_type"))
        .unwrap_or_else(|| "TEXT".to_string());
    let table_name = text_at(&table, "table");
    let literal = if value.trim().eq_ignore_ascii_case("NULL") {
        "NULL".to_string()
    } else {
        sql_literal_for_type(&value, &data_type)
    };
    let sql = format!(
        "UPDATE {} SET {} = {} WHERE {};",
        quote_ident(&engine, &table_name),
        quote_ident(&engine, &column),
        literal,
        where_clause
    );
    run_mutation_simple(
        studio,
        branch,
        role,
        sql,
        format!("Saved {}", column),
        table_name,
        100,
        rows_loading,
        op_running,
        move |_| editing_cell.set(None),
    );
}

fn delete_row_by_index(
    mut studio: Signal<StudioState>,
    branch: String,
    role: String,
    table: Value,
    display_columns: Vec<String>,
    row_index: usize,
    rows_loading: Signal<bool>,
    op_running: Signal<bool>,
    refresh_limit: u32,
) {
    let rows = result_rows_of(&studio.read().studio_rows);
    let Some(row) = rows.get(row_index) else {
        return;
    };
    let map = row_map(row, &display_columns);
    let engine = studio.read().selected_engine();
    let Some(where_clause) = row_where_clause(&engine, &table, &map) else {
        studio.write().studio_error =
            "This table needs a primary key value to delete a row.".to_string();
        return;
    };
    let table_name = text_at(&table, "table");
    let sql = format!(
        "DELETE FROM {} WHERE {};",
        quote_ident(&engine, &table_name),
        where_clause
    );
    run_mutation_simple(
        studio,
        branch,
        role,
        sql,
        "Row deleted".to_string(),
        table_name,
        refresh_limit,
        rows_loading,
        op_running,
        move |_| {},
    );
}

fn select_studio_table(
    mut studio: Signal<StudioState>,
    name: String,
    branch: String,
    role: String,
    limit: u32,
    mut open_tabs: Signal<Vec<String>>,
    mut row_filter: Signal<String>,
    mut row_page: Signal<usize>,
    mut sort_col: Signal<i32>,
    mut sort_asc: Signal<bool>,
    mut selected_rows: Signal<Vec<usize>>,
    mut view_mode: Signal<String>,
    mut editing_cell: Signal<Option<(usize, String, String)>>,
    mut col_menu: Signal<String>,
    mut table_menu: Signal<Option<(String, f64, f64)>>,
    rows_loading: Signal<bool>,
) {
    studio.write().selected_table = name.clone();
    studio.write().studio_error.clear();
    {
        let mut tabs = open_tabs.write();
        if !tabs.iter().any(|item| item == &name) {
            tabs.push(name.clone());
        }
    }
    row_filter.set(String::new());
    row_page.set(1);
    sort_col.set(-1);
    sort_asc.set(true);
    selected_rows.set(Vec::new());
    view_mode.set("data".to_string());
    editing_cell.set(None);
    col_menu.set(String::new());
    table_menu.set(None);
    load_rows(studio, branch, role, name, limit, rows_loading);
}

pub fn page(mut studio: Signal<StudioState>, _active: Signal<Page>) -> Element {
    let state = studio.read().clone();
    let selected_engine = state.selected_engine();
    let selected_branch = if state.selected_branch.is_empty() {
        "main".to_string()
    } else {
        state.selected_branch.clone()
    };
    let selected_table = state.selected_table.clone();
    let selected_table_value = state
        .schema
        .iter()
        .find(|table| text_at(table, "table") == selected_table)
        .cloned();
    let table_columns_value = selected_table_value
        .as_ref()
        .map(table_columns)
        .unwrap_or_default();
    let ddl = build_ddl(&selected_engine, &selected_table, &table_columns_value);

    let mut table_search = use_signal(String::new);
    let mut sort_mode = use_signal(|| "alphabetical".to_string());
    let mut sidebar_sort_open = use_signal(|| false);
    let mut open_tabs = use_signal(Vec::<String>::new);
    let mut row_filter = use_signal(String::new);
    let mut row_page = use_signal(|| 1usize);
    let mut sort_col = use_signal(|| -1i32);
    let mut sort_asc = use_signal(|| true);
    let mut rows_limit = use_signal(|| 100u32);
    let rows_loading = use_signal(|| false);
    let op_running = use_signal(|| false);
    let mut selected_rows = use_signal(Vec::<usize>::new);
    let mut col_menu = use_signal(String::new);
    let mut cell_menu = use_signal(|| None::<(usize, String, String, f64, f64)>);
    let mut editing_cell = use_signal(|| None::<(usize, String, String)>);
    let mut table_menu = use_signal(|| None::<(String, f64, f64)>);
    let mut export_submenu = use_signal(|| false);
    let mut more_menu = use_signal(|| false);
    let mut role_menu = use_signal(|| false);
    let mut sort_menu = use_signal(|| false);
    let mut insert_menu = use_signal(|| false);
    let mut studio_role = use_signal(|| "admin".to_string());
    let mut view_mode = use_signal(|| "data".to_string());
    let mut def_tab = use_signal(|| "columns".to_string());
    let mut sql_input = use_signal(String::new);
    let mut sql_running = use_signal(|| false);

    let mut drawer_open = use_signal(|| false);
    let mut new_table_name = use_signal(String::new);
    let mut new_table_desc = use_signal(String::new);
    let mut new_columns = use_signal(|| {
        vec![
            ColumnDraft {
                name: "id".to_string(),
                data_type: "Integer".to_string(),
                primary_key: true,
                not_null: true,
                unique: true,
                default_value: String::new(),
            },
            ColumnDraft {
                name: "name".to_string(),
                data_type: "Text".to_string(),
                primary_key: false,
                not_null: true,
                unique: false,
                default_value: String::new(),
            },
        ]
    });
    let mut create_error = use_signal(String::new);
    let mut creating = use_signal(|| false);

    let mut insert_row_open = use_signal(|| false);
    let mut insert_row_draft = use_signal(BTreeMap::<String, String>::new);
    let mut insert_row_json = use_signal(String::new);
    let mut insert_row_mode = use_signal(|| "form".to_string());
    let mut insert_another = use_signal(|| false);
    let mut insert_error = use_signal(String::new);
    let mut inserting_row = use_signal(|| false);

    let mut add_col_open = use_signal(|| false);
    let mut new_col_name = use_signal(String::new);
    let mut new_col_type = use_signal(|| "Text".to_string());
    let mut new_col_default = use_signal(String::new);
    let mut new_col_nullable = use_signal(|| true);
    let mut new_col_unique = use_signal(|| false);
    let mut add_col_error = use_signal(String::new);
    let mut adding_col = use_signal(|| false);

    let mut edit_table_open = use_signal(|| false);
    let mut edit_table_name = use_signal(String::new);
    let mut edit_columns = use_signal(Vec::<EditColumnDraft>::new);
    let mut edit_error = use_signal(String::new);
    let mut saving_edit = use_signal(|| false);

    let mut rename_open = use_signal(|| false);
    let mut rename_name = use_signal(String::new);
    let mut rename_error = use_signal(String::new);
    let mut renaming = use_signal(|| false);

    let mut duplicate_open = use_signal(|| false);
    let mut duplicate_name = use_signal(String::new);
    let mut duplicate_include_data = use_signal(|| true);
    let mut duplicate_error = use_signal(String::new);
    let mut duplicating = use_signal(|| false);

    let mut confirm_open = use_signal(|| false);
    let mut confirm_kind = use_signal(|| "drop".to_string());
    let mut confirm_text = use_signal(String::new);
    let mut confirm_error = use_signal(String::new);
    let mut confirming = use_signal(|| false);

    let mut import_open = use_signal(|| false);
    let mut import_text = use_signal(String::new);
    let mut import_format = use_signal(|| "csv".to_string());
    let mut import_error = use_signal(String::new);
    let mut importing = use_signal(|| false);

    use_effect(move || {
        let table = studio.read().selected_table.clone();
        let branch = studio.read().selected_branch.clone();
        let branch = if branch.is_empty() {
            "main".to_string()
        } else {
            branch
        };
        let role = studio_role();
        let limit = rows_limit();
        if !table.is_empty() {
            {
                let mut tabs = open_tabs.write();
                if !tabs.iter().any(|item| item == &table) {
                    tabs.push(table.clone());
                }
            }
            if studio.read().studio_rows.is_null() && !rows_loading() {
                load_rows(studio, branch, role, table, limit, rows_loading);
            }
        }
    });

    let table_needle = table_search.read().trim().to_lowercase();
    let mut tables: Vec<Value> = state
        .schema
        .iter()
        .filter(|table| {
            table_needle.is_empty()
                || text_at(table, "table")
                    .to_lowercase()
                    .contains(&table_needle)
        })
        .cloned()
        .collect();
    match sort_mode().as_str() {
        "columns" => tables.sort_by(|left, right| {
            table_columns(right)
                .len()
                .cmp(&table_columns(left).len())
                .then_with(|| text_at(left, "table").cmp(&text_at(right, "table")))
        }),
        "rows" => tables.sort_by(|left, right| {
            right
                .get("row_count")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .cmp(&left.get("row_count").and_then(Value::as_u64).unwrap_or(0))
                .then_with(|| text_at(left, "table").cmp(&text_at(right, "table")))
        }),
        _ => tables.sort_by(|left, right| text_at(left, "table").cmp(&text_at(right, "table"))),
    }
    let sort_mode_options = vec![
        ("alphabetical".to_string(), "Alphabetical".to_string()),
        ("columns".to_string(), "Column Count".to_string()),
        ("rows".to_string(), "Row Count".to_string()),
    ];
    let schema_options = vec![("public".to_string(), "public".to_string())];
    let rows_limit_options = vec![
        ("25".to_string(), "25 rows".to_string()),
        ("50".to_string(), "50 rows".to_string()),
        ("100".to_string(), "100 rows".to_string()),
        ("250".to_string(), "250 rows".to_string()),
        ("500".to_string(), "500 rows".to_string()),
        ("1000".to_string(), "1000 rows".to_string()),
    ];
    let type_options = vec![
        ("Integer".to_string(), "INTEGER".to_string()),
        ("Text".to_string(), "TEXT".to_string()),
        ("Real".to_string(), "REAL".to_string()),
        ("Numeric".to_string(), "NUMERIC".to_string()),
        ("Boolean".to_string(), "BOOLEAN".to_string()),
        ("Timestamp".to_string(), "TIMESTAMP".to_string()),
        ("JSON".to_string(), "JSON".to_string()),
    ];
    let role_options = vec![
        ("admin".to_string(), "admin · full operations".to_string()),
        (
            "branch_dev".to_string(),
            "branch_dev · DDL + reads".to_string(),
        ),
        (
            "read_only_analyst".to_string(),
            "read_only_analyst · masked".to_string(),
        ),
    ];
    let import_format_options = vec![
        ("csv".to_string(), "CSV".to_string()),
        ("json".to_string(), "JSON".to_string()),
    ];

    let result = state.studio_rows.clone();
    let result_columns = result_columns_of(&result);
    let result_rows = result_rows_of(&result);
    let outcome = result
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let latency_us = result
        .get("latency_us")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let table_column_names_value = selected_table_value
        .as_ref()
        .map(table_column_names)
        .unwrap_or_default();
    let display_columns: Vec<String> = if result_columns.is_empty() {
        table_column_names_value.clone()
    } else {
        result_columns.clone()
    };

    let filter_needle = row_filter.read().trim().to_lowercase();
    let mut indexed_rows: Vec<(usize, Vec<Value>)> = result_rows
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            filter_needle.is_empty()
                || row
                    .iter()
                    .any(|cell| value_text(cell).to_lowercase().contains(&filter_needle))
        })
        .map(|(index, row)| (index, row.clone()))
        .collect();
    if sort_col() >= 0 {
        let index = sort_col() as usize;
        let ascending = sort_asc();
        indexed_rows.sort_by(|left, right| {
            let order = compare_cells(left.1.get(index), right.1.get(index));
            if ascending {
                order
            } else {
                order.reverse()
            }
        });
    }
    let filtered_count = indexed_rows.len();
    let page_size = rows_limit() as usize;
    let total_pages = if filtered_count == 0 {
        1
    } else {
        (filtered_count + page_size - 1) / page_size
    };
    let current_page = row_page().clamp(1, total_pages);
    let start_index = (current_page - 1) * page_size;
    let visible_rows: Vec<(usize, Vec<Value>)> = indexed_rows
        .iter()
        .skip(start_index)
        .take(page_size)
        .cloned()
        .collect();
    let page_indices: Vec<usize> = visible_rows.iter().map(|(index, _)| *index).collect();
    let selected_count = selected_rows().len();
    let all_page_selected = !page_indices.is_empty()
        && page_indices
            .iter()
            .all(|index| selected_rows().contains(index));
    let view = view_mode();
    let data_view = view == "data";
    let def_view = view == "definition";
    let sql_view = view == "sql";
    let table_heading = if selected_table.is_empty() {
        "—".to_string()
    } else if selected_table.contains('.') {
        selected_table.clone()
    } else if selected_engine == "postgres" {
        format!("public.{selected_table}")
    } else {
        selected_table.clone()
    };
    let selected_branch_footer = selected_branch.clone();

    let selected_export = {
        let mut items = Vec::new();
        for index in selected_rows().iter() {
            if let Some(row) = result_rows.get(*index) {
                let mut object = Map::new();
                for (col_index, column) in display_columns.iter().enumerate() {
                    object.insert(
                        column.clone(),
                        row.get(col_index).cloned().unwrap_or(Value::Null),
                    );
                }
                items.push(Value::Object(object));
            }
        }
        serde_json::to_string_pretty(&Value::Array(items)).unwrap_or_default()
    };

    let mut policy_groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for column in table_columns_value.iter() {
        policy_groups
            .entry(text_at(column, "policy"))
            .or_default()
            .push(text_at(column, "name"));
    }
    let table_indexes: Vec<Value> = selected_table_value
        .as_ref()
        .and_then(|table| table.get("indexes"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let table_relations: Vec<Value> = selected_table_value
        .as_ref()
        .and_then(|table| table.get("foreign_keys"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let table_row_count_value = selected_table_value
        .as_ref()
        .and_then(|table| table.get("row_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let draft_preview = draft_sql(
        &selected_engine,
        &new_table_name(),
        &new_table_desc(),
        &new_columns(),
    );
    let footer_text = if filtered_count == 0 {
        "0 rows".to_string()
    } else {
        format!(
            "Showing {}–{} of {} loaded row(s) · {} in branch",
            start_index + 1,
            (start_index + visible_rows.len()).min(filtered_count),
            filtered_count,
            table_row_count_value
        )
    };
    let add_col_preview = format!(
        "ALTER TABLE {} ADD COLUMN {} {}{}{};",
        quote_ident(&selected_engine, &selected_table),
        quote_ident(&selected_engine, &new_col_name()),
        new_col_type().to_uppercase(),
        if new_col_default().trim().is_empty() {
            String::new()
        } else {
            format!(" DEFAULT {}", new_col_default().trim())
        },
        if new_col_nullable() {
            String::new()
        } else {
            " NOT NULL".to_string()
        },
    );

    let mut close_menus = move || {
        more_menu.set(false);
        role_menu.set(false);
        sort_menu.set(false);
        insert_menu.set(false);
        sidebar_sort_open.set(false);
        export_submenu.set(false);
    };

    rsx! {
        div { class: "page studio-page studio-page-advanced",
            div { class: "studio-workbench studio-workbench-advanced",
                aside { class: "studio-sidebar",
                    div { class: "studio-sidebar-head",
                        div { class: "studio-sidebar-title-row",
                            span { class: "studio-sidebar-title", "Table Editor" }
                            span { class: "studio-engine-badge mono", "{selected_engine}" }
                        }
                        StyledSelect {
                            label: "schema".to_string(),
                            value: "public".to_string(),
                            options: schema_options.clone(),
                            on_change: move |_| {},
                            searchable: false,
                            leading_icon: "database".to_string(),
                            compact: true,
                        }
                        button {
                            r#type: "button",
                            class: "btn btn-primary studio-new-table-btn",
                            onclick: move |_| {
                                create_error.set(String::new());
                                drawer_open.set(true);
                            },
                            {icon_markup("plus")}
                            span { "New table" }
                        }
                        div { class: "studio-sidebar-search-row",
                            div { class: "input-with-icon studio-grow",
                                {icon_markup("search")}
                                input {
                                    class: "input input-sm",
                                    r#type: "search",
                                    placeholder: "Search tables...",
                                    value: "{table_search}",
                                    oninput: move |event| table_search.set(event.value()),
                                }
                            }
                            div { class: "studio-menu-anchor",
                                button {
                                    r#type: "button",
                                    class: "studio-icon-btn",
                                    title: "Sort tables",
                                    onclick: move |_| sidebar_sort_open.set(!sidebar_sort_open()),
                                    {icon_markup("swap-vertical")}
                                }
                                if sidebar_sort_open() {
                                    div { class: "studio-popover studio-sort-popover studio-popover-left",
                                        div { class: "studio-popover-label", "Sort tables" }
                                        for (value, label) in sort_mode_options.clone() {
                                            {
                                                let selected = sort_mode() == value;
                                                let click_value = value.clone();
                                                rsx! {
                                                    button {
                                                        r#type: "button",
                                                        class: if selected { "studio-menu-item studio-menu-item-active" } else { "studio-menu-item" },
                                                        onclick: move |_| {
                                                            sort_mode.set(click_value.clone());
                                                            sidebar_sort_open.set(false);
                                                        },
                                                        span { "{label}" }
                                                        if selected {
                                                            {icon_markup("tick")}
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
                    div { class: "studio-table-list",
                        if tables.is_empty() {
                            div { class: "studio-side-empty",
                                div { class: "studio-empty-icon", {icon_markup("table-definition")} }
                                div { class: "strong", "No tables found" }
                                div { class: "muted", "Create a new table under schema public." }
                            }
                        } else {
                            for table in tables.iter() {
                                {
                                    let table_name = text_at(table, "table");
                                    let columns_count = table_columns(table).len();
                                    let has_deny = table_columns(table).iter().any(|column| {
                                        text_at(column, "policy").to_uppercase().contains("DENY")
                                    });
                                    let _row_count = table
                                        .get("row_count")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(0);
                                    let is_selected = table_name == selected_table;
                                    let row_class = if is_selected {
                                        "studio-table-item studio-table-item-active"
                                    } else {
                                        "studio-table-item"
                                    };
                                    let click_name = table_name.clone();
                                    let click_branch = current_branch(studio);
                                    let click_limit = rows_limit();
                                    let click_role = studio_role();
                                    let menu_name = table_name.clone();
                                    rsx! {
                                        div {
                                            class: "{row_class}",
                                            role: "button",
                                            tabindex: "0",
                                            onclick: move |_| {
                                                select_studio_table(
                                                    studio,
                                                    click_name.clone(),
                                                    click_branch.clone(),
                                                    click_role.clone(),
                                                    click_limit,
                                                    open_tabs,
                                                    row_filter,
                                                    row_page,
                                                    sort_col,
                                                    sort_asc,
                                                    selected_rows,
                                                    view_mode,
                                                    editing_cell,
                                                    col_menu,
                                                    table_menu,
                                                    rows_loading,
                                                );
                                            },
                                            div { class: "studio-table-item-main",
                                                {icon_markup("table-definition")}
                                                span { class: "mono studio-table-name", "{table_name}" }
                                                {icon_markup("globe")}
                                            }
                                            div { class: "studio-table-item-meta",
                                                if has_deny {
                                                    span { class: "studio-deny-dot", title: "Restricted columns" }
                                                }
                                                span { class: "mono muted", "{columns_count}c" }
                                                button {
                                                    r#type: "button",
                                                    class: "studio-row-menu-btn",
                                                    title: "Table options",
                                                    onclick: move |event| {
                                                        event.stop_propagation();
                                                        let coords = event.client_coordinates();
                                                        if table_menu().as_ref().map(|item| item.0 == menu_name).unwrap_or(false) {
                                                            table_menu.set(None);
                                                        } else {
                                                            export_submenu.set(false);
                                                            table_menu.set(Some((menu_name.clone(), coords.x, coords.y)));
                                                        }
                                                    },
                                                    {icon_markup("menu-kebab")}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if !state.schema_error.is_empty() {
                            div { class: "studio-side-foot-note",
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary btn-sm",
                                    onclick: move |_| spawn_load_schema(studio, current_branch(studio)),
                                    {icon_markup("refresh")}
                                    span { "Reload schema" }
                                }
                            }
                        }
                    }
                    div { class: "studio-sidebar-foot",
                        span { class: "mono muted", "branch {selected_branch_footer}" }
                        span { class: "mono muted", "{state.schema.len()} table(s)" }
                    }
                }

                main { class: "studio-main",
                    if !open_tabs().is_empty() {
                        div { class: "studio-table-tabs",
                        for tab_name in open_tabs().iter() {
                            {
                                let is_active = tab_name == &selected_table;
                                let tab_class = if is_active { "studio-table-tab studio-table-tab-active" } else { "studio-table-tab" };
                                let select_name = tab_name.clone();
                                let close_name = tab_name.clone();
                                let tab_branch = current_branch(studio);
                                let tab_role = studio_role();
                                let tab_limit = rows_limit();
                                let close_current = selected_table.clone();
                                let close_branch = current_branch(studio);
                                rsx! {
                                    div {
                                        class: "{tab_class}",
                                        onclick: move |_| {
                                            select_studio_table(
                                                studio,
                                                select_name.clone(),
                                                tab_branch.clone(),
                                                tab_role.clone(),
                                                tab_limit,
                                                open_tabs,
                                                row_filter,
                                                row_page,
                                                sort_col,
                                                sort_asc,
                                                selected_rows,
                                                view_mode,
                                                editing_cell,
                                                col_menu,
                                                table_menu,
                                                rows_loading,
                                            );
                                        },
                                        {icon_markup("table-definition")}
                                        span { class: "mono", "{tab_name}" }
                                        button {
                                            r#type: "button",
                                            class: "studio-tab-close",
                                            title: "Close table tab",
                                            onclick: move |event| {
                                                event.stop_propagation();
                                                let remaining = open_tabs.read().iter().filter(|name| *name != &close_name).cloned().collect::<Vec<_>>();
                                                open_tabs.set(remaining.clone());
                                                if close_current == close_name {
                                                    if let Some(next) = remaining.last().cloned() {
                                                        select_studio_table(
                                                            studio,
                                                            next,
                                                            close_branch.clone(),
                                                            studio_role(),
                                                            rows_limit(),
                                                            open_tabs,
                                                            row_filter,
                                                            row_page,
                                                            sort_col,
                                                            sort_asc,
                                                            selected_rows,
                                                            view_mode,
                                                            editing_cell,
                                                            col_menu,
                                                            table_menu,
                                                            rows_loading,
                                                        );
                                                    } else {
                                                        studio.write().selected_table.clear();
                                                        studio.write().studio_rows = Value::Null;
                                                        view_mode.set("data".to_string());
                                                    }
                                                }
                                            },
                                            {icon_markup("cross")}
                                        }
                                    }
                                }
                            }
                        }
                    }

                    }

                    div { class: "studio-main-head studio-main-head-compact",
                        div { class: "studio-main-title",
                            div { class: "studio-main-title-row",
                                {icon_markup("table-definition")}
                                span { class: "mono strong", "{table_heading}" }
                                if selected_table_value.is_some() {
                                    span { class: "studio-verified-badge", "LIVE" }
                                }
                            }
                            if selected_table_value.is_some() {
                                div { class: "muted",
                                    "{table_columns_value.len()} columns · {table_row_count_value} rows in branch · loaded {result_rows.len()}"
                                }
                            }
                        }
                        if selected_table_value.is_some() {
                            div { class: "studio-main-controls",
                            div { class: "studio-mode-toggle",
                                button {
                                    r#type: "button",
                                    class: if data_view { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                    onclick: move |_| view_mode.set("data".to_string()),
                                    {icon_markup("results-table")}
                                    span { "Data" }
                                }
                                button {
                                    r#type: "button",
                                    class: if def_view { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                    onclick: move |_| view_mode.set("definition".to_string()),
                                    {icon_markup("table-definition")}
                                    span { "Definition" }
                                }
                                button {
                                    r#type: "button",
                                    class: if sql_view { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                    onclick: move |_| {
                                        view_mode.set("sql".to_string());
                                        let table = studio.read().selected_table.clone();
                                        let engine = studio.read().selected_engine();
                                        if sql_input().trim().is_empty() && !table.is_empty() {
                                            sql_input.set(format!(
                                                "SELECT * FROM {} LIMIT {};",
                                                quote_ident(&engine, &table),
                                                rows_limit()
                                            ));
                                        }
                                    },
                                    {icon_markup("terminal")}
                                    span { "SQL" }
                                }
                            }
                            StyledSelect {
                                label: "Rows per page".to_string(),
                                value: rows_limit().to_string(),
                                options: rows_limit_options.clone(),
                                on_change: move |value: String| {
                                    if let Ok(limit) = value.parse::<u32>() {
                                        rows_limit.set(limit);
                                        row_page.set(1);
                                        selected_rows.set(Vec::new());
                                        let table = studio.read().selected_table.clone();
                                        let branch = studio.read().selected_branch.clone();
                                        let branch = if branch.is_empty() { "main".to_string() } else { branch };
                                        if !table.is_empty() {
                                            load_rows(
                                                studio,
                                                branch,
                                                studio_role(),
                                                table,
                                                limit,
                                                rows_loading,
                                            );
                                        }
                                    }
                                },
                                searchable: false,
                                leading_icon: "layout-rows".to_string(),
                                compact: true,
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                title: "Refresh rows",
                                disabled: selected_table.is_empty(),
                                onclick: move |_| {
                                    row_page.set(1);
                                    selected_rows.set(Vec::new());
                                    let table = studio.read().selected_table.clone();
                                    if !table.is_empty() {
                                        load_rows(
                                            studio,
                                            current_branch(studio),
                                            studio_role(),
                                            table,
                                            rows_limit(),
                                            rows_loading,
                                        );
                                    }
                                },
                                {icon_markup("refresh")}
                            }
                        }
                        }
                    }

                    if data_view && selected_table_value.is_some() {
                        div { class: "studio-data-toolbar studio-data-toolbar-advanced",
                            div { class: "input-with-icon studio-row-filter",
                                {icon_markup("search")}
                                input {
                                    class: "input input-sm",
                                    r#type: "search",
                                    placeholder: if display_columns.is_empty() {
                                        "Filter rows...".to_string()
                                    } else {
                                        format!(
                                            "Filter by {}... ",
                                            display_columns.iter().take(3).cloned().collect::<Vec<_>>().join(", ")
                                        )
                                    },
                                    value: "{row_filter}",
                                    oninput: move |event| {
                                        row_filter.set(event.value());
                                        row_page.set(1);
                                    },
                                }
                            }
                            div { class: "studio-data-toolbar-right studio-toolbar-actions",
                                if selected_count > 0 {
                                    span { class: "studio-selected-chip mono", "{selected_count} selected" }
                                    button {
                                        r#type: "button",
                                        class: "btn btn-danger btn-sm",
                                        disabled: op_running(),
                                        onclick: move |_| {
                                            let Some(table) = current_table_value(studio) else { return; };
                                            let rows = result_rows_of(&studio.read().studio_rows);
                                            let display_columns = current_display_columns(studio);
                                            let mut conditions: Vec<String> = Vec::new();
                                            let engine = studio.read().selected_engine();
                                            for index in selected_rows().iter() {
                                                if let Some(row) = rows.get(*index) {
                                                    if let Some(condition) = row_where_clause(&engine, &table, &row_map(row, &display_columns)) {
                                                        conditions.push(condition);
                                                    }
                                                }
                                            }
                                            if conditions.is_empty() {
                                                studio.write().studio_error = "No primary key values available for the selected rows.".to_string();
                                                return;
                                            }
                                            let table_name = text_at(&table, "table");
                                            let sql = format!(
                                                "DELETE FROM {} WHERE {};",
                                                quote_ident(&studio.read().selected_engine(), &table_name),
                                                conditions.join(" OR ")
                                            );
                                            run_mutation_simple(
                                                studio,
                                                current_branch(studio),
                                                studio_role(),
                                                sql,
                                                format!("Deleted {} row(s)", conditions.len()),
                                                table_name,
                                                rows_limit(),
                                                rows_loading,
                                                op_running,
                                                move |_| selected_rows.set(Vec::new()),
                                            );
                                        },
                                        {icon_markup("bin")}
                                        span { "Delete {selected_count} row(s)" }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "btn btn-secondary btn-sm",
                                        disabled: selected_export.is_empty(),
                                        onclick: move |_| {
                                            let columns = current_display_columns(studio);
                                            let rows = result_rows_of(&studio.read().studio_rows);
                                            let mut items = Vec::new();
                                            for index in selected_rows().iter() {
                                                if let Some(row) = rows.get(*index) {
                                                    let mut object = Map::new();
                                                    for (col_index, column) in columns.iter().enumerate() {
                                                        object.insert(column.clone(), row.get(col_index).cloned().unwrap_or(Value::Null));
                                                    }
                                                    items.push(Value::Object(object));
                                                }
                                            }
                                            let payload = serde_json::to_string_pretty(&Value::Array(items)).unwrap_or_default();
                                            if api::copy_to_clipboard(&payload) {
                                                studio.write().studio_toast = format!("Copied {} row(s) as JSON", selected_rows().len());
                                            }
                                        },
                                        {icon_markup("copy")}
                                        span { "Copy selected" }
                                    }
                                    button {
                                        r#type: "button",
                                        class: "btn btn-ghost btn-sm",
                                        onclick: move |_| selected_rows.set(Vec::new()),
                                        "Clear"
                                    }
                                }
                                div { class: "studio-menu-anchor",
                                    button {
                                        r#type: "button",
                                        class: "btn btn-secondary btn-sm",
                                        onclick: move |_| sort_menu.set(!sort_menu()),
                                        {icon_markup("swap-vertical")}
                                        span { "Sort" }
                                        if sort_col() >= 0 {
                                            if let Some(column) = display_columns.get(sort_col() as usize) {
                                                span { class: "mono studio-sort-active", {format!("({column} {})", if sort_asc() { "asc" } else { "desc" })} }
                                            }
                                        }
                                    }
                                    if sort_menu() {
                                        div { class: "studio-popover studio-sort-popover",
                                            div { class: "studio-popover-label", "Sort by column" }
                                            div { class: "studio-sort-list",
                                                for (index, column) in display_columns.iter().enumerate() {
                                                    {
                                                        let column_name = column.clone();
                                                        let selected = sort_col() == index as i32;
                                                        rsx! {
                                                            button {
                                                                r#type: "button",
                                                                class: if selected { "studio-menu-item studio-menu-item-active" } else { "studio-menu-item" },
                                                                onclick: move |_| {
                                                                    sort_col.set(index as i32);
                                                                    row_page.set(1);
                                                                    sort_menu.set(false);
                                                                },
                                                                span { class: "mono", "{column_name}" }
                                                                if selected {
                                                                    {icon_markup("tick")}
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            div { class: "studio-popover-divider" }
                                            button {
                                                r#type: "button",
                                                class: if sort_asc() { "studio-menu-item studio-menu-item-active" } else { "studio-menu-item" },
                                                onclick: move |_| {
                                                    sort_asc.set(true);
                                                    row_page.set(1);
                                                    sort_menu.set(false);
                                                },
                                                {icon_markup("arrow-up")}
                                                span { "Ascending" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: if !sort_asc() { "studio-menu-item studio-menu-item-active" } else { "studio-menu-item" },
                                                onclick: move |_| {
                                                    sort_asc.set(false);
                                                    row_page.set(1);
                                                    sort_menu.set(false);
                                                },
                                                {icon_markup("arrow-down")}
                                                span { "Descending" }
                                            }
                                            if sort_col() >= 0 {
                                                button {
                                                    r#type: "button",
                                                    class: "studio-menu-item",
                                                    onclick: move |_| {
                                                        sort_col.set(-1);
                                                        sort_asc.set(true);
                                                        row_page.set(1);
                                                        sort_menu.set(false);
                                                    },
                                                    {icon_markup("cross")}
                                                    span { "Clear sort" }
                                                }
                                            }
                                        }
                                    }
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary btn-sm",
                                    disabled: selected_table.is_empty(),
                                    onclick: move |_| {
                                        view_mode.set("definition".to_string());
                                        def_tab.set("policies".to_string());
                                    },
                                    {icon_markup("padlock")}
                                    span { "Add RLS policy" }
                                }
                                div { class: "studio-menu-anchor",
                                    button {
                                        r#type: "button",
                                        class: "btn btn-secondary btn-sm",
                                        onclick: move |_| role_menu.set(!role_menu()),
                                        span { class: "muted", "Role:" }
                                        span { class: "mono strong", "{studio_role()}" }
                                        {icon_markup("chevron-down")}
                                    }
                                    if role_menu() {
                                        div { class: "studio-popover studio-role-popover",
                                            div { class: "studio-popover-label", "Gateway role" }
                                            for (value, label) in role_options.clone() {
                                                {
                                                    let selected = studio_role() == value;
                                                    let click_value = value.clone();
                                                    rsx! {
                                                        button {
                                                            r#type: "button",
                                                            class: if selected { "studio-menu-item studio-menu-item-active" } else { "studio-menu-item" },
                                                            onclick: move |_| {
                                                                studio_role.set(click_value.clone());
                                                                role_menu.set(false);
                                                                let table = studio.read().selected_table.clone();
                                                                if !table.is_empty() {
                                                                    load_rows(
                                                                        studio,
                                                                        studio.read().selected_branch.clone(),
                                                                        click_value.clone(),
                                                                        table,
                                                                        rows_limit(),
                                                                        rows_loading,
                                                                    );
                                                                }
                                                            },
                                                            span { "{label}" }
                                                            if selected {
                                                                {icon_markup("tick")}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: "studio-menu-anchor",
                                    button {
                                        r#type: "button",
                                        class: "studio-icon-btn",
                                        title: "Table options & capabilities",
                                        disabled: selected_table.is_empty(),
                                        onclick: move |_| more_menu.set(!more_menu()),
                                        {icon_markup("menu-kebab")}
                                    }
                                    if more_menu() {
                                        div { class: "studio-popover studio-more-popover",
                                            div { class: "studio-popover-label", "Structure & data" }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    add_col_error.set(String::new());
                                                    add_col_open.set(true);
                                                },
                                                {icon_markup("layout-columns")}
                                                span { "Add column" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    import_error.set(String::new());
                                                    import_open.set(true);
                                                },
                                                {icon_markup("upload")}
                                                span { "Import data (CSV/JSON)" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                disabled: result_rows.is_empty(),
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    let table = studio.read().selected_table.clone();
                                                    let columns = current_display_columns(studio);
                                                    let rows = result_rows_of(&studio.read().studio_rows);
                                                    let payload = build_csv(&columns, &rows);
                                                    if api::download_text(&format!("{}.csv", canonical_name(&table)), &payload, "text/csv") {
                                                        studio.write().studio_toast = "Downloaded rows as CSV".to_string();
                                                    }
                                                },
                                                {icon_markup("download")}
                                                span { "Export data as CSV" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                disabled: result_rows.is_empty(),
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    let table = studio.read().selected_table.clone();
                                                    let columns = current_display_columns(studio);
                                                    let rows = result_rows_of(&studio.read().studio_rows);
                                                    let payload = build_json_rows(&columns, &rows);
                                                    if api::download_text(&format!("{}.json", canonical_name(&table)), &payload, "application/json") {
                                                        studio.write().studio_toast = "Downloaded rows as JSON".to_string();
                                                    }
                                                },
                                                {icon_markup("download")}
                                                span { "Export data as JSON" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                disabled: result_rows.is_empty(),
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    let columns = current_display_columns(studio);
                                                    let rows = result_rows_of(&studio.read().studio_rows);
                                                    let payload = build_json_rows(&columns, &rows);
                                                    if api::copy_to_clipboard(&payload) {
                                                        studio.write().studio_toast = "Copied rows as JSON".to_string();
                                                    }
                                                },
                                                {icon_markup("copy")}
                                                span { "Copy rows as JSON" }
                                            }
                                            div { class: "studio-popover-divider" }
                                            div { class: "studio-popover-label", "Maintenance & danger" }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    rename_name.set(studio.read().selected_table.clone());
                                                    rename_error.set(String::new());
                                                    rename_open.set(true);
                                                },
                                                {icon_markup("pencil")}
                                                span { "Rename table" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    duplicate_name.set(format!("{}_copy", studio.read().selected_table));
                                                    duplicate_include_data.set(true);
                                                    duplicate_error.set(String::new());
                                                    duplicate_open.set(true);
                                                },
                                                {icon_markup("copy")}
                                                span { "Duplicate table" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    confirm_kind.set("truncate".to_string());
                                                    confirm_text.set(format!("Empty table \"{}\"? All rows will be deleted.", studio.read().selected_table));
                                                    confirm_error.set(String::new());
                                                    confirm_open.set(true);
                                                },
                                                {icon_markup("circle-warning")}
                                                span { "Empty table (delete rows)" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item studio-menu-item-danger",
                                                onclick: move |_| {
                                                    more_menu.set(false);
                                                    confirm_kind.set("drop".to_string());
                                                    confirm_text.set(format!("Drop table \"{}\"? This cannot be undone.", studio.read().selected_table));
                                                    confirm_error.set(String::new());
                                                    confirm_open.set(true);
                                                },
                                                {icon_markup("bin")}
                                                span { "Drop table" }
                                            }
                                        }
                                    }
                                }
                                div { class: "studio-menu-anchor",
                                    button {
                                        r#type: "button",
                                        class: "btn btn-primary btn-sm",
                                        disabled: selected_table.is_empty() || op_running(),
                                        onclick: move |_| insert_menu.set(!insert_menu()),
                                        {icon_markup("plus")}
                                        span { "Insert" }
                                        {icon_markup("chevron-down")}
                                    }
                                    if insert_menu() {
                                        div { class: "studio-popover studio-insert-popover",
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    insert_menu.set(false);
                                                    insert_row_draft.set(BTreeMap::new());
                                                    insert_row_json.set(String::new());
                                                    insert_row_mode.set("form".to_string());
                                                    insert_error.set(String::new());
                                                    insert_row_open.set(true);
                                                },
                                                {icon_markup("plus")}
                                                span { "Insert row" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-menu-item",
                                                onclick: move |_| {
                                                    insert_menu.set(false);
                                                    add_col_error.set(String::new());
                                                    add_col_open.set(true);
                                                },
                                                {icon_markup("layout-columns")}
                                                span { "Insert column" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !state.studio_error.is_empty() && data_view {
                        div { class: "studio-inline-alert",
                            span { "{state.studio_error}" }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| studio.write().studio_error.clear(),
                                {icon_markup("cross")}
                            }
                        }
                    }

                    div { class: "studio-main-body",
                        if data_view && selected_table_value.is_some() {
                            div { class: "studio-data-view",
                                    if rows_loading() {
                                        div { class: "studio-loading-bar",
                                            span { class: "studio-spinner" }
                                            span { "Loading rows from branch {selected_branch}..." }
                                        }
                                    }
                                    if result_rows.is_empty() {
                                        div { class: "studio-grid-wrap",
                                            table { class: "studio-grid",
                                                thead {
                                                    tr {
                                                        th { class: "studio-grid-check" }
                                                        for column in table_columns_value.iter() {
                                                            {
                                                                let column_name = text_at(column, "name");
                                                                let data_type = text_at(column, "data_type");
                                                                rsx! {
                                                                    th {
                                                                        div { class: "studio-col-head",
                                                                            span { class: "studio-col-glyph", {icon_markup(column_glyph(&column_name, &data_type))} }
                                                                            span { class: "studio-col-name mono", "{column_name}" }
                                                                            span { class: "studio-col-type mono", "{data_type}" }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        th { class: "studio-add-col-th",
                                                            button {
                                                                r#type: "button",
                                                                class: "studio-col-add-btn",
                                                                title: "Add column",
                                                                onclick: move |_| {
                                                                    add_col_error.set(String::new());
                                                                    add_col_open.set(true);
                                                                },
                                                                {icon_markup("plus")}
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "studio-empty-rows",
                                            {icon_markup("table-definition")}
                                            span { "This table is empty" }
                                            button {
                                                r#type: "button",
                                                class: "btn btn-primary btn-sm",
                                                onclick: move |_| {
                                                    insert_row_draft.set(BTreeMap::new());
                                                    insert_row_json.set(String::new());
                                                    insert_row_mode.set("form".to_string());
                                                    insert_error.set(String::new());
                                                    insert_row_open.set(true);
                                                },
                                                {icon_markup("plus")}
                                                span { "Insert first row" }
                                            }
                                        }
                                    } else {
                                        div { class: "studio-grid-wrap studio-grid-wrap-advanced",
                                            table { class: "studio-grid studio-grid-advanced",
                                                thead {
                                                    tr {
                                                        th { class: "studio-grid-check" }
                                                        for (col_index, column) in display_columns.iter().enumerate() {
                                                            {
                                                                let column_name = column.clone();
                                                                let column_meta = table_columns_value
                                                                    .iter()
                                                                    .find(|item| text_at(item, "name") == column_name)
                                                                    .cloned()
                                                                    .unwrap_or(Value::Null);
                                                                let data_type = text_at(&column_meta, "data_type");
                                                                let is_pk = column_is_primary(&column_meta);
                                                                let menu_name = column_name.clone();
                                                                let is_open = col_menu() == menu_name;
                                                                let menu_limit = rows_limit();
                                                                let copy_col_name = column_name.clone();
                                                                let delete_col_name = column_name.clone();
                                                                let delete_col_meta = column_meta.clone();
                                                                rsx! {
                                                                    th {
                                                                        div { class: "studio-col-head",
                                                                            span { class: "studio-col-glyph", {icon_markup(if is_pk { "key" } else { column_glyph(&column_name, &data_type) })} }
                                                                            span { class: "studio-col-name mono", "{column_name}" }
                                                                            span { class: "studio-col-type mono", "{data_type}" }
                                                                            if is_pk {
                                                                                span { class: "studio-pk-badge", "PK" }
                                                                            }
                                                                            button {
                                                                                r#type: "button",
                                                                                class: "studio-col-menu-btn",
                                                                                title: "Column options",
                                                                                onclick: move |event| {
                                                                                    event.stop_propagation();
                                                                                    if col_menu() == menu_name {
                                                                                        col_menu.set(String::new());
                                                                                    } else {
                                                                                        col_menu.set(menu_name.clone());
                                                                                    }
                                                                                },
                                                                                {icon_markup("chevron-down")}
                                                                            }
                                                                        }
                                                                        if is_open {
                                                                            div { class: "studio-col-menu studio-floating-menu", onclick: move |event| event.stop_propagation(),
                                                                                button {
                                                                                    r#type: "button",
                                                                                    class: "studio-menu-item",
                                                                                    onclick: move |_| {
                                                                                        sort_col.set(col_index as i32);
                                                                                        sort_asc.set(true);
                                                                                        row_page.set(1);
                                                                                        col_menu.set(String::new());
                                                                                    },
                                                                                    {icon_markup("arrow-up")}
                                                                                    span { "Sort ascending" }
                                                                                }
                                                                                button {
                                                                                    r#type: "button",
                                                                                    class: "studio-menu-item",
                                                                                    onclick: move |_| {
                                                                                        sort_col.set(col_index as i32);
                                                                                        sort_asc.set(false);
                                                                                        row_page.set(1);
                                                                                        col_menu.set(String::new());
                                                                                    },
                                                                                    {icon_markup("arrow-down")}
                                                                                    span { "Sort descending" }
                                                                                }
                                                                                div { class: "studio-popover-divider" }
                                                                                button {
                                                                                    r#type: "button",
                                                                                    class: "studio-menu-item",
                                                                                    onclick: move |_| {
                                                                                        if api::copy_to_clipboard(&copy_col_name) {
                                                                                            studio.write().studio_toast = format!("Copied column name {copy_col_name}");
                                                                                        }
                                                                                        col_menu.set(String::new());
                                                                                    },
                                                                                    {icon_markup("copy")}
                                                                                    span { "Copy name" }
                                                                                }
                                                                                button {
                                                                                    r#type: "button",
                                                                                    class: "studio-menu-item",
                                                                                    onclick: move |_| {
                                                                                        col_menu.set(String::new());
                                                                                        let table = current_table_value(studio).unwrap_or(Value::Null);
                                                                                        edit_table_name.set(text_at(&table, "table"));
                                                                                        edit_columns.set(table_columns(&table).iter().map(|item| EditColumnDraft {
                                                                                            original_name: text_at(item, "name"),
                                                                                            name: text_at(item, "name"),
                                                                                            data_type: text_at(item, "data_type"),
                                                                                        }).collect());
                                                                                        edit_error.set(String::new());
                                                                                        edit_table_open.set(true);
                                                                                    },
                                                                                    {icon_markup("pencil")}
                                                                                    span { "Edit table" }
                                                                                }
                                                                                button {
                                                                                    r#type: "button",
                                                                                    class: "studio-menu-item studio-menu-item-danger",
                                                                                    disabled: table_columns_value.len() <= 1,
                                                                                    onclick: move |_| {
                                                                                        let table_name = studio.read().selected_table.clone();
                                                                                        let engine = studio.read().selected_engine();
                                                                                        let sql = format!(
                                                                                            "ALTER TABLE {} DROP COLUMN {};",
                                                                                            quote_ident(&engine, &table_name),
                                                                                            quote_ident(&engine, &delete_col_meta.get("name").and_then(Value::as_str).unwrap_or(""))
                                                                                        );
                                                                                        col_menu.set(String::new());
                                                                                        run_mutation_simple(
                                                                                            studio,
                                                                                            current_branch(studio),
                                                                                            studio_role(),
                                                                                            sql,
                                                                                            format!("Dropped column {delete_col_name}"),
                                                                                            table_name,
                                                                                            menu_limit,
                                                                                            rows_loading,
                                                                                            op_running,
                                                                                            move |_| editing_cell.set(None),
                                                                                        );
                                                                                    },
                                                                                    {icon_markup("bin")}
                                                                                    span { "Delete column" }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                        th { class: "studio-add-col-th",
                                                            button {
                                                                r#type: "button",
                                                                class: "studio-col-add-btn",
                                                                title: "Add column",
                                                                onclick: move |_| {
                                                                    add_col_error.set(String::new());
                                                                    add_col_open.set(true);
                                                                },
                                                                {icon_markup("plus")}
                                                            }
                                                        }
                                                    }
                                                }
                                                tbody {
                                                    tr { class: "studio-select-all-row",
                                                        td { class: "studio-grid-check",
                                                            BwCheck {
                                                                checked: all_page_selected,
                                                                label: "Select all visible rows".to_string(),
                                                                on_toggle: move |next| {
                                                                    let mut current = selected_rows();
                                                                    if next {
                                                                        for index in page_indices.iter() {
                                                                            if !current.contains(index) {
                                                                                current.push(*index);
                                                                            }
                                                                        }
                                                                    } else {
                                                                        for index in page_indices.iter() {
                                                                            current.retain(|item| item != index);
                                                                        }
                                                                    }
                                                                    selected_rows.set(current);
                                                                },
                                                            }
                                                        }
                                                        td { class: "studio-select-all-label mono muted", colspan: "{display_columns.len() * 2 + 1}", "Select page · {filtered_count} filtered row(s)" }
                                                    }
                                                    for (_, row) in visible_rows.iter().enumerate() {
                                                        {
                                                            let original_index = row.0;
                                                            let is_selected = selected_rows().contains(&original_index);
                                                            let row_class = if is_selected {
                                                                "studio-grid-row studio-grid-row-selected"
                                                            } else {
                                                                "studio-grid-row"
                                                            };
                                                            rsx! {
                                                                tr {
                                                                    class: "{row_class}",
                                                                    td { class: "studio-grid-check",
                                                                        BwCheck {
                                                                            checked: is_selected,
                                                                            label: format!("Select row {}", original_index + 1),
                                                                            on_toggle: move |next| {
                                                                                let mut current = selected_rows.write();
                                                                                if next {
                                                                                    if !current.contains(&original_index) {
                                                                                        current.push(original_index);
                                                                                    }
                                                                                } else {
                                                                                    current.retain(|item| *item != original_index);
                                                                                }
                                                                            },
                                                                        }
                                                                    }
                                                                    for (cell_index, cell) in row.1.iter().enumerate() {
                                                                        {
                                                                            let col_name = display_columns.get(cell_index).cloned().unwrap_or_default();
                                                                            let is_null = cell.is_null();
                                                                            let shown = if is_null { "NULL".to_string() } else { value_text(cell) };
                                                                            let col_meta = table_columns_value
                                                                                .iter()
                                                                                .find(|item| text_at(item, "name") == col_name)
                                                                                .cloned()
                                                                                .unwrap_or(Value::Null);
                                                                            let _data_type = text_at(&col_meta, "data_type");
                                                                            let cell_value = if is_null { String::new() } else { shown.clone() };
                                                                            let is_editing = editing_cell()
                                                                                .as_ref()
                                                                                .map(|item| item.0 == original_index)
                                                                                .unwrap_or(false)
                                                                                && editing_cell()
                                                                                    .as_ref()
                                                                                    .map(|item| item.1 == col_name)
                                                                                    .unwrap_or(false);
                                                                            let edit_value = editing_cell()
                                                                                .as_ref()
                                                                                .filter(|item| item.0 == original_index && item.1 == col_name)
                                                                                .map(|item| item.2.clone())
                                                                                .unwrap_or_else(|| cell_value.clone());
                                                                            let cell_role = studio_role();
                                                                            let keydown_cell_role = cell_role.clone();
                                                                            let edit_col_name = col_name.clone();
                                                                            let edit_start_value = cell_value.clone();
                                                                            let cell_menu_col = col_name.clone();
                                                                            let cell_menu_value = cell_value.clone();
                                                                            let cell_class = if is_null { "studio-grid-cell studio-cell-null" } else { "studio-grid-cell" };
                                                                            rsx! {
                                                                                td {
                                                                                    class: "{cell_class}",
                                                                                    onclick: move |_| {
                                                                                        cell_menu.set(None);
                                                                                        editing_cell.set(Some((original_index, edit_col_name.clone(), edit_start_value.clone())));
                                                                                    },
                                                                                    oncontextmenu: move |event| {
                                                                                        event.prevent_default();
                                                                                        let coords = event.client_coordinates();
                                                                                        cell_menu.set(Some((original_index, cell_menu_col.clone(), cell_menu_value.clone(), coords.x, coords.y)));
                                                                                    },
                                                                                    if is_editing {
                                                                                        div { class: "studio-cell-editor",
                                                                                            input {
                                                                                                class: "studio-cell-input mono",
                                                                                                value: "{edit_value}",
                                                                                                onmousedown: move |event| event.stop_propagation(),
                                                                                                oninput: move |event| {
                                                                                                    editing_cell.set(Some((original_index, col_name.clone(), event.value())));
                                                                                                },
                                                                                                onkeydown: move |event| {
                                                                                                    match event.key() {
                                                                                                        Key::Enter => {
                                                                                                            event.prevent_default();
                                                                                                            if let Some((edit_row, edit_col, edit_val)) = editing_cell() {
                                                                                                                save_cell_value(
                                                                                                                    studio,
                                                                                                                    current_branch(studio),
                                                                                                                    keydown_cell_role.clone(),
                                                                                                                    current_table_value(studio).unwrap_or(Value::Null),
                                                                                                                    current_display_columns(studio),
                                                                                                                    edit_row,
                                                                                                                    edit_col,
                                                                                                                    edit_val,
                                                                                                                    rows_loading,
                                                                                                                    op_running,
                                                                                                                    editing_cell,
                                                                                                                );
                                                                                                            }
                                                                                                        }
                                                                                                        Key::Escape => {
                                                                                                            event.prevent_default();
                                                                                                            editing_cell.set(None);
                                                                                                        }
                                                                                                        _ => {}
                                                                                                    }
                                                                                                },
                                                                                            }
                                                                                            div { class: "studio-cell-editor-actions",
                                                                                                button {
                                                                                                    r#type: "button",
                                                                                                    class: "studio-cell-save-btn",
                                                                                                    title: "Save cell (Enter)",
                                                                                                    onclick: move |event| {
                                                                                                        event.stop_propagation();
                                                                                                        if let Some((edit_row, edit_col, edit_val)) = editing_cell() {
                                                                                                            save_cell_value(
                                                                                                                studio,
                                                                                                                current_branch(studio),
                                                                                                                cell_role.clone(),
                                                                                                                current_table_value(studio).unwrap_or(Value::Null),
                                                                                                                current_display_columns(studio),
                                                                                                                edit_row,
                                                                                                                edit_col,
                                                                                                                edit_val,
                                                                                                                rows_loading,
                                                                                                                op_running,
                                                                                                                editing_cell,
                                                                                                            );
                                                                                                        }
                                                                                                    },
                                                                                                    {icon_markup("tick")}
                                                                                                }
                                                                                                button {
                                                                                                    r#type: "button",
                                                                                                    class: "studio-cell-save-btn",
                                                                                                    title: "Cancel (Esc)",
                                                                                                    onclick: move |event| {
                                                                                                        event.stop_propagation();
                                                                                                        editing_cell.set(None);
                                                                                                    },
                                                                                                    {icon_markup("cross")}
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    } else {
                                                                                        span { class: "studio-cell-text", "{shown}" }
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
                                    div { class: "studio-grid-footer",
                                        span { class: "mono muted", "{footer_text}" }
                                        div { class: "studio-grid-pager",
                                            button {
                                                r#type: "button",
                                                class: "btn btn-secondary btn-sm",
                                                disabled: current_page <= 1,
                                                onclick: move |_| row_page.set(row_page().saturating_sub(1).max(1)),
                                                {icon_markup("chevron-left")}
                                                span { "Prev" }
                                            }
                                            span { class: "mono", "Page {current_page} of {total_pages}" }
                                            button {
                                                r#type: "button",
                                                class: "btn btn-secondary btn-sm",
                                                disabled: current_page >= total_pages,
                                                onclick: move |_| row_page.set((row_page() + 1).min(total_pages)),
                                                span { "Next" }
                                                {icon_markup("chevron-right")}
                                            }
                                        }
                                    }
                                }
                        } else if def_view {
                            if selected_table_value.is_none() {
                                div { class: "studio-empty-main",
                                    div { class: "studio-empty-main-icon", {icon_markup("table-definition")} }
                                    h3 { "No table definition" }
                                    p { "Select a table to view its gateway schema definition." }
                                }
                            } else {
                                div { class: "studio-def-view",
                                    div { class: "studio-def-head",
                                        div {
                                            h2 { class: "mono", "{table_heading}" }
                                            p { class: "muted", "Live catalog metadata from the safe gateway schema endpoint for branch {selected_branch}." }
                                        }
                                        div { class: "studio-def-head-actions",
                                            div { class: "studio-mode-toggle",
                                                button {
                                                    r#type: "button",
                                                    class: if def_tab() == "columns" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                                    onclick: move |_| def_tab.set("columns".to_string()),
                                                    "Columns"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: if def_tab() == "indexes" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                                    onclick: move |_| def_tab.set("indexes".to_string()),
                                                    "Indexes ({table_indexes.len()})"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: if def_tab() == "relations" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                                    onclick: move |_| def_tab.set("relations".to_string()),
                                                    "Relations ({table_relations.len()})"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: if def_tab() == "policies" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                                    onclick: move |_| def_tab.set("policies".to_string()),
                                                    "Policies"
                                                }
                                                button {
                                                    r#type: "button",
                                                    class: if def_tab() == "ddl" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                                    onclick: move |_| def_tab.set("ddl".to_string()),
                                                    "DDL"
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "btn btn-secondary btn-sm",
                                                onclick: move |_| {
                                                    if api::copy_to_clipboard(&ddl) {
                                                        studio.write().studio_toast = "DDL copied to clipboard".to_string();
                                                    }
                                                },
                                                {icon_markup("copy")}
                                                span { "Copy DDL" }
                                            }
                                        }
                                    }
                                    if def_tab() == "columns" {
                                        div { class: "studio-def-card",
                                            table { class: "studio-grid studio-def-table",
                                                thead {
                                                    tr {
                                                        th { "#" }
                                                        th { "Column name" }
                                                        th { "Data type" }
                                                        th { "Key" }
                                                        th { "Null" }
                                                        th { "Default" }
                                                        th { "Access policy" }
                                                    }
                                                }
                                                tbody {
                                                    for (index, column) in table_columns_value.iter().enumerate() {
                                                        {
                                                            let policy = text_at(column, "policy");
                                                            let name = text_at(column, "name");
                                                            let data_type = text_at(column, "data_type");
                                                            let is_pk = column_is_primary(column);
                                                            let unique = column.get("unique").and_then(Value::as_bool).unwrap_or(false);
                                                            let not_null = column.get("not_null").and_then(Value::as_bool).unwrap_or(false);
                                                            let default_value = column.get("default_value").and_then(Value::as_str).unwrap_or("—").to_string();
                                                            rsx! {
                                                                tr {
                                                                    td { class: "mono muted", "{index + 1}" }
                                                                    td { class: "mono strong", {icon_markup(if is_pk { "key" } else { "layout-columns" })}, " {name}" }
                                                                    td { class: "mono studio-def-type", "{data_type}" }
                                                                    td { if is_pk { span { class: "studio-pk-badge", "PK" } } else if unique { span { class: "studio-pk-badge", "UQ" } } else { span { class: "muted", "—" } } }
                                                                    td { class: "mono muted", if not_null { "NOT NULL" } else { "NULL" } }
                                                                    td { class: "mono muted", "{default_value}" }
                                                                    td { {badge(&policy, policy_tone(&policy))} }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else if def_tab() == "indexes" {
                                        if table_indexes.is_empty() {
                                            div { class: "studio-def-card studio-empty-card",
                                                {icon_markup("layout-columns")}
                                                div { class: "strong", "No indexes on this table" }
                                                div { class: "muted", "SQLite has not reported any secondary or unique indexes for this table." }
                                            }
                                        } else {
                                            div { class: "studio-policy-grid",
                                                for index in table_indexes.iter() {
                                                    {
                                                        let index_name = text_at(index, "name");
                                                        let origin = text_at(index, "origin");
                                                        let unique = index.get("unique").and_then(Value::as_bool).unwrap_or(false);
                                                        let columns = index.get("columns").and_then(Value::as_array).cloned().unwrap_or_default();
                                                        rsx! {
                                                            div { class: "studio-def-card studio-policy-card",
                                                                div { class: "studio-policy-head",
                                                                    span { class: "mono strong", "{index_name}" }
                                                                    {badge(if unique { "UNIQUE" } else { "INDEX" }, if unique { "green" } else { "slate" })}
                                                                }
                                                                div { class: "studio-policy-columns",
                                                                    for column in columns.iter() {
                                                                        span { class: "studio-policy-column mono", {value_text(column)} }
                                                                    }
                                                                }
                                                                span { class: "mono muted", "origin: {origin}" }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else if def_tab() == "relations" {
                                        if table_relations.is_empty() {
                                            div { class: "studio-def-card studio-empty-card",
                                                {icon_markup("link")}
                                                div { class: "strong", "No foreign keys on this table" }
                                                div { class: "muted", "Relationships come from SQLite foreign_key_list metadata." }
                                            }
                                        } else {
                                            div { class: "studio-policy-grid",
                                                for relation in table_relations.iter() {
                                                    {
                                                        let from_column = text_at(relation, "from_column");
                                                        let to_table = text_at(relation, "to_table");
                                                        let to_column = text_at(relation, "to_column");
                                                        rsx! {
                                                            div { class: "studio-def-card studio-policy-card",
                                                                div { class: "studio-policy-head",
                                                                    {badge("FOREIGN KEY", "teal")}
                                                                    span { class: "mono muted", "{from_column} → {to_table}.{to_column}" }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else if def_tab() == "policies" {
                                        div { class: "studio-def-card studio-policy-summary",
                                            div { class: "studio-policy-head",
                                                span { class: "strong", "Gateway column policies" }
                                                span { class: "mono muted", "role: {studio_role()}" }
                                            }
                                            div { class: "muted", "Column policies are live from the safe gateway schema response. Use the SQL Scratchpad role selector to test masked or full-access reads." }
                                        }
                                        div { class: "studio-policy-grid",
                                            for (policy, columns) in policy_groups.iter() {
                                                {
                                                    let tone = policy_tone(policy);
                                                    rsx! {
                                                        div { class: "studio-def-card studio-policy-card",
                                                            div { class: "studio-policy-head",
                                                                {badge(policy, tone)}
                                                                span { class: "mono muted", "{columns.len()} column(s)" }
                                                            }
                                                            div { class: "studio-policy-columns",
                                                                for column in columns.iter() {
                                                                    span { class: "studio-policy-column mono", "{column}" }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } else {
                                        div { class: "studio-def-card studio-ddl-card",
                                            pre { class: "sql-plan-box", "{ddl}" }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "studio-sql-view",
                                div { class: "studio-sql-toolbar",
                                    div { class: "studio-sql-toolbar-left",
                                        span { class: "studio-engine-badge mono", "{selected_engine}" }
                                        span { class: "mono muted", "{table_heading}" }
                                        button {
                                            r#type: "button",
                                            class: "chip",
                                            onclick: move |_| {
                                                let table = studio.read().selected_table.clone();
                                                let engine = studio.read().selected_engine();
                                            sql_input.set(format!("SELECT * FROM {} LIMIT 50;", quote_ident(&engine, &table)));
                                            },
                                            "SELECT *"
                                        }
                                        button {
                                            r#type: "button",
                                            class: "chip",
                                            onclick: move |_| {
                                                let table = studio.read().selected_table.clone();
                                                let engine = studio.read().selected_engine();
                                            sql_input.set(format!("SELECT COUNT(*) AS total_rows FROM {};", quote_ident(&engine, &table)));
                                            },
                                            "COUNT"
                                        }
                                        button {
                                            r#type: "button",
                                            class: "chip",
                                            disabled: ddl.is_empty(),
                                            onclick: move |_| sql_input.set(ddl.clone()),
                                            "Reset to DDL"
                                        }
                                    }
                                    div { class: "studio-sql-toolbar-right",
                                        button {
                                            r#type: "button",
                                            class: "btn btn-secondary btn-sm",
                                            disabled: sql_input().trim().is_empty() || sql_running(),
                                            onclick: move |_| {
                                                let branch = studio.read().selected_branch.clone();
                                                let branch = if branch.is_empty() { "main".to_string() } else { branch };
                                                let sql = sql_input().trim().to_string();
                                                let role = studio_role();
                                                studio.write().studio_error.clear();
                                                sql_running.set(true);
                                                spawn(async move {
                                                    match gateway_execute(studio, branch, role, sql).await {
                                                        Ok(data) => {
                                                            let mut state = studio.write();
                                                            state.studio_rows = data;
                                                            state.studio_error.clear();
                                                        }
                                                        Err(error) => {
                                                            let mut state = studio.write();
                                                            state.studio_rows = Value::Null;
                                                            state.studio_error = error;
                                                        }
                                                    }
                                                    sql_running.set(false);
                                                });
                                            },
                                            {icon_markup(if sql_running() { "rotate-clockwise" } else { "media-play" })}
                                            span { if sql_running() { "Running..." } else { "Run SQL" } }
                                        }
                                    }
                                }
                                div { class: "studio-sql-editor-wrap studio-sql-editor-wrap-light",
                                    textarea {
                                        class: "sql-editor sql-editor-input sql-editor-input-light studio-sql-editor",
                                        spellcheck: "false",
                                        value: "{sql_input}",
                                        placeholder: "Write branch-scoped SQL and run it through /v1/gateway/query...",
                                        oninput: move |event| sql_input.set(event.value()),
                                    }
                                }
                                if !state.studio_error.is_empty() {
                                    div { class: "studio-inline-alert",
                                        span { "{state.studio_error}" }
                                    }
                                }
                                if result.get("rows").is_none() {
                                    div { class: "studio-sql-empty", "Run a statement to see results from the gateway." }
                                } else if result_columns.is_empty() {
                                    div { class: "studio-sql-empty", "Statement executed successfully. Rows affected: {result.get(\"rows_affected\").and_then(Value::as_u64).unwrap_or(0)}" }
                                } else {
                                    div { class: "studio-sql-results-head",
                                        div { class: "mono muted", "{result_rows.len()} row(s) · branch {selected_branch}" }
                                        if !outcome.is_empty() {
                                            {badge(&outcome, tone_for_status(&outcome))}
                                        }
                                        if latency_us > 0 {
                                            span { class: "mono muted", "{(latency_us + 999) / 1000} ms" }
                                        }
                                    }
                                    div { class: "studio-grid-wrap",
                                        table { class: "studio-grid studio-sql-result-table",
                                            thead {
                                                tr {
                                                    th { "#" }
                                                    for column in result_columns.iter() {
                                                        th { class: "mono", "{column}" }
                                                    }
                                                }
                                            }
                                            tbody {
                                                for (row_index, row) in result_rows.iter().enumerate() {
                                                    tr {
                                                        td { class: "mono muted", "{row_index + 1}" }
                                                        for cell in row.iter() {
                                                            {
                                                                let shown = if cell.is_null() { "NULL".to_string() } else { value_text(cell) };
                                                                rsx! {
                                                                    td { class: "mono", "{shown}" }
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
            }

            if sidebar_menu_open_condition(sidebar_sort_open(), export_submenu(), table_menu(), more_menu(), role_menu(), sort_menu(), insert_menu(), cell_menu()) {
                div { class: "studio-menu-scrim",
                    onclick: move |_| {
                        close_menus();
                        table_menu.set(None);
                        cell_menu.set(None);
                    }
                }
            }

            if let Some((_, menu_x, menu_y)) = table_menu() {
                div { class: "studio-floating-menu studio-sidebar-table-menu", style: "left: {menu_x}px; top: {menu_y}px;",
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            if api::copy_to_clipboard(&current_menu_table_name(table_menu)) {
                                studio.write().studio_toast = "Table name copied to clipboard".to_string();
                            }
                            table_menu.set(None);
                        },
                        {icon_markup("copy")}
                        span { "Copy name" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            let engine = studio.read().selected_engine();
                            let ddl_text = studio.read().schema.iter().find(|item| text_at(item, "table") == current_menu_table_name(table_menu))
                                .map(|item| build_ddl(&engine, &current_menu_table_name(table_menu), &table_columns(item)))
                                .unwrap_or_default();
                            if api::copy_to_clipboard(&ddl_text) {
                                studio.write().studio_toast = "Table schema copied to clipboard".to_string();
                            }
                            table_menu.set(None);
                        },
                        {icon_markup("code")}
                        span { "Copy table schema" }
                    }
                    div { class: "studio-popover-divider" }
                    button {
                        r#type: "button",
                        class: "studio-menu-item studio-menu-item-active",
                        onclick: move |_| {
                            let menu_name = current_menu_table_name(table_menu);
                            select_studio_table(
                                studio,
                                menu_name.clone(),
                                current_branch(studio),
                                studio_role(),
                                rows_limit(),
                                open_tabs,
                                row_filter,
                                row_page,
                                sort_col,
                                sort_asc,
                                selected_rows,
                                view_mode,
                                editing_cell,
                                col_menu,
                                table_menu,
                                rows_loading,
                            );
                            if let Some(table) = studio.read().schema.iter().find(|item| text_at(item, "table") == menu_name) {
                                edit_table_name.set(menu_name.clone());
                                edit_columns.set(table_columns(table).iter().map(|item| EditColumnDraft {
                                    original_name: text_at(item, "name"),
                                    name: text_at(item, "name"),
                                    data_type: text_at(item, "data_type"),
                                }).collect());
                            }
                            edit_error.set(String::new());
                            edit_table_open.set(true);
                            table_menu.set(None);
                        },
                        {icon_markup("pencil")}
                        span { "Edit table" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            let menu_name = current_menu_table_name(table_menu);
                            select_studio_table(
                                studio,
                                menu_name.clone(),
                                current_branch(studio),
                                studio_role(),
                                rows_limit(),
                                open_tabs,
                                row_filter,
                                row_page,
                                sort_col,
                                sort_asc,
                                selected_rows,
                                view_mode,
                                editing_cell,
                                col_menu,
                                table_menu,
                                rows_loading,
                            );
                            duplicate_name.set(format!("{}_copy", menu_name));
                            duplicate_include_data.set(true);
                            duplicate_error.set(String::new());
                            duplicate_open.set(true);
                            table_menu.set(None);
                        },
                        {icon_markup("copy")}
                        span { "Duplicate table" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            studio.write().selected_table = current_menu_table_name(table_menu).clone();
                            view_mode.set("definition".to_string());
                            def_tab.set("policies".to_string());
                            table_menu.set(None);
                            let branch = if studio.read().selected_branch.is_empty() { "main".to_string() } else { studio.read().selected_branch.clone() };
                            load_rows(studio, branch, studio_role(), current_menu_table_name(table_menu).clone(), rows_limit(), rows_loading);
                        },
                        {icon_markup("padlock")}
                        span { "View policies" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item studio-menu-item-between",
                        onclick: move |_| export_submenu.set(!export_submenu()),
                        div { class: "studio-menu-item-main",
                            {icon_markup("download")}
                            span { "Export data" }
                        }
                        {icon_markup("chevron-right")}
                    }
                    if export_submenu() {
                        div { class: "studio-export-submenu",
                            button {
                                r#type: "button",
                                class: "studio-menu-item",
                                onclick: move |_| {
                                    export_table_data(studio, current_branch(studio), studio_role(), current_menu_table_name(table_menu), "csv".to_string());
                                    table_menu.set(None);
                                    export_submenu.set(false);
                                },
                                {icon_markup("download")}
                                span { "Export as CSV" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-menu-item",
                                onclick: move |_| {
                                    export_table_data(studio, current_branch(studio), studio_role(), current_menu_table_name(table_menu), "json".to_string());
                                    table_menu.set(None);
                                    export_submenu.set(false);
                                },
                                {icon_markup("download")}
                                span { "Export as JSON" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-menu-item",
                                onclick: move |_| {
                                    export_table_data(studio, current_branch(studio), studio_role(), current_menu_table_name(table_menu), "sql".to_string());
                                    table_menu.set(None);
                                    export_submenu.set(false);
                                },
                                {icon_markup("file-code")}
                                span { "Export as SQL" }
                            }
                        }
                    }
                    div { class: "studio-popover-divider" }
                    button {
                        r#type: "button",
                        class: "studio-menu-item studio-menu-item-danger",
                        onclick: move |_| {
                            select_studio_table(
                                studio,
                                current_menu_table_name(table_menu).clone(),
                                current_branch(studio),
                                studio_role(),
                                rows_limit(),
                                open_tabs,
                                row_filter,
                                row_page,
                                sort_col,
                                sort_asc,
                                selected_rows,
                                view_mode,
                                editing_cell,
                                col_menu,
                                table_menu,
                                rows_loading,
                            );
                            confirm_kind.set("drop".to_string());
                            confirm_text.set(format!("Drop table \"{}\"? This cannot be undone.", current_menu_table_name(table_menu)));
                            confirm_error.set(String::new());
                            confirm_open.set(true);
                            table_menu.set(None);
                        },
                        {icon_markup("bin")}
                        span { "Delete table" }
                    }
                }
            }

            if let Some((_menu_row, _menu_col, _menu_val, menu_x, menu_y)) = cell_menu() {
                div { class: "studio-floating-menu studio-cell-menu", style: "left: {menu_x}px; top: {menu_y}px;",
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            if let Some((_, _, value, _, _)) = cell_menu() {
                                if api::copy_to_clipboard(&value) {
                                    studio.write().studio_toast = "Cell value copied".to_string();
                                }
                            }
                            cell_menu.set(None);
                        },
                        {icon_markup("copy")}
                        span { "Copy cell value" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            if let Some((menu_row, menu_col, _, _, _)) = cell_menu() {
                                let columns = current_display_columns(studio);
                                let value = studio.read().studio_rows.get("rows")
                                    .and_then(Value::as_array)
                                    .and_then(|rows| rows.get(menu_row))
                                    .and_then(Value::as_array)
                                    .and_then(|row| row.get(columns.iter().position(|name| name == &menu_col).unwrap_or(0)))
                                    .map(value_text)
                                    .unwrap_or_default();
                                editing_cell.set(Some((menu_row, menu_col, value)));
                            }
                            cell_menu.set(None);
                        },
                        {icon_markup("pencil")}
                        span { "Edit cell" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item",
                        onclick: move |_| {
                            if let Some((menu_row, menu_col, _, _, _)) = cell_menu() {
                                if let Some(table) = current_table_value(studio) {
                                    save_cell_value(
                                        studio,
                                        current_branch(studio),
                                        studio_role(),
                                        table,
                                        current_display_columns(studio),
                                        menu_row,
                                        menu_col,
                                        "NULL".to_string(),
                                        rows_loading,
                                        op_running,
                                        editing_cell,
                                    );
                                }
                            }
                            cell_menu.set(None);
                        },
                        {icon_markup("cross")}
                        span { "Set to NULL" }
                    }
                    button {
                        r#type: "button",
                        class: "studio-menu-item studio-menu-item-danger",
                        onclick: move |_| {
                            if let Some((menu_row, _, _, _, _)) = cell_menu() {
                                if let Some(table) = current_table_value(studio) {
                                    delete_row_by_index(
                                        studio,
                                        current_branch(studio),
                                        studio_role(),
                                        table,
                                        current_display_columns(studio),
                                        menu_row,
                                        rows_loading,
                                        op_running,
                                        rows_limit(),
                                    );
                                }
                            }
                            cell_menu.set(None);
                        },
                        {icon_markup("bin")}
                        span { "Delete row" }
                    }
                }
            }

            if drawer_open() {
                div { class: "studio-drawer-backdrop studio-drawer-backdrop-floating",
                    div { class: "studio-drawer studio-drawer-wide studio-drawer-floating",
                        div { class: "studio-drawer-head",
                            div {
                                span { class: "studio-drawer-title", "Create a new table under " }
                                span { class: "mono studio-schema-pill", "public" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| drawer_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "studio-drawer-body",
                            if !create_error().is_empty() {
                                div { class: "alert alert-error", "{create_error()}" }
                            }
                            div { class: "field",
                                label { "Table name" }
                                input {
                                    class: "input mono",
                                    r#type: "text",
                                    placeholder: "e.g. customers, user_events",
                                    value: "{new_table_name}",
                                    oninput: move |event| new_table_name.set(event.value()),
                                }
                            }
                            div { class: "field",
                                label { "Description (optional comment)" }
                                input {
                                    class: "input",
                                    r#type: "text",
                                    placeholder: "Describe the purpose of this table...",
                                    value: "{new_table_desc}",
                                    oninput: move |event| new_table_desc.set(event.value()),
                                }
                            }
                            div { class: "studio-draft-head",
                                div {
                                    div { class: "strong", "Columns" }
                                    div { class: "muted", "Define columns, keys, defaults and constraints." }
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary btn-sm",
                                    onclick: move |_| {
                                        new_columns.write().push(ColumnDraft {
                                            name: String::new(),
                                            data_type: "Text".to_string(),
                                            primary_key: false,
                                            not_null: false,
                                            unique: false,
                                            default_value: String::new(),
                                        });
                                    },
                                    {icon_markup("plus")}
                                    span { "Add column" }
                                }
                            }
                            for (index, column) in new_columns().iter().enumerate() {
                                {
                                    let type_value = column.data_type.clone();
                                    let pk_checked = column.primary_key;
                                    let nn_checked = column.not_null;
                                    let unique_checked = column.unique;
                                    rsx! {
                                        div { class: "studio-draft-column studio-draft-column-advanced",
                                            input {
                                                class: "input input-sm mono",
                                                r#type: "text",
                                                placeholder: "Column name",
                                                value: "{column.name}",
                                                oninput: move |event| {
                                                    if let Some(item) = new_columns.write().get_mut(index) {
                                                        item.name = event.value();
                                                    }
                                                },
                                            }
                                            StyledSelect {
                                                label: "Type".to_string(),
                                                value: type_value,
                                                options: type_options.clone(),
                                                on_change: move |value: String| {
                                                    if let Some(item) = new_columns.write().get_mut(index) {
                                                        item.data_type = value;
                                                    }
                                                },
                                                searchable: false,
                                                leading_icon: "layout-columns".to_string(),
                                                compact: true,
                                            }
                                            input {
                                                class: "input input-sm mono",
                                                r#type: "text",
                                                placeholder: "Default",
                                                value: "{column.default_value}",
                                                oninput: move |event| {
                                                    if let Some(item) = new_columns.write().get_mut(index) {
                                                        item.default_value = event.value();
                                                    }
                                                },
                                            }
                                            div { class: "studio-draft-flags",
                                                BwCheck {
                                                    checked: pk_checked,
                                                    label: "Primary key".to_string(),
                                                    on_toggle: move |next| {
                                                        if let Some(item) = new_columns.write().get_mut(index) {
                                                            item.primary_key = next;
                                                        }
                                                    },
                                                }
                                                span { class: "muted", "PK" }
                                                BwCheck {
                                                    checked: nn_checked,
                                                    label: "Not null".to_string(),
                                                    on_toggle: move |next| {
                                                        if let Some(item) = new_columns.write().get_mut(index) {
                                                            item.not_null = next;
                                                        }
                                                    },
                                                }
                                                span { class: "muted", "NN" }
                                                BwCheck {
                                                    checked: unique_checked,
                                                    label: "Unique".to_string(),
                                                    on_toggle: move |next| {
                                                        if let Some(item) = new_columns.write().get_mut(index) {
                                                            item.unique = next;
                                                        }
                                                    },
                                                }
                                                span { class: "muted", "UQ" }
                                            }
                                            button {
                                                r#type: "button",
                                                class: "studio-icon-btn",
                                                title: "Remove column",
                                                disabled: new_columns().len() <= 1,
                                                onclick: move |_| {
                                                    new_columns.write().remove(index);
                                                },
                                                {icon_markup("bin")}
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "studio-sql-preview",
                                div { class: "studio-sql-preview-label mono", "Generated SQL preview" }
                                pre { class: "studio-sql-preview-box mono", "{draft_preview}" }
                            }
                            div { class: "studio-drawer-actions",
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary",
                                    onclick: move |_| drawer_open.set(false),
                                    "Cancel"
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-primary",
                                    disabled: creating() || new_table_name().trim().is_empty(),
                                    onclick: move |_| {
                                        let table_name = new_table_name().trim().to_string();
                                        if table_name.is_empty() {
                                            create_error.set("Table name is required.".to_string());
                                            return;
                                        }
                                        let columns = new_columns();
                                        if !columns.iter().any(|item| !item.name.trim().is_empty()) {
                                            create_error.set("Add at least one column.".to_string());
                                            return;
                                        }
                                        let description = new_table_desc();
                                        let engine = studio.read().selected_engine();
                                        let sql = draft_sql(&engine, &table_name, &description, &columns);
                                        let branch = if studio.read().selected_branch.is_empty() { "main".to_string() } else { studio.read().selected_branch.clone() };
                                        let role = studio_role();
                                        let limit = rows_limit();
                                        creating.set(true);
                                        create_error.set(String::new());
                                        spawn(async move {
                                            match gateway_execute(studio, branch.clone(), role, sql).await {
                                                Ok(_) => {
                                                    creating.set(false);
                                                    drawer_open.set(false);
                                                    new_table_name.set(String::new());
                                                    new_table_desc.set(String::new());
                                                    {
                                                        let mut state = studio.write();
                                                        state.selected_table = table_name.clone();
                                                        state.studio_toast = format!("Created table {table_name}");
                                                    }
                                                    {
                                                        let mut tabs = open_tabs.write();
                                                        if !tabs.iter().any(|item| item == &table_name) {
                                                            tabs.push(table_name.clone());
                                                        }
                                                    }
                                                    row_filter.set(String::new());
                                                    row_page.set(1);
                                                    selected_rows.set(Vec::new());
                                                    view_mode.set("data".to_string());
                                                    spawn_load_schema(studio, branch.clone());
                                                    load_rows(studio, branch, studio_role(), table_name, limit, rows_loading);
                                                }
                                                Err(error) => create_error.set(error),
                                            }
                                        });
                                    },
                                    {icon_markup(if creating() { "rotate-clockwise" } else { "plus" })}
                                    span { if creating() { "Creating..." } else { "Create table" } }
                                }
                            }
                        }
                    }
                }
            }

            if insert_row_open() {
                div { class: "studio-drawer-backdrop studio-drawer-backdrop-floating",
                    div { class: "studio-drawer studio-drawer-wide studio-drawer-floating",
                        div { class: "studio-drawer-head",
                            div {
                                span { class: "studio-drawer-title", "Insert new row into " }
                                span { class: "mono studio-schema-pill", "{selected_table}" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| insert_row_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "studio-drawer-body",
                            if !insert_error().is_empty() {
                                div { class: "alert alert-error", "{insert_error()}" }
                            }
                            div { class: "studio-mode-toggle",
                                button {
                                    r#type: "button",
                                    class: if insert_row_mode() == "form" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                    onclick: move |_| insert_row_mode.set("form".to_string()),
                                    "Form"
                                }
                                button {
                                    r#type: "button",
                                    class: if insert_row_mode() == "json" { "studio-mode-btn studio-mode-btn-active" } else { "studio-mode-btn" },
                                    onclick: move |_| insert_row_mode.set("json".to_string()),
                                    "JSON"
                                }
                            }
                            if insert_row_mode() == "json" {
                                div { class: "field",
                                    label { "Row JSON object" }
                                    textarea {
                                        class: "input mono studio-json-input",
                                        rows: "10",
                                        placeholder: "{{\"name\": \"example\"}}",
                                        value: "{insert_row_json}",
                                        oninput: move |event| insert_row_json.set(event.value()),
                                    }
                                }
                            } else {
                                for column in table_columns_value.iter() {
                                    {
                                        let column_name = text_at(column, "name");
                                        let data_type = text_at(column, "data_type");
                                        let default_value = column.get("default_value").and_then(Value::as_str).unwrap_or("").to_string();
                                        let is_pk = column_is_primary(column);
                                        let draft_name = column_name.clone();
                                        let value = insert_row_draft().get(&column_name).cloned().unwrap_or_default();
                                        rsx! {
                                            div { class: "studio-insert-field",
                                                label { class: "studio-insert-label",
                                                    span { class: "mono strong", "{column_name}" }
                                                    span { class: "mono muted", " {data_type}" }
                                                    if is_pk { span { class: "studio-pk-badge", "PK" } }
                                                }
                                                input {
                                                    class: "input input-sm mono",
                                                    r#type: "text",
                                                    placeholder: if default_value.is_empty() { "Leave empty to omit or enter NULL".to_string() } else { format!("Default: {default_value}") },
                                                    value: "{value}",
                                                    oninput: move |event| {
                                                        insert_row_draft.write().insert(draft_name.clone(), event.value());
                                                    },
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "studio-drawer-actions",
                                label { class: "studio-check-label",
                                    BwCheck {
                                        checked: insert_another(),
                                        label: "Insert another".to_string(),
                                        on_toggle: move |next| insert_another.set(next),
                                    }
                                    span { "Insert another after saving" }
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary",
                                    onclick: move |_| insert_row_open.set(false),
                                    "Cancel"
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-primary",
                                    disabled: inserting_row(),
                                    onclick: move |_| {
                                        let Some(table) = current_table_value(studio) else { return; };
                                        let table_name = text_at(&table, "table");
                                        let row = if insert_row_mode() == "json" {
                                            match serde_json::from_str::<Value>(&insert_row_json()) {
                                                Ok(Value::Object(map)) => map.into_iter().collect::<BTreeMap<String, Value>>(),
                                                Ok(_) => {
                                                    insert_error.set("JSON must be an object.".to_string());
                                                    return;
                                                }
                                                Err(error) => {
                                                    insert_error.set(format!("Invalid JSON: {error}"));
                                                    return;
                                                }
                                            }
                                        } else {
                                            insert_row_draft().iter().filter(|(_, value)| !value.is_empty()).map(|(key, value)| (key.clone(), Value::String(value.clone()))).collect::<BTreeMap<String, Value>>()
                                        };
                                        let sql = match build_insert_sql(&studio.read().selected_engine(), &table, &row) {
                                            Ok(sql) => sql,
                                            Err(error) => {
                                                insert_error.set(error);
                                                return;
                                            }
                                        };
                                        let branch = current_branch(studio);
                                        let role = studio_role();
                                        let limit = rows_limit();
                                        let another = insert_another();
                                        inserting_row.set(true);
                                        insert_error.set(String::new());
                                        spawn(async move {
                                            match gateway_execute(studio, branch.clone(), role, sql).await {
                                                Ok(_) => {
                                                    inserting_row.set(false);
                                                    studio.write().studio_toast = format!("Row inserted into {table_name}");
                                                    if !another {
                                                        insert_row_open.set(false);
                                                    }
                                                    insert_row_draft.set(BTreeMap::new());
                                                    insert_row_json.set(String::new());
                                                    spawn_load_schema(studio, branch.clone());
                                                    load_rows(studio, branch, studio_role(), table_name, limit, rows_loading);
                                                }
                                                Err(error) => {
                                                    inserting_row.set(false);
                                                    insert_error.set(error);
                                                }
                                            }
                                        });
                                    },
                                    {icon_markup(if inserting_row() { "rotate-clockwise" } else { "floppy-disk" })}
                                    span { if inserting_row() { "Saving..." } else { "Save row" } }
                                }
                            }
                        }
                    }
                }
            }

            if add_col_open() {
                div { class: "studio-drawer-backdrop studio-drawer-backdrop-floating",
                    div { class: "studio-drawer studio-drawer-wide studio-drawer-floating",
                        div { class: "studio-drawer-head",
                            div {
                                span { class: "studio-drawer-title", "Add column to " }
                                span { class: "mono studio-schema-pill", "{selected_table}" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| add_col_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "studio-drawer-body",
                            if !add_col_error().is_empty() {
                                div { class: "alert alert-error", "{add_col_error()}" }
                            }
                            div { class: "field",
                                label { "Column name" }
                                input {
                                    class: "input mono",
                                    r#type: "text",
                                    placeholder: "e.g. notes",
                                    value: "{new_col_name}",
                                    oninput: move |event| new_col_name.set(event.value()),
                                }
                            }
                            div { class: "field",
                                label { "Data type" }
                                StyledSelect {
                                    label: "Type".to_string(),
                                    value: new_col_type(),
                                    options: type_options.clone(),
                                    on_change: move |value: String| new_col_type.set(value),
                                    searchable: false,
                                    leading_icon: "layout-columns".to_string(),
                                    compact: false,
                                }
                            }
                            div { class: "field",
                                label { "Default value (raw SQL expression, optional)" }
                                input {
                                    class: "input mono",
                                    r#type: "text",
                                    placeholder: "e.g. CURRENT_TIMESTAMP or 'text'",
                                    value: "{new_col_default}",
                                    oninput: move |event| new_col_default.set(event.value()),
                                }
                            }
                            div { class: "studio-draft-flags",
                                BwCheck {
                                    checked: new_col_nullable(),
                                    label: "Nullable".to_string(),
                                    on_toggle: move |next| new_col_nullable.set(next),
                                }
                                span { class: "muted", "Nullable" }
                                BwCheck {
                                    checked: new_col_unique(),
                                    label: "Unique index".to_string(),
                                    on_toggle: move |next| new_col_unique.set(next),
                                }
                                span { class: "muted", "Unique index" }
                            }
                            div { class: "studio-sql-preview",
                                div { class: "studio-sql-preview-label mono", "Generated SQL preview" }
                                pre { class: "studio-sql-preview-box mono", "{add_col_preview}" }
                            }
                            div { class: "studio-drawer-actions",
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary",
                                    onclick: move |_| add_col_open.set(false),
                                    "Cancel"
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-primary",
                                    disabled: adding_col() || new_col_name().trim().is_empty(),
                                    onclick: move |_| {
                                        let column_name = new_col_name().trim().to_string();
                                        if column_name.is_empty() {
                                            add_col_error.set("Column name is required.".to_string());
                                            return;
                                        }
                                        let table_name = studio.read().selected_table.clone();
                                        let engine = studio.read().selected_engine();
                                        let mut sql = format!(
                                            "ALTER TABLE {} ADD COLUMN {} {}",
                                            quote_ident(&engine, &table_name),
                                            quote_ident(&engine, &column_name),
                                            new_col_type().to_uppercase()
                                        );
                                        if !new_col_default().trim().is_empty() {
                                            sql.push_str(&format!(" DEFAULT {}", new_col_default().trim()));
                                        }
                                        if !new_col_nullable() {
                                            sql.push_str(" NOT NULL");
                                        }
                                        sql.push(';');
                                        let unique_sql = if new_col_unique() {
                                            Some(format!(
                                                "CREATE UNIQUE INDEX IF NOT EXISTS {} ON {} ({});",
                                                quote_ident(&engine, &format!("idx_{}_{}_unique", canonical_name(&table_name), canonical_name(&column_name))),
                                                quote_ident(&engine, &table_name),
                                                quote_ident(&engine, &column_name)
                                            ))
                                        } else {
                                            None
                                        };
                                        let branch = current_branch(studio);
                                        let role = studio_role();
                                        let limit = rows_limit();
                                        adding_col.set(true);
                                        add_col_error.set(String::new());
                                        spawn(async move {
                                            match gateway_execute(studio, branch.clone(), role.clone(), sql).await {
                                                Ok(_) => {
                                                    if let Some(unique_sql) = unique_sql {
                                                        if let Err(error) = gateway_execute(studio, branch.clone(), role, unique_sql).await {
                                                            add_col_error.set(error);
                                                            adding_col.set(false);
                                                            return;
                                                        }
                                                    }
                                                    adding_col.set(false);
                                                    add_col_open.set(false);
                                                    new_col_name.set(String::new());
                                                    new_col_default.set(String::new());
                                                    new_col_nullable.set(true);
                                                    new_col_unique.set(false);
                                                    studio.write().studio_toast = format!("Added column {column_name}");
                                                    spawn_load_schema(studio, branch.clone());
                                                    load_rows(studio, branch, studio_role(), table_name, limit, rows_loading);
                                                }
                                                Err(error) => {
                                                    adding_col.set(false);
                                                    add_col_error.set(error);
                                                }
                                            }
                                        });
                                    },
                                    {icon_markup(if adding_col() { "rotate-clockwise" } else { "plus" })}
                                    span { if adding_col() { "Adding..." } else { "Add column" } }
                                }
                            }
                        }
                    }
                }
            }

            if edit_table_open() {
                div { class: "studio-drawer-backdrop studio-drawer-backdrop-floating",
                    div { class: "studio-drawer studio-drawer-wide studio-drawer-floating",
                        div { class: "studio-drawer-head",
                            div {
                                span { class: "studio-drawer-title", "Edit table " }
                                span { class: "mono studio-schema-pill", "{selected_table}" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| edit_table_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "studio-drawer-body",
                            if !edit_error().is_empty() {
                                div { class: "alert alert-error", "{edit_error()}" }
                            }
                            div { class: "field",
                                label { "Table name" }
                                input {
                                    class: "input mono",
                                    r#type: "text",
                                    value: "{edit_table_name}",
                                    oninput: move |event| edit_table_name.set(event.value()),
                                }
                            }
                            div { class: "studio-draft-head",
                                div {
                                    div { class: "strong", "Columns" }
                                    div { class: "muted", "Edit this table in the same slide-in workspace as Create Table. Existing rows and constraints are preserved." }
                                    button { class:"btn btn-secondary btn-sm", onclick: move |_| {edit_table_open.set(false);new_col_name.set(String::new());add_col_error.set(String::new());add_col_open.set(true);}, {icon_markup("plus")} "Add column" }
                                    button { class:"btn btn-secondary btn-sm", onclick: move |_| {edit_table_open.set(false);insert_row_draft.set(BTreeMap::new());insert_error.set(String::new());insert_row_open.set(true);}, {icon_markup("plus")} "Add row" }
                                }
                            }
                            for (index, column) in edit_columns().iter().enumerate() {
                                {
                                    let original_name = column.original_name.clone();
                                    let column_type = column.data_type.clone();
                                    let is_changed = column.original_name != column.name;
                                    rsx! {
                                        div { class: "studio-edit-column-row",
                                            span { class: "studio-col-glyph", {icon_markup(column_glyph(&original_name, &column_type))} }
                                            input {
                                                class: "input input-sm mono",
                                                r#type: "text",
                                                value: "{column.name}",
                                                oninput: move |event| {
                                                    if let Some(item) = edit_columns.write().get_mut(index) {
                                                        item.name = event.value();
                                                    }
                                                },
                                            }
                                            span { class: "mono muted", "{column_type}" }
                                            if is_changed {
                                                span { class: "studio-pk-badge", "RENAMED" }
                                            }
                                        }
                                    }
                                }
                            }
                            div { class: "studio-drawer-actions",
                                button {
                                    r#type: "button",
                                    class: "btn btn-secondary",
                                    onclick: move |_| edit_table_open.set(false),
                                    "Cancel"
                                }
                                button {
                                    r#type: "button",
                                    class: "btn btn-primary",
                                    disabled: saving_edit(),
                                    onclick: move |_| {
                                        let original_table = studio.read().selected_table.clone();
                                        let next_table = edit_table_name().trim().to_string();
                                        if next_table.is_empty() {
                                            edit_error.set("Table name is required.".to_string());
                                            return;
                                        }
                                        let columns=edit_columns();let mut unique=std::collections::BTreeSet::new();
                                        if columns.iter().any(|c|c.name.trim().is_empty()||!unique.insert(c.name.trim().to_ascii_lowercase())) {
                                            edit_error.set("Column names must be nonempty and unique.".to_string());return;
                                        }
                                        let renames: Vec<(String, String)> = edit_columns()
                                            .iter()
                                            .filter(|item| item.name.trim() != item.original_name && !item.name.trim().is_empty())
                                            .map(|item| (item.original_name.clone(), item.name.trim().to_string()))
                                            .collect();
                                        let table_renamed = next_table != original_table;
                                        if renames.is_empty() && !table_renamed {
                                            edit_table_open.set(false);
                                            return;
                                        }
                                        let branch = current_branch(studio);
                                        let role = studio_role();
                                        let limit = rows_limit();
                                        saving_edit.set(true);
                                        edit_error.set(String::new());
                                        let engine = studio.read().selected_engine();
                                        spawn(async move {
                                            for (from, to) in renames {
                                                let sql = format!(
                                                    "ALTER TABLE {} RENAME COLUMN {} TO {};",
                                                    quote_ident(&engine, &original_table),
                                                    quote_ident(&engine, &from),
                                                    quote_ident(&engine, &to)
                                                );
                                                if let Err(error) = gateway_execute(studio, branch.clone(), role.clone(), sql).await {
                                                    saving_edit.set(false);
                                                    edit_error.set(error);
                                                    return;
                                                }
                                            }
                                            if table_renamed {
                                                let sql = format!(
                                                    "ALTER TABLE {} RENAME TO {};",
                                                    quote_ident(&engine, &original_table),
                                                    quote_ident(&engine, &next_table)
                                                );
                                                if let Err(error) = gateway_execute(studio, branch.clone(), role.clone(), sql).await {
                                                    saving_edit.set(false);
                                                    edit_error.set(error);
                                                    return;
                                                }
                                            }
                                            saving_edit.set(false);
                                            edit_table_open.set(false);
                                            studio.write().selected_table = next_table.clone();
                                            studio.write().studio_toast = format!("Updated table {next_table}");
                                            {
                                                let mut tabs = open_tabs.write();
                                                if table_renamed {
                                                    for tab in tabs.iter_mut() {
                                                        if tab == &original_table {
                                                            *tab = next_table.clone();
                                                        }
                                                    }
                                                }
                                                if !tabs.iter().any(|item| item == &next_table) {
                                                    tabs.push(next_table.clone());
                                                }
                                            }
                                            spawn_load_schema(studio, branch.clone());
                                            load_rows(studio, branch, studio_role(), next_table, limit, rows_loading);
                                        });
                                    },
                                    {icon_markup(if saving_edit() { "rotate-clockwise" } else { "floppy-disk" })}
                                    span { if saving_edit() { "Saving..." } else { "Save changes" } }
                                }
                            }
                        }
                    }
                }
            }

            if rename_open() {
                div { class: "modal-backdrop",
                    div { class: "modal studio-confirm-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Rename table" }
                                div { class: "modal-sub", "Rename {selected_table} on the current branch." }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| rename_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body",
                            if !rename_error().is_empty() {
                                div { class: "alert alert-error", "{rename_error()}" }
                            }
                            div { class: "field",
                                label { "New table name" }
                                input {
                                    class: "input mono",
                                    r#type: "text",
                                    value: "{rename_name}",
                                    oninput: move |event| rename_name.set(event.value()),
                                }
                            }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| rename_open.set(false),
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: renaming() || rename_name().trim().is_empty(),
                                onclick: move |_| {
                                    let old_name = studio.read().selected_table.clone();
                                    let new_name = rename_name().trim().to_string();
                                    if new_name.is_empty() || new_name == old_name {
                                        rename_open.set(false);
                                        return;
                                    }
                                    let engine = studio.read().selected_engine();
                                    let sql = format!("ALTER TABLE {} RENAME TO {};", quote_ident(&engine, &old_name), quote_ident(&engine, &new_name));
                                    let branch = current_branch(studio);
                                    let role = studio_role();
                                    let limit = rows_limit();
                                    renaming.set(true);
                                    rename_error.set(String::new());
                                    spawn(async move {
                                        match gateway_execute(studio, branch.clone(), role, sql).await {
                                            Ok(_) => {
                                                renaming.set(false);
                                                rename_open.set(false);
                                                studio.write().selected_table = new_name.clone();
                                                studio.write().studio_toast = format!("Renamed table to {new_name}");
                                                {
                                                    let mut tabs = open_tabs.write();
                                                    for tab in tabs.iter_mut() {
                                                        if tab == &old_name {
                                                            *tab = new_name.clone();
                                                        }
                                                    }
                                                }
                                                spawn_load_schema(studio, branch.clone());
                                                load_rows(studio, branch, studio_role(), new_name, limit, rows_loading);
                                            }
                                            Err(error) => {
                                                renaming.set(false);
                                                rename_error.set(error);
                                            }
                                        }
                                    });
                                },
                                {icon_markup(if renaming() { "rotate-clockwise" } else { "floppy-disk" })}
                                span { if renaming() { "Renaming..." } else { "Rename" } }
                            }
                        }
                    }
                }
            }

            if duplicate_open() {
                div { class: "modal-backdrop",
                    div { class: "modal studio-confirm-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Duplicate table" }
                                div { class: "modal-sub", "Copy the structure of {selected_table} into a new table." }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| duplicate_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body",
                            if !duplicate_error().is_empty() {
                                div { class: "alert alert-error", "{duplicate_error()}" }
                            }
                            div { class: "field",
                                label { "New table name" }
                                input {
                                    class: "input mono",
                                    r#type: "text",
                                    value: "{duplicate_name}",
                                    oninput: move |event| duplicate_name.set(event.value()),
                                }
                            }
                            label { class: "studio-check-label",
                                BwCheck {
                                    checked: duplicate_include_data(),
                                    label: "Include table data".to_string(),
                                    on_toggle: move |next| duplicate_include_data.set(next),
                                }
                                span { "Include rows from the source table" }
                            }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| duplicate_open.set(false),
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: duplicating() || duplicate_name().trim().is_empty(),
                                onclick: move |_| {
                                    let source = studio.read().selected_table.clone();
                                    let target = duplicate_name().trim().to_string();
                                    if target.is_empty() {
                                        duplicate_error.set("New table name is required.".to_string());
                                        return;
                                    }
                                    let engine = studio.read().selected_engine();
                                    let sql = if duplicate_include_data() {
                                        format!(
                                            "CREATE TABLE {} AS SELECT * FROM {};",
                                            quote_ident(&engine, &target),
                                            quote_ident(&engine, &source)
                                        )
                                    } else {
                                        format!(
                                            "CREATE TABLE {} AS SELECT * FROM {} WHERE 0;",
                                            quote_ident(&engine, &target),
                                            quote_ident(&engine, &source)
                                        )
                                    };
                                    let branch = current_branch(studio);
                                    let role = studio_role();
                                    let limit = rows_limit();
                                    duplicating.set(true);
                                    duplicate_error.set(String::new());
                                    spawn(async move {
                                        match gateway_execute(studio, branch.clone(), role, sql).await {
                                            Ok(_) => {
                                                duplicating.set(false);
                                                duplicate_open.set(false);
                                                studio.write().selected_table = target.clone();
                                                studio.write().studio_toast = format!("Duplicated table as {target}");
                                                {
                                                    let mut tabs = open_tabs.write();
                                                    if !tabs.iter().any(|item| item == &target) {
                                                        tabs.push(target.clone());
                                                    }
                                                }
                                                spawn_load_schema(studio, branch.clone());
                                                load_rows(studio, branch, studio_role(), target, limit, rows_loading);
                                            }
                                            Err(error) => {
                                                duplicating.set(false);
                                                duplicate_error.set(error);
                                            }
                                        }
                                    });
                                },
                                {icon_markup(if duplicating() { "rotate-clockwise" } else { "copy" })}
                                span { if duplicating() { "Duplicating..." } else { "Duplicate table" } }
                            }
                        }
                    }
                }
            }

            if confirm_open() {
                div { class: "modal-backdrop",
                    div { class: "modal studio-confirm-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", if confirm_kind() == "drop" { "Drop table" } else { "Empty table" } }
                                div { class: "modal-sub", "{confirm_text()}" }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| confirm_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body",
                            if !confirm_error().is_empty() {
                                div { class: "alert alert-error", "{confirm_error()}" }
                            }
                            div { class: "muted", if confirm_kind() == "drop" {
                                "The table and its data will be removed from the current branch."
                            } else {
                                "All rows will be removed, but the table structure stays."
                            } }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| confirm_open.set(false),
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-danger",
                                disabled: confirming(),
                                onclick: move |_| {
                                    let table_name = studio.read().selected_table.clone();
                                    let engine = studio.read().selected_engine();
                                    let kind = confirm_kind();
                                    let sql = if kind == "drop" {
                                        format!("DROP TABLE {};", quote_ident(&engine, &table_name))
                                    } else {
                                        format!("DELETE FROM {};", quote_ident(&engine, &table_name))
                                    };
                                    let branch = current_branch(studio);
                                    let role = studio_role();
                                    confirming.set(true);
                                    confirm_error.set(String::new());
                                    spawn(async move {
                                        match gateway_execute(studio, branch.clone(), role, sql).await {
                                            Ok(_) => {
                                                confirming.set(false);
                                                confirm_open.set(false);
                                                if kind == "drop" {
                                                    {
                                                        let mut tabs = open_tabs.write();
                                                        tabs.retain(|item| item != &table_name);
                                                    }
                                                    let next = open_tabs().last().cloned().unwrap_or_default();
                                                    {
                                                        let mut state = studio.write();
                                                        state.selected_table = next.clone();
                                                        state.studio_rows = Value::Null;
                                                        state.studio_toast = format!("Dropped table {table_name}");
                                                    }
                                                    spawn_load_schema(studio, branch.clone());
                                                    if !next.is_empty() {
                                                        load_rows(studio, branch, studio_role(), next, rows_limit(), rows_loading);
                                                    }
                                                } else {
                                                    studio.write().studio_toast = format!("Emptied table {table_name}");
                                                    spawn_load_schema(studio, branch.clone());
                                                    load_rows(studio, branch, studio_role(), table_name, rows_limit(), rows_loading);
                                                }
                                            }
                                            Err(error) => {
                                                confirming.set(false);
                                                confirm_error.set(error);
                                            }
                                        }
                                    });
                                },
                                {icon_markup(if confirming() { "rotate-clockwise" } else { "bin" })}
                                span { if confirming() { "Working..." } else if confirm_kind() == "drop" { "Drop table" } else { "Empty table" } }
                            }
                        }
                    }
                }
            }

            if import_open() {
                div { class: "modal-backdrop",
                    div { class: "modal studio-import-modal",
                        div { class: "modal-head",
                            div {
                                div { class: "modal-title", "Import data into {selected_table}" }
                                div { class: "modal-sub", "Paste CSV with a header row or a JSON array of objects." }
                            }
                            button {
                                r#type: "button",
                                class: "studio-icon-btn",
                                onclick: move |_| import_open.set(false),
                                {icon_markup("cross")}
                            }
                        }
                        div { class: "modal-body",
                            if !import_error().is_empty() {
                                div { class: "alert alert-error", "{import_error()}" }
                            }
                            StyledSelect {
                                label: "Import format".to_string(),
                                value: import_format(),
                                options: import_format_options.clone(),
                                on_change: move |value: String| import_format.set(value),
                                searchable: false,
                                leading_icon: "file".to_string(),
                                compact: true,
                            }
                            div { class: "field",
                                label { "Data" }
                                textarea {
                                    class: "input mono studio-json-input",
                                    rows: "12",
                                    placeholder: if import_format() == "csv" { "id,name\n1,example" } else { "[{{\"name\": \"example\"}}]" },
                                    value: "{import_text}",
                                    oninput: move |event| import_text.set(event.value()),
                                }
                            }
                        }
                        div { class: "modal-foot",
                            button {
                                r#type: "button",
                                class: "btn btn-secondary",
                                onclick: move |_| import_open.set(false),
                                "Cancel"
                            }
                            button {
                                r#type: "button",
                                class: "btn btn-primary",
                                disabled: importing() || import_text().trim().is_empty(),
                                onclick: move |_| {
                                    let Some(table) = current_table_value(studio) else { return; };
                                    let table_name = text_at(&table, "table");
                                                                                        let format = import_format();
                                    let mut statements: Vec<String> = Vec::new();
                                    if format == "json" {
                                        match serde_json::from_str::<Value>(&import_text()) {
                                            Ok(Value::Array(items)) => {
                                                for item in items {
                                                    if let Value::Object(map) = item {
                                                        let row: BTreeMap<String, Value> = map.into_iter().collect();
                                                        match build_insert_sql(&studio.read().selected_engine(), &table, &row) {
                                                            Ok(sql) => statements.push(sql),
                                                            Err(error) => {
                                                                import_error.set(error);
                                                                return;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            Ok(_) => {
                                                import_error.set("JSON must be an array of objects.".to_string());
                                                return;
                                            }
                                            Err(error) => {
                                                import_error.set(format!("Invalid JSON: {error}"));
                                                return;
                                            }
                                        }
                                    } else {
                                        match parse_csv(&import_text()) {
                                            Ok(rows) => {
                                                let headers = rows.first().cloned().unwrap_or_default();
                                                for values in rows.iter().skip(1) {
                                                    let mut row: BTreeMap<String, Value> = BTreeMap::new();
                                                    for (index, header) in headers.iter().enumerate() {
                                                        if let Some(value) = values.get(index) {
                                                            row.insert(header.clone(), Value::String(value.clone()));
                                                        }
                                                    }
                                                    match build_insert_sql(&studio.read().selected_engine(), &table, &row) {
                                                        Ok(sql) => statements.push(sql),
                                                        Err(error) => {
                                                            import_error.set(error);
                                                            return;
                                                        }
                                                    }
                                                }
                                            }
                                            Err(error) => {
                                                import_error.set(error);
                                                return;
                                            }
                                        }
                                    }
                                    if statements.is_empty() {
                                        import_error.set("No valid rows to import.".to_string());
                                        return;
                                    }
                                    let branch = current_branch(studio);
                                    let role = studio_role();
                                    let limit = rows_limit();
                                    importing.set(true);
                                    import_error.set(String::new());
                                    spawn(async move {
                                        let mut count = 0usize;
                                        for sql in statements {
                                            match gateway_execute(studio, branch.clone(), role.clone(), sql).await {
                                                Ok(_) => count += 1,
                                                Err(error) => {
                                                    importing.set(false);
                                                    import_error.set(format!("Imported {count} row(s), then failed: {error}"));
                                                    spawn_load_schema(studio, branch.clone());
                                                    load_rows(studio, branch, studio_role(), table_name, limit, rows_loading);
                                                    return;
                                                }
                                            }
                                        }
                                        importing.set(false);
                                        import_open.set(false);
                                        import_text.set(String::new());
                                        studio.write().studio_toast = format!("Imported {count} row(s) into {table_name}");
                                        spawn_load_schema(studio, branch.clone());
                                        load_rows(studio, branch, studio_role(), table_name, limit, rows_loading);
                                    });
                                },
                                {icon_markup(if importing() { "rotate-clockwise" } else { "upload" })}
                                span { if importing() { "Importing..." } else { "Import rows" } }
                            }
                        }
                    }
                }
            }

            if !state.studio_toast.is_empty() {
                div { class: "sql-toast",
                    span { "{state.studio_toast}" }
                    button {
                        r#type: "button",
                        class: "sql-toast-close",
                        onclick: move |_| studio.write().studio_toast.clear(),
                        {icon_markup("cross")}
                    }
                }
            }

        }
    }
}

fn sidebar_menu_open_condition(
    sidebar_sort_open: bool,
    export_submenu: bool,
    table_menu: Option<(String, f64, f64)>,
    more_menu: bool,
    role_menu: bool,
    sort_menu: bool,
    insert_menu: bool,
    cell_menu: Option<(usize, String, String, f64, f64)>,
) -> bool {
    sidebar_sort_open
        || export_submenu
        || table_menu.is_some()
        || more_menu
        || role_menu
        || sort_menu
        || insert_menu
        || cell_menu.is_some()
}
