// SPDX-License-Identifier: Apache-2.0

use crate::branch_model::engine_label;
use crate::state::{spawn_load_schema, StudioState};
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_SELECT_ID: AtomicUsize = AtomicUsize::new(1);

fn select_menu_style(id: &str, compact: bool) -> String {
    let Some(window) = web_sys::window() else {
        return String::new();
    };
    let Some(document) = window.document() else {
        return String::new();
    };
    let Some(element) = document.get_element_by_id(id) else {
        return String::new();
    };
    let rect = element.get_bounding_client_rect();
    let win_w = window
        .inner_width()
        .ok()
        .and_then(|value| value.as_f64())
        .unwrap_or(1280.0);
    let win_h = window
        .inner_height()
        .ok()
        .and_then(|value| value.as_f64())
        .unwrap_or(800.0);
    let width = rect.width().max(if compact { 190.0 } else { 260.0 });
    let left = rect.left().min((win_w - width - 8.0).max(8.0)).max(8.0);
    let estimated_height = if compact { 260.0 } else { 340.0 };
    let top = if win_h - rect.bottom() < estimated_height && rect.top() > estimated_height {
        (rect.top() - estimated_height - 4.0).max(8.0)
    } else {
        rect.bottom() + 4.0
    };
    format!(
        "position: fixed; left: {left:.1}px; top: {top:.1}px; width: {width:.1}px; min-width: 0; max-width: min(380px, calc(100vw - 16px)); z-index: 220;"
    )
}

pub fn page_title(title: &str, subtitle: &str) -> Element {
    rsx! {
        div { class: "page-title-wrap",
            h1 { class: "page-title", "{title}" }
            p { class: "page-sub", "{subtitle}" }
        }
    }
}

pub fn badge(label: &str, tone: &str) -> Element {
    let class = format!("badge badge-{tone}");
    rsx! { span { class: "{class}", "{label}" } }
}

pub fn tone_for_status(value: &str) -> &'static str {
    let upper = value.to_ascii_uppercase();
    if upper.contains("DENY")
        || upper.contains("BLOCK")
        || upper.contains("FAIL")
        || upper.contains("ERROR")
    {
        "red"
    } else if upper.contains("MASK")
        || upper.contains("DRY_RUN")
        || upper.contains("APPROVAL")
        || upper.contains("PENDING")
    {
        "amber"
    } else if upper.contains("ALLOW")
        || upper.contains("RUNNING")
        || upper.contains("OK")
        || upper.contains("HEALTHY")
        || upper.contains("READY")
    {
        "green"
    } else if upper.contains("TEAL") {
        "teal"
    } else {
        "slate"
    }
}

pub fn text_at(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) if !text.is_empty() => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Null) | None => "—".to_string(),
        Some(other) => other.to_string(),
    }
}

pub fn num_at(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

pub fn short_time(value: &str) -> String {
    if value.is_empty() || value == "—" {
        return "—".to_string();
    }
    value.chars().take(19).collect::<String>().replace('T', " ")
}

pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let value = bytes as f64;
    if value >= GB {
        format!("{:.2} GB", value / GB)
    } else if value >= MB {
        format!("{:.1} MB", value / MB)
    } else if value >= KB {
        format!("{:.1} KB", value / KB)
    } else {
        format!("{bytes} B")
    }
}

pub fn stat_card(label: &str, value: &str, hint: &str, tone: &str) -> Element {
    let accent = format!("stat-accent stat-accent-{tone}");
    rsx! {
        div { class: "stat-card",
            div { class: "stat-label", "{label}" }
            div { class: "stat-value", "{value}" }
            div { class: "stat-hint", "{hint}" }
            div { class: "{accent}" }
        }
    }
}

pub fn pre_box(text: &str) -> Element {
    let shown = if text.trim().is_empty() {
        "No data yet.".to_string()
    } else {
        text.to_string()
    };
    rsx! { pre { class: "code-box", "{shown}" } }
}

pub fn empty_state(title: &str, detail: &str) -> Element {
    rsx! {
        div { class: "empty-state",
            div { class: "empty-title", "{title}" }
            div { class: "empty-detail", "{detail}" }
        }
    }
}

pub fn auth_banner(state: &StudioState) -> Element {
    if state.auth_blocked {
        let message = if state.auth_message.trim().is_empty() {
            "Sign in to load daemon data.".to_string()
        } else {
            state.auth_message.clone()
        };
        rsx! {
            div { class: "alert alert-error",
                strong { "Daemon connection required. " }
                "{message}"
            }
        }
    } else if !state.last_error.is_empty() {
        let message = state.last_error.clone();
        rsx! {
            div { class: "alert alert-error", "{message}" }
        }
    } else {
        rsx! {}
    }
}

pub fn status_pill(label: &str, tone: &str) -> Element {
    let class = format!("status-pill status-{tone}");
    rsx! { span { class: "{class}", span { class: "status-dot" } "{label}" } }
}

pub fn icon_markup(name: &str) -> Element {
    let markup = crate::icons::action_icon(name);
    rsx! { span { class: "bw-icon", dangerous_inner_html: "{markup}" } }
}

/// Detects a canonical Backwrite engine key from an option value or display label.
pub fn detect_engine_key(value: &str, label: &str) -> Option<&'static str> {
    fn match_text(text: &str) -> Option<&'static str> {
        let lower = text.trim().to_ascii_lowercase();
        if lower.is_empty() || lower == "all" || lower.starts_with("all ") {
            return None;
        }
        for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            match token {
                "postgres" | "postgresql" => return Some("postgres"),
                "mysql" => return Some("mysql"),
                "mariadb" => return Some("mariadb"),
                "sqlite" | "sqlite3" | "libsql" => return Some("sqlite"),
                "duckdb" => return Some("duckdb"),
                "valkey" | "redis" => return Some("valkey"),
                "mongodb" | "mongo" => return Some("mongodb"),
                "clickhouse" => return Some("clickhouse"),
                _ => {}
            }
        }
        None
    }

    match_text(value).or_else(|| match_text(label))
}

/// Renders an inline engine SVG logo image when the engine key is recognized.
pub fn engine_logo_img(engine: &str, class: &str) -> Element {
    if let Some(uri) = crate::engine_logos::engine_logo_data_uri(engine) {
        rsx! { img { class: "{class}", src: "{uri}", alt: "" } }
    } else {
        rsx! {}
    }
}

pub fn scope_bar(studio: Signal<StudioState>) -> Element {
    let mut studio = studio;
    let state = studio.read().clone();
    let scope_engine = state.scope_engine.clone();
    let scope_instance = state.scope_instance.clone();
    let scope_branch = state.scope_branch.clone();
    let mut engine_names: BTreeSet<String> = BTreeSet::new();
    for entry in state.catalog.iter() {
        let engine = text_at(entry, "engine");
        if !engine.is_empty() && engine != "—" {
            engine_names.insert(engine);
        }
    }
    for instance in state.instances.iter() {
        let engine = text_at(instance, "engine");
        if !engine.is_empty() && engine != "—" {
            engine_names.insert(engine);
        }
    }
    let mut engine_options = vec![("all".to_string(), "All engines".to_string())];
    for engine in engine_names.iter() {
        engine_options.push((
            engine.clone(),
            format!("{} · {engine}", engine_label(engine)),
        ));
    }
    let owned_instances: Vec<&Value> = state
        .instances
        .iter()
        .filter(|instance| scope_engine == "all" || text_at(instance, "engine") == scope_engine)
        .collect();
    let mut instance_options = vec![("all".to_string(), "All databases".to_string())];
    for instance in owned_instances.iter() {
        let name = text_at(instance, "name");
        if name.is_empty() || name == "—" {
            continue;
        }
        instance_options.push((
            name.clone(),
            format!("{name} · {}", engine_label(&text_at(instance, "engine"))),
        ));
    }
    let mut branch_names: BTreeSet<String> = BTreeSet::new();
    for group in state.instance_branches.iter() {
        let group_instance = text_at(group, "instance");
        if scope_instance != "all" && group_instance != scope_instance {
            continue;
        }
        if scope_instance == "all" {
            let engine = state
                .instances
                .iter()
                .find(|item| text_at(item, "name") == group_instance)
                .map(|item| text_at(item, "engine"))
                .unwrap_or_default();
            if scope_engine != "all" && engine != scope_engine {
                continue;
            }
        }
        for branch in group
            .get("branches")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let name = text_at(branch, "name");
            if !name.is_empty() && name != "—" {
                branch_names.insert(name);
            }
        }
    }
    if state.instance_branches.is_empty() {
        let group_instance = state.instance.clone();
        let allowed = (scope_instance == "all" || scope_instance == group_instance)
            && (scope_engine == "all"
                || state
                    .instances
                    .iter()
                    .find(|item| text_at(item, "name") == group_instance)
                    .map(|item| text_at(item, "engine") == scope_engine)
                    .unwrap_or(true));
        if allowed {
            for branch in state.branches.iter() {
                let name = text_at(branch, "name");
                if !name.is_empty() && name != "—" {
                    branch_names.insert(name);
                }
            }
        }
    }
    if scope_branch != "all" && !branch_names.contains(&scope_branch) {
        branch_names.insert(scope_branch.clone());
    }
    let mut branch_options = vec![("all".to_string(), "All branches".to_string())];
    for name in branch_names.iter() {
        branch_options.push((name.clone(), name.clone()));
    }
    let active = scope_engine != "all" || scope_instance != "all" || scope_branch != "all";
    let owned_count = owned_instances.len();
    let owner_label = if state.account_username.is_empty() {
        "local owner".to_string()
    } else {
        state.account_username.clone()
    };
    rsx! {
        div { class: "scope-bar", role: "region", "aria-label": "Engine, database and branch filters",
            StyledSelect {
                id: Some("scope-engine".to_string()),
                label: "Engine".to_string(),
                value: scope_engine.clone(),
                options: engine_options,
                searchable: true,
                leading_icon: "server".to_string(),
                compact: true,
                on_change: move |value: String| {
                    let mut current = studio.write();
                    current.scope_engine = value;
                    current.scope_instance = "all".to_string();
                    current.scope_branch = "all".to_string();
                    current.selected_branch = "main".to_string();
                },
            }
            StyledSelect {
                id: Some("scope-instance".to_string()),
                label: "Database".to_string(),
                value: scope_instance.clone(),
                options: instance_options,
                searchable: true,
                leading_icon: "database".to_string(),
                compact: true,
                on_change: move |value: String| {
                    let mut current = studio.write();
                    current.scope_instance = value.clone();
                    current.scope_branch = "all".to_string();
                    current.selected_branch = "main".to_string();
                    if value != "all" {
                        current.sql_instance = value.clone();
                    }
                    drop(current);
                    if value != "all" {
                        spawn_load_schema(studio, "main".to_string());
                    }
                },
            }
            StyledSelect {
                id: Some("scope-branch".to_string()),
                label: "Branch".to_string(),
                value: scope_branch.clone(),
                options: branch_options,
                searchable: true,
                leading_icon: "tree".to_string(),
                compact: true,
                on_change: move |value: String| {
                    let chosen = if value == "all" { "main".to_string() } else { value.clone() };
                    {
                        let mut current = studio.write();
                        current.scope_branch = value;
                        current.selected_branch = chosen.clone();
                    }
                    spawn_load_schema(studio, chosen);
                },
            }
            span { class: "scope-bar-hint mono",
                "{owned_count} database(s) owned by {owner_label}"
            }
            if active {
                button {
                    r#type: "button",
                    class: "btn btn-secondary btn-sm scope-clear",
                    onclick: move |_| {
                        let mut current = studio.write();
                        current.scope_engine = "all".to_string();
                        current.scope_instance = "all".to_string();
                        current.scope_branch = "all".to_string();
                        current.selected_branch = "main".to_string();
                        drop(current);
                        spawn_load_schema(studio, "main".to_string());
                    },
                    span { class: "bw-icon bw-icon-14", dangerous_inner_html: "{crate::icons::action_icon(\"cross\")}" }
                    span { "Clear" }
                }
            }
        }
    }
}

#[component]
pub fn StyledSelect(
    label: String,
    value: String,
    options: Vec<(String, String)>,
    on_change: EventHandler<String>,
    searchable: bool,
    leading_icon: String,
    compact: bool,
    #[props(default)] id: Option<String>,
    #[props(default)] disabled: bool,
) -> Element {
    let mut open = use_signal(|| false);
    let mut query = use_signal(String::new);
    let mut menu_style = use_signal(String::new);
    let select_id = use_hook(|| {
        format!(
            "bw-select-{}",
            NEXT_SELECT_ID.fetch_add(1, Ordering::Relaxed)
        )
    });
    let needle = query.read().trim().to_lowercase();
    let is_open = open();
    let filtered: Vec<(String, String)> = options
        .iter()
        .filter(|(option_value, option_label)| {
            needle.is_empty()
                || option_label.to_lowercase().contains(&needle)
                || option_value.to_lowercase().contains(&needle)
        })
        .cloned()
        .collect();
    let has_options = !filtered.is_empty();
    let current_label = options
        .iter()
        .find(|(option_value, _)| option_value == &value)
        .map(|(_, option_label)| option_label.clone())
        .unwrap_or_else(|| value.clone());
    let trigger_class = if compact {
        "bw-select-trigger bw-select-trigger-compact"
    } else {
        "bw-select-trigger"
    };
    let leading_markup = if leading_icon.is_empty() {
        String::new()
    } else {
        crate::icons::action_icon(&leading_icon).to_string()
    };
    let current_engine_logo = detect_engine_key(&value, &current_label)
        .and_then(crate::engine_logos::engine_logo_data_uri);
    let aria_label = if label.trim().is_empty() {
        "Select option".to_string()
    } else {
        label.clone()
    };
    let caret_markup = crate::icons::action_icon("chevron-down");
    let search_markup = crate::icons::action_icon("search");
    let tick_markup = crate::icons::action_icon("tick");

    let root_class = if disabled {
        "bw-select bw-select-disabled"
    } else {
        "bw-select"
    };
    rsx! {
        div { class: "{root_class}", id: id.clone(), "data-value": "{value}",
            if !label.is_empty() {
                span { class: "bw-select-label", "{label}" }
            }
            button {
                id: "{select_id}",
                r#type: "button",
                class: "{trigger_class}",
                role: "combobox",
                disabled: disabled,
                "aria-expanded": if is_open { "true" } else { "false" },
                "aria-haspopup": "listbox",
                "aria-label": "{aria_label}",
                onclick: move |_| {
                    if disabled {
                        return;
                    }
                    if open() {
                        open.set(false);
                        return;
                    }
                    menu_style.set(select_menu_style(&select_id, compact));
                    open.set(true);
                    query.set(String::new());
                },
                if let Some(logo_uri) = current_engine_logo.clone() {
                    img { class: "bw-select-engine-logo", src: "{logo_uri}", alt: "" }
                } else if !leading_markup.is_empty() {
                    span { class: "bw-icon bw-select-leading", dangerous_inner_html: "{leading_markup}" }
                }
                span { class: "bw-select-value", "{current_label}" }
                span { class: "bw-icon bw-select-caret", dangerous_inner_html: "{caret_markup}" }
            }
            if is_open {
                div { class: "bw-select-menu bw-select-menu-fixed", style: "{menu_style}", role: "listbox", "aria-label": "{aria_label}",
                    if searchable {
                        div { class: "bw-select-search",
                            span { class: "bw-icon", dangerous_inner_html: "{search_markup}" }
                            input {
                                class: "bw-select-search-input",
                                r#type: "text",
                                placeholder: "Search...",
                                value: "{query}",
                                oninput: move |event| query.set(event.value()),
                            }
                        }
                    }
                    div { class: "bw-select-options",
                        if has_options {
                            for (option_value, option_label) in filtered.into_iter() {
                                {
                                    let selected = option_value == value;
                                    let click_value = option_value.clone();
                                    let on_change = on_change;
                                    let option_logo = detect_engine_key(&option_value, &option_label)
                                        .and_then(crate::engine_logos::engine_logo_data_uri);
                                    let option_class = if selected {
                                        "bw-select-option bw-select-option-active"
                                    } else {
                                        "bw-select-option"
                                    };
                                    rsx! {
                                        button {
                                            r#type: "button",
                                            class: "{option_class}",
                                            role: "option",
                                            "aria-selected": if selected { "true" } else { "false" },
                                            onclick: move |_| {
                                                on_change.call(click_value.clone());
                                                open.set(false);
                                            },
                                            span { class: "bw-select-option-main",
                                                if let Some(logo_uri) = option_logo {
                                                    img { class: "bw-select-engine-logo", src: "{logo_uri}", alt: "" }
                                                }
                                                span { class: "bw-select-option-label", "{option_label}" }
                                            }
                                            if selected {
                                                span { class: "bw-icon bw-select-check", dangerous_inner_html: "{tick_markup}" }
                                            }
                                        }
                                    }
                                }
                            }
                        } else {
                            div { class: "bw-select-empty", "No matching option" }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::detect_engine_key;

    #[test]
    fn detects_engine_key_from_engine_and_database_options() {
        assert_eq!(
            detect_engine_key("postgres", "PostgreSQL · postgres"),
            Some("postgres")
        );
        assert_eq!(
            detect_engine_key("app-db-2", "app-db-2 · PostgreSQL 19"),
            Some("postgres")
        );
        assert_eq!(
            detect_engine_key("app-db", "app-db · SQLite"),
            Some("sqlite")
        );
        assert_eq!(
            detect_engine_key("analytics", "analytics · ClickHouse 26.10"),
            Some("clickhouse")
        );
        assert_eq!(detect_engine_key("cache", "cache · Valkey"), Some("valkey"));
        assert_eq!(
            detect_engine_key("docstore", "docstore · MongoDB 8.3"),
            Some("mongodb")
        );
        assert_eq!(detect_engine_key("all", "All engines"), None);
        assert_eq!(detect_engine_key("all", "All databases"), None);
        assert_eq!(detect_engine_key("main", "main"), None);
    }
}
