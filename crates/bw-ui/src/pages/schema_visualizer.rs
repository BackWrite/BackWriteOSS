// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{navigate, spawn_load_schema, StudioState};
use crate::ui::{badge, empty_state, icon_markup, text_at, StyledSelect};
use crate::Page;
use dioxus::prelude::*;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const CARD_W: f64 = 300.0;
const HEADER_H: f64 = 42.0;
const ROW_H: f64 = 25.0;
const FOOT_H: f64 = 26.0;
const COL_GAP: f64 = 110.0;
const ROW_GAP: f64 = 44.0;
const MARGIN: f64 = 48.0;

type Point = (f64, f64);
type DragState = (String, f64, f64, f64, f64);
type ForeignKey = (String, String, String, String);

fn quote_ident(engine: &str, name: &str) -> String {
    crate::state::quote_ident_for_engine(engine, name)
}

fn columns_of(table: &Value) -> Vec<Value> {
    table
        .get("columns")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn bool_at(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn text_value(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn cluster_for(name: &str) -> &'static str {
    let lower = name.to_ascii_lowercase();
    if ["user", "account", "auth", "session", "role", "member"]
        .iter()
        .any(|part| lower.contains(part))
    {
        "Identity & Access"
    } else if [
        "order",
        "payment",
        "invoice",
        "billing",
        "product",
        "cart",
        "subscription",
    ]
    .iter()
    .any(|part| lower.contains(part))
    {
        "Commerce & Billing"
    } else if ["log", "event", "audit", "trace", "metric", "cdc"]
        .iter()
        .any(|part| lower.contains(part))
    {
        "Observability & Audit"
    } else if ["branch", "snapshot", "lock", "policy", "gateway"]
        .iter()
        .any(|part| lower.contains(part))
    {
        "Control Plane"
    } else {
        "Core Data"
    }
}

fn ddl_for(engine: &str, name: &str, columns: &[Value]) -> String {
    if columns.is_empty() {
        return String::new();
    }
    let body = columns
        .iter()
        .map(|column| {
            let mut line = format!(
                "  {} {}",
                quote_ident(engine, &text_at(column, "name")),
                text_at(column, "data_type")
            );
            if bool_at(column, "primary_key") {
                line.push_str(" PRIMARY KEY");
            }
            if bool_at(column, "not_null") && !bool_at(column, "primary_key") {
                line.push_str(" NOT NULL");
            }
            if bool_at(column, "unique") && !bool_at(column, "primary_key") {
                line.push_str(" UNIQUE");
            }
            let default = text_value(column, "default_value");
            if !default.is_empty() {
                line.push_str(&format!(" DEFAULT {default}"));
            }
            line
        })
        .collect::<Vec<_>>()
        .join(",\n");
    format!("CREATE TABLE {} (\n{}\n);", quote_ident(engine, name), body)
}

fn fk_edges(schema: &[Value]) -> Vec<ForeignKey> {
    let names: BTreeSet<String> = schema.iter().map(|table| text_at(table, "table")).collect();
    let mut edges = Vec::new();
    for table in schema {
        let from = text_at(table, "table");
        if let Some(keys) = table.get("foreign_keys").and_then(Value::as_array) {
            for key in keys {
                let to = text_at(key, "to_table");
                if names.contains(&to) {
                    edges.push((
                        from.clone(),
                        text_at(key, "from_column"),
                        to,
                        text_at(key, "to_column"),
                    ));
                }
            }
        }
    }
    edges
}

fn markdown_for(schema: &[Value]) -> String {
    let mut out = String::from("# Backwrite schema\n\n");
    for table in schema {
        out.push_str(&format!(
            "## {}\n\n{} rows\n\n| Column | Type | Flags | Default |\n|---|---|---|---|\n",
            text_at(table, "table"),
            table.get("row_count").and_then(Value::as_u64).unwrap_or(0)
        ));
        for column in columns_of(table) {
            let mut flags = Vec::new();
            if bool_at(&column, "primary_key") {
                flags.push("PK");
            }
            if bool_at(&column, "unique") {
                flags.push("Unique");
            }
            if bool_at(&column, "not_null") {
                flags.push("Not null");
            }
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                text_at(&column, "name"),
                text_at(&column, "data_type"),
                flags.join(", "),
                text_value(&column, "default_value")
            ));
        }
        out.push('\n');
    }
    out
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn table_height(table: &Value, collapsed: bool) -> f64 {
    if collapsed {
        HEADER_H
    } else {
        HEADER_H + columns_of(table).len() as f64 * ROW_H + 12.0 + FOOT_H
    }
}

/// Builds a layered, component-packed ERD layout. Parent tables sit to the left
/// of the tables that reference them, and disconnected components are packed
/// into rows without overlapping cards.
fn auto_layout(schema: &[Value], collapsed: &[String]) -> BTreeMap<String, Point> {
    let names: Vec<String> = schema.iter().map(|table| text_at(table, "table")).collect();
    if names.is_empty() {
        return BTreeMap::new();
    }
    let name_set: BTreeSet<String> = names.iter().cloned().collect();
    let edges = fk_edges(schema);
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut neighbors: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (from, _, to, _) in edges.iter() {
        if from == to || !name_set.contains(from) || !name_set.contains(to) {
            continue;
        }
        children.entry(to.clone()).or_default().push(from.clone());
        neighbors.entry(from.clone()).or_default().push(to.clone());
        neighbors.entry(to.clone()).or_default().push(from.clone());
    }

    let mut seen = BTreeSet::new();
    let mut components: Vec<Vec<String>> = Vec::new();
    for name in names.iter() {
        if seen.contains(name) {
            continue;
        }
        let mut component = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back(name.clone());
        seen.insert(name.clone());
        while let Some(node) = queue.pop_front() {
            component.push(node.clone());
            if let Some(list) = neighbors.get(&node) {
                for next in list {
                    if seen.insert(next.clone()) {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
        components.push(component);
    }

    struct ComponentLayout {
        positions: BTreeMap<String, Point>,
        width: f64,
        height: f64,
    }

    let mut layouts = Vec::new();
    for component in components {
        let component_set: BTreeSet<String> = component.iter().cloned().collect();
        let mut indegree: BTreeMap<String, usize> =
            component.iter().map(|name| (name.clone(), 0)).collect();
        for (from, _, to, _) in edges.iter() {
            if component_set.contains(from) && component_set.contains(to) && from != to {
                *indegree.entry(from.clone()).or_default() += 1;
            }
        }
        let mut layer: BTreeMap<String, usize> =
            component.iter().map(|name| (name.clone(), 0)).collect();
        let mut roots: Vec<String> = component
            .iter()
            .filter(|name| indegree.get(*name).copied().unwrap_or(0) == 0)
            .cloned()
            .collect();
        roots.sort_by_key(|name| (cluster_for(name), name.clone()));
        let mut queue: VecDeque<String> = roots.into_iter().collect();
        let mut visited = BTreeSet::new();
        while let Some(node) = queue.pop_front() {
            if !visited.insert(node.clone()) {
                continue;
            }
            let next_layer = layer.get(&node).copied().unwrap_or(0) + 1;
            if let Some(kids) = children.get(&node) {
                for kid in kids {
                    if !component_set.contains(kid) {
                        continue;
                    }
                    let entry = layer.entry(kid.clone()).or_insert(0);
                    if next_layer > *entry {
                        *entry = next_layer;
                    }
                    if let Some(degree) = indegree.get_mut(kid) {
                        *degree = degree.saturating_sub(1);
                        if *degree == 0 {
                            queue.push_back(kid.clone());
                        }
                    }
                }
            }
        }
        // Cycles and self-references stay in the first layer instead of looping forever.
        for name in component.iter() {
            if !visited.contains(name) {
                layer.entry(name.clone()).or_insert(0);
            }
        }

        let mut layers: BTreeMap<usize, Vec<String>> = BTreeMap::new();
        for name in component.iter() {
            layers
                .entry(layer.get(name).copied().unwrap_or(0))
                .or_default()
                .push(name.clone());
        }
        let mut layer_heights: BTreeMap<usize, f64> = BTreeMap::new();
        let mut max_height = 0.0_f64;
        for (index, nodes) in layers.iter_mut() {
            nodes.sort_by_key(|name| (cluster_for(name), name.clone()));
            let total = nodes
                .iter()
                .map(|name| {
                    schema
                        .iter()
                        .find(|table| text_at(table, "table") == *name)
                        .map(|table| table_height(table, collapsed.contains(name)))
                        .unwrap_or(HEADER_H)
                })
                .sum::<f64>()
                + ROW_GAP * nodes.len().saturating_sub(1) as f64;
            layer_heights.insert(*index, total);
            max_height = max_height.max(total);
        }
        let max_layer = layers.keys().copied().max().unwrap_or(0);
        let mut positions = BTreeMap::new();
        for (index, nodes) in layers.iter() {
            let total = layer_heights.get(index).copied().unwrap_or(0.0);
            let mut y = (max_height - total) / 2.0;
            let x = *index as f64 * (CARD_W + COL_GAP);
            for name in nodes {
                let height = schema
                    .iter()
                    .find(|table| text_at(table, "table") == *name)
                    .map(|table| table_height(table, collapsed.contains(name)))
                    .unwrap_or(HEADER_H);
                positions.insert(name.clone(), (x, y));
                y += height + ROW_GAP;
            }
        }
        let width = (max_layer as f64 + 1.0) * (CARD_W + COL_GAP) - COL_GAP;
        layouts.push(ComponentLayout {
            positions,
            width,
            height: max_height,
        });
    }

    layouts.sort_by(|left, right| {
        right
            .height
            .partial_cmp(&left.height)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let max_row_width = 3.0 * CARD_W + 2.0 * COL_GAP;
    let mut result = BTreeMap::new();
    let mut cursor_x = MARGIN;
    let mut cursor_y = MARGIN;
    let mut row_height = 0.0_f64;
    for layout in layouts {
        if cursor_x > MARGIN && cursor_x + layout.width > MARGIN + max_row_width {
            cursor_x = MARGIN;
            cursor_y += row_height + ROW_GAP * 1.5;
            row_height = 0.0;
        }
        for (name, (x, y)) in layout.positions {
            result.insert(name, (cursor_x + x, cursor_y + y));
        }
        cursor_x += layout.width + COL_GAP * 1.5;
        row_height = row_height.max(layout.height);
    }
    result
}

fn canvas_bounds(
    schema: &[Value],
    positions: &BTreeMap<String, Point>,
    collapsed: &[String],
) -> (f64, f64) {
    let mut max_x = 900.0_f64;
    let mut max_y = 600.0_f64;
    for table in schema {
        let name = text_at(table, "table");
        if let Some((x, y)) = positions.get(&name) {
            max_x = max_x.max(x + CARD_W + MARGIN);
            max_y = max_y.max(y + table_height(table, collapsed.contains(&name)) + MARGIN);
        }
    }
    (max_x, max_y)
}

fn edge_path(from_pos: Point, to_pos: Point, from_y: f64, to_y: f64, from_height: f64) -> String {
    let (fx, fy) = from_pos;
    let (tx, ty) = to_pos;
    if (fx - tx).abs() < 1.0 {
        let x1 = fx + CARD_W / 2.0;
        let y1 = fy + from_height;
        let x2 = tx + CARD_W / 2.0;
        let y2 = ty;
        format!(
            "M {x1} {y1} C {x1} {}, {x2} {}, {x2} {y2}",
            y1 + 60.0,
            y2 - 60.0
        )
    } else if fx > tx {
        let x1 = fx;
        let x2 = tx + CARD_W;
        format!(
            "M {x1} {from_y} C {} {from_y}, {} {to_y}, {x2} {to_y}",
            x1 - 60.0,
            x2 + 60.0
        )
    } else {
        let x1 = fx + CARD_W;
        let x2 = tx;
        format!(
            "M {x1} {from_y} C {} {from_y}, {} {to_y}, {x2} {to_y}",
            x1 + 60.0,
            x2 - 60.0
        )
    }
}

fn svg_for(
    schema: &[Value],
    positions: &BTreeMap<String, Point>,
    collapsed: &[String],
    width: f64,
    height: f64,
) -> String {
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{width}\" height=\"{height}\" viewBox=\"0 0 {width} {height}\"><defs><marker id=\"erd-export-arrow\" viewBox=\"0 0 8 8\" refX=\"7\" refY=\"4\" markerWidth=\"7\" markerHeight=\"7\" orient=\"auto\"><path d=\"M0 0 L8 4 L0 8 Z\" fill=\"#64748b\"/></marker></defs><rect width=\"100%\" height=\"100%\" fill=\"#f8fafc\"/>"
    );
    for (from, from_col, to, to_col) in fk_edges(schema) {
        if let (Some(from_pos), Some(to_pos)) =
            (positions.get(&from).copied(), positions.get(&to).copied())
        {
            let from_table = schema.iter().find(|table| text_at(table, "table") == from);
            let to_table = schema.iter().find(|table| text_at(table, "table") == to);
            let from_index = from_table
                .map(columns_of)
                .unwrap_or_default()
                .iter()
                .position(|column| text_at(column, "name") == from_col)
                .unwrap_or(0);
            let to_index = to_table
                .map(columns_of)
                .unwrap_or_default()
                .iter()
                .position(|column| text_at(column, "name") == to_col)
                .unwrap_or(0);
            let from_folded = collapsed.contains(&from);
            let to_folded = collapsed.contains(&to);
            let from_y = if from_folded {
                from_pos.1 + HEADER_H / 2.0
            } else {
                from_pos.1 + HEADER_H + from_index as f64 * ROW_H + ROW_H / 2.0
            };
            let to_y = if to_folded {
                to_pos.1 + HEADER_H / 2.0
            } else {
                to_pos.1 + HEADER_H + to_index as f64 * ROW_H + ROW_H / 2.0
            };
            let from_height = from_table
                .map(|table| table_height(table, from_folded))
                .unwrap_or(HEADER_H);
            let path = edge_path(from_pos, to_pos, from_y, to_y, from_height);
            out.push_str(&format!("<path d=\"{path}\" fill=\"none\" stroke=\"#64748b\" stroke-width=\"1.5\" marker-end=\"url(#erd-export-arrow)\"><title>{}.{} → {}.{}</title></path>", xml_escape(&from), xml_escape(&from_col), xml_escape(&to), xml_escape(&to_col)));
        }
    }
    for table in schema {
        let name = text_at(table, "table");
        if let Some((x, y)) = positions.get(&name) {
            let columns = columns_of(table);
            let folded = collapsed.contains(&name);
            let height = table_height(table, folded);
            out.push_str(&format!("<rect x=\"{x}\" y=\"{y}\" width=\"{CARD_W}\" height=\"{height}\" rx=\"8\" fill=\"white\" stroke=\"#94a3b8\"/><rect x=\"{x}\" y=\"{y}\" width=\"{CARD_W}\" height=\"{HEADER_H}\" rx=\"8\" fill=\"#e6f9f5\"/><text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"13\">{}</text>", x + 12.0, y + 26.0, xml_escape(&name)));
            if !folded {
                for (index, column) in columns.iter().enumerate() {
                    out.push_str(&format!("<text x=\"{}\" y=\"{}\" font-family=\"monospace\" font-size=\"10\">{}</text>", x + 12.0, y + HEADER_H + 18.0 + index as f64 * ROW_H, xml_escape(&text_at(column, "name"))));
                }
            }
        }
    }
    out.push_str("</svg>");
    out
}

fn selected_row_count(table: Option<&Value>) -> u64 {
    table
        .and_then(|value| value.get("row_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0)
}

fn fit_view(canvas_w: f64, canvas_h: f64) -> (f64, f64, f64) {
    let (win_w, win_h) = web_sys::window()
        .map(|window| {
            let width = window
                .inner_width()
                .ok()
                .and_then(|value| value.as_f64())
                .unwrap_or(1280.0);
            let height = window
                .inner_height()
                .ok()
                .and_then(|value| value.as_f64())
                .unwrap_or(800.0);
            (width, height)
        })
        .unwrap_or((1280.0, 800.0));
    let avail_w = (win_w - 360.0).max(640.0);
    let avail_h = (win_h - 230.0).max(420.0);
    let zoom = ((avail_w / canvas_w.max(1.0)).min(avail_h / canvas_h.max(1.0))).clamp(0.35, 1.0);
    let pan_x = ((avail_w - canvas_w * zoom) / 2.0).max(16.0);
    let pan_y = ((avail_h - canvas_h * zoom) / 2.0).max(16.0);
    (zoom, pan_x, pan_y)
}

pub fn page(mut studio: Signal<StudioState>, active: Signal<Page>) -> Element {
    let state = studio.read().clone();
    let schema_engine = state.selected_engine();
    let schema = state.schema.clone();
    let branch = if state.selected_branch.is_empty() {
        "main".to_string()
    } else {
        state.selected_branch.clone()
    };
    let mut positions = use_signal(BTreeMap::<String, Point>::new);
    let mut layout_sig = use_signal(String::new);
    let mut dragging = use_signal(|| None::<DragState>);
    let mut zoom = use_signal(|| 0.8_f64);
    let mut pan_x = use_signal(|| 24.0_f64);
    let mut pan_y = use_signal(|| 24.0_f64);
    let mut selected = use_signal(String::new);
    let mut inspector_tab = use_signal(|| "columns".to_string());
    let mut collapsed = use_signal(Vec::<String>::new);
    let mut table_filter = use_signal(String::new);
    let mut column_filter = use_signal(String::new);

    use_effect(move || {
        let current_schema = studio.read().schema.clone();
        let sig = current_schema
            .iter()
            .map(|table| format!("{}:{}", text_at(table, "table"), columns_of(table).len()))
            .collect::<Vec<_>>()
            .join("|");
        if layout_sig() != sig {
            let collapsed_now = collapsed();
            let next = auto_layout(&current_schema, &collapsed_now);
            let (width, height) = canvas_bounds(&current_schema, &next, &collapsed_now);
            let (next_zoom, next_pan_x, next_pan_y) = fit_view(width, height);
            positions.set(next);
            zoom.set(next_zoom);
            pan_x.set(next_pan_x);
            pan_y.set(next_pan_y);
            layout_sig.set(sig);
        }
    });

    let collapsed_now = collapsed();
    let mut scene = positions();
    if scene.is_empty() {
        scene = auto_layout(&schema, &collapsed_now);
    }
    let (canvas_w, canvas_h) = canvas_bounds(&schema, &scene, &collapsed_now);

    let edges = fk_edges(&schema);
    let selected_name = selected();
    let selected_table = schema
        .iter()
        .find(|table| text_at(table, "table") == selected_name)
        .cloned();
    let selected_columns = selected_table.as_ref().map(columns_of).unwrap_or_default();
    let selected_ddl = ddl_for(&schema_engine, &selected_name, &selected_columns);
    let mut branch_options: Vec<(String, String)> = state
        .sql_branches()
        .iter()
        .map(|item| {
            let name = text_at(item, "name");
            (name.clone(), name)
        })
        .collect();
    if branch_options.is_empty() {
        branch_options.push(("main".to_string(), "main".to_string()));
    }
    let mut find_options = vec![(String::new(), "Find a table...".to_string())];
    for table in schema.iter() {
        let name = text_at(table, "table");
        find_options.push((name.clone(), name));
    }
    let needle = table_filter().trim().to_lowercase();
    let visible: Vec<Value> = schema
        .iter()
        .filter(|table| {
            needle.is_empty()
                || text_at(table, "table").to_lowercase().contains(&needle)
                || columns_of(table)
                    .iter()
                    .any(|column| text_at(column, "name").to_lowercase().contains(&needle))
        })
        .cloned()
        .collect();
    let all_ddl = schema
        .iter()
        .map(|table| ddl_for(&schema_engine, &text_at(table, "table"), &columns_of(table)))
        .collect::<Vec<_>>()
        .join("\n\n");
    let svg = svg_for(&schema, &scene, &collapsed_now, canvas_w, canvas_h);
    let total_columns: usize = schema.iter().map(|table| columns_of(table).len()).sum();
    let schema_error = state.schema_error.clone();
    let loading = state.loading;
    let toast = state.studio_toast.clone();

    rsx! {
        div { class: "page erd-page",
            if serde_json::from_str::<Value>(&state.branch_diff).ok().is_some_and(|v| v.get("instance").and_then(Value::as_str)==Some(state.sql_instance.as_str()) && v.get("branch").and_then(Value::as_str)==Some(state.selected_branch.as_str())) {
                super::branches::BranchDiffPanel { studio }
            }
            div { class: "erd-toolbar card",
                div { class: "erd-toolbar-left",
                    div { class: "erd-title-wrap",
                        span { class: "erd-title-icon", {icon_markup("chart-line")} }
                        div {
                            div { class: "erd-title-row", h1 { "Schema Visualizer" } span { class: "erd-live-badge", "LIVE ERD" } }
                            div { class: "muted", "Live branch schema · layered auto-layout · drag tables to arrange" }
                        }
                    }
                    StyledSelect { label: "Branch".to_string(), value: branch.clone(), options: branch_options.clone(), on_change: move |value: String| { selected.set(String::new()); spawn_load_schema(studio, value); }, searchable: true, leading_icon: "git-branch".to_string(), compact: true }
                    StyledSelect { label: "Find table".to_string(), value: String::new(), options: find_options.clone(), on_change: move |value: String| { if let Some((x, y)) = positions().get(&value).copied() { selected.set(value); pan_x.set(380.0 - x * zoom()); pan_y.set(250.0 - y * zoom()); } }, searchable: true, leading_icon: "search".to_string(), compact: true }
                    div { class: "input-with-icon erd-search-input", {icon_markup("filter")}
                        input { class: "input input-sm", r#type: "search", placeholder: "Filter tables or columns...", value: "{table_filter}", oninput: move |event| table_filter.set(event.value()) }
                    }
                }
                div { class: "erd-toolbar-right",
                    button { r#type: "button", class: "studio-icon-btn", title: "Zoom out", onclick: move |_| zoom.set((zoom() - 0.1).max(0.3)), {icon_markup("zoom-out")} }
                    span { class: "mono erd-zoom-readout", "{(zoom() * 100.0) as i32}%" }
                    button { r#type: "button", class: "studio-icon-btn", title: "Zoom in", onclick: move |_| zoom.set((zoom() + 0.1).min(1.8)), {icon_markup("zoom-in")} }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| {
                        let current_schema = studio.read().schema.clone();
                        let current_positions = positions();
                        let current_collapsed = collapsed();
                        let (width, height) = canvas_bounds(&current_schema, &current_positions, &current_collapsed);
                        let (next_zoom, next_pan_x, next_pan_y) = fit_view(width, height);
                        zoom.set(next_zoom);
                        pan_x.set(next_pan_x);
                        pan_y.set(next_pan_y);
                    }, {icon_markup("screen-maximise")} span { "Fit" } }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| {
                        let current_schema = studio.read().schema.clone();
                        let current_collapsed = collapsed();
                        let next = auto_layout(&current_schema, &current_collapsed);
                        let (width, height) = canvas_bounds(&current_schema, &next, &current_collapsed);
                        let (next_zoom, next_pan_x, next_pan_y) = fit_view(width, height);
                        positions.set(next);
                        zoom.set(next_zoom);
                        pan_x.set(next_pan_x);
                        pan_y.set(next_pan_y);
                    }, {icon_markup("sparkles")} span { "Auto layout" } }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| {
                        let names = studio.read().schema.iter().map(|table| text_at(table, "table")).collect::<Vec<_>>();
                        if collapsed().len() == names.len() { collapsed.set(Vec::new()); }
                        else { collapsed.set(names); }
                    }, {icon_markup("layout-columns")} span { "Collapse all" } }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { let _ = api::copy_to_clipboard(&all_ddl.clone()); studio.write().studio_toast = "Schema SQL copied".to_string(); }, {icon_markup("copy")} span { "Copy SQL" } }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { let text = markdown_for(&studio.read().schema); let _ = api::copy_to_clipboard(&text); studio.write().studio_toast = "Schema Markdown copied".to_string(); }, {icon_markup("copy")} span { "Copy Markdown" } }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { let _ = api::download_text("backwrite_schema.svg", &svg.clone(), "image/svg+xml"); }, {icon_markup("download")} span { "SVG" } }
                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { let text = markdown_for(&studio.read().schema); let _ = api::download_text("backwrite_schema.md", &text, "text/markdown"); }, {icon_markup("download")} span { "Markdown" } }
                    button { r#type: "button", class: "studio-icon-btn", title: "Refresh schema", onclick: move |_| spawn_load_schema(studio, branch.clone()), {icon_markup("refresh")} }
                }
            }
            if !schema_error.is_empty() { div { class: "alert alert-error", "{schema_error}" } }
            div { class: "erd-shell erd-shell-canvas",
                div { class: "erd-map-canvas",
                    onmousedown: move |event| { let point = event.client_coordinates(); dragging.set(Some(("pan".to_string(), point.x, point.y, pan_x(), pan_y()))); },
                    onmousemove: move |event| {
                        if let Some((kind, start_x, start_y, origin_x, origin_y)) = dragging() {
                            let point = event.client_coordinates();
                            if kind == "pan" { pan_x.set(origin_x + point.x - start_x); pan_y.set(origin_y + point.y - start_y); }
                            else if let Some(name) = kind.strip_prefix("table:") {
                                let mut next = positions();
                                next.insert(name.to_string(), (origin_x + (point.x - start_x) / zoom(), origin_y + (point.y - start_y) / zoom()));
                                positions.set(next);
                            }
                        }
                    },
                    onmouseup: move |_| dragging.set(None),
                    onmouseleave: move |_| dragging.set(None),
                    if schema.is_empty() {
                        if loading { div { class: "erd-empty-state", span { class: "studio-spinner" } span { "Loading live schema..." } } }
                        else { {empty_state("No schema tables loaded", "Select a branch with a readable database or refresh the schema.")} }
                    } else if visible.is_empty() { div { class: "erd-empty-state", "No tables match this filter." } }
                    else {
                        div { class: "erd-map-inner", style: "width: {canvas_w}px; height: {canvas_h}px; transform: translate({pan_x}px, {pan_y}px) scale({zoom});",
                            svg { class: "erd-relationship-layer", width: "{canvas_w}", height: "{canvas_h}", view_box: "0 0 {canvas_w} {canvas_h}",
                                defs { marker { id: "erd-arrow", view_box: "0 0 8 8", ref_x: "7", ref_y: "4", marker_width: "7", marker_height: "7", orient: "auto", path { d: "M0 0 L8 4 L0 8 Z", fill: "#64748b" } } }
                                for (from, from_col, to, to_col) in edges.iter() {
                                    if let (Some(from_pos), Some(to_pos)) = (scene.get(from).copied(), scene.get(to).copied()) {
                                        {
                                            let from_table = schema.iter().find(|table| text_at(table, "table") == *from);
                                            let to_table = schema.iter().find(|table| text_at(table, "table") == *to);
                                            let from_index = from_table.map(columns_of).unwrap_or_default().iter().position(|column| text_at(column, "name") == *from_col).unwrap_or(0);
                                            let to_index = to_table.map(columns_of).unwrap_or_default().iter().position(|column| text_at(column, "name") == *to_col).unwrap_or(0);
                                            let from_folded = collapsed_now.contains(from);
                                            let to_folded = collapsed_now.contains(to);
                                            let from_y = if from_folded { from_pos.1 + HEADER_H / 2.0 } else { from_pos.1 + HEADER_H + from_index as f64 * ROW_H + ROW_H / 2.0 };
                                            let to_y = if to_folded { to_pos.1 + HEADER_H / 2.0 } else { to_pos.1 + HEADER_H + to_index as f64 * ROW_H + ROW_H / 2.0 };
                                            let from_height = from_table.map(|table| table_height(table, from_folded)).unwrap_or(HEADER_H);
                                            let path_data = edge_path(from_pos, to_pos, from_y, to_y, from_height);
                                            let edge_class = if selected_name == *from || selected_name == *to { "erd-relationship-edge erd-relationship-edge-active" } else { "erd-relationship-edge" };
                                            rsx! { path { d: "{path_data}", class: "{edge_class}", marker_end: "url(#erd-arrow)" } }
                                        }
                                    }
                                }
                            }
                            for table in visible.iter() {
                                {
                                    let name = text_at(table, "table");
                                    let cols = columns_of(table);
                                    let (x, y) = scene.get(&name).copied().unwrap_or((MARGIN, MARGIN));
                                    let folded = collapsed_now.contains(&name);
                                    let card_class = if selected_name == name { "erd-node erd-node-selected" } else { "erd-node" };
                                    let drag_name = format!("table:{name}");
                                    let row_count = table.get("row_count").and_then(Value::as_u64).unwrap_or(0);
                                    let card_name = name.clone();
                                    let collapse_name = name.clone();
                                    rsx! {
                                        div { class: "{card_class}", style: "left: {x}px; top: {y}px; width: {CARD_W}px;",
                                            onmousedown: move |event| { event.stop_propagation(); selected.set(card_name.clone()); let point = event.client_coordinates(); dragging.set(Some((drag_name.clone(), point.x, point.y, x, y))); },
                                            div { class: "erd-node-head",
                                                div { class: "erd-node-title", {icon_markup("database")} span { class: "mono", "{name}" } }
                                                button { r#type: "button", class: "studio-icon-btn erd-collapse-btn", title: if folded { "Expand table" } else { "Collapse table" }, onclick: move |event| {
                                                    event.stop_propagation(); let table_name = collapse_name.clone(); let mut next = collapsed();
                                                    if next.contains(&table_name) { next.retain(|item| item != &table_name); } else { next.push(table_name); }
                                                    collapsed.set(next);
                                                }, {icon_markup(if folded { "plus" } else { "minus" })} }
                                            }
                                            if !folded {
                                                div { class: "erd-node-columns",
                                                    for column in cols.iter() {
                                                        { let name = text_at(column, "name"); let kind = text_at(column, "data_type"); let flag = if bool_at(column, "primary_key") { "PK" } else if bool_at(column, "unique") { "UQ" } else if bool_at(column, "not_null") { "◆" } else { "○" }; rsx! { div { class: "erd-node-column", span { class: "erd-node-flag", "{flag}" } span { class: "mono erd-node-column-name", "{name}" } span { class: "mono muted erd-node-column-type", "{kind}" } } } }
                                                    }
                                                }
                                            }
                                            div { class: "erd-node-foot mono muted", "{row_count} rows · {cols.len()} columns · {cluster_for(&name)}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "erd-canvas-status mono muted", "{visible.len()} / {schema.len()} tables · {total_columns} columns · {edges.len()} foreign keys · branch {branch}" }
                    if !schema.is_empty() {
                        div { class: "erd-minimap",
                            div { class: "erd-minimap-label mono", "MINIMAP" }
                            svg { width: "220", height: "130", view_box: "0 0 {canvas_w} {canvas_h}",
                                for table in schema.iter() {
                                    { let name = text_at(table, "table"); if let Some((x, y)) = scene.get(&name) { let height = table_height(table, collapsed_now.contains(&name)); let class_name = if name == selected_name { "erd-minimap-node erd-minimap-selected" } else { "erd-minimap-node" }; rsx! { rect { x: "{x}", y: "{y}", width: "{CARD_W}", height: "{height}", rx: "5", class: "{class_name}" } } } else { rsx! {} } }
                                }
                            }
                        }
                    }
                }
                if selected_table.is_some() {
                    aside { class: "erd-inspector",
                        div { class: "erd-inspector-head",
                            div {
                                div { class: "erd-inspector-title-row", {icon_markup("database")} span { class: "mono strong", "{selected_name}" } }
                                div { class: "muted", "{selected_row_count(selected_table.as_ref())} rows · {selected_columns.len()} columns · {cluster_for(&selected_name)}" }
                            }
                            button { r#type: "button", class: "studio-icon-btn", title: "Close inspector", onclick: move |_| selected.set(String::new()), {icon_markup("cross")} }
                        }
                        div { class: "erd-inspector-actions",
                            button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: { let engine = schema_engine.clone(); move |_| { let table = selected(); studio.write().sql_input = format!("SELECT * FROM {} LIMIT 50;", quote_ident(&engine, &table)); studio.write().studio_tab = "sql".to_string(); navigate(active, Page::Sql); } }, {icon_markup("media-play")} span { "Open in SQL Scratchpad" } }
                            button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { studio.write().selected_table = selected(); studio.write().studio_tab = "data".to_string(); navigate(active, Page::TableStudio); }, {icon_markup("layout-grid")} span { "Open in Table Studio" } }
                        }
                        div { class: "erd-inspector-tabs",
                            for (id, label) in [("columns", "Columns"), ("relations", "Relations"), ("indexes", "Indexes"), ("policies", "RLS"), ("ddl", "DDL")] {
                                { let current = inspector_tab() == id; let key = id.to_string(); let class_name = if current { "erd-inspector-tab erd-inspector-tab-active" } else { "erd-inspector-tab" }; rsx! { button { r#type: "button", class: "{class_name}", onclick: move |_| inspector_tab.set(key.clone()), "{label}" } } }
                            }
                        }
                        div { class: "erd-inspector-body",
                            if inspector_tab() == "columns" {
                                div { class: "erd-inspector-controls",
                                    input { class: "input input-sm", placeholder: "Filter columns...", value: "{column_filter}", oninput: move |event| column_filter.set(event.value()) }
                                    button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { let names = selected_columns.iter().map(|column| text_at(column, "name")).collect::<Vec<_>>().join(", "); let _ = api::copy_to_clipboard(&names); studio.write().studio_toast = "Column names copied".to_string(); }, {icon_markup("copy")} span { "Copy names" } }
                                }
                                table { class: "erd-inspector-table",
                                    thead { tr { th { "Column" } th { "Type" } th { "Flags / default" } } }
                                    tbody {
                                        for column in selected_columns.iter().filter(|column| column_filter().trim().is_empty() || text_at(column, "name").to_lowercase().contains(&column_filter().trim().to_lowercase())) {
                                            { let name = text_at(column, "name"); let kind = text_at(column, "data_type"); let mut flags = Vec::new(); if bool_at(column, "primary_key") { flags.push("PK".to_string()); } if bool_at(column, "unique") { flags.push("Unique".to_string()); } if bool_at(column, "not_null") { flags.push("Not null".to_string()); } let default = text_value(column, "default_value"); let suffix = if default.is_empty() { String::new() } else { format!(" · default {default}") }; let flag_text = format!("{}{suffix}", flags.join(" · ")); rsx! { tr { td { class: "mono strong", "{name}" } td { class: "mono muted", "{kind}" } td { class: "mono muted", "{flag_text}" } } } }
                                        }
                                    }
                                }
                            } else if inspector_tab() == "relations" {
                                div { class: "erd-relation-list",
                                    for edge in edges.iter().filter(|edge| edge.0 == selected_name || edge.2 == selected_name) {
                                        { let from = edge.0.clone(); let from_col = edge.1.clone(); let to = edge.2.clone(); let to_col = edge.3.clone(); let goto = to.clone(); rsx! { div { class: "erd-relation-item mono", span { "{from}.{from_col}" } span { class: "erd-relation-arrow", "→" } span { "{to}.{to_col}" } button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { if let Some((x, y)) = positions().get(&goto).copied() { selected.set(goto.clone()); pan_x.set(380.0 - x * zoom()); pan_y.set(250.0 - y * zoom()); } }, "View" } } } }
                                    }
                                    if !edges.iter().any(|edge| edge.0 == selected_name || edge.2 == selected_name) { div { class: "erd-empty-state", "No foreign-key relationships were returned for this table." } }
                                }
                            } else if inspector_tab() == "indexes" {
                                div { class: "erd-relation-list",
                                    if let Some(indexes) = selected_table.as_ref().and_then(|table| table.get("indexes")).and_then(Value::as_array) {
                                        for index in indexes.iter() {
                                            { let name = text_at(index, "name"); let kind = if bool_at(index, "unique") { "Unique" } else { "Index" }; let columns = index.get("columns").and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", ")).unwrap_or_default(); rsx! { div { class: "erd-relation-item erd-index-item", div { class: "strong mono", "{name}" } span { class: "mono muted", "{kind}" } span { class: "mono", "{columns}" } } } }
                                        }
                                    }
                                    if selected_table.as_ref().and_then(|table| table.get("indexes")).and_then(Value::as_array).map(Vec::is_empty).unwrap_or(true) { div { class: "erd-empty-state", "No indexes were returned for this table." } }
                                }
                            } else if inspector_tab() == "policies" {
                                div { class: "erd-relation-list",
                                    for column in selected_columns.iter().filter(|column| !text_at(column, "policy").is_empty() && text_at(column, "policy") != "plain") {
                                        { let name = text_at(column, "name"); let policy = text_at(column, "policy"); let short = if policy.to_uppercase().contains("DENY") { "hidden" } else if policy.to_uppercase().contains("BLIND") { "blind" } else if policy.to_uppercase().contains("MASK") { "masked" } else if policy.to_uppercase().contains("ENCRYPT") { "encrypted" } else { "plain" }; let tone = if short == "hidden" { "red" } else { "amber" }; rsx! { div { class: "erd-relation-item", span { class: "mono", "{name}" } {badge(short, tone)} } } }
                                    }
                                    if selected_columns.iter().all(|column| text_value(column, "policy").is_empty() || text_value(column, "policy") == "plain") { div { class: "erd-empty-state", "No non-default column policies were returned." } }
                                }
                            } else {
                                pre { class: "sql-plan-box sql-plan-box-light", "{selected_ddl}" }
                            }
                        }
                        div { class: "erd-inspector-foot",
                            button { r#type: "button", class: "btn btn-secondary btn-sm", onclick: move |_| { let _ = api::copy_to_clipboard(&selected_ddl); studio.write().studio_toast = "Table DDL copied".to_string(); }, {icon_markup("copy")} span { "Copy DDL" } }
                        }
                    }
                }
            }
            if !toast.is_empty() {
                div { class: "sql-toast",
                    span { "{toast}" }
                    button { r#type: "button", class: "sql-toast-close", onclick: move |_| studio.write().studio_toast.clear(), {icon_markup("cross")} }
                }
            }
        }
    }
}
