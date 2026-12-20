// SPDX-License-Identifier: Apache-2.0

//! Canvas, palette, inspector dock and modals for the ComfyUI execution graph page.

use super::agents::engine_adaptation;
use super::comfy_model::*;
use super::comfy_runner::*;
use crate::api;
use crate::state::StudioState;
use crate::ui::StyledSelect;
use dioxus::prelude::*;
use serde_json::{json, Value};

pub fn palette(mut ui: Signal<ComfyUi>, snapshot: &ComfyUi) -> Element {
    let needle = snapshot.palette_search.trim().to_lowercase();
    let family_key = snapshot.palette_family.clone();
    let matching: Vec<NodeSpec> = catalog()
        .iter()
        .filter(|spec| {
            let family_ok = family_key == "all" || spec.family.key() == family_key;
            let search_ok = needle.is_empty()
                || spec.label.to_lowercase().contains(&needle)
                || spec.summary.to_lowercase().contains(&needle)
                || spec.key.to_lowercase().contains(&needle);
            family_ok && search_ok
        })
        .cloned()
        .collect();
    let mut sections: Vec<(String, String, Vec<NodeSpec>)> = Vec::new();
    for family in FAMILIES {
        let items: Vec<NodeSpec> = matching
            .iter()
            .filter(|spec| spec.family == family)
            .cloned()
            .collect();
        if items.is_empty() {
            continue;
        }
        if family == Family::Execution {
            for group in EXEC_GROUPS {
                let list: Vec<NodeSpec> = items
                    .iter()
                    .filter(|spec| spec.group == group)
                    .cloned()
                    .collect();
                if !list.is_empty() {
                    sections.push((
                        format!("{} · {}", family.label(), group),
                        family.color().to_string(),
                        list,
                    ));
                }
            }
        } else {
            sections.push((
                family.label().to_string(),
                family.color().to_string(),
                items,
            ));
        }
    }
    let count_label = format!("{} of {} nodes and tools", matching.len(), catalog().len());
    let active_family = snapshot.palette_family.clone();
    let palette_style = format!("--comfy-palette-w: {:.0}px;", snapshot.palette_width);
    rsx! {
        aside { class: "comfy-palette", style: "{palette_style}",
            div { class: "comfy-palette-head",
                div { class: "comfy-palette-title-row",
                    div { class: "comfy-panel-title", "Add Node" }
                    button {
                        id: "comfy-palette-close",
                        class: "comfy-icon-btn",
                        title: "Collapse palette",
                        onclick: move |_| ui.write().palette_open = false,
                        "×"
                    }
                }
                div { class: "comfy-panel-sub", "{count_label}" }
                input {
                    id: "comfy-palette-search",
                    class: "input input-sm",
                    placeholder: "Search nodes and tools...",
                    value: "{snapshot.palette_search}",
                    oninput: move |event| ui.write().palette_search = event.value()
                }
                div { class: "comfy-family-row",
                    button {
                        class: if active_family == "all" { "comfy-fam comfy-fam-active" } else { "comfy-fam" },
                        onclick: move |_| ui.write().palette_family = "all".to_string(),
                        "All"
                    }
                    for family in FAMILIES {
                        {
                            let active = active_family == family.key();
                            let key = family.key().to_string();
                            let label = family.short();
                            rsx! {
                                button {
                                    class: if active { "comfy-fam comfy-fam-active" } else { "comfy-fam" },
                                    onclick: move |_| ui.write().palette_family = key.clone(),
                                    "{label}"
                                }
                            }
                        }
                    }
                }
            }
            div { class: "comfy-palette-list",
                if sections.is_empty() {
                    div { class: "comfy-empty", "No nodes match this search." }
                }
                for (title, color, list) in sections.iter() {
                    div { class: "comfy-family-block",
                        div { class: "comfy-family-title",
                            span { class: "comfy-fam-dot", style: "background: {color};" }
                            span { "{title}" }
                        }
                        for spec in list.iter() {
                            {palette_item(ui, spec)}
                        }
                    }
                }
            }
        }
    }
}

fn palette_item(mut ui: Signal<ComfyUi>, spec: &NodeSpec) -> Element {
    let key = spec.key.clone();
    let drag_key = key.clone();
    let label = spec.label.clone();
    let title = format!("Click to add, or drag onto the canvas — {}", spec.summary);
    let family_color = spec.family.color().to_string();
    let outputs: Vec<Sock> = spec.outputs.clone();
    let inputs: Vec<Sock> = spec.inputs.clone();
    rsx! {
        button {
            class: "comfy-palette-item",
            title: "{title}",
            draggable: "true",
            ondragstart: move |_| {
                ui.write().drag_palette_key = drag_key.clone();
            },
            ondragend: move |_| {
                let mut state = ui.write();
                state.drag_palette_key.clear();
                state.drop_hover = false;
            },
            onclick: move |_| add_node(ui, key.clone(), None),
            span { class: "comfy-fam-dot", style: "background: {family_color};" }
            span { class: "comfy-palette-label", "{label}" }
            span { class: "comfy-palette-ports",
                for sock in inputs.iter() {
                    span { class: "comfy-mini-port comfy-mini-in", style: "border-color: {sock.color()};" }
                }
                for sock in outputs.iter() {
                    span { class: "comfy-mini-port", style: "border-color: {sock.color()};" }
                }
            }
        }
    }
}

pub fn canvas(mut ui: Signal<ComfyUi>, snapshot: &ComfyUi) -> Element {
    let graph = snapshot.graph.clone();
    let zoom = snapshot.zoom;
    let pan_x = snapshot.pan_x;
    let pan_y = snapshot.pan_y;
    let zoom_label = format!("{:.0}%", zoom * 100.0);
    let mut stage_w = 1400.0f64;
    let mut stage_h = 800.0f64;
    for node in graph.nodes.iter() {
        let width = node_visual_width(node);
        let height = spec_for(&node.key)
            .map(|spec| node_visual_height(node, &spec))
            .unwrap_or(node.h);
        stage_w = stage_w.max(node.x + width + 80.0);
        stage_h = stage_h.max(node.y + height + 80.0);
    }
    let viewport_class = if snapshot.drop_hover {
        "comfy-canvas-viewport comfy-canvas-drop"
    } else {
        "comfy-canvas-viewport"
    };
    let context_items: Vec<NodeSpec> = if snapshot.context_menu.is_some() {
        let needle = snapshot.context_query.trim().to_lowercase();
        catalog()
            .iter()
            .filter(|spec| {
                needle.is_empty()
                    || spec.label.to_lowercase().contains(&needle)
                    || spec.summary.to_lowercase().contains(&needle)
            })
            .take(24)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    let snap_class = if snapshot.snap {
        "comfy-tool-btn comfy-tool-on"
    } else {
        "comfy-tool-btn"
    };
    let lock_class = if snapshot.pan_lock {
        "comfy-tool-btn comfy-tool-on"
    } else {
        "comfy-tool-btn"
    };
    let minimap_class = if snapshot.minimap {
        "comfy-tool-btn comfy-tool-on"
    } else {
        "comfy-tool-btn"
    };
    let dry_class = if snapshot.prompt.dry_run {
        "comfy-tool-btn comfy-tool-dry"
    } else {
        "comfy-tool-btn"
    };
    let snap_on = snapshot.snap;
    let lock_on = snapshot.pan_lock;
    let minimap_on = snapshot.minimap;
    let dry_on = snapshot.prompt.dry_run;

    rsx! {
        div { class: "comfy-canvas-wrap",
            div {
                id: "comfy-canvas-viewport",
                class: "{viewport_class}",
                onmousedown: move |event| {
                    let point = event.client_coordinates();
                    let mut state = ui.write();
                    state.context_menu = None;
                    if !state.pan_lock {
                        state.drag = Some(DragState {
                            kind: "pan".to_string(),
                            node_id: String::new(),
                            dir: String::new(),
                            start_x: point.x,
                            start_y: point.y,
                            origin_x: state.pan_x,
                            origin_y: state.pan_y,
                            origin_w: 0.0,
                            origin_h: 0.0,
                        });
                    }
                },
                onmousemove: move |event| {
                    let point = event.client_coordinates();
                    let mut state = ui.write();
                    if state.linking.is_some() {
                        let world = world_from_client(point.x, point.y, state.pan_x, state.pan_y, state.zoom);
                        state.mouse_world = world;
                    }
                    if let Some(drag) = state.drag.clone() {
                        if drag.kind == "pan" {
                            state.pan_x = drag.origin_x + point.x - drag.start_x;
                            state.pan_y = drag.origin_y + point.y - drag.start_y;
                        } else if drag.kind == "node" {
                            let zoom = state.zoom.max(0.1);
                            let mut nx = drag.origin_x + (point.x - drag.start_x) / zoom;
                            let mut ny = drag.origin_y + (point.y - drag.start_y) / zoom;
                            if state.snap {
                                nx = (nx / 20.0).round() * 20.0;
                                ny = (ny / 20.0).round() * 20.0;
                            }
                            nx = nx.max(MIN_NODE_X);
                            ny = ny.max(MIN_NODE_Y);
                            if let Some(node) = state.graph.nodes.iter_mut().find(|node| node.id == drag.node_id) {
                                node.x = nx;
                                node.y = ny;
                            }
                        } else if drag.kind == "resize" {
                            let zoom = state.zoom.max(0.1);
                            let dx = (point.x - drag.start_x) / zoom;
                            let dy = (point.y - drag.start_y) / zoom;
                            let dir = drag.dir.clone();
                            let snap = state.snap;
                            if let Some(node) = state.graph.nodes.iter_mut().find(|node| node.id == drag.node_id) {
                                let min_h = spec_for(&node.key).map(|spec| node_min_height(&spec)).unwrap_or(MIN_NODE_H);
                                let min_w = MIN_NODE_W;
                                let mut x = drag.origin_x;
                                let mut y = drag.origin_y;
                                let mut w = drag.origin_w;
                                let mut h = drag.origin_h;
                                if dir.contains('e') {
                                    w = (drag.origin_w + dx).max(min_w);
                                }
                                if dir.contains('s') {
                                    h = (drag.origin_h + dy).max(min_h);
                                }
                                if dir.contains('w') {
                                    let mut new_x = (drag.origin_x + dx).max(MIN_NODE_X);
                                    let max_x = drag.origin_x + drag.origin_w - min_w;
                                    if new_x > max_x {
                                        new_x = max_x;
                                    }
                                    w = drag.origin_x + drag.origin_w - new_x;
                                    x = new_x;
                                }
                                if dir.contains('n') {
                                    let mut new_y = (drag.origin_y + dy).max(MIN_NODE_Y);
                                    let max_y = drag.origin_y + drag.origin_h - min_h;
                                    if new_y > max_y {
                                        new_y = max_y;
                                    }
                                    h = drag.origin_y + drag.origin_h - new_y;
                                    y = new_y;
                                }
                                if snap {
                                    x = ((x / 20.0).round() * 20.0).max(MIN_NODE_X);
                                    y = ((y / 20.0).round() * 20.0).max(MIN_NODE_Y);
                                    w = (w / 20.0).round() * 20.0;
                                    h = (h / 20.0).round() * 20.0;
                                }
                                w = w.max(min_w);
                                h = h.max(min_h);
                                node.x = x;
                                node.y = y;
                                node.w = w;
                                node.h = h;
                            }
                        }
                    }
                },
                onmouseup: move |event| {
                    let had_drag = {
                        let mut state = ui.write();
                        let graph_drag = state
                            .drag
                            .as_ref()
                            .map(|drag| matches!(drag.kind.as_str(), "pan" | "node" | "resize"))
                            .unwrap_or(false);
                        if graph_drag {
                            state.drag = None;
                        }
                        graph_drag
                    };
                    if had_drag {
                        event.stop_propagation();
                        let updated = ui.read().clone();
                        persist_ui(&updated);
                    }
                },
                onmouseleave: move |_| {
                    let had_drag = {
                        let mut state = ui.write();
                        let graph_drag = state
                            .drag
                            .as_ref()
                            .map(|drag| matches!(drag.kind.as_str(), "pan" | "node" | "resize"))
                            .unwrap_or(false);
                        if graph_drag {
                            state.drag = None;
                        }
                        graph_drag
                    };
                    if had_drag {
                        let updated = ui.read().clone();
                        persist_ui(&updated);
                    }
                },
                ondragover: move |event| {
                    if !ui.read().drag_palette_key.is_empty() {
                        event.prevent_default();
                        ui.write().drop_hover = true;
                    }
                },
                ondragleave: move |_| {
                    if ui.read().drop_hover {
                        ui.write().drop_hover = false;
                    }
                },
                ondrop: move |event| {
                    let point = event.client_coordinates();
                    let (drag_key, px, py, pz) = {
                        let state = ui.read();
                        (state.drag_palette_key.clone(), state.pan_x, state.pan_y, state.zoom)
                    };
                    {
                        let mut state = ui.write();
                        state.drag_palette_key.clear();
                        state.drop_hover = false;
                    }
                    if drag_key.is_empty() {
                        return;
                    }
                    event.prevent_default();
                    event.stop_propagation();
                    let world = world_from_client(point.x, point.y, px, py, pz);
                    add_node(ui, drag_key, Some(((world.0 - 40.0).max(0.0), (world.1 - 20.0).max(0.0))));
                },
                oncontextmenu: move |event| {
                    event.prevent_default();
                    let point = event.client_coordinates();
                    let (left, top, _, _) = viewport_rect();
                    let (px, py, pz) = {
                        let state = ui.read();
                        (state.pan_x, state.pan_y, state.zoom)
                    };
                    let world = world_from_client(point.x, point.y, px, py, pz);
                    let mut state = ui.write();
                    state.context_menu = Some((world.0, world.1, point.x - left, point.y - top));
                    state.context_query.clear();
                },

                div { class: "comfy-toolbar", onmousedown: move |event| event.stop_propagation(),
                    button { id: "comfy-zoom-out", class: "comfy-tool-btn", title: "Zoom out", onclick: move |_| { { let mut state = ui.write(); state.zoom = (state.zoom - 0.1).clamp(0.3, 1.8); } let updated = ui.read().clone(); persist_ui(&updated); }, "−" }
                    span { id: "comfy-zoom-readout", class: "comfy-zoom mono", "{zoom_label}" }
                    button { id: "comfy-zoom-in", class: "comfy-tool-btn", title: "Zoom in", onclick: move |_| { { let mut state = ui.write(); state.zoom = (state.zoom + 0.1).clamp(0.3, 1.8); } let updated = ui.read().clone(); persist_ui(&updated); }, "+" }
                    button { id: "comfy-fit", class: "comfy-tool-btn", title: "Fit graph to view", onclick: move |_| { fit_view(ui); let updated = ui.read().clone(); persist_ui(&updated); }, "Fit" }
                    span { class: "comfy-tool-sep" }
                    button { id: "comfy-pan-lock", class: "{lock_class}", title: if lock_on { "Unlock canvas panning" } else { "Lock canvas panning" }, onclick: move |_| { { let mut state = ui.write(); state.pan_lock = !lock_on; } let updated = ui.read().clone(); persist_ui(&updated); }, "Pan lock" }
                    button { id: "comfy-snap", class: "{snap_class}", title: "Snap nodes to 20px grid", onclick: move |_| { { let mut state = ui.write(); state.snap = !snap_on; } let updated = ui.read().clone(); persist_ui(&updated); }, "Snap" }
                    button { id: "comfy-minimap", class: "{minimap_class}", title: "Toggle minimap", onclick: move |_| { { let mut state = ui.write(); state.minimap = !minimap_on; } let updated = ui.read().clone(); persist_ui(&updated); }, "Minimap" }
                    button { id: "comfy-auto-layout", class: "comfy-tool-btn", title: "Auto-layout nodes by topology", onclick: move |_| apply_auto_layout(ui), "Auto-Layout" }
                    button { id: "comfy-export", class: "comfy-tool-btn", title: "Export workflow JSON", onclick: move |_| {
                        let current = ui.read().clone();
                        let payload = json!({
                            "format": "backwrite-comfy-workflow/v1",
                            "workflow": current.workflow.clone(),
                            "graph": graph_json(&current.graph),
                            "view": {"zoom": current.zoom, "pan_x": current.pan_x, "pan_y": current.pan_y},
                            "prompt": prompt_json(&current.prompt),
                        });
                        let text = serde_json::to_string_pretty(&payload).unwrap_or_default();
                        let _ = api::download_text("backwrite_comfy_workflow.json", &text, "application/json");
                        ui.write().toast = "Workflow JSON exported.".to_string();
                    }, "Export JSON" }
                    button { id: "comfy-import", class: "comfy-tool-btn", title: "Import workflow JSON", onclick: move |_| { let mut state = ui.write(); state.modal = "import".to_string(); state.import_text.clear(); state.modal_error.clear(); }, "Import JSON" }
                    span { class: "comfy-tool-sep" }
                    button { id: "comfy-dry-run", class: "{dry_class}", title: "Trace AST → Policy → Mask without mutating branch data", onclick: move |_| { { let mut state = ui.write(); state.prompt.dry_run = !dry_on; } let updated = ui.read().clone(); persist_ui(&updated); }, if dry_on { "Dry-Run ON" } else { "Dry-Run" } }
                }

                div {
                    class: "comfy-stage",
                    style: "width: {stage_w}px; height: {stage_h}px; transform: translate({pan_x}px, {pan_y}px) scale({zoom}); transform-origin: 0 0;",
                    svg { class: "comfy-wires", width: "{stage_w}", height: "{stage_h}", view_box: "0 0 {stage_w} {stage_h}",
                        for edge in graph.edges.iter() {
                            {wire_element(&graph, snapshot, edge)}
                        }
                        if let Some((from_id, from_port)) = snapshot.linking.clone() {
                            {preview_wire(&graph, snapshot, &from_id, from_port)}
                        }
                    }
                    for node in graph.nodes.iter() {
                        {node_card(ui, snapshot, node)}
                    }
                }

                if snapshot.minimap {
                    div { class: "comfy-minimap", onmousedown: move |event| event.stop_propagation(),
                        div { class: "comfy-minimap-label mono", "MINIMAP · {zoom_label}" }
                        svg { width: "190", height: "110", view_box: "0 0 {stage_w} {stage_h}",
                            for node in graph.nodes.iter() {
                                {
                                    let width = node_visual_width(node);
                                    let height = spec_for(&node.key).map(|spec| node_visual_height(node, &spec)).unwrap_or(node.h);
                                    let class = if snapshot.selected == node.id { "comfy-mini-node comfy-mini-selected" } else { "comfy-mini-node" };
                                    rsx! { rect { x: "{node.x}", y: "{node.y}", width: "{width}", height: "{height}", rx: "8", class: "{class}" } }
                                }
                            }
                        }
                    }
                }

                if let Some((wx, wy, rx, ry)) = snapshot.context_menu {
                    div { class: "comfy-context-menu", style: "left: {rx}px; top: {ry}px;", onmousedown: move |event| event.stop_propagation(),
                        input { id: "comfy-context-search", class: "input input-sm", placeholder: "Search nodes...", value: "{snapshot.context_query}", oninput: move |event| ui.write().context_query = event.value() }
                        div { class: "comfy-context-list",
                            for spec in context_items.iter() {
                                {
                                    let key = spec.key.clone();
                                    let label = format!("{} · {}", spec.label, spec.family.short());
                                    rsx! { button { class: "comfy-context-item", onclick: move |_| add_node(ui, key.clone(), Some((wx, wy))), "{label}" } }
                                }
                            }
                            if context_items.is_empty() {
                                div { class: "comfy-empty", "No matching node" }
                            }
                        }
                    }
                }

                if !snapshot.feedback.is_empty() {
                    div { class: if snapshot.feedback_ok { "comfy-feedback comfy-feedback-ok" } else { "comfy-feedback comfy-feedback-bad" }, onmousedown: move |event| event.stop_propagation(),
                        span { "{snapshot.feedback}" }
                        button { class: "comfy-icon-btn", onclick: move |_| ui.write().feedback.clear(), "×" }
                    }
                }
            }
            div { class: "comfy-legend",
                for sock in ALL_SOCKETS.iter() {
                    span { class: "comfy-legend-item", title: "{sock.carries()}",
                        span { class: "comfy-legend-dot", style: "border-color: {sock.color()};" }
                        span { "{sock.label()}" }
                    }
                }
            }
        }
    }
}

const ALL_SOCKETS: [Sock; 7] = [
    Sock::AgentSession,
    Sock::McpCall,
    Sock::BranchCtx,
    Sock::QueryAst,
    Sock::PolicyVerdict,
    Sock::MaskedResult,
    Sock::AuditEvent,
];

fn edge_path_d(x1: f64, y1: f64, x2: f64, y2: f64) -> String {
    let dx = ((x2 - x1).abs() * 0.5).max(50.0);
    format!(
        "M {x1:.1} {y1:.1} C {:.1} {y1:.1}, {:.1} {y2:.1}, {x2:.1} {y2:.1}",
        x1 + dx,
        x2 - dx
    )
}

fn wire_element(graph: &Graph, snapshot: &ComfyUi, edge: &GEdge) -> Element {
    let Some(from_node) = graph.nodes.iter().find(|node| node.id == edge.from) else {
        return rsx! {};
    };
    let Some(to_node) = graph.nodes.iter().find(|node| node.id == edge.to) else {
        return rsx! {};
    };
    let (Some(from_spec), Some(_to_spec)) = (spec_for(&from_node.key), spec_for(&to_node.key))
    else {
        return rsx! {};
    };
    let Some(sock) = from_spec.outputs.get(edge.from_port) else {
        return rsx! {};
    };
    let x1 = from_node.x + node_visual_width(from_node);
    let y1 = port_y(from_node, edge.from_port);
    let x2 = to_node.x;
    let y2 = port_y(to_node, edge.to_port);
    let d = edge_path_d(x1, y1, x2, y2);
    let mut class = String::from("comfy-wire");
    if to_node.status == NodeStatus::Blocked {
        class.push_str(" comfy-wire-blocked");
    } else if from_node.status == NodeStatus::Done || from_node.status == NodeStatus::Running {
        if matches!(
            to_node.status,
            NodeStatus::Done | NodeStatus::Running | NodeStatus::DryRun
        ) {
            class.push_str(" comfy-wire-active");
        }
    }
    if *sock == Sock::PolicyVerdict {
        let outcome = snapshot
            .last_decision
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(outcome, "ALLOW" | "ALLOW_MASKED" | "DRY_RUN") {
            class.push_str(" comfy-wire-allow");
        }
    }
    let stroke = sock.color();
    let key = edge.id.clone();
    rsx! {
        path {
            key: "{key}",
            d: "{d}",
            class: "{class}",
            stroke: "{stroke}",
            fill: "none",
            stroke_width: "2.4",
            stroke_linecap: "round",
        }
    }
}

fn preview_wire(graph: &Graph, snapshot: &ComfyUi, from_id: &str, from_port: usize) -> Element {
    let Some(from_node) = graph.nodes.iter().find(|node| node.id == from_id) else {
        return rsx! {};
    };
    let Some(from_spec) = spec_for(&from_node.key) else {
        return rsx! {};
    };
    let Some(sock) = from_spec.outputs.get(from_port) else {
        return rsx! {};
    };
    let x1 = from_node.x + node_visual_width(from_node);
    let y1 = port_y(from_node, from_port);
    let (x2, y2) = snapshot.mouse_world;
    let d = edge_path_d(x1, y1, x2, y2);
    rsx! {
        path {
            d: "{d}",
            class: "comfy-wire comfy-wire-preview",
            stroke: "{sock.color()}",
            fill: "none",
            stroke_width: "2",
            stroke_dasharray: "6 5",
        }
    }
}

fn node_card(mut ui: Signal<ComfyUi>, snapshot: &ComfyUi, node: &GNode) -> Element {
    let Some(spec) = spec_for(&node.key) else {
        return rsx! {};
    };
    let node = node.clone();
    let rows = spec.inputs.len().max(spec.outputs.len()).max(1);
    let width = node_visual_width(&node);
    let height = node_visual_height(&node, &spec);
    let mut class = String::from("comfy-node");
    if snapshot.selected == node.id {
        class.push_str(" comfy-node-selected");
    }
    match node.status {
        NodeStatus::Running => class.push_str(" comfy-node-running"),
        NodeStatus::Done => class.push_str(" comfy-node-done"),
        NodeStatus::Blocked => class.push_str(" comfy-node-blocked"),
        NodeStatus::Awaiting => class.push_str(" comfy-node-awaiting"),
        NodeStatus::DryRun => class.push_str(" comfy-node-dryrun"),
        NodeStatus::Skipped => class.push_str(" comfy-node-skipped"),
        NodeStatus::Idle => {}
    }
    if snapshot.flash_node == node.id {
        class.push_str(" comfy-node-reject");
    }
    let style = format!(
        "left: {:.1}px; top: {:.1}px; width: {width:.1}px; height: {height:.1}px;",
        node.x, node.y
    );
    let status_label = node.status.short();
    let status_class = format!("comfy-node-state comfy-state-{}", node.status.tone());
    let family_color = spec.family.color().to_string();
    let meta_text = format!(
        "{} · {}",
        engine_label(&node.engine),
        short_text(&node.branch, 20)
    );
    let detail_text = node.detail.clone();
    let detail_class = match node.status {
        NodeStatus::Blocked => "comfy-node-detail comfy-node-detail-bad",
        NodeStatus::Awaiting => "comfy-node-detail comfy-node-detail-warn",
        _ => "comfy-node-detail",
    };
    let meta_title = if node.detail.is_empty() {
        format!("{} · {}", spec.summary, node.branch)
    } else {
        node.detail.clone()
    };
    let duration_text = if matches!(node.status, NodeStatus::Idle | NodeStatus::Skipped) {
        String::new()
    } else {
        fmt_ms(node.duration_ms)
    };
    let title_attr = format!("{} — {}", spec.label, spec.summary);
    let title_text = spec.label.clone();
    let drag_id = node.id.clone();
    let drag_spec = spec.clone();
    let delete_id = node.id.clone();
    rsx! {
        div {
            key: "{node.id}",
            id: "node-{node.id}",
            class: "{class}",
            style: "{style}",
            title: "{title_attr}",
            onmousedown: move |event| {
                event.stop_propagation();
                let point = event.client_coordinates();
                let mut state = ui.write();
                state.selected = drag_id.clone();
                state.inspected_step = None;
                state.dock_open = true;
                state.dock_tab = "inspector".to_string();
                let (x, y, w, h) = state
                    .graph
                    .nodes
                    .iter()
                    .find(|item| item.id == drag_id)
                    .map(|item| (item.x, item.y, node_visual_width(item), node_visual_height(item, &drag_spec)))
                    .unwrap_or((0.0, 0.0, NODE_W, height));
                state.drag = Some(DragState {
                    kind: "node".to_string(),
                    node_id: drag_id.clone(),
                    dir: String::new(),
                    start_x: point.x,
                    start_y: point.y,
                    origin_x: x,
                    origin_y: y,
                    origin_w: w,
                    origin_h: h,
                });
            },
            div { class: "comfy-node-head",
                span { class: "comfy-fam-dot", style: "background: {family_color};" }
                span { class: "comfy-node-title", "{title_text}" }
                if !status_label.is_empty() {
                    span { class: "{status_class}", "{status_label}" }
                }
                button {
                    class: "comfy-node-x",
                    title: "Delete node",
                    onmousedown: move |event| event.stop_propagation(),
                    onclick: move |event| {
                        event.stop_propagation();
                        delete_node(ui, delete_id.clone());
                    },
                    "×"
                }
            }
            div { class: "comfy-node-meta", title: "{meta_title}",
                span { class: "comfy-node-meta-text", "{meta_text}" }
                if !duration_text.is_empty() {
                    span { class: "comfy-node-time mono", "{duration_text}" }
                }
            }
            div { class: "comfy-ports",
                for row in 0..rows {
                    {
                        let in_sock = spec.inputs.get(row).copied();
                        let out_sock = spec.outputs.get(row).copied();
                        let in_id = format!("socket-in-{}-{row}", node.id);
                        let out_id = format!("socket-out-{}-{row}", node.id);
                        let in_click = node.id.clone();
                        let out_click = node.id.clone();
                        rsx! {
                            div { class: "comfy-port-row",
                                if let Some(sock) = in_sock {
                                    button {
                                        id: "{in_id}",
                                        class: "comfy-socket comfy-socket-in",
                                        title: "{sock.label()}",
                                        style: "border-color: {sock.color()};",
                                        onmousedown: move |event| event.stop_propagation(),
                                        onclick: move |event| {
                                            event.stop_propagation();
                                            handle_input_socket(ui, &in_click, row, sock);
                                        },
                                    }
                                    span { class: "comfy-port-label", "{sock.label()}" }
                                } else {
                                    span { class: "comfy-port-label" }
                                }
                                if let Some(sock) = out_sock {
                                    span { class: "comfy-port-label comfy-port-out", "{sock.label()}" }
                                    button {
                                        id: "{out_id}",
                                        class: "comfy-socket comfy-socket-out",
                                        title: "{sock.label()}",
                                        style: "border-color: {sock.color()};",
                                        onmousedown: move |event| event.stop_propagation(),
                                        onclick: move |event| {
                                            event.stop_propagation();
                                            handle_output_socket(ui, &out_click, row, sock);
                                        },
                                    }
                                } else {
                                    span { class: "comfy-port-label" }
                                }
                            }
                        }
                    }
                }
            }
            if !detail_text.is_empty() {
                div { class: "{detail_class}", title: "{detail_text}", "{detail_text}" }
            } else {
                div { class: "comfy-node-detail comfy-node-detail-empty" }
            }
            for dir in ["n", "s", "e", "w", "ne", "nw", "se", "sw"].iter() {
                {
                    let dir = dir.to_string();
                    let handle_dir = dir.clone();
                    let handle_id = node.id.clone();
                    let handle_spec = spec.clone();
                    let handle_title = format!("Drag to resize node ({dir})");
                    rsx! {
                        div {
                            class: "comfy-resize-handle comfy-resize-{dir}",
                            title: "{handle_title}",
                            onmousedown: move |event| {
                                event.stop_propagation();
                                event.prevent_default();
                                let point = event.client_coordinates();
                                let mut state = ui.write();
                                let Some(item) = state.graph.nodes.iter().find(|item| item.id == handle_id).cloned() else { return; };
                                state.selected = handle_id.clone();
                                state.inspected_step = None;
                                state.dock_open = true;
                                state.dock_tab = "inspector".to_string();
                                state.flash_node.clear();
                                state.drag = Some(DragState {
                                    kind: "resize".to_string(),
                                    node_id: handle_id.clone(),
                                    dir: handle_dir.clone(),
                                    start_x: point.x,
                                    start_y: point.y,
                                    origin_x: item.x,
                                    origin_y: item.y,
                                    origin_w: node_visual_width(&item),
                                    origin_h: node_visual_height(&item, &handle_spec),
                                });
                            },
                        }
                    }
                }
            }
        }
    }
}

fn handle_output_socket(mut ui: Signal<ComfyUi>, node_id: &str, port: usize, sock: Sock) {
    let node_id = node_id.to_string();
    let mut state = ui.write();
    state.selected = node_id.clone();
    state.inspected_step = None;
    state.flash_node.clear();
    if state
        .linking
        .as_ref()
        .is_some_and(|(id, value)| id == &node_id && *value == port)
    {
        state.linking = None;
        state.feedback = "Connection cancelled.".to_string();
        state.feedback_ok = true;
    } else {
        state.linking = Some((node_id, port));
        state.feedback = format!("Linking {} — click a matching input socket.", sock.label());
        state.feedback_ok = true;
    }
}

fn handle_input_socket(mut ui: Signal<ComfyUi>, node_id: &str, port: usize, input_sock: Sock) {
    let node_id = node_id.to_string();
    {
        let mut state = ui.write();
        state.selected = node_id.clone();
        state.inspected_step = None;
        state.flash_node.clear();
        let Some((from_id, from_port)) = state.linking.clone() else {
            state.feedback =
                "Select an output socket first, then click an input socket.".to_string();
            state.feedback_ok = false;
            return;
        };
        let from_sock = state
            .graph
            .nodes
            .iter()
            .find(|node| node.id == from_id)
            .and_then(|node| spec_for(&node.key))
            .and_then(|spec| spec.outputs.get(from_port).copied());
        let Some(from_sock) = from_sock else {
            state.linking = None;
            return;
        };
        if from_sock != input_sock {
            state.feedback = format!(
                "Rejected: {} output cannot connect to {} input.",
                from_sock.label(),
                input_sock.label()
            );
            state.feedback_ok = false;
            state.flash_node = node_id.clone();
            state.linking = None;
            return;
        }
        if from_id == node_id {
            state.feedback = "Rejected: cannot connect a node to itself.".to_string();
            state.feedback_ok = false;
            state.linking = None;
            return;
        }
        let duplicate = state.graph.edges.iter().any(|edge| {
            edge.from == from_id
                && edge.from_port == from_port
                && edge.to == node_id
                && edge.to_port == port
        });
        if duplicate {
            state.feedback = "That connection already exists.".to_string();
            state.feedback_ok = false;
            state.linking = None;
            return;
        }
        state
            .graph
            .edges
            .retain(|edge| !(edge.to == node_id && edge.to_port == port));
        let edge_id = format!("e-{}-{}", state.graph.edges.len() + 1, from_id);
        state.graph.edges.push(GEdge {
            id: edge_id,
            from: from_id.clone(),
            from_port,
            to: node_id.clone(),
            to_port: port,
        });
        state.linking = None;
        state.feedback = format!(
            "Connected {} wire: {}.{} -> {}.{}",
            input_sock.label(),
            from_id,
            from_port,
            node_id,
            port
        );
        state.feedback_ok = true;
    }
    let updated = ui.read().clone();
    persist_ui(&updated);
}

pub fn dock(
    mut ui: Signal<ComfyUi>,
    snapshot: &ComfyUi,
    studio: Signal<StudioState>,
    branch_options: &[String],
) -> Element {
    if !snapshot.dock_open {
        return rsx! {
            aside { class: "comfy-dock-closed",
                button {
                    id: "comfy-dock-open",
                    class: "comfy-dock-open-btn",
                    title: "Open inspector panel",
                    onclick: move |_| ui.write().dock_open = true,
                    "Panel"
                }
            }
        };
    }
    let tab = snapshot.dock_tab.clone();
    let inspector_active = if tab == "inspector" {
        "comfy-dock-tab comfy-dock-tab-active"
    } else {
        "comfy-dock-tab"
    };
    let queue_active = if tab == "queue" {
        "comfy-dock-tab comfy-dock-tab-active"
    } else {
        "comfy-dock-tab"
    };
    let clients_active = if tab == "clients" {
        "comfy-dock-tab comfy-dock-tab-active"
    } else {
        "comfy-dock-tab"
    };
    let dock_style = format!("--comfy-dock-w: {:.0}px;", snapshot.dock_width);
    rsx! {
        aside { class: "comfy-dock", style: "{dock_style}",
            div { class: "comfy-dock-head",
                button { id: "comfy-tab-inspector", class: "{inspector_active}", onclick: move |_| ui.write().dock_tab = "inspector".to_string(), "Inspector" }
                button { id: "comfy-tab-queue", class: "{queue_active}", onclick: move |_| ui.write().dock_tab = "queue".to_string(), "Queue & Replay" }
                button { id: "comfy-tab-clients", class: "{clients_active}", onclick: move |_| ui.write().dock_tab = "clients".to_string(), "Clients" }
                button { id: "comfy-dock-toggle", class: "comfy-icon-btn", title: "Collapse panel", onclick: move |_| ui.write().dock_open = false, "×" }
            }
            div { class: "comfy-dock-body",
                if tab == "queue" {
                    {queue_body(ui, snapshot, studio)}
                } else if tab == "clients" {
                    {clients_body(ui, snapshot, studio)}
                } else {
                    {inspector_body(ui, snapshot, branch_options)}
                }
            }
        }
    }
}

fn inspector_body(ui: Signal<ComfyUi>, snapshot: &ComfyUi, branch_options: &[String]) -> Element {
    let inspected = snapshot
        .inspected_step
        .as_ref()
        .and_then(|(run_id, index)| {
            snapshot
                .queue
                .iter()
                .find(|record| record.id == *run_id)
                .and_then(|record| record.steps.get(*index))
                .cloned()
        });
    let selected_pair = snapshot
        .selected_node_fallback()
        .and_then(|node| spec_for(&node.key).map(|spec| (node, spec)));
    rsx! {
        if let Some(step) = inspected {
            {inspected_view(&step, ui)}
        } else if let Some((node, spec)) = selected_pair {
            {live_node_view(ui, snapshot, &node, &spec, branch_options)}
        } else {
            div { class: "comfy-empty",
                div { class: "comfy-empty-title", "No node selected" }
                div { class: "comfy-empty-detail", "Click any node to inspect its inputs, parsed AST, policy rule and masked output." }
            }
        }
    }
}

impl ComfyUi {
    fn selected_node_fallback(&self) -> Option<GNode> {
        self.graph
            .nodes
            .iter()
            .find(|node| node.id == self.selected)
            .cloned()
    }
}

fn inspected_view(step: &RunStep, mut ui: Signal<ComfyUi>) -> Element {
    let status = step.status.short();
    let status_class = format!("badge badge-{}", step.status.tone());
    let duration_text = fmt_ms(step.duration_ms);
    let input_text = if step.input_json.is_empty() {
        "No input captured.".to_string()
    } else {
        step.input_json.clone()
    };
    let output_text = if step.output_json.is_empty() {
        "No output captured.".to_string()
    } else {
        step.output_json.clone()
    };
    rsx! {
        div { class: "comfy-insp",
            div { class: "comfy-insp-head",
                div {
                    div { class: "comfy-panel-title", "Historical step" }
                    div { class: "comfy-panel-sub", "{step.label}" }
                }
                if !status.is_empty() {
                    span { class: "{status_class}", "{status}" }
                }
            }
            div { class: "comfy-kv mono",
                span { "duration {duration_text}" }
            }
            if !step.detail.is_empty() {
                div { class: "comfy-detail-box", "{step.detail}" }
            }
            div { class: "comfy-section-label", "Exact input JSON" }
            pre { class: "comfy-json", "{input_text}" }
            div { class: "comfy-section-label", "Exact output JSON" }
            pre { class: "comfy-json", "{output_text}" }
            button {
                class: "btn btn-secondary btn-sm",
                onclick: move |_| ui.write().inspected_step = None,
                "Back to live node"
            }
        }
    }
}

fn live_node_view(
    mut ui: Signal<ComfyUi>,
    snapshot: &ComfyUi,
    node: &GNode,
    spec: &NodeSpec,
    branch_options: &[String],
) -> Element {
    let node = node.clone();
    let spec = spec.clone();
    let engine = snapshot.prompt.engine.clone();
    let branch = snapshot.prompt.branch.clone();
    let status_label = node.status.short();
    let status_class = format!("badge badge-{}", node.status.tone());
    let family = spec.family.label();
    let engine_options: Vec<(String, String)> = ENGINES
        .iter()
        .map(|(key, label)| (key.to_string(), label.to_string()))
        .collect();
    let branch_list: Vec<String> = branch_options.to_vec();
    let branch_select_options: Vec<(String, String)> = branch_list
        .iter()
        .map(|branch| (branch.clone(), branch.clone()))
        .collect();
    let parsed_text = if snapshot.last_parsed.is_null() {
        "No parsed AST yet. Queue a run to populate it.".to_string()
    } else {
        pretty(&snapshot.last_parsed)
    };
    let input_text = if node.input_json.is_empty() {
        "No input payload yet.".to_string()
    } else {
        node.input_json.clone()
    };
    let output_text = if node.output_json.is_empty() {
        if snapshot.last_result.is_null() {
            "No output yet.".to_string()
        } else {
            pretty(&snapshot.last_result)
        }
    } else {
        node.output_json.clone()
    };
    let decision = snapshot.last_decision.clone();
    let outcome = decision
        .get("outcome")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let layer = decision
        .get("decided_by_layer")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let max_rows = decision
        .get("max_rows")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let require_where = decision
        .get("require_where")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let row_scope = decision
        .get("row_scope")
        .and_then(Value::as_str)
        .unwrap_or("—")
        .to_string();
    let reason = decision
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let columns_json = decision
        .get("effective_columns")
        .map(pretty)
        .unwrap_or_else(|| "No column overrides.".to_string());
    let delete_id = node.id.clone();
    let duration_text = fmt_ms(node.duration_ms);
    rsx! {
        div { class: "comfy-insp",
            div { class: "comfy-insp-head",
                div {
                    div { class: "comfy-panel-title", "{spec.label}" }
                    div { class: "comfy-panel-sub", "{family} · {spec.summary}" }
                }
                if !status_label.is_empty() {
                    span { class: "{status_class}", "{status_label}" }
                }
            }
            div { class: "comfy-kv mono",
                span { "engine {engine}" }
                span { "branch {branch}" }
                span { "{duration_text}" }
            }
            if !node.detail.is_empty() {
                div { class: "comfy-detail-box", "{node.detail}" }
            }
            div { class: "comfy-form-grid",
                div { class: "field",
                    label { "Engine" }
                    StyledSelect {
                        id: Some("comfy-insp-engine".to_string()),
                        label: "".to_string(),
                        value: engine.clone(),
                        options: engine_options.clone(),
                        on_change: move |value: String| {
                            {
                                let mut state = ui.write();
                                state.prompt.engine = value.clone();
                                for item in state.graph.nodes.iter_mut() {
                                    item.engine = value.clone();
                                }
                            }
                            let updated = ui.read().clone();
                            persist_ui(&updated);
                        },
                        searchable: false,
                        leading_icon: "database".to_string(),
                        compact: true,
                    }
                }
                div { class: "field",
                    label { "Pinned branch" }
                    StyledSelect {
                        id: Some("comfy-insp-branch".to_string()),
                        label: "".to_string(),
                        value: branch.clone(),
                        options: branch_select_options.clone(),
                        on_change: move |value: String| {
                            {
                                let mut state = ui.write();
                                state.prompt.branch = value.clone();
                                for item in state.graph.nodes.iter_mut() {
                                    item.branch = value.clone();
                                }
                            }
                            let updated = ui.read().clone();
                            persist_ui(&updated);
                        },
                        searchable: true,
                        leading_icon: "tree".to_string(),
                        compact: true,
                    }
                }
            }
            {engine_adaptation(&engine, &snapshot.prompt, &snapshot.last_parsed, &decision, &snapshot.last_result)}
            div { class: "comfy-section-label", "Sockets" }
            for (index, sock) in spec.inputs.iter().enumerate() {
                div { class: "comfy-socket-row",
                    span { class: "comfy-legend-dot", style: "border-color: {sock.color()};" }
                    span { class: "mono", "{sock.label()}" }
                    span { class: "muted", " · input {index}" }
                }
            }
            for (index, sock) in spec.outputs.iter().enumerate() {
                div { class: "comfy-socket-row",
                    span { class: "comfy-legend-dot", style: "border-color: {sock.color()};" }
                    span { class: "mono", "{sock.label()}" }
                    span { class: "muted", " · output {index}" }
                }
            }
            div { class: "comfy-section-label", "Policy rule that matched" }
            if decision.is_null() {
                div { class: "comfy-empty-mini", "No policy decision yet." }
            } else {
                div { class: "comfy-kv mono",
                    span { "outcome {outcome}" }
                    span { "layer {layer}" }
                    span { "max_rows {max_rows}" }
                    span { "require_where {require_where}" }
                    span { "row_scope {row_scope}" }
                }
                if !reason.is_empty() {
                    div { class: "comfy-detail-box", "{reason}" }
                }
                div { class: "comfy-section-label", "Effective column policies" }
                pre { class: "comfy-json", "{columns_json}" }
            }
            div { class: "comfy-section-label", "Exact input JSON" }
            pre { class: "comfy-json", "{input_text}" }
            div { class: "comfy-section-label", "Parsed AST" }
            pre { class: "comfy-json", "{parsed_text}" }
            div { class: "comfy-section-label", "Masked output returned to agent" }
            pre { class: "comfy-json", "{output_text}" }
            div { class: "comfy-insp-actions",
                button {
                    class: "btn btn-danger btn-sm",
                    onclick: move |_| delete_node(ui, delete_id.clone()),
                    "Delete node"
                }
            }
        }
    }
}

fn queue_body(mut ui: Signal<ComfyUi>, snapshot: &ComfyUi, studio: Signal<StudioState>) -> Element {
    let pending = snapshot.pending_approval.clone();
    let running = snapshot.running;
    let paused = snapshot.paused;
    let queue = snapshot.queue.clone();
    let run_summary = if running {
        if paused {
            "Paused"
        } else {
            "Running"
        }
    } else {
        "Idle"
    };
    let mut step_views: Vec<Vec<(usize, String, String, String, String)>> = Vec::new();
    for record in queue.iter() {
        let mut list = Vec::new();
        for (index, step) in record.steps.iter().enumerate() {
            let status_text = step.status.short();
            let class = format!("comfy-step comfy-step-{}", step.status.tone());
            let label = format!(
                "{} · {} · {}",
                step.label,
                if status_text.is_empty() {
                    "idle"
                } else {
                    status_text
                },
                fmt_ms(step.duration_ms)
            );
            let title = if step.detail.is_empty() {
                step.label.clone()
            } else {
                step.detail.clone()
            };
            list.push((index, step.node_id.clone(), label, class, title));
        }
        step_views.push(list);
    }
    let pause_label = if paused { "Resume" } else { "Pause" };
    let history_label = format!("Execution history · {} run(s)", queue.len());
    rsx! {
        div { class: "comfy-queue",
            div { class: "comfy-section-label", "Live run queue · {run_summary}" }
            if running {
                div { class: "comfy-run-card",
                    div { class: "comfy-run-row",
                        span { class: "mono", "{snapshot.prompt.tool}" }
                        span { class: "mono muted", "{snapshot.prompt.agent}" }
                        span { class: "mono muted", "{snapshot.prompt.branch}" }
                    }
                    div { class: "comfy-run-actions",
                        button { id: "comfy-queue-pause", class: "btn btn-secondary btn-sm", onclick: move |_| toggle_pause(ui), "{pause_label}" }
                        button { id: "comfy-queue-stop", class: "btn btn-danger btn-sm", onclick: move |_| stop_run(ui), "Stop" }
                    }
                }
            }
            if let Some(approval) = pending {
                div { class: "comfy-approval",
                    div { class: "comfy-panel-title", "Human approval required" }
                    div { class: "comfy-panel-sub", "{approval.reason}" }
                    div { class: "comfy-kv mono",
                        span { "{approval.agent}" }
                        span { "{approval.branch}" }
                        span { "{approval.env}" }
                    }
                    label { class: "comfy-section-label", r#for: "comfy-approve-sql", "Edit SQL diff before approve" }
                    textarea {
                        id: "comfy-approve-sql",
                        class: "sql-editor comfy-approval-sql",
                        rows: "5",
                        spellcheck: "false",
                        value: "{snapshot.approve_sql}",
                        oninput: move |event| ui.write().approve_sql = event.value()
                    }
                    div { class: "comfy-run-actions",
                        button {
                            id: "comfy-approve-btn",
                            class: "btn btn-primary btn-sm",
                            onclick: move |_| ui.write().approval_action = "approve".to_string(),
                            "Approve"
                        }
                        button {
                            id: "comfy-reject-btn",
                            class: "btn btn-danger btn-sm",
                            onclick: move |_| ui.write().approval_action = "reject".to_string(),
                            "Reject"
                        }
                    }
                }
            }
            div { class: "comfy-section-label", "{history_label}" }
            if queue.is_empty() {
                div { class: "comfy-empty",
                    div { class: "comfy-empty-title", "No runs yet" }
                    div { class: "comfy-empty-detail", "Queue a prompt or let an external @backwrite/mcp client call the gateway. Runs appear here with replay controls." }
                }
            }
            for (record_index, record) in queue.iter().enumerate() {
                {
                    let record = record.clone();
                    let outcome_tone = crate::ui::tone_for_status(&record.outcome);
                    let outcome_class = format!("badge badge-{outcome_tone}");
                    let short_sql = short_text(&record.sql, 90);
                    let when = short_clock(&record.timestamp);
                    let duration = fmt_ms(record.duration_ms);
                    let can_replay = record.source == "UI queue" && !running && !snapshot.session_expired;
                    let rec_id = record.id.clone();
                    let load_record = record.clone();
                    let replay_record = record.clone();
                    let env_label = if record.env.is_empty() { "—".to_string() } else { record.env.clone() };
                    let steps = if record_index < step_views.len() { step_views[record_index].clone() } else { Vec::new() };
                    rsx! {
                        div { key: "{rec_id}", class: "comfy-run-history",
                            div { class: "comfy-run-row",
                                span { class: "mono muted", "{when}" }
                                span { class: "{outcome_class}", "{record.outcome}" }
                                span { class: "mono", "{record.agent}" }
                                span { class: "mono muted", "{record.tool}" }
                                span { class: "mono muted", "{duration}" }
                            }
                            div { class: "comfy-run-sub mono muted", "branch {record.branch} · {record.engine} · {record.source}" }
                            div { class: "comfy-run-sub mono muted", "role {record.role} · env {env_label}" }
                            if !short_sql.is_empty() {
                                div { class: "comfy-run-sql mono", "{short_sql}" }
                            }
                            if !record.trace_id.is_empty() {
                                div { class: "comfy-run-trace mono muted", "trace {record.trace_id}" }
                            }
                            div { class: "comfy-run-actions",
                                button {
                                    class: "btn btn-secondary btn-sm",
                                    onclick: move |_| {
                                        {
                                            let mut state = ui.write();
                                            state.prompt.tool = load_record.tool.clone();
                                            state.prompt.agent = load_record.agent.clone();
                                            state.prompt.role = load_record.role.clone();
                                            if !load_record.env.is_empty() {
                                                state.prompt.env = load_record.env.clone();
                                            }
                                            state.prompt.engine = load_record.engine.clone();
                                            state.prompt.branch = load_record.branch.clone();
                                            state.prompt.sql = load_record.sql.clone();
                                            state.modal = "prompt".to_string();
                                            state.modal_error.clear();
                                        }
                                    },
                                    "Load prompt"
                                }
                                if can_replay {
                                    button {
                                        class: "btn btn-secondary btn-sm",
                                        title: "Create a fresh CoW branch and re-run this sequence",
                                        onclick: move |_| replay_on_fresh_branch(ui, studio, replay_record.clone()),
                                        "Replay on Fresh Branch"
                                    }
                                }
                            }
                            if !steps.is_empty() {
                                div { class: "comfy-steps",
                                    for (step_index, node_id, label, class, title) in steps.iter() {
                                        {
                                            let run_id = rec_id.clone();
                                            let node_id = node_id.clone();
                                            let step_index = *step_index;
                                            rsx! {
                                                button {
                                                    class: "{class}",
                                                    title: "{title}",
                                                    onclick: move |_| {
                                                        {
                                                            let mut state = ui.write();
                                                            state.inspected_step = Some((run_id.clone(), step_index));
                                                            state.selected = node_id.clone();
                                                            state.dock_open = true;
                                                            state.dock_tab = "inspector".to_string();
                                                        }
                                                    },
                                                    "{label}"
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

fn clients_body(ui: Signal<ComfyUi>, snapshot: &ComfyUi, studio: Signal<StudioState>) -> Element {
    let devices = snapshot.devices.clone();
    let expired = snapshot.session_expired;
    let busy = snapshot.devices_busy;
    let trigger_id = snapshot.trigger_device_id.clone();
    let note = snapshot.clients_note.clone();
    let error = snapshot.devices_error.clone();
    let clients_label = format!("Connected clients · {} registered device(s)", devices.len());
    rsx! {
        div { class: "comfy-clients",
            div { class: "comfy-section-label", "{clients_label}" }
            div { class: "comfy-panel-sub", "MCP sessions use approved device credentials. Live calls update the graph from gateway audit traces." }
            div { class: "comfy-run-actions",
                button {
                    id: "comfy-clients-refresh",
                    class: "btn btn-secondary btn-sm",
                    disabled: expired,
                    onclick: move |_| {
                        spawn(async move {
                            poll_once(ui, false).await;
                        });
                    },
                    "Refresh clients"
                }
            }
            if !error.is_empty() {
                div { class: "comfy-detail-box comfy-detail-bad", "{error}" }
            }
            if !note.is_empty() {
                div { class: "comfy-detail-box", "{note}" }
            }
            if devices.is_empty() {
                div { class: "comfy-empty",
                    div { class: "comfy-empty-title", "No devices registered" }
                    div { class: "comfy-empty-detail", "Run bw account register --daemon <url> --device-name <name>, then approve the device in Account & Devices." }
                }
            }
            for device in devices.iter() {
                {
                    let device = device.clone();
                    let id = device.get("id").and_then(Value::as_str).unwrap_or("").to_string();
                    let name = device.get("name").and_then(Value::as_str).unwrap_or("device").to_string();
                    let status = device.get("status").and_then(Value::as_str).unwrap_or("unknown").to_string();
                    let fingerprint = device.get("public_key_fingerprint").and_then(Value::as_str).unwrap_or("—").to_string();
                    let last_used = device.get("last_used_at").and_then(Value::as_str).unwrap_or("").to_string();
                    let status_tone = if status == "approved" { "green" } else if status == "revoked" { "red" } else { "amber" };
                    let status_class = format!("badge badge-{status_tone}");
                    let on_trigger = id == trigger_id && status == "approved";
                    let revoke_id = id.clone();
                    let revoke_name = name.clone();
                    let use_id = id.clone();
                    let use_name = name.clone();
                    rsx! {
                        div { key: "{id}", class: "comfy-device",
                            div { class: "comfy-run-row",
                                span { class: "mono strong", "{name}" }
                                span { class: "{status_class}", "{status}" }
                                if on_trigger {
                                    span { class: "comfy-chip", "Trigger device" }
                                }
                            }
                            div { class: "comfy-run-sub mono muted", "id {id}" }
                            div { class: "comfy-run-sub mono muted", "Ed25519 {fingerprint}" }
                            if !last_used.is_empty() {
                                div { class: "comfy-run-sub mono muted", "last used {last_used}" }
                            }
                            div { class: "comfy-run-actions",
                                if status == "approved" && !on_trigger {
                                    button {
                                        class: "btn btn-secondary btn-sm",
                                        disabled: expired,
                                        onclick: move |_| use_trigger_device(ui, use_id.clone(), use_name.clone()),
                                        "Use device"
                                    }
                                }
                                if status == "approved" {
                                    button {
                                        class: "btn btn-danger btn-sm",
                                        disabled: busy || expired,
                                        onclick: move |_| revoke_device(ui, studio, revoke_id.clone(), revoke_name.clone()),
                                        "Revoke"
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

pub fn modals(
    ui: Signal<ComfyUi>,
    snapshot: &ComfyUi,
    studio: Signal<StudioState>,
    branch_options: &[String],
) -> Element {
    if snapshot.modal == "prompt" {
        return prompt_modal(ui, snapshot, studio, branch_options);
    }
    if snapshot.modal == "save" {
        return save_modal(ui, snapshot);
    }
    if snapshot.modal == "import" {
        return import_modal(ui, snapshot);
    }
    rsx! {}
}

fn prompt_modal(
    mut ui: Signal<ComfyUi>,
    snapshot: &ComfyUi,
    studio: Signal<StudioState>,
    branch_options: &[String],
) -> Element {
    let mut tool_options: Vec<(String, String)> = vec![
        (
            "query_execute".to_string(),
            "query_execute · run SQL through the gateway".to_string(),
        ),
        (
            "policy_check_action".to_string(),
            "policy_check_action · dry policy check".to_string(),
        ),
        (
            "schema_reflect_safe".to_string(),
            "schema_reflect_safe · reflect branch schema".to_string(),
        ),
        (
            "branch_list".to_string(),
            "branch_list · list CoW branches".to_string(),
        ),
        (
            "audit_trace_tail".to_string(),
            "audit_trace_tail · tail gateway audit".to_string(),
        ),
    ];
    if !tool_options
        .iter()
        .any(|(value, _)| value == &snapshot.prompt.tool)
    {
        tool_options.push((snapshot.prompt.tool.clone(), snapshot.prompt.tool.clone()));
    }
    let role_options: Vec<(String, String)> = ["read_only_analyst", "branch_dev", "admin"]
        .iter()
        .map(|role| (role.to_string(), role.to_string()))
        .collect();
    let env_options: Vec<(String, String)> = ["cow_branch", "reconstruct_masked", "prod"]
        .iter()
        .map(|env| (env.to_string(), env.to_string()))
        .collect();
    let engine_options: Vec<(String, String)> = ENGINES
        .iter()
        .map(|(key, label)| (key.to_string(), label.to_string()))
        .collect();
    let branch_list: Vec<String> = branch_options.to_vec();
    let branch_select_options: Vec<(String, String)> = branch_list
        .iter()
        .map(|branch| (branch.clone(), branch.clone()))
        .collect();
    let tool = snapshot.prompt.tool.clone();
    let sql_enabled = tool == "query_execute" || tool == "policy_check_action";
    let start = move |_| {
        let current = ui.read().prompt.clone();
        let needs_sql = current.tool == "query_execute" || current.tool == "policy_check_action";
        if needs_sql && current.sql.trim().is_empty() {
            ui.write().modal_error = "Enter a SQL statement or prompt.".to_string();
            return;
        }
        if current.branch.trim().is_empty() {
            ui.write().modal_error = "Select a branch.".to_string();
            return;
        }
        {
            let updated = ui.read().clone();
            persist_ui(&updated);
        }
        ui.write().modal.clear();
        ui.write().modal_error.clear();
        queue_run(ui, studio);
    };
    rsx! {
        div { class: "modal-backdrop comfy-modal-backdrop",
            div { class: "comfy-modal", onmousedown: move |event| event.stop_propagation(),
                div { class: "comfy-modal-head",
                    div {
                        div { class: "comfy-panel-title", "Queue Agent Prompt" }
                        div { class: "comfy-panel-sub", "Fire a synthetic @backwrite/mcp call through the graph step by step" }
                    }
                    button { class: "comfy-icon-btn", title: "Close", onclick: move |_| ui.write().modal.clear(), "×" }
                }
                div { class: "comfy-modal-body",
                    div { class: "comfy-form-grid",
                        div { class: "field",
                            label { r#for: "comfy-prompt-tool", "MCP tool" }
                            StyledSelect {
                                id: Some("comfy-prompt-tool".to_string()),
                                label: "".to_string(),
                                value: snapshot.prompt.tool.clone(),
                                options: tool_options.clone(),
                                on_change: move |value: String| ui.write().prompt.tool = value,
                                searchable: true,
                                leading_icon: "terminal".to_string(),
                                compact: true,
                            }
                        }
                        div { class: "field",
                            label { r#for: "comfy-prompt-agent", "Agent ID" }
                            input {
                                id: "comfy-prompt-agent",
                                class: "input input-sm",
                                value: "{snapshot.prompt.agent}",
                                oninput: move |event| ui.write().prompt.agent = event.value()
                            }
                        }
                    }
                    div { class: "comfy-form-grid comfy-form-grid-3",
                        div { class: "field",
                            label { r#for: "comfy-prompt-role", "Role" }
                            StyledSelect {
                                id: Some("comfy-prompt-role".to_string()),
                                label: "".to_string(),
                                value: snapshot.prompt.role.clone(),
                                options: role_options.clone(),
                                on_change: move |value: String| ui.write().prompt.role = value,
                                searchable: false,
                                leading_icon: "padlock".to_string(),
                                compact: true,
                            }
                        }
                        div { class: "field",
                            label { r#for: "comfy-prompt-env", "Environment" }
                            StyledSelect {
                                id: Some("comfy-prompt-env".to_string()),
                                label: "".to_string(),
                                value: snapshot.prompt.env.clone(),
                                options: env_options.clone(),
                                on_change: move |value: String| ui.write().prompt.env = value,
                                searchable: false,
                                leading_icon: "shield-check".to_string(),
                                compact: true,
                            }
                        }
                        div { class: "field",
                            label { r#for: "comfy-prompt-engine", "Engine" }
                            StyledSelect {
                                id: Some("comfy-prompt-engine".to_string()),
                                label: "".to_string(),
                                value: snapshot.prompt.engine.clone(),
                                options: engine_options.clone(),
                                on_change: move |value: String| {
                                    {
                                        let mut state = ui.write();
                                        state.prompt.engine = value.clone();
                                        for node in state.graph.nodes.iter_mut() {
                                            node.engine = value.clone();
                                        }
                                    }
                                },
                                searchable: false,
                                leading_icon: "database".to_string(),
                                compact: true,
                            }
                        }
                    }
                    div { class: "comfy-form-grid",
                        div { class: "field",
                            label { r#for: "comfy-prompt-branch", "Pinned branch" }
                            StyledSelect {
                                id: Some("comfy-prompt-branch".to_string()),
                                label: "".to_string(),
                                value: snapshot.prompt.branch.clone(),
                                options: branch_select_options.clone(),
                                on_change: move |value: String| {
                                    {
                                        let mut state = ui.write();
                                        state.prompt.branch = value.clone();
                                        for node in state.graph.nodes.iter_mut() {
                                            node.branch = value.clone();
                                        }
                                    }
                                },
                                searchable: true,
                                leading_icon: "tree".to_string(),
                                compact: true,
                            }
                        }
                        div { class: "field",
                            label { "Quick prompt" }
                            div { class: "chip-row",
                                button { class: "chip", onclick: move |_| { { let mut state = ui.write(); state.prompt.tool = "query_execute".to_string(); state.prompt.sql = "DROP TABLE users CASCADE;".to_string(); } }, "DROP TABLE" }
                                button { class: "chip", onclick: move |_| { { let mut state = ui.write(); state.prompt.tool = "query_execute".to_string(); state.prompt.sql = "DELETE FROM users;".to_string(); } }, "Unguarded DELETE" }
                                button { class: "chip", onclick: move |_| { { let mut state = ui.write(); state.prompt.tool = "query_execute".to_string(); state.prompt.sql = "SELECT id, email FROM users;".to_string(); } }, "PII SELECT" }
                                button { class: "chip", onclick: move |_| { { let mut state = ui.write(); state.prompt.tool = "query_execute".to_string(); state.prompt.sql = "SELECT id, email FROM users LIMIT 5;".to_string(); } }, "Safe SELECT" }
                            }
                        }
                    }
                    div { class: "field",
                        label { r#for: "comfy-prompt-sql", if sql_enabled { "SQL / prompt statement" } else { "Arguments note (this tool uses the pinned branch only)" } }
                        textarea {
                            id: "comfy-prompt-sql",
                            class: "sql-editor comfy-modal-sql",
                            rows: "4",
                            spellcheck: "false",
                            disabled: !sql_enabled,
                            value: "{snapshot.prompt.sql}",
                            oninput: move |event| ui.write().prompt.sql = event.value()
                        }
                    }
                    label { class: "comfy-check",
                        input { id: "comfy-prompt-dryrun", r#type: "checkbox", checked: snapshot.prompt.dry_run, onchange: move |event| ui.write().prompt.dry_run = event.checked() }
                        span { "Dry-Run: trace AST → Policy → Mask without mutating branch data" }
                    }
                    label { class: "comfy-check",
                        input { id: "comfy-prompt-allow-primary", r#type: "checkbox", checked: snapshot.prompt.allow_primary, onchange: move |event| ui.write().prompt.allow_primary = event.checked() }
                        span { "Explicit primary override (dangerous: allows main/primary branch)" }
                    }
                    if !snapshot.modal_error.is_empty() {
                        div { class: "alert alert-error", "{snapshot.modal_error}" }
                    }
                }
                div { class: "comfy-modal-foot",
                    button { class: "btn btn-secondary", onclick: move |_| ui.write().modal.clear(), "Cancel" }
                    button { id: "comfy-prompt-submit", class: "btn btn-primary", onclick: start, "Queue Agent Prompt" }
                }
            }
        }
    }
}

fn save_modal(mut ui: Signal<ComfyUi>, snapshot: &ComfyUi) -> Element {
    let save = move |_| {
        let name = ui.read().save_name.trim().to_string();
        if name.is_empty() {
            ui.write().modal_error = "Enter a workflow name.".to_string();
            return;
        }
        if is_preset_name(&name) {
            ui.write().modal_error = "Choose another name; preset names are reserved.".to_string();
            return;
        }
        let graph = ui.read().graph.clone();
        {
            let mut state = ui.write();
            if let Some(entry) = state
                .custom_workflows
                .iter_mut()
                .find(|(item, _)| item.as_str() == name.as_str())
            {
                entry.1 = graph;
            } else {
                state.custom_workflows.push((name.clone(), graph));
            }
            state.workflow = format!("saved:{name}");
            state.modal.clear();
            state.save_name.clear();
            state.modal_error.clear();
            state.toast = format!("Workflow saved: {name}");
        }
        let updated = ui.read().clone();
        persist_ui(&updated);
    };
    rsx! {
        div { class: "modal-backdrop comfy-modal-backdrop",
            div { class: "comfy-modal comfy-modal-sm", onmousedown: move |event| event.stop_propagation(),
                div { class: "comfy-modal-head",
                    div {
                        div { class: "comfy-panel-title", "Save Workflow" }
                        div { class: "comfy-panel-sub", "Store the current nodes, wires, view and prompt settings in this browser" }
                    }
                    button { class: "comfy-icon-btn", title: "Close", onclick: move |_| ui.write().modal.clear(), "×" }
                }
                div { class: "comfy-modal-body",
                    div { class: "field",
                        label { r#for: "comfy-save-name", "Workflow name" }
                        input {
                            id: "comfy-save-name",
                            class: "input",
                            placeholder: "My agent guardrails",
                            value: "{snapshot.save_name}",
                            oninput: move |event| ui.write().save_name = event.value()
                        }
                    }
                    if !snapshot.modal_error.is_empty() {
                        div { class: "alert alert-error", "{snapshot.modal_error}" }
                    }
                }
                div { class: "comfy-modal-foot",
                    button { class: "btn btn-secondary", onclick: move |_| ui.write().modal.clear(), "Cancel" }
                    button { id: "comfy-save-confirm", class: "btn btn-primary", onclick: save, "Save workflow" }
                }
            }
        }
    }
}

fn import_modal(mut ui: Signal<ComfyUi>, snapshot: &ComfyUi) -> Element {
    let placeholder = "{ \"format\": \"backwrite-comfy-workflow/v1\", ... }".to_string();
    let apply = move |_| {
        let raw = ui.read().import_text.clone();
        let value: Value = match serde_json::from_str(&raw) {
            Ok(value) => value,
            Err(error) => {
                ui.write().modal_error = format!("Invalid JSON: {error}");
                return;
            }
        };
        let engine = ui.read().prompt.engine.clone();
        let branch = ui.read().prompt.branch.clone();
        let graph_value = value.get("graph").cloned().unwrap_or_else(|| value.clone());
        let Some(graph) = parse_graph(&graph_value, &engine, &branch) else {
            ui.write().modal_error = "No valid nodes found in that JSON.".to_string();
            return;
        };
        let workflow_name = value
            .get("workflow")
            .and_then(Value::as_str)
            .unwrap_or("Imported workflow")
            .to_string();
        let view_zoom = value
            .get("view")
            .and_then(|view| view.get("zoom"))
            .and_then(Value::as_f64);
        let view_pan_x = value
            .get("view")
            .and_then(|view| view.get("pan_x"))
            .and_then(Value::as_f64);
        let view_pan_y = value
            .get("view")
            .and_then(|view| view.get("pan_y"))
            .and_then(Value::as_f64);
        {
            let mut state = ui.write();
            let option = if is_preset_name(&workflow_name) {
                workflow_name.clone()
            } else {
                let clean = workflow_name.trim_start_matches("saved:").to_string();
                if let Some(entry) = state
                    .custom_workflows
                    .iter_mut()
                    .find(|(item, _)| item.as_str() == clean.as_str())
                {
                    entry.1 = graph.clone();
                } else {
                    state.custom_workflows.push((clean.clone(), graph.clone()));
                }
                format!("saved:{clean}")
            };
            state.graph = graph;
            state.workflow = option;
            if let Some(zoom) = view_zoom {
                state.zoom = zoom.clamp(0.3, 1.8);
            }
            if let Some(pan_x) = view_pan_x {
                state.pan_x = pan_x;
            }
            if let Some(pan_y) = view_pan_y {
                state.pan_y = pan_y;
            }
            state.selected.clear();
            state.inspected_step = None;
            state.linking = None;
            state.feedback.clear();
            state.flash_node.clear();
            state.context_menu = None;
            state.modal.clear();
            state.import_text.clear();
            state.modal_error.clear();
            state.toast = "Workflow JSON imported.".to_string();
        }
        let updated = ui.read().clone();
        persist_ui(&updated);
    };
    rsx! {
        div { class: "modal-backdrop comfy-modal-backdrop",
            div { class: "comfy-modal", onmousedown: move |event| event.stop_propagation(),
                div { class: "comfy-modal-head",
                    div {
                        div { class: "comfy-panel-title", "Import Workflow JSON" }
                        div { class: "comfy-panel-sub", "Paste an exported Backwrite ComfyUI workflow payload" }
                    }
                    button { class: "comfy-icon-btn", title: "Close", onclick: move |_| ui.write().modal.clear(), "×" }
                }
                div { class: "comfy-modal-body",
                    textarea {
                        id: "comfy-import-text",
                        class: "sql-editor comfy-import-text",
                        rows: "10",
                        spellcheck: "false",
                        placeholder: "{placeholder}",
                        value: "{snapshot.import_text}",
                        oninput: move |event| ui.write().import_text = event.value()
                    }
                    if !snapshot.modal_error.is_empty() {
                        div { class: "alert alert-error", "{snapshot.modal_error}" }
                    }
                }
                div { class: "comfy-modal-foot",
                    button { class: "btn btn-secondary", onclick: move |_| ui.write().modal.clear(), "Cancel" }
                    button { id: "comfy-import-confirm", class: "btn btn-primary", onclick: apply, "Apply workflow JSON" }
                }
            }
        }
    }
}
