// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::state::{spawn_refresh, StudioState};
use crate::ui::{auth_banner, empty_state, page_title, status_pill, StyledSelect};
use dioxus::prelude::*;
use serde_json::{json, Value};

fn text_at(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

pub fn page(studio: Signal<StudioState>) -> Element {
    let state = studio.read().clone();
    let mut routes = use_signal(Vec::<Value>::new);
    let mut reload = use_signal(|| 0u32);
    let mut message = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut name_input = use_signal(String::new);
    let mut scope_input = use_signal(|| "read_only".to_string());
    let mut instance_input = use_signal(String::new);
    let mut ttl_input = use_signal(|| "120".to_string());

    use_effect(move || {
        let _ = reload();
        spawn(async move {
            let response = api::get_json("/v1/remote-access/routes", "").await;
            if response.ok {
                routes.set(response.data.as_array().cloned().unwrap_or_default());
            }
        });
    });

    let create = move |_| {
        if busy() {
            return;
        }
        let name = name_input().trim().to_string();
        if name.is_empty() {
            message.set("Enter a route name.".to_string());
            return;
        }
        let scope = scope_input().trim().to_string();
        let instance = instance_input().trim().to_string();
        let ttl = ttl_input().trim().parse::<u32>().unwrap_or(120);
        busy.set(true);
        message.set(String::new());
        spawn(async move {
            let mut body = json!({
                "name": name,
                "service": "studio_api",
                "scope": scope,
                "ttl_minutes": ttl
            });
            if !instance.is_empty() {
                body["instance"] = json!(instance);
            }
            let response = api::post_json("/v1/remote-access/routes", "", &body).await;
            busy.set(false);
            if response.ok {
                name_input.set(String::new());
                instance_input.set(String::new());
                reload.set(reload() + 1);
            } else {
                message.set(api::error_message(&response));
            }
        });
    };

    let mut action = move |route_id: String, action_name: &'static str| {
        if busy() {
            return;
        }
        busy.set(true);
        message.set(String::new());
        spawn(async move {
            let response = api::post_json(
                &format!("/v1/remote-access/routes/{route_id}/actions"),
                "",
                &json!({"action": action_name}),
            )
            .await;
            busy.set(false);
            if response.ok {
                reload.set(reload() + 1);
            } else {
                message.set(api::error_message(&response));
            }
        });
    };

    let route_items = routes();
    let route_count = route_items.len();
    let error_text = message();
    let create_label = if busy() {
        "Creating..."
    } else {
        "Create proxy URL"
    };
    let current_url = format!("{}{}", api::current_origin(), api::browser_path());

    rsx! {
        div { class: "page",
            div { class: "page-head",
                {page_title(
                    "Remote Access",
                    "Authenticated HTTP proxy URLs for Studio — no manual bearer-token links"
                )}
                div { class: "page-actions",
                    button {
                        class: "btn btn-secondary",
                        onclick: move |_| spawn_refresh(studio),
                        "Refresh"
                    }
                }
            }
            {auth_banner(&state)}

            div { class: "card card-pad stack",
                div { class: "card-title", "Current access URL" }
                div { class: "mono muted", "{current_url}" }
                p { class: "muted",
                    "Each proxy URL binds to this account, requires an approved device session, checks CSRF/origin for browser mutations, and enforces the route scope and optional instance. Native database TCP protocols are rejected by design; use a protocol-aware authenticated transport for those."
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Create Studio API proxy URL" }
                        div { class: "card-sub", "Public base URL comes from `bw daemon start --public-url`; without it the URL is localhost-only" }
                    }
                }
                div { class: "card-pad stack",
                    div { class: "form-grid",
                        div { class: "field",
                            label { "Route name" }
                            input {
                                class: "input",
                                placeholder: "Design review",
                                value: "{name_input}",
                                oninput: move |event| name_input.set(event.value())
                            }
                        }
                        div { class: "field",
                            label { "Scope" }
                            StyledSelect {
                                label: "".to_string(),
                                value: scope_input(),
                                options: vec![
                                    ("read_only".to_string(), "Read only (GET/HEAD)".to_string()),
                                    ("full".to_string(), "Full Studio API (mutations allowed)".to_string()),
                                ],
                                on_change: move |value: String| scope_input.set(value),
                                searchable: false,
                                leading_icon: "shield-check".to_string(),
                                compact: false,
                            }
                        }
                        div { class: "field",
                            label { "Instance (optional)" }
                            input {
                                class: "input",
                                placeholder: "app-db",
                                value: "{instance_input}",
                                oninput: move |event| instance_input.set(event.value())
                            }
                        }
                        div { class: "field",
                            label { "TTL minutes" }
                            input {
                                class: "input",
                                r#type: "number",
                                min: "5",
                                max: "10080",
                                value: "{ttl_input}",
                                oninput: move |event| ttl_input.set(event.value())
                            }
                        }
                    }
                    if !error_text.is_empty() {
                        div { class: "alert alert-error", "{error_text}" }
                    }
                    div {
                        button {
                            class: "btn btn-primary",
                            onclick: create,
                            "{create_label}"
                        }
                    }
                }
            }

            div { class: "card",
                div { class: "card-head",
                    div {
                        div { class: "card-title", "Proxy URLs" }
                        div { class: "card-sub", "Stop pauses access; revoke is permanent" }
                    }
                    {status_pill(&format!("{route_count} routes"), "teal")}
                }
                div { class: "card-pad",
                    if route_items.is_empty() {
                        {empty_state("No proxy URLs yet", "Create a read-only or full Studio API route above.")}
                    } else {
                        div { class: "table-wrap",
                            table { class: "data-table",
                                thead {
                                    tr {
                                        th { "Route" }
                                        th { "Scope" }
                                        th { "Instance" }
                                        th { "Status" }
                                        th { "URL" }
                                        th { "Expires" }
                                        th { "Actions" }
                                    }
                                }
                                tbody {
                                    for route in route_items.iter() {
                                        tr {
                                            td {
                                                div { class: "strong", {text_at(route, "name")} }
                                                div { class: "mono muted", {text_at(route, "service")} }
                                            }
                                            td { class: "mono", {text_at(route, "scope")} }
                                            td { class: "mono muted", {
                                                let instance = text_at(route, "instance");
                                                if instance.is_empty() { "All instances".to_string() } else { instance }
                                            } }
                                            td { {status_pill(&text_at(route, "status"), if text_at(route, "status") == "active" { "green" } else if text_at(route, "status") == "revoked" { "red" } else { "amber" })} }
                                            td { class: "mono sql-cell",
                                                div { class: "row gap-sm",
                                                    span { "{text_at(route, \"url\")}" }
                                                    button {
                                                        class: "btn btn-secondary btn-sm",
                                                        onclick: {
                                                            let url = text_at(route, "url");
                                                            move |_| {
                                                                api::copy_to_clipboard(&url);
                                                            }
                                                        },
                                                        "Copy"
                                                    }
                                                }
                                            }
                                            td { class: "mono muted", {text_at(route, "expires_at")} }
                                            td {
                                                div { class: "row gap-sm",
                                                    if text_at(route, "status") == "active" {
                                                        button {
                                                            class: "btn btn-secondary btn-sm",
                                                            onclick: {
                                                                let id = text_at(route, "id");
                                                                move |_| action(id.clone(), "stop")
                                                            },
                                                            "Stop"
                                                        }
                                                    } else if text_at(route, "status") == "stopped" {
                                                        button {
                                                            class: "btn btn-secondary btn-sm",
                                                            onclick: {
                                                                let id = text_at(route, "id");
                                                                move |_| action(id.clone(), "start")
                                                            },
                                                            "Start"
                                                        }
                                                    }
                                                    if text_at(route, "status") != "revoked" {
                                                        button {
                                                            class: "btn btn-danger btn-sm",
                                                            onclick: {
                                                                let id = text_at(route, "id");
                                                                move |_| action(id.clone(), "revoke")
                                                            },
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
                }
            }
        }
    }
}
