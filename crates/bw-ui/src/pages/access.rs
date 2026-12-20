// SPDX-License-Identifier: Apache-2.0

use crate::api;
use crate::icons::SIGNUP_ICON_SVG;
use crate::state::{logout_account, spawn_refresh, StudioState};
use crate::ui::{empty_state, page_title, status_pill, StyledSelect};
use dioxus::prelude::*;
use serde_json::{json, Value};

const COPY_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>"##;
const LAPTOP_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="5" width="16" height="11" rx="2"></rect><path d="M2 19h20l-2-3H4z"></path></svg>"##;
const INFO_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"></circle><path d="M12 16v-4M12 8h.01"></path></svg>"##;
const CHECK_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"></path></svg>"##;
const KEY_ICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="4.5"></circle><path d="m10.7 12.3 8.8-8.8M15 8l3 3M18 5l2 2"></path></svg>"##;
fn device_register_command() -> String {
    format!(
        "bw account register --daemon {} --device-name my-device",
        api::current_origin()
    )
}

fn text_at(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn short_time(value: &str) -> String {
    if value.trim().is_empty() {
        return "—".to_string();
    }
    let trimmed = value.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 16 && bytes.get(10) == Some(&b'T') {
        format!("{} UTC", &trimmed[..16].replace('T', " "))
    } else {
        trimmed.chars().take(16).collect()
    }
}

fn event_label(event: &str) -> &'static str {
    match event {
        "owner_setup" => "Owner account created",
        "login_success" => "Signed in with local account",
        "login_failed" => "Failed sign-in attempt",
        "account_created" => "Local account created",
        "account_deleted" => "Local account revoked and deleted",
        "account_registered" => "Local account registered",
        "setup_rejected" => "Owner setup rejected",
        "device_approved" => "Device approved",
        "device_denied" => "Device request denied",
        "device_revoked" => "Device revoked",
        "device_renamed" => "Device renamed",
        "route_created" => "Remote route created",
        "route_updated" => "Remote route updated",
        "route_revoked" => "Remote route revoked",
        _ => "Account security event",
    }
}

fn event_tone(event: &str) -> &'static str {
    match event {
        "login_failed" | "setup_rejected" | "device_revoked" | "device_denied" => "neutral",
        _ => "ok",
    }
}

fn password_score(password: &str) -> u8 {
    let length = password.chars().count();
    let mut score: u8 = 0;
    if length >= 10 {
        score += 1;
    }
    if length >= 14 {
        score += 1;
    }
    if password.chars().any(|ch| ch.is_ascii_lowercase())
        && password.chars().any(|ch| ch.is_ascii_uppercase())
    {
        score += 1;
    }
    if password.chars().any(|ch| ch.is_ascii_digit()) {
        score += 1;
    }
    if password.chars().any(|ch| !ch.is_ascii_alphanumeric()) {
        score += 1;
    }
    score.min(4)
}

fn submit_device_decision(
    mut busy: Signal<bool>,
    mut message: Signal<String>,
    mut reload: Signal<u32>,
    user_code: String,
    approve: bool,
) {
    if busy() {
        return;
    }
    busy.set(true);
    message.set(String::new());
    spawn(async move {
        let response = api::post_json(
            "/v1/auth/devices/approve",
            "",
            &json!({"user_code": user_code, "approve": approve}),
        )
        .await;
        busy.set(false);
        if response.ok {
            reload.set(reload() + 1);
        } else {
            message.set(api::error_message(&response));
        }
    });
}

fn delete_account_request(
    mut busy: Signal<bool>,
    mut message: Signal<String>,
    mut notice: Signal<String>,
    mut reload: Signal<u32>,
    account_id: String,
    username: String,
) {
    if busy() {
        return;
    }
    busy.set(true);
    message.set(String::new());
    spawn(async move {
        let response = api::delete_json(
            &format!("/v1/auth/accounts/{}", api::encode_segment(&account_id)),
            "",
        )
        .await;
        busy.set(false);
        if response.ok {
            notice.set(format!(
                "Account '{username}' revoked and deleted. Its sessions and devices are no longer valid."
            ));
            reload.set(reload() + 1);
        } else {
            message.set(api::error_message(&response));
        }
    });
}

fn revoke_device_request(
    mut busy: Signal<bool>,
    mut message: Signal<String>,
    mut notice: Signal<String>,
    mut reload: Signal<u32>,
    device_id: String,
) {
    if busy() {
        return;
    }
    busy.set(true);
    message.set(String::new());
    spawn(async move {
        let response = api::post_json(
            &format!("/v1/auth/devices/{device_id}/revoke"),
            "",
            &json!({}),
        )
        .await;
        busy.set(false);
        if response.ok {
            notice.set("Device revoked. Its sessions are no longer valid.".to_string());
            reload.set(reload() + 1);
        } else {
            message.set(api::error_message(&response));
        }
    });
}

pub fn page(studio: Signal<StudioState>) -> Element {
    let state = studio.read().clone();
    let mut devices = use_signal(Vec::<Value>::new);
    let mut pending = use_signal(Vec::<Value>::new);
    let mut events = use_signal(Vec::<Value>::new);
    let mut accounts = use_signal(Vec::<Value>::new);
    let mut reload = use_signal(|| 0u32);
    let mut message = use_signal(String::new);
    let mut notice = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut approve_code = use_signal(String::new);
    let mut show_all_events = use_signal(|| false);
    let mut new_username = use_signal(String::new);
    let mut new_display_name = use_signal(String::new);
    let mut new_password = use_signal(String::new);
    let mut new_password_confirm = use_signal(String::new);
    let mut show_new_password = use_signal(|| false);
    let mut new_role = use_signal(|| "member".to_string());
    let role_label = if state.account_role.is_empty() {
        "owner".to_string()
    } else {
        state.account_role.clone()
    };
    let is_owner = role_label == "owner";
    let can_manage_accounts = is_owner || role_label == "admin";

    use_effect(move || {
        let _ = reload();
        let can_manage = can_manage_accounts;
        spawn(async move {
            let devices_response = api::get_json("/v1/auth/devices", "").await;
            if devices_response.ok {
                devices.set(
                    devices_response
                        .data
                        .as_array()
                        .cloned()
                        .unwrap_or_default(),
                );
            }
            let events_response = api::get_json("/v1/auth/security-events", "").await;
            if events_response.ok {
                events.set(events_response.data.as_array().cloned().unwrap_or_default());
            }
            if can_manage {
                let pending_response = api::get_json("/v1/auth/devices/requests", "").await;
                if pending_response.ok {
                    pending.set(
                        pending_response
                            .data
                            .as_array()
                            .cloned()
                            .unwrap_or_default(),
                    );
                }
                let accounts_response = api::get_json("/v1/auth/accounts", "").await;
                accounts.set(if accounts_response.ok {
                    accounts_response
                        .data
                        .as_array()
                        .cloned()
                        .unwrap_or_default()
                } else {
                    Vec::new()
                });
            } else {
                pending.set(Vec::new());
                accounts.set(Vec::new());
            }
        });
    });

    let create_account = move |_| {
        if busy() || !can_manage_accounts {
            return;
        }
        notice.set(String::new());
        message.set(String::new());
        let username = new_username().trim().to_ascii_lowercase();
        let username_ok = username.len() >= 3
            && username.len() <= 64
            && username
                .as_bytes()
                .first()
                .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && username.chars().all(|ch| {
                ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-')
            });
        if !username_ok {
            message.set("Use 3-64 lowercase letters, numbers, dot, underscore or hyphen. Start with a letter or number.".to_string());
            return;
        }
        let pass = new_password();
        if pass.chars().count() < 10 {
            message.set("Password must have at least 10 characters.".to_string());
            return;
        }
        if pass != new_password_confirm() {
            message.set("The two passwords do not match.".to_string());
            return;
        }
        let display_name = new_display_name().trim().to_string();
        let role = if is_owner {
            new_role()
        } else {
            "member".to_string()
        };
        let mut body = json!({
            "username": username,
            "password": pass,
            "role": role
        });
        if !display_name.is_empty() {
            body["display_name"] = json!(display_name);
        }
        busy.set(true);
        spawn(async move {
            let response = api::post_json("/v1/auth/accounts", "", &body).await;
            busy.set(false);
            if response.ok {
                new_username.set(String::new());
                new_display_name.set(String::new());
                new_password.set(String::new());
                new_password_confirm.set(String::new());
                notice.set(
                    "Account created. It can sign in with its username and password.".to_string(),
                );
                reload.set(reload() + 1);
            } else {
                message.set(api::error_message(&response));
            }
        });
    };

    let approve_typed_code = move |_| {
        let code = approve_code().trim().to_string();
        if code.is_empty() {
            message.set("Enter the device code shown on your terminal.".to_string());
            return;
        }
        notice.set(String::new());
        submit_device_decision(busy, message, reload, code, true);
        approve_code.set(String::new());
    };

    let cli_command = device_register_command();
    let cli_command_copy = cli_command.clone();
    let copy_cli = move |_| {
        if api::copy_to_clipboard(&cli_command_copy) {
            notice.set("CLI command copied.".to_string());
            message.set(String::new());
        } else {
            message.set("Could not copy the command. Select it and copy it.".to_string());
        }
    };

    let logout_all = move |_| {
        if busy() {
            return;
        }
        busy.set(true);
        spawn(async move {
            let response = api::post_json("/v1/auth/logout-all", "", &json!({})).await;
            busy.set(false);
            if response.ok {
                logout_account(studio);
            } else {
                message.set(api::error_message(&response));
            }
        });
    };

    let device_items = devices();
    let pending_items = pending();
    let event_items = events();
    let account_items = accounts();
    let device_count = device_items.len();
    let pending_count = pending_items.len();
    let account_count = account_items.len();
    let account_identity = if state.account_username.is_empty() {
        state.account_email.clone()
    } else {
        state.account_username.clone()
    };
    let avatar_initial = account_identity
        .chars()
        .next()
        .unwrap_or('A')
        .to_ascii_uppercase()
        .to_string();
    let error_text = message();
    let notice_text = notice();
    let new_password_value = new_password();
    let strength = password_score(&new_password_value);
    let bar1 = if strength >= 1 {
        "acc-strength-bar active"
    } else {
        "acc-strength-bar"
    };
    let bar2 = if strength >= 2 {
        "acc-strength-bar active"
    } else {
        "acc-strength-bar"
    };
    let bar3 = if strength >= 3 {
        "acc-strength-bar active"
    } else {
        "acc-strength-bar"
    };
    let bar4 = if strength >= 4 {
        "acc-strength-bar active"
    } else {
        "acc-strength-bar"
    };
    let form_input_class = if can_manage_accounts {
        "input"
    } else {
        "input acc-input-disabled"
    };
    let mut role_options: Vec<(String, String)> =
        vec![("member".to_string(), "Member".to_string())];
    if is_owner {
        role_options.push(("admin".to_string(), "Admin".to_string()));
        role_options.push(("owner".to_string(), "Owner".to_string()));
    }
    let visible_events: Vec<Value> = event_items
        .iter()
        .take(if show_all_events() { 30 } else { 5 })
        .cloned()
        .collect();
    let events_button_label = if show_all_events() {
        "Show less"
    } else {
        "View logs"
    };

    rsx! {
        div { class: "page acc-page",
            div { class: "page-head",
                {page_title(
                    "Account & Devices",
                    "Registered devices, approval codes and account security events"
                )}
                div { class: "page-actions",
                    button {
                        class: "btn btn-secondary",
                        onclick: move |_| spawn_refresh(studio),
                        "Refresh"
                    }
                    button {
                        class: "btn btn-secondary",
                        onclick: move |_| logout_account(studio),
                        "Sign out"
                    }
                }
            }

            if !error_text.is_empty() {
                div { class: "alert alert-error", "{error_text}" }
            }
            if !notice_text.is_empty() {
                div { class: "alert alert-info", "{notice_text}" }
            }

            div { class: "card acc-card acc-summary",
                div { class: "acc-summary-row",
                    div { class: "acc-summary-main",
                        div { class: "acc-avatar", "{avatar_initial}" }
                        div { class: "acc-summary-copy",
                            div { class: "acc-identity",
                                span { class: "acc-username", "{account_identity}" }
                                span { class: "acc-role", "{role_label}" }
                                span { class: "acc-auth-pill",
                                    span { class: "status-dot" }
                                    "Ed25519 key auth"
                                }
                            }
                            p { class: "muted",
                                "Devices register with an Ed25519 key and a one-time user code. No bearer token is pasted into a browser."
                            }
                        }
                    }
                    div { class: "acc-cli-box",
                        code { "{cli_command}" }
                        button {
                            class: "acc-cli-copy",
                            r#type: "button",
                            title: "Copy device registration command",
                            "aria-label": "Copy device registration command",
                            onclick: copy_cli,
                            span { class: "acc-icon", dangerous_inner_html: "{COPY_ICON}" }
                        }
                    }
                }
            }

            div { class: "acc-grid",
                div { class: "acc-stack",
                    div { class: "card acc-card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Registered devices" }
                                div { class: "card-sub", "Revoking a device invalidates its sessions immediately" }
                            }
                            {status_pill(&format!("{device_count} {}", if device_count == 1 { "device" } else { "devices" }), "teal")}
                        }
                        if device_items.is_empty() {
                            div { class: "card-pad",
                                {empty_state("No registered devices", "Devices appear here after a browser sign-in or an approved CLI device registration.")}
                            }
                        } else {
                            for device in device_items.iter() {
                                {
                                    let name = text_at(device, "name");
                                    let status = text_at(device, "status");
                                    let fingerprint = text_at(device, "public_key_fingerprint");
                                    let created = short_time(&text_at(device, "created_at"));
                                    let last_used = short_time(&text_at(device, "last_used_at"));
                                    let meta = if fingerprint.is_empty() {
                                        format!("Browser session · Created {created}")
                                    } else {
                                        format!("Approved device · {fingerprint}")
                                    };
                                    let status_text = if status == "approved" {
                                        "Active now".to_string()
                                    } else if status == "revoked" {
                                        "Revoked".to_string()
                                    } else {
                                        status.clone()
                                    };
                                    let tone = if status == "approved" {
                                        "green"
                                    } else if status == "revoked" {
                                        "red"
                                    } else {
                                        "amber"
                                    };
                                    let is_approved = status == "approved";
                                    rsx! {
                                        div { class: "acc-device-row",
                                            div { class: "acc-device-icon", dangerous_inner_html: "{LAPTOP_ICON}" }
                                            div { class: "acc-device-main",
                                                div { class: "acc-device-name", "{name}" }
                                                div { class: "acc-device-meta",
                                                    "{meta}"
                                                    if !last_used.is_empty() && last_used != "—" {
                                                        " · Last used {last_used}"
                                                    }
                                                }
                                            }
                                            div { class: "acc-device-actions",
                                                {status_pill(&status_text, tone)}
                                                if is_approved {
                                                    button {
                                                        class: "btn btn-secondary btn-sm",
                                                        onclick: {
                                                            let id = text_at(device, "id");
                                                            move |_| revoke_device_request(busy, message, notice, reload, id.clone())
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
                        div { class: "acc-approve-row",
                            div { class: "acc-approve-copy",
                                strong { "Approve device code" }
                                span { "Enter a code shown on your terminal to register a new device." }
                            }
                            div { class: "acc-approve-form",
                                input {
                                    class: "acc-code-input",
                                    placeholder: "e.g. 123-456",
                                    value: "{approve_code}",
                                    oninput: move |event| approve_code.set(event.value())
                                }
                                span { class: "acc-code-tag", "Code" }
                                button {
                                    class: "btn btn-primary",
                                    disabled: busy(),
                                    onclick: approve_typed_code,
                                    "Approve"
                                }
                            }
                        }
                        if pending_count > 0 {
                            div { class: "acc-pending-list",
                                div { class: "acc-pending-title", "{pending_count} pending device request(s)" }
                                for request in pending_items.iter() {
                                    {
                                        let code = text_at(request, "user_code");
                                        let name = text_at(request, "name");
                                        let fp = text_at(request, "public_key_fingerprint");
                                        rsx! {
                                            div { class: "acc-pending-row",
                                                div { class: "acc-device-main",
                                                    div { class: "acc-device-name mono", "{code}" }
                                                    div { class: "acc-device-meta", "{name} · {fp}" }
                                                }
                                                div { class: "acc-device-actions",
                                                    button {
                                                        class: "btn btn-primary btn-sm",
                                                        onclick: {
                                                            let code = text_at(request, "user_code");
                                                            move |_| submit_device_decision(busy, message, reload, code.clone(), true)
                                                        },
                                                        "Approve"
                                                    }
                                                    button {
                                                        class: "btn btn-secondary btn-sm",
                                                        onclick: {
                                                            let code = text_at(request, "user_code");
                                                            move |_| submit_device_decision(busy, message, reload, code.clone(), false)
                                                        },
                                                        "Deny"
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    div { class: "card acc-card",
                        div { class: "card-head",
                            div {
                                div { class: "card-title", "Account security events" }
                                div { class: "card-sub", "Logins, device approvals, revocations and account changes" }
                            }
                            button {
                                class: "btn btn-secondary btn-sm",
                                onclick: move |_| show_all_events.set(!show_all_events()),
                                "{events_button_label}"
                            }
                        }
                        if visible_events.is_empty() {
                            div { class: "card-pad",
                                {empty_state("No security events yet", "Account activity will appear here.")}
                            }
                        } else {
                            div { class: "acc-events-list",
                                for event in visible_events.iter() {
                                    {
                                        let event_name = text_at(event, "event");
                                        let detail = text_at(event, "detail");
                                        let timestamp = short_time(&text_at(event, "timestamp"));
                                        let label = event_label(&event_name);
                                        let tone = event_tone(&event_name);
                                        let icon = if matches!(event_name.as_str(), "login_success" | "owner_setup") { CHECK_ICON } else { KEY_ICON };
                                        rsx! {
                                            div { class: "acc-event-row",
                                                div { class: "acc-event-icon {tone}", dangerous_inner_html: "{icon}" }
                                                div { class: "acc-event-main",
                                                    div { class: "acc-event-title", "{label}" }
                                                    div { class: "acc-event-detail", "{detail}" }
                                                }
                                                div { class: "acc-event-time", "{timestamp}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "acc-events-foot",
                            button {
                                class: "btn btn-secondary btn-sm",
                                disabled: busy(),
                                onclick: logout_all,
                                "Sign out all sessions"
                            }
                        }
                    }
                }

                div { class: "card acc-card",
                    div { class: "card-head",
                        div {
                            div { class: "card-title", "Local accounts" }
                            div { class: "card-sub", "Create another username and password account on this machine" }
                        }
                        if can_manage_accounts {
                            {status_pill(&format!("{account_count} {}", if account_count == 1 { "account" } else { "accounts" }), "teal")}
                        } else {
                            {status_pill("Read-only", "amber")}
                        }
                    }
                    if !can_manage_accounts {
                        div { class: "acc-readonly",
                            span { class: "acc-readonly-icon", dangerous_inner_html: "{INFO_ICON}" }
                            span { "Read-only — only an owner or admin can list and create local accounts." }
                        }
                    }
                    div { class: "acc-form",
                        div { class: "acc-form-grid",
                            div { class: "field",
                                label { "New username" }
                                input {
                                    class: "{form_input_class}",
                                    autocomplete: "off",
                                    placeholder: "teammate",
                                    disabled: !can_manage_accounts,
                                    value: "{new_username}",
                                    oninput: move |event| new_username.set(event.value())
                                }
                            }
                            div { class: "field",
                                label { "Display name (optional)" }
                                input {
                                    class: "{form_input_class}",
                                    placeholder: "Teammate",
                                    disabled: !can_manage_accounts,
                                    value: "{new_display_name}",
                                    oninput: move |event| new_display_name.set(event.value())
                                }
                            }
                            div { class: "field",
                                label { "Password" }
                                div { class: "auth-input-wrap",
                                    input {
                                        class: "{form_input_class} auth-input-password",
                                        r#type: if show_new_password() { "text" } else { "password" },
                                        autocomplete: "new-password",
                                        placeholder: "At least 10 characters",
                                        disabled: !can_manage_accounts,
                                        value: "{new_password}",
                                        oninput: move |event| new_password.set(event.value())
                                    }
                                    button {
                                        r#type: "button",
                                        class: "auth-reveal",
                                        disabled: !can_manage_accounts,
                                        onclick: move |_| show_new_password.set(!show_new_password()),
                                        if show_new_password() { "Hide" } else { "Show" }
                                    }
                                }
                                div { class: "acc-strength",
                                    div { class: "{bar1}" }
                                    div { class: "{bar2}" }
                                    div { class: "{bar3}" }
                                    div { class: "{bar4}" }
                                }
                            }
                            div { class: "field",
                                label { "Confirm password" }
                                input {
                                    class: "{form_input_class}",
                                    r#type: if show_new_password() { "text" } else { "password" },
                                    autocomplete: "new-password",
                                    placeholder: "Repeat the password",
                                    disabled: !can_manage_accounts,
                                    value: "{new_password_confirm}",
                                    oninput: move |event| new_password_confirm.set(event.value())
                                }
                            }
                        }
                        div { class: "acc-form-bottom",
                            div { class: "field acc-role-field",
                                label { "Role" }
                                StyledSelect {
                                    label: "".to_string(),
                                    value: new_role(),
                                    options: role_options.clone(),
                                    on_change: move |value: String| new_role.set(value),
                                    searchable: false,
                                    leading_icon: "padlock".to_string(),
                                    compact: false,
                                    disabled: !can_manage_accounts || !is_owner,
                                }
                                if can_manage_accounts && !is_owner {
                                    div { class: "auth-hint", "Only the owner can create admin or owner accounts." }
                                }
                            }
                            button {
                                class: "btn btn-primary acc-create-btn",
                                disabled: busy() || !can_manage_accounts,
                                onclick: create_account,
                                span { class: "acc-btn-icon", dangerous_inner_html: "{SIGNUP_ICON_SVG}" }
                                span { if busy() { "Creating account..." } else { "Create local account" } }
                            }
                        }
                    }
                    if can_manage_accounts && account_count > 0 {
                        div { class: "table-wrap acc-account-table",
                            table { class: "data-table",
                                thead {
                                    tr {
                                        th { "Username" }
                                        th { "Display name" }
                                        th { "Role" }
                                        th { "Status" }
                                        th { "Last login" }
                                        th { "Actions" }
                                    }
                                }
                                tbody {
                                    for account in account_items.iter() {
                                        {
                                            let username = text_at(account, "username");
                                            let account_id = text_at(account, "id");
                                            let is_self = !state.account_username.is_empty() && username.eq_ignore_ascii_case(&state.account_username);
                                            rsx! {
                                                tr {
                                                    td { class: "mono strong", "{username}" }
                                                    td { {text_at(account, "display_name")} }
                                                    td { class: "mono", {text_at(account, "role")} }
                                                    td { {status_pill(&text_at(account, "status"), "green")} }
                                                    td { class: "mono muted", {short_time(&text_at(account, "last_login_at"))} }
                                                    td {
                                                        if is_self {
                                                            span { class: "mono muted", "Signed in" }
                                                        } else {
                                                            button {
                                                                class: "btn btn-secondary btn-sm",
                                                                disabled: busy(),
                                                                onclick: move |_| delete_account_request(busy, message, notice, reload, account_id.clone(), username.clone()),
                                                                "Revoke & delete"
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
}
